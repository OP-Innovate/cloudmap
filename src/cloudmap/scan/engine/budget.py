"""Budgets (R8): the scan's time budget, and per-source page / byte / request budgets.

* TimeBudget: one deadline for every call of the scan (monotonic clock, injectable). Past it, the engine records the
  remaining units as skipped "not reached (time budget)" and the scan still seals. Phases run in a fixed order
  (discovery -> collection Tier A -> Tier B -> cheap sweeps -> CloudTrail -> edges -> audit -> seal); the CloudTrail
  phase only gets the time the others left, so the time budget drops it first.
* SourceBudget: pages / bytes / requests for one source in one scope (e.g. CloudTrail LookupEvents in one account and
  Region, Cost Explorer for the org). Over budget the source stops: the engine skips its next calls, records a
  `source_over_budget` gap and a "TOO LARGE" notice says how much was covered. The rest of the scan continues.

Budgets are keyed per (source, account, region) so parallel scopes never race for one budget: the calls that are
skipped depend only on the order inside one scope, which is deterministic (R7).
"""
from __future__ import annotations

import re
import threading
import time
from dataclasses import dataclass, field

MiB = 1024 * 1024
TRAIL_MAX_PAGES = 100
TRAIL_MAX_BYTES = 512 * MiB
COST_MAX_REQUESTS = 10

_SIZE = re.compile(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?i?b?)?\s*", re.I)
_UNITS = {"": 1, "b": 1, "k": 1000, "kb": 1000, "ki": 1024, "kib": 1024, "m": 1000 ** 2, "mb": 1000 ** 2,
          "mi": MiB, "mib": MiB, "g": 1000 ** 3, "gb": 1000 ** 3, "gi": 1024 ** 3, "gib": 1024 ** 3,
          "t": 1000 ** 4, "tb": 1000 ** 4, "ti": 1024 ** 4, "tib": 1024 ** 4}


def parse_size(s) -> int:
    """'512MiB' / '1GiB' / '500MB' / '1048576' -> bytes. Raises ValueError."""
    if isinstance(s, int):
        return s
    m = _SIZE.fullmatch(str(s or ""))
    if not m or (m.group(2) or "").lower() not in _UNITS:
        raise ValueError(f"bad size {s!r} (e.g. 512MiB, 1GiB, 500MB)")
    return int(float(m.group(1)) * _UNITS[(m.group(2) or "").lower()])


def human_bytes(n: int) -> str:
    for unit, f in (("GiB", 1024 ** 3), ("MiB", MiB), ("KiB", 1024)):
        if n >= f:
            return f"{n / f:.1f} {unit}"
    return f"{n} B"


class TimeBudget:
    """The scan's deadline. `seconds=None` means no budget."""

    def __init__(self, seconds: float | None, clock=time.monotonic):
        self.clock = clock
        self.seconds = seconds
        self.t0 = clock()
        self.deadline = (self.t0 + seconds) if seconds else None

    def expired(self) -> bool:
        return self.deadline is not None and self.clock() > self.deadline

    def remaining(self) -> float | None:
        return None if self.deadline is None else max(0.0, self.deadline - self.clock())

    def elapsed(self) -> float:
        return self.clock() - self.t0


@dataclass
class SourceBudget:
    """Pages / bytes / requests budget of one source in one scope. Thread-safe; `would_exhaust` after each page,
    `charge` after each call."""
    source: str
    account: str = ""
    region: str = ""
    max_pages: int | None = None
    max_bytes: int | None = None
    max_requests: int | None = None
    pages: int = 0
    bytes: int = 0
    requests: int = 0
    exhausted_by: str | None = None       # "pages" | "bytes" | "requests" once over budget
    skipped: int = 0                      # calls refused after the budget ran out
    lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)

    def allows(self) -> bool:
        with self.lock:
            if self.exhausted_by:
                self.skipped += 1
                return False
            return True

    def would_exhaust(self, pages: int, nbytes: int) -> str | None:
        """Checked after every page of a running call: what its pages and bytes so far use up, or None."""
        with self.lock:
            for what, used, limit in (("pages", self.pages + pages, self.max_pages),
                                      ("bytes", self.bytes + nbytes, self.max_bytes),
                                      ("requests", self.requests + pages, self.max_requests)):
                if limit is not None and used >= limit:
                    return what
        return None

    def charge(self, pages: int = 0, nbytes: int = 0, requests: int = 1, stopped: str | None = None) -> bool:
        """Account for one finished call; returns False once the budget is spent (the source must stop). `stopped`:
        the budget that already ended this call before its last page."""
        with self.lock:
            self.pages += int(pages or 0)
            self.bytes += int(nbytes or 0)
            self.requests += int(requests or 0)
            self.exhausted_by = self.exhausted_by or stopped
            if not self.exhausted_by:
                if self.max_pages is not None and self.pages >= self.max_pages:
                    self.exhausted_by = "pages"
                elif self.max_bytes is not None and self.bytes >= self.max_bytes:
                    self.exhausted_by = "bytes"
                elif self.max_requests is not None and self.requests >= self.max_requests:
                    self.exhausted_by = "requests"
            return not self.exhausted_by

    def limit(self) -> dict:
        return {k: v for k, v in (("max_pages", self.max_pages), ("max_bytes", self.max_bytes),
                                  ("max_requests", self.max_requests)) if v is not None}

    def used(self) -> dict:
        return {"pages": self.pages, "bytes": self.bytes, "requests": self.requests}

    def gap(self) -> dict:
        from ..collectors.base import make_gap
        return make_gap("source_over_budget", f"{self.account}|{self.region}|source:{self.source}", account=self.account or None,
                        region=self.region or None, severity="minor",
                        detail={"source": self.source, "budget": self.exhausted_by, "limit": self.limit(),
                                "used": self.used(), "calls_not_made": self.skipped,
                                "covered": f"{self.pages} page(s), {human_bytes(self.bytes)}, {self.requests} request(s)",
                                "meaning": "the source was read up to its budget; the rest is unknown, not empty"})


SOURCE_DEFAULTS = {   # source -> SourceBudget kwargs (overridden from ScanOptions)
    "cloudtrail": {"max_pages": TRAIL_MAX_PAGES, "max_bytes": TRAIL_MAX_BYTES},
    "trail_logs": {"max_bytes": TRAIL_MAX_BYTES},     # S3 log objects: compressed bytes; one page per object
    "cost_explorer": {"max_requests": COST_MAX_REQUESTS},
    "config_query": {"max_pages": 200},      # SelectResourceConfig per account and Region: 200 pages x 100 rows
}
# calls charged to a source even when the caller did not name it (defence in depth)
SERVICE_SOURCE = {"ce": "cost_explorer"}


class BudgetSet:
    """All source budgets of one scan, created lazily per (source, account, region)."""

    def __init__(self, time_budget: TimeBudget | None = None, limits: dict | None = None):
        self.time = time_budget or TimeBudget(None)
        self.limits = {k: dict(v) for k, v in SOURCE_DEFAULTS.items()}
        for src, kw in (limits or {}).items():
            self.limits.setdefault(src, {}).update({k: v for k, v in kw.items() if v is not None})
        self._b: dict[tuple, SourceBudget] = {}
        self._lock = threading.Lock()

    def source_for(self, call) -> str | None:
        return getattr(call, "budget", None) or SERVICE_SOURCE.get(call.service)

    def get(self, source: str, account: str = "", region: str = "") -> SourceBudget:
        k = (source, account, region)
        with self._lock:
            b = self._b.get(k)
            if b is None:
                b = self._b[k] = SourceBudget(source, account, region, **self.limits.get(source, {}))
            return b

    def exhausted(self) -> list[SourceBudget]:
        with self._lock:
            return [b for _, b in sorted(self._b.items()) if b.exhausted_by]

    def gaps(self) -> list[dict]:
        return [b.gap() for b in self.exhausted()]

    def describe(self) -> dict:
        """Budgets in force (the scan row's `budget` column)."""
        out = {"time_budget_s": self.time.seconds}
        for src, kw in sorted(self.limits.items()):
            for k, v in sorted(kw.items()):
                out[f"{src}.{k}"] = v
        return out
