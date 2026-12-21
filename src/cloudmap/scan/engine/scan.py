"""Scan orchestration. Phases run in a fixed order (R8):

  discovery (org, then Regions per account) -> configuration collection Tier A -> Tier B -> cheap sweeps ->
  CloudTrail phase -> edges -> completeness audit -> notices / banner -> sealed inventory.

The scan always completes; every failure becomes a row. Only a dead work-DB writer stops it (resumable).

W1 batch 2: `--plan` (org discovery, then the planned (account, Region, op) list, no other call); SourceIdentity on
every AssumeRole (sessions.py); the SCP Region probe at the end of discovery (one probe per (policy chain, Region),
confirmed denies skip their calls, gap scp_denied_region); partial Organizations access (guardrail gaps, organization
of one); session renewal failures move a principal's calls to the next one; spec load errors, `summary(ctx)`
(summarized gaps) and spec `redact` pointers.

Concurrency (W1): a pool of workers (default 32) runs *lane steps*. Collectors (and sweeps) that share a botocore
service form one lane per account; a lane walks its scopes in the canonical order (org, global, then Regions sorted)
one step at a time, so everything a service's calls share (circuit breaker, memo) sees the
same order as a sequential scan. Lanes of different services share no state and run in parallel, at most
`per_scope` (4) at once per (account, Region). Records get a deterministic seq (scope, Region, collector order,
local order), never arrival order, so the sealed inventory does not depend on scheduling (R7).
"""
from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import importlib
import inspect
import os
import re
import secrets
import shutil
import sqlite3
import sys
import threading
import time
import traceback
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from ..access.base import AccessFailure, CallerPrincipal, RefusedCredentials, caller_identity, refuse_root  # noqa: F401
from ..access.planner import Planner
from ..collectors.base import (Call, CallError, Emit, Res, SweepRows, load_collectors, load_sweeps, make_gap,  # noqa: F401
                               services_of)
from ..discovery import regions as regions_mod
from ..discovery.org import OrgDiscovery, OrgEdges
from ..discovery.regions import SCP_PROBE, ScpGate
from ..edges.base import EdgeOut, ResourceIndex, ledger_coverage, load_extractors, merge_edge
from ..store.output import encrypted_path, load_recipients
from . import offline
from .budget import COST_MAX_REQUESTS, TRAIL_MAX_BYTES, TRAIL_MAX_PAGES, BudgetSet, TimeBudget
from .call import CallEngine
from .guard import Guard
from .queue import WorkQueue, WriterDied, canon_dumps
from .ratelimit import CircuitBreaker, RateLimiter
from .redact import Redactor
from .sessions import GLOBAL_REGION, SessionFactory, configured_partition, new_session, source_identity
from .trail import trail_scopes

TIER_RANK = {"curated": 0, "discovery": 1, "modeldriven": 2}
TIER_B = ("modeldriven",)
RUNTIME_GATES = frozenset({"active_index"})     # opened by the scan itself (note_active_index), never by a flag
SCOPE_RANK = {"discovery": 0, "org": 1, "global": 2, "regional": 3}
VERSION = "0.1.0"
MIN_PYTHON = (3, 12)
MIN_SQLITE = (3, 37, 0)
DRVFS = re.compile(r"^/mnt/[a-z]/")
EXIT_STOPPED = 4          # the scan stopped before sealing (work-DB writer died); `--resume` continues it
GATES = ("allow_reports", "deep_cloudcontrol", "cost_evidence")


class UnusableInput(RefusedCredentials):
    """Exit 2: the environment or the arguments make a scan impossible (old Python / SQLite, bad flags)."""


def esc(p: str) -> str:
    return str(p).replace("%", "%25").replace("|", "%7C")


def mkuid(rtype: str, partition: str, acct: str, region: str, *parts) -> str:
    return "|".join([rtype, partition, acct, region] + [esc(p) for p in parts])


def uuid7() -> str:
    if hasattr(uuid, "uuid7"):
        return str(uuid.uuid7())
    ms = int(time.time() * 1000)
    rnd = int.from_bytes(os.urandom(10), "big")
    v = (ms << 80) | (0x7 << 76) | ((rnd >> 68) & 0xFFF) << 64 | (0b10 << 62) | (rnd & ((1 << 62) - 1))
    return str(uuid.UUID(int=v))


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


@dataclass
class ScanOptions:
    out: str
    work: str | None = None
    resume: bool = False
    role: str | None = None
    role_template: str | None = None
    roles: list = field(default_factory=list)
    hub: str | None = None
    spoke_role: str | None = None
    profile: str | None = None
    sso_start_url: str | None = None
    sso_region: str | None = None
    sso_cache_dir: str | None = None
    sso_exclude: list = field(default_factory=list)   # "ROLE" or "ACCOUNT:ROLE" pairs an SSO login may use but should not
    choose_roles: object = None            # CLI, interactive: [(account, role)] -> set of pairs to leave out
    robust: bool = False                   # every principal asked on every request (no known-denied skip)
    ambient: bool = False
    external_id: str | None = None
    regions: list | None = None
    accounts: list | None = None
    collectors: list = field(default_factory=lambda: ["curated", "modeldriven"])
    time_budget: float | None = None
    allow_reports: bool = False
    endpoint_url: str | None = None
    workers: int = 32                      # W1: worker threads in total
    per_scope: int = 4                     # W1: at most this many concurrent workers per (account, Region)
    org_key: str | None = None
    management_account: str | None = None
    argv: list = field(default_factory=list)
    kill_after: int | None = None
    extra_collectors: list = field(default_factory=list)     # objects (tests / plugins)
    extra_extractors: list = field(default_factory=list)
    # ADDED (W1)
    strict: bool = False                   # exit 3 when gaps nobody accepted remain
    accept_gaps: list = field(default_factory=list)   # "kind" or "kind:subject-glob" accepted under --strict
    deep: list = field(default_factory=list)          # ["cloudcontrol"]: gate deep_cloudcontrol
    cost_evidence: bool = False            # gate cost_evidence (Cost Explorer, request budget)
    cost_max_requests: int = COST_MAX_REQUESTS
    trail_max_pages: int = TRAIL_MAX_PAGES
    trail_max_bytes: int = TRAIL_MAX_BYTES
    sweeps: list | None = None             # None: every loaded sweep; else the names to run
    extra_sweeps: list = field(default_factory=list)
    progress: bool = False                 # live progress line on stderr (the CLI turns it on)
    progress_stream: object = None
    progress_interval: float | None = None
    clock: object = None                   # tests: injected monotonic clock (time budget, progress)
    # ADDED (W1 batch 2)
    plan: bool = False                     # --plan: org discovery, then print the planned calls; nothing else is called
    operator: str | None = None            # SourceIdentity cloudmap-<operator>-<run> (default: the OS user name)
    wall_clock: object = None              # tests: injected wall clock (aware datetime) for session renewal
    # ADDED (W3)
    encrypt_to: list = field(default_factory=list)    # age recipients: outputs are encrypted, the work DB is deleted
    export: str | None = None              # JSON lines of every inventory row
    secret_scan: bool = False              # engine/secretscan.py
    # ADDED (breadth): Tier B evidence-first rotation (discovery/evidence.py)
    previous: str | None = None            # last sealed inventory: its meta `longtail_rotation` says where the probe continues
    longtail_cycle: int = 7                # scans per full long-tail probe cycle (0: no long-tail probe)

    @property
    def gates(self) -> frozenset:
        return frozenset(g for g, on in (("allow_reports", self.allow_reports),
                                          ("deep_cloudcontrol", "cloudcontrol" in (self.deep or [])),
                                          ("cost_evidence", self.cost_evidence)) if on)


class ResourceRecord:
    __slots__ = ("res", "uid", "type", "account", "region", "provider_id", "id_parts", "collector", "collector_version",
                 "tier", "src_ukey", "src_ptr", "supp_src", "failed", "principal", "seq", "ctx_account", "ctx_region")

    def __init__(self, res: Res, uid, account, region, id_parts, collector, version, tier, src_ukey, src_ptr, principal, seq):
        self.res, self.uid, self.account, self.region, self.id_parts = res, uid, account, region, id_parts
        self.type, self.provider_id = res.type, res.provider_id
        self.collector, self.collector_version, self.tier = collector, version, tier
        self.src_ukey, self.src_ptr, self.principal, self.seq = src_ukey, src_ptr, principal, seq
        self.supp_src: dict[str, tuple] = {}      # role -> (ukey, pointer)
        self.failed: dict[str, tuple] = {}        # role -> (ukey, outcome, code)

    arn = property(lambda s: s.res.arn)
    name = property(lambda s: s.res.name)
    tags = property(lambda s: s.res.tags)
    configuration = property(lambda s: s.res.configuration)
    supplementary = property(lambda s: s.res.supplementary)
    call_ids = property(lambda s: [s.src_ukey] + [v[0] for v in s.supp_src.values()])


class ScopeCtx:
    def __init__(self, run, account, region, collector, include_bootstrap=False, seq_base=(SCOPE_RANK["discovery"], "", -1)):
        self.run, self.account, self.region = run, account, region
        self.partition = run.partition
        self.collector = collector
        self.include_bootstrap = include_bootstrap
        self.registry: dict[str, Res] = {}
        self.current_ukey = None
        self.current_result = None
        self.seq_base = tuple(seq_base)       # (scope rank, Region, collector index): deterministic record order
        self.local_seq = 0
        cands = run.planner.reach(account, include_bootstrap) if run.planner else []
        self.principal = cands[0][0].id if cands else ""

    org_id = property(lambda s: s.run.org_id)
    management_account = property(lambda s: s.run.management_account)
    accounts = property(lambda s: sorted(s.run.account_ids))
    regions = property(lambda s: list(s.run.regions_for.get(s.account, [])))
    gates = property(lambda s: s.run.opts.gates)
    budgets = property(lambda s: getattr(s.run, "budgets", None))
    trails = property(lambda s: list(getattr(s.run, "trails", ())))      # engine.trail.TrailScope (CloudTrail phase)
    opts = property(lambda s: s.run.opts)

    def with_region(self, region):
        c = ScopeCtx.__new__(ScopeCtx)
        c.__dict__.update(self.__dict__)
        c.region = region
        return c

    def resource(self, key: str) -> Res:
        return self.registry[key]

    def register(self, key: str, res: Res) -> None:
        self.run.add_record(self, self.collector, key, res, self.current_ukey, self.current_result)

    def next_seq(self) -> tuple:
        self.local_seq += 1
        return self.seq_base + (self.local_seq,)

    def note_active_index(self, region: str | None = None) -> None:
        """Resource Explorer: ListIndexes showed an active, user-owned index here (guard gate for ListResources)."""
        note = getattr(self.run.guard, "note_active_index", None)
        if note is not None:
            note(self.account, region or self.region)


def _ptr_index(obj, base="", out=None):
    if out is None:
        out = {}
    if isinstance(obj, dict):
        out.setdefault(id(obj), base)
        for k, v in obj.items():
            _ptr_index(v, f"{base}/{str(k).replace('~', '~0').replace('/', '~1')}", out)
    elif isinstance(obj, list):
        out.setdefault(id(obj), base)
        for i, v in enumerate(obj):
            _ptr_index(v, f"{base}/{i}", out)
    return out


def _digest(o) -> bytes:
    return hashlib.sha256(canon_dumps(o).encode("utf-8", "surrogatepass")).digest()


def find_pointer(container, target, cache: dict) -> str:
    if target is None or container is None:
        return ""
    if target is container:
        return ""
    idx = cache.get("idx")
    if idx is None:
        idx = cache["idx"] = _ptr_index(container)
    p = idx.get(id(target))
    if p is not None:
        return p
    if isinstance(target, (dict, list)) and target:      # equality fallback (collector copied the item)
        eq = cache.get("eq")
        if eq is None:      # indexed once per response: a search per item is quadratic (an hour for 20,000 patches)
            eq, stack = {}, [(container, "")]
            while stack:
                o, b = stack.pop()
                if isinstance(o, dict):
                    stack.extend((v, f"{b}/{str(k).replace('~', '~0').replace('/', '~1')}") for k, v in o.items())
                elif isinstance(o, list):
                    stack.extend((v, f"{b}/{i}") for i, v in enumerate(o))
                else:
                    continue
                eq.setdefault(_digest(o), b)
            cache["eq"] = eq
        return eq.get(_digest(target), "")
    return ""


# ---------------------------------------------------------------- scheduling
class Scheduler:
    """`workers` threads run submitted tasks; at most `per_scope` tasks of one scope key run at once (others of
    that scope wait in FIFO order). Tasks may submit more tasks. `run()` returns when every task has finished;
    a BaseException escaping a task (ChaosKill, WriterDied) aborts the run and is re-raised in the caller."""

    def __init__(self, workers: int = 32, per_scope: int = 4, name: str = "cmap-worker"):
        self.workers, self.per_scope, self.name = max(1, int(workers)), max(1, int(per_scope)), name
        self.cv = threading.Condition()
        self.pending: dict = {}
        self.active: dict = {}
        self.reserved: dict = {}
        self.ready: deque = deque()
        self.outstanding = 0
        self.submitted = 0
        self.planned = 0               # steps known in advance (lanes submit their next step only when one ends)
        self.done = 0
        self.fatal: BaseException | None = None
        self.closing = False

    @property
    def total(self) -> int:
        return max(self.planned, self.submitted)

    def submit(self, scope, fn) -> None:
        with self.cv:
            if self.fatal is not None:
                return
            self.pending.setdefault(scope, deque()).append(fn)
            self.outstanding += 1
            self.submitted += 1
            self._fill(scope)
            self.cv.notify()

    def _fill(self, scope) -> None:
        q = self.pending.get(scope)
        while q and self.active.get(scope, 0) + self.reserved.get(scope, 0) < self.per_scope \
                and self.reserved.get(scope, 0) < len(q):
            self.reserved[scope] = self.reserved.get(scope, 0) + 1
            self.ready.append(scope)

    def _worker(self) -> None:
        while True:
            with self.cv:
                while not self.ready and self.fatal is None and not self.closing:
                    self.cv.wait(0.5)
                if self.fatal is not None or (self.closing and not self.ready):
                    return
                scope = self.ready.popleft()
                self.reserved[scope] -= 1
                fn = self.pending[scope].popleft()
                self.active[scope] = self.active.get(scope, 0) + 1
            try:
                fn()
            except BaseException as e:  # noqa: BLE001  (tasks turn their own errors into gaps; this is fatal)
                with self.cv:
                    if self.fatal is None:
                        self.fatal = e
                    self.cv.notify_all()
            finally:
                with self.cv:
                    self.active[scope] -= 1
                    self.outstanding -= 1
                    self.done += 1
                    self._fill(scope)
                    self.cv.notify_all()

    def run(self, join_timeout: float = 180.0) -> None:
        threads = [threading.Thread(target=self._worker, name=f"{self.name}-{i}", daemon=True)
                   for i in range(self.workers)]
        for t in threads:
            t.start()
        with self.cv:
            while self.outstanding > 0 and self.fatal is None:
                self.cv.wait(0.5)
            self.closing = True
            self.cv.notify_all()
        deadline = time.monotonic() + join_timeout
        for t in threads:      # in-flight calls end at their own timeouts; never wait forever
            t.join(timeout=max(0.1, deadline - time.monotonic()))
        if self.fatal is not None:
            raise self.fatal


def lanes_of(workers: list) -> list[list[tuple[int, object]]]:
    """Group (index, worker) pairs into lanes: workers sharing any botocore service are in one lane (union-find),
    each lane keeps the original order; lanes are ordered by their first index."""
    parent = list(range(len(workers)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    owner: dict[str, int] = {}
    for i, (_, w) in enumerate(workers):
        for svc in services_of(w) or (f"#{i}",):
            if svc in owner:
                a, b = find(i), find(owner[svc])
                if a != b:
                    parent[max(a, b)] = min(a, b)
            else:
                owner[svc] = i
    groups: dict[int, list] = {}
    for i, pair in enumerate(workers):
        groups.setdefault(find(i), []).append(pair)
    return [groups[k] for k in sorted(groups)]


def _fmt_s(s) -> str:
    if s is None:
        return "?"
    s = int(max(0, s))
    return f"{s // 3600}h{s % 3600 // 60:02d}m" if s >= 3600 else f"{s // 60}m{s % 60:02d}s"


class Progress:
    """Live progress line on stderr: '\\r'-updated on a terminal, one line every `interval` otherwise. No ETA: steps
    last from seconds to over an hour and nothing tells which beforehand; the longest call still running is shown."""

    def __init__(self, scan, stream=None, interval: float | None = None, clock=time.monotonic):
        self.scan, self.clock = scan, clock
        self.stream = stream or sys.stderr
        tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.tty = tty
        self.interval = interval if interval is not None else (1.0 if tty else float(os.environ.get("CMAP_PROGRESS_INTERVAL", "30")))
        self.t0 = clock()
        self.phase, self.sched = "setup", None
        self._stop = threading.Event()
        self._thread = None
        self.lines: list[str] = []

    def set_phase(self, name: str, sched=None) -> None:
        self.phase, self.sched = name, sched

    def line(self) -> str:
        st = self.scan.engine.stats if getattr(self.scan, "engine", None) else None
        now = self.clock()
        parts = [f"cloudmap [{self.phase}]"]
        sch = self.sched
        if sch is not None:
            parts.append(f"{sch.done}/{sch.total} steps")
        if st is not None:
            el = max(1e-6, now - self.t0)
            parts.append(f"{st.executed} calls ({st.cached} cached, {st.skipped} skipped), {st.executed / el:.1f}/s")
        parts.append(f"elapsed {_fmt_s(now - self.t0)}")
        tb = getattr(self.scan, "budgets", None)
        left = tb.time.remaining() if tb is not None else None
        if left is not None:
            if left <= 0:
                parts.append("time budget spent: remaining units are recorded as not reached")
            else:
                parts.append(f"budget left {_fmt_s(left)}")
        running = list(self.scan.engine.inflight.values()) if st is not None else []
        if running:
            t0, svc, op, pages = min(running, key=lambda r: r[0])
            if (secs := time.monotonic() - t0) >= 10:
                parts.append(f"waiting {_fmt_s(secs)}, {len(pages)} pages read: {svc}:{op}")
        return " | ".join(parts)

    def emit(self, final: bool = False) -> None:
        ln = self.line()
        self.lines.append(ln)
        try:
            if self.tty:
                w = shutil.get_terminal_size().columns - 1      # a wrapped line could not be overwritten
                self.stream.write("\r" + ln[:w].ljust(w) + ("\n" if final else ""))
            else:
                self.stream.write(ln + "\n")
            self.stream.flush()
        except (OSError, ValueError):
            pass

    def _loop(self):
        while not self._stop.wait(self.interval):
            self.emit()

    def start(self):
        self._thread = threading.Thread(target=self._loop, name="cmap-progress", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2)
            self.emit(final=True)


# ---------------------------------------------------------------- startup checks (W1 item 4)
def runtime_versions() -> tuple[tuple, tuple]:
    return tuple(sys.version_info[:3]), tuple(sqlite3.sqlite_version_info)


def default_work_dir() -> Path:
    return Path(os.environ.get("CMAP_WORK_DIR") or (Path.home() / ".cache" / "cloudmap" / "work"))


def default_work_path(out: str) -> Path:
    """<work dir>/<out name>-<hash of the absolute out path>.work.sqlite: stable for --resume, never next to the
    output (the default work dir lives on the Linux filesystem)."""
    absout = str(Path(out).expanduser().resolve())
    return default_work_dir() / f"{Path(out).name}-{hashlib.sha256(absout.encode()).hexdigest()[:12]}.work.sqlite"


def on_drvfs(path) -> bool:
    try:
        p = str(Path(path).expanduser().resolve())
    except OSError:
        p = str(path)
    return bool(DRVFS.match(p))


def startup_checks(opts: ScanOptions) -> tuple[Path, list[str]]:
    """Python >= 3.12 and SQLite >= 3.37 (else exit 2); the work path (default ~/.cache/cloudmap/work, created 0700);
    banner warnings for a work DB or output on drvfs, where 0600 cannot be enforced (a warning, never a refusal)."""
    py, sq = runtime_versions()
    if py < MIN_PYTHON:
        raise UnusableInput(f"Python {'.'.join(map(str, py))} is too old: cloudmap needs >= {'.'.join(map(str, MIN_PYTHON))}")
    if sq < MIN_SQLITE:
        raise UnusableInput(f"SQLite {'.'.join(map(str, sq))} is too old: cloudmap needs >= {'.'.join(map(str, MIN_SQLITE))}")
    if opts.work:
        work = Path(opts.work).expanduser()
    elif opts.out and not opts.plan:       # --plan must not replace the work DB an interrupted scan left
        work = default_work_path(opts.out)
    else:                                  # --plan: a throw-away work DB, removed afterwards
        work = default_work_dir() / f"plan-{uuid.uuid4().hex[:12]}.work.sqlite"
    warnings = []
    for what, p in (("work DB", work), ("output", Path(opts.out) if opts.out else None),
                    ("export", Path(opts.export) if opts.export else None)):
        if p is not None and on_drvfs(p):
            warnings.append(f"WARNING: {what} is on a Windows drive (drvfs): 0600 cannot be enforced here")
    d = work.parent
    if not d.exists():
        try:
            d.mkdir(parents=True, mode=0o700, exist_ok=True)
            os.chmod(d, 0o700)
        except OSError as e:
            raise UnusableInput(f"cannot create the work directory {d}: {e}") from e
    if not opts.work:
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    for p in (opts.out, opts.export):
        od = Path(p).expanduser().parent if p else None
        if od is not None and not od.exists():
            try:
                od.mkdir(parents=True, mode=0o700, exist_ok=True)
            except OSError as e:
                raise UnusableInput(f"cannot create the output directory {od}: {e}") from e
    return work, warnings


def gate_of(service: str, op: str) -> str | None:
    """The gate a side-effecting or costly read needs, whoever declares it (core.md §3 "Gated calls")."""
    if service == "ce":
        return "cost_evidence"
    if (service, op) == ("cloudcontrol", "GetResource"):
        return "deep_cloudcontrol"
    return None


def operator_name(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    try:
        import getpass
        return getpass.getuser() or "unknown"
    except Exception:  # noqa: BLE001
        return "unknown"


# ---------------------------------------------------------------- spec `redact` pointers (batch-2 interface request c)
_JP_SEG = re.compile(r'^(?:([A-Za-z_][A-Za-z0-9_]*)|"([^"]+)")((?:\[(?:\*|\d+)?\])*)$')


def _ptr_esc(tok: str) -> str:
    return str(tok).replace("~", "~0").replace("/", "~1")


def jmespath_glob(expr: str | None) -> tuple[str, bool] | None:
    """A simple JMESPath (fields joined by '.', each optionally followed by [], [*] or [n]) as an RFC 6901 pointer
    glob, and whether it projects. None when the expression is not that simple (filters, functions, pipes...)."""
    if expr is None or not str(expr).strip() or str(expr).strip() == "@":
        return "", False
    out, proj = [], False
    for seg in str(expr).strip().split("."):
        m = _JP_SEG.match(seg.strip())
        if not m:
            return None
        out.append(_ptr_esc(m.group(1) or m.group(2)))
        for br in re.findall(r"\[(\*|\d+)?\]", m.group(3)):
            if br and br.isdigit():
                out.append(br)
            else:
                out.append("*")
                proj = True
    return "/" + "/".join(out), proj


def _spec_targets(spec, head: str, rest: list[str]) -> list[tuple[str, str, str]] | None:
    """Response pointer globs [(service, op, glob)] that feed a resource pointer /<head>/<rest...> of a spec
    collector, or None when the mapping is not exact (the caller falls back to a tail rule)."""
    out = []
    if head == "configuration":
        g = jmespath_glob(spec.items)
        if g is None:
            return None
        item = g[0] if g[1] else g[0] + "/*"
        if spec.as_key:
            if rest == [spec.as_key]:
                out.append((spec.service, spec.op, item))
        elif rest:
            out.append((spec.service, spec.op, item + "/" + "/".join(rest)))
        for d in spec.details:
            if not d.into.startswith("configuration"):
                continue
            path = [_ptr_esc(x) for x in d.into.split(".", 1)[1].split(".")] if "." in d.into else []
            if len(rest) < len(path) or any(not fnmatch.fnmatchcase(a, b) and not fnmatch.fnmatchcase(b, a)
                                            for a, b in zip(rest, path)):
                continue
            sg = jmespath_glob(d.select)
            if sg is None or sg[1]:
                return None
            sub = rest[len(path):]
            out.append((d.service, d.op, sg[0] + ("/" + "/".join(sub) if sub else "")))
    elif head == "supplementary" and rest:
        role = rest[0].replace("~1", "/").replace("~0", "~")
        sub = rest[1:]
        if sub[:1] == ["value"]:
            sub = sub[1:]
        for d in spec.details:
            if d.into == "tags" or d.into.startswith("configuration"):
                continue
            drole = d.into.split(".", 1)[1] if d.into.startswith("supplementary.") else (d.role or f"{d.service}:{d.op}")
            if drole != role:
                continue
            sg = jmespath_glob(d.select)
            if sg is None or sg[1]:
                return None
            out.append((d.service, d.op, sg[0] + ("/" + "/".join(sub) if sub else "")))
    else:
        return None
    return out or None


def spec_redact_rules(coll) -> tuple[list, list, list]:
    """A collector's `redact` entries ({pointer, kind?, rule?, keep?} or a bare pointer string) as
    (capture rules [(service, op, glob, kind, rule_id)], resource rules [(glob, kind, rule_id)], kept pointers).
    Exact response pointers where the spec says how the resource is built; otherwise the pointer's tail at any depth
    in every op the collector declares (over-redaction is the safe side, R4). `keep: true` documents a pointer that is
    deliberately kept verbatim (e.g. a policy the edges need); it never turns built-in redaction off.
    Raises ValueError for an entry that cannot be honoured (the scan then does not run that collector)."""
    entries = getattr(coll, "redact", None) or []
    if not entries:
        return [], [], []
    spec = getattr(coll, "spec", None)
    svc0 = getattr(coll, "service", "") or ""
    ops = [(svc0, o) if isinstance(o, str) else tuple(o)[:2] for o in getattr(coll, "ops", ()) or ()]
    rtype = str(getattr(coll, "type", "") or "collector")
    cap, res, kept = [], [], []
    for e in entries:
        if isinstance(e, str):
            e = {"pointer": e}
        ptr = e.get("pointer") if isinstance(e, dict) else None
        if not isinstance(ptr, str) or not ptr.startswith("/") or len(ptr) < 2:
            raise ValueError(f"redact entry {e!r}: needs a pointer like /configuration/Field")
        if e.get("keep"):
            kept.append(ptr)
            continue
        kind = str(e.get("kind") or "secret")
        if kind not in ("secret", "pii", "network_secret"):
            raise ValueError(f"redact {ptr}: kind {kind!r} not in secret, pii, network_secret")
        toks = ptr.split("/")[1:]
        rule = e.get("rule") or re.sub(r"\.+", ".", re.sub(r"[^A-Za-z0-9_.-]+", ".",
                                                           f"spec.{rtype}.{'.'.join(toks)}")).strip(".").lower()
        if not re.fullmatch(r"[A-Za-z0-9_.\-]+", str(rule)):
            raise ValueError(f"redact {ptr}: rule id {rule!r} (allowed: letters, digits, _ . -)")
        head, rest = toks[0], toks[1:]
        res.append((ptr, kind, rule))
        if head == "supplementary" and len(rest) >= 1 and rest[1:2] != ["value"]:
            res.append(("/" + "/".join(["supplementary", rest[0], "value"] + rest[1:]), kind, rule))
        exact = _spec_targets(spec, head, rest) if spec is not None else None
        if exact:
            cap += [(sv, op, g, kind, rule) for sv, op, g in exact]
        elif head == "tags":
            pass        # tags are [{Key, Value}] on the wire: the resource row is redacted (resource rules) only
        else:
            if head == "configuration":
                tail = rest
            elif head == "supplementary" and rest:
                tail = rest[2:] if rest[1:2] == ["value"] else rest[1:]
            else:
                tail = []
            if not tail:
                raise ValueError(f"redact {ptr}: cannot be applied at capture (expected /configuration/<field>... or "
                                 f"/supplementary/<role>/<field>...)")
            cap += [(sv, op, "**/" + "/".join(tail), kind, rule) for sv, op in ops]
    return cap, res, kept


def _rel_spec(path, spec_dir: Path) -> str:
    try:
        return str(Path(path).resolve().relative_to(Path(spec_dir).resolve()))
    except (ValueError, OSError):
        parts = Path(str(path)).parts
        return "/".join(parts[-2:]) if len(parts) >= 2 else str(path)


def _accepted(g: dict, patterns) -> bool:
    for p in patterns or ():
        kind, _, glob = str(p).partition(":")
        if kind in (g["kind"], "*") and (not glob or fnmatch.fnmatchcase(g["subject"], glob)):
            return True
    return False


class Scan:
    def __init__(self, opts: ScanOptions):
        self.opts = opts
        self.partition = "aws"
        self.org_id = "standalone"
        self.management_account = None
        self.account_ids: set[str] = set()
        self.in_scope: set[str] = set()
        self.prepared: set[str] = set()          # accounts whose Regions are known and that are scanned
        self.regions_for: dict[str, list] = {}
        self.region_info: dict[str, dict] = {}
        self.records: dict[str, ResourceRecord] = {}
        self.pending: list[ResourceRecord] = []
        self.rec_lock = threading.Lock()
        self.attempts: dict[tuple, dict] = {}       # (account, region, collector, type) -> attempt info
        self.att_lock = threading.Lock()
        self.gaps: list[dict] = []
        self.gap_lock = threading.Lock()
        self.banners: list[str] = []
        self.notices: list[dict] = []
        self.edges: dict[tuple, dict] = {}
        self.collectors: list = []
        self.sweeps: list = []
        self.sweep_results: dict[str, dict] = {}     # sweep name -> {(account, region, type): {"ids", "completeness"}}
        self.sweep_lock = threading.Lock()
        self.sweep_status: dict[tuple, tuple] = {}   # (sweep, account, Region) -> (status, reason): "not_enabled", ...
        self.rotation: dict | None = None            # Tier B long-tail rotation (discovery/evidence.py)
        self.planner: Planner | None = None
        self.org: OrgDiscovery | None = None
        self.exit_code = 0
        self.status = "complete"
        self.caller = {}
        self.mode = "standalone"
        self.phase = "setup"
        self.phases: list[str] = []
        self.progress: Progress | None = None
        self.clock = opts.clock or time.monotonic
        # ADDED (W1 batch 2)
        self.extra_notices: list[dict] = []       # notices raised during the run (spec load errors, ...)
        self.scp_status: dict[tuple, dict] = {}   # (account, Region) -> region_status SCP columns
        self.scp_probes: list[dict] = []          # one per (policy chain, Region) probed
        self.res_redact: dict[tuple, tuple] = {}  # (collector name, types) -> resource pointer rules (spec redact)
        self.org_account: str | None = None       # the account Organizations was read from
        self.ephemeral_work = False
        # ADDED (W3)
        self.recipients: list = []                # age recipients (--encrypt-to)
        self.out_path = self.export_path = None   # where the outputs really go (.age when encrypted)
        self.trails: list = []                    # engine.trail.TrailScope, from the CloudTrail phase on

    # ------------------------------------------------------------ setup
    def setup(self):
        o = self.opts
        if o.endpoint_url and not offline.offline_enabled():
            raise RefusedCredentials("--endpoint-url is for tests only and requires CMAP_OFFLINE=1")
        try:
            self.recipients = load_recipients(o.encrypt_to)       # before anything is called or written
        except ValueError as e:
            raise UnusableInput(str(e)) from None
        self.out_path, self.export_path = (
            (encrypted_path(p) if self.recipients else Path(p)) if p else None for p in (o.out, o.export))
        if self.export_path and self.out_path and self.export_path.resolve() == self.out_path.resolve():
            raise UnusableInput("--export and --out are the same file")
        self.partition = configured_partition(o.profile, o.sso_region or (o.regions or [None])[0])  # the identity call already needs it
        if self.partition not in GLOBAL_REGION:
            raise UnusableInput(f"partition {self.partition} is not supported (only {', '.join(GLOBAL_REGION)})")
        work, warnings = startup_checks(o)
        self.work_path = work
        self.ephemeral_work = bool(o.plan and not o.work)
        self.banners.extend(warnings)
        self.queue = WorkQueue(work, resume=o.resume)
        self.queue.start_writer()
        self.scan_id = self.queue.get_meta("scan_id") if o.resume else None
        if not self.scan_id:
            self.scan_id = uuid7()
            self.queue.set_meta("scan_id", self.scan_id)
            self.queue.set_meta("started_at", utcnow())
        self.started_at = self.queue.get_meta("started_at") or utcnow()
        if o.secret_scan:
            self.queue.set_meta("secret_scan", "SECRET SCAN ON: attempts hold findings as location and rule, never the value")
        key = os.environ.get("CMAP_FP_KEY")
        if key:
            fp_key = key.encode()
        else:
            hexkey = self.queue.get_meta("fp_key_hex")
            if not hexkey:
                hexkey = secrets.token_hex(32)
                self.queue.set_meta("fp_key_hex", hexkey)   # working DB only; never copied into the inventory
            fp_key = bytes.fromhex(hexkey)
        self.redactor = Redactor(fp_key)
        self.collectors = self._load_collectors()
        self.sweeps = self._load_sweeps()
        self._spec_redaction()
        allow = set(OrgDiscovery.ops and [("organizations", op) for op in OrgDiscovery.ops]) | set(regions_mod.OPS)
        for w in self.collectors + self.sweeps:
            svc = getattr(w, "service", None) or (services_of(w) or ("",))[0]
            for op in getattr(w, "ops", ()) or ():
                allow.add((svc, op) if isinstance(op, str) else tuple(op))
        refused = sorted(k for k in allow if gate_of(*k) and gate_of(*k) not in o.gates | RUNTIME_GATES)
        allow -= set(refused)             # gated ops never join the allowlist while their gate is off (R1)
        self.gated_out = refused
        self.guard = self._make_guard(allow)
        self.source_identity = source_identity(operator_name(o.operator), self.scan_id[:8])
        self.factory = SessionFactory(self.guard, endpoint_url=o.endpoint_url, partition=self.partition,
                                      scan_tag=f"cloudmap-{self.scan_id[:8]}", source_identity=self.source_identity,
                                      time_fetcher=o.wall_clock)
        self.factory.renewal_listeners.append(self._on_renewal_failed)
        self._test_hooks()
        self._chaos_hook()
        self.limiter = RateLimiter()
        self.breaker = CircuitBreaker()
        self.budgets = BudgetSet(TimeBudget(o.time_budget, clock=self.clock),
                                 {"cloudtrail": {"max_pages": o.trail_max_pages, "max_bytes": o.trail_max_bytes},
                                  "trail_logs": {"max_bytes": o.trail_max_bytes},
                                  "cost_explorer": {"max_requests": o.cost_max_requests}})
        kill_after = o.kill_after
        if kill_after is None and offline.offline_enabled() and os.environ.get("CMAP_KILL_AFTER"):
            kill_after = int(os.environ["CMAP_KILL_AFTER"])
        self.planner = Planner(self.factory, partition=self.partition)
        self.engine = CallEngine(self.factory, self.planner, self.queue, self.redactor, self.limiter, self.breaker,
                                 partition=self.partition, deadline=self.budgets.time.deadline, kill_after=kill_after,
                                 budgets=self.budgets, clock=self.clock)
        self.engine.secret_scan = o.secret_scan
        self.engine.robust = o.robust

    def _make_guard(self, allow) -> Guard:
        """Guard-side gates (allow_reports, deep_cloudcontrol, cost_evidence) when the guard supports them."""
        o = self.opts
        try:
            params = inspect.signature(Guard).parameters
        except (TypeError, ValueError):
            params = {}
        if "gates" in params:
            return Guard(allow, allow_reports=o.allow_reports, gates={g: True for g in sorted(o.gates)})
        return Guard(allow, allow_reports=o.allow_reports)

    def _test_hooks(self):
        spec = os.environ.get("CMAP_TEST_HOOKS")
        if not spec:
            return
        if not offline.offline_enabled():
            self.banners.append("CMAP_TEST_HOOKS ignored (CMAP_OFFLINE is not set)")
            return
        for item in spec.split(","):
            mod, _, fn = item.strip().partition(":")
            if mod.endswith(".py") or os.sep in mod:
                import importlib.util as _ilu   # a bare `import importlib.util` here made `importlib` local (unbound below)
                sp = _ilu.spec_from_file_location("cmap_test_hook_" + str(abs(hash(mod))), mod)
                m = _ilu.module_from_spec(sp)
                sp.loader.exec_module(m)
            else:
                m = importlib.import_module(mod)
            hook = getattr(m, fn or "install_client")
            self.factory.client_hooks.append(hook)

    def _chaos_hook(self):
        """Tests only (CMAP_OFFLINE=1): attach fixtures/chaos.py when CMAP_CHAOS / CMAP_CHAOS_KILL_AFTER are set."""
        if not offline.offline_enabled() or not (os.environ.get("CMAP_CHAOS") or os.environ.get("CMAP_CHAOS_KILL_AFTER")):
            return
        try:
            from fixtures import chaos
        except ImportError:
            sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[4] / "tests" / "scan"))
            from fixtures import chaos

        def attach(client, account="", **kw):
            inj = chaos.get()
            if inj is None:
                return
            # before-call receives the serialized request dict; chaos matches AssumeRole targets on RoleArn, which
            # lives in request_dict["body"] for query-protocol STS. Hand it the API-level params.
            def handler(model=None, params=None, **k):
                p = params.get("body") if isinstance(params, dict) and isinstance(params.get("body"), dict) else params
                return inj._before_call(account, model=model, params=p, **k)
            client.meta.events.register("before-call.*.*", handler, unique_id=f"cmap-chaos-{id(inj)}")
            capture = getattr(chaos, "register_param_capture", None)
            if capture is not None:
                capture(client.meta.events)        # RoleArn and parameter names for chaos rules (tests only)
        self.factory.client_hooks.append(attach)

    def _load_collectors(self):
        groups = [g for g in self.opts.collectors if g in ("curated", "modeldriven")]
        cs = load_collectors(groups) if groups else []
        self.collector_load_errors = list(getattr(load_collectors, "errors", [])) if groups else []     # else an earlier scan's
        for name, err in self.collector_load_errors:
            self._not_loaded(f"module:{name}", f"collector module failed to load: {name}: {err[:200]}", err)
        if "modeldriven" in groups and self.partition != "aws":    # Tier B Regions and global endpoints are per partition
            try:
                from ..collectors.modeldriven import collector as md
                cs = [c for c in cs if not isinstance(c, md.ModelDrivenCollector)] + md.COLLECTORS(self.partition)
            except Exception:  # noqa: BLE001  (load_collectors already recorded the same failure)
                pass
        if "curated" in groups:
            try:
                from ..collectors.curated import spec_loader
                spec_errors = list(getattr(spec_loader, "LOAD_ERRORS", None) or [])
                spec_dir = Path(getattr(spec_loader, "SPEC_DIR", "."))
            except Exception:  # noqa: BLE001  (an import failure is already in collector_load_errors)
                spec_errors, spec_dir = [], Path(".")
            for path, err in sorted(spec_errors):
                rel = _rel_spec(path, spec_dir)
                self._not_loaded(f"spec:{rel}", f"collector spec failed to load: {rel}: {str(err)[:200]}", err)
        cs = cs + list(self.opts.extra_collectors)
        seen, out = set(), []
        for c in cs:
            k = (getattr(c, "name", None) or c.service, c.type, c.scope)
            if k in seen:
                continue
            seen.add(k)
            out.append(c)
        return out

    def _not_loaded(self, what: str, line: str, err) -> None:
        """A collector module or spec that did not load: banner, capture_gap and a notice (its types were not
        collected: unknown, not empty). Never fatal."""
        self.banners.append(line)
        self.add_gap(make_gap("capture_gap", f"collectors|{what}", severity="major",
                              detail={"what": what, "error": str(err)[:500],
                                      "meaning": "the resource types it collects were not read: unknown, not empty"}))
        self.extra_notices.append({"kind": "collector_not_loaded", "account": None, "what": what,
                                   "text": f"COLLECTOR NOT LOADED: {what}: {str(err)[:200]}; its resource types "
                                           f"were not collected (unknown, not empty)"})

    def _spec_redaction(self) -> None:
        """Spec `redact` pointers (interface request c): capture rules into the redactor (every call of those ops,
        whoever makes it), resource rules for the seal-time pass. A collector whose rules cannot be honoured does not
        run (R4: never store what a spec declared secret)."""
        keep, rules = [], []
        for c in self.collectors:
            name = getattr(c, "name", None) or getattr(c, "service", "") or type(c).__name__
            try:
                cap, res, _kept = spec_redact_rules(c)
            except ValueError as e:
                self._not_loaded(f"redact:{name}:{getattr(c, 'type', '?')}",
                                 f"collector {name} ({getattr(c, 'type', '?')}) not run: {e}", e)
                continue
            keep.append(c)
            rules += cap
            if res:
                types = tuple(sorted(set(getattr(c, "types", None) or ()) | {getattr(c, "type", "")}))
                self.res_redact[(name, types)] = tuple(res)
        for sw in list(self.sweeps):         # sweeps may declare `redact` too (tag values, resource properties)
            try:
                rules += spec_redact_rules(sw)[0]
            except ValueError as e:
                self._not_loaded(f"redact:sweep:{getattr(sw, 'name', '?')}", f"sweep {getattr(sw, 'name', '?')} not run: {e}", e)
                self.sweeps.remove(sw)
        if rules:
            self.redactor.add_rules(rules)
        self.collectors = keep

    def _load_sweeps(self):
        o = self.opts
        loaded = []
        if o.sweeps is None or o.sweeps:
            loaded = load_sweeps()
            for name, err in getattr(load_sweeps, "errors", []):
                self.banners.append(f"sweep module failed to load: {name}: {err[:200]}")
        out, seen = [], set()
        for sw in loaded + list(o.extra_sweeps):
            name = getattr(sw, "name", None) or type(sw).__name__
            if o.sweeps is not None and name not in o.sweeps and sw not in o.extra_sweeps:
                continue
            gate = getattr(sw, "gate", None)
            implied = {gate_of(*(op if not isinstance(op, str) else (getattr(sw, "service", ""), op)))
                       for op in getattr(sw, "ops", ()) or ()} - {None}
            if (gate and gate not in o.gates) or (implied - set(o.gates) - RUNTIME_GATES):
                continue                      # gated and the gate is off: not run, its ops never join the allowlist
            if name in seen:
                continue
            seen.add(name)
            out.append(sw)
        return out

    # ------------------------------------------------------------ access
    def build_principals(self):
        o, f = self.opts, self.factory
        src = f.base_session(profile=o.profile) if o.profile else f.base_session()
        self.source_session = src
        from ..access.profile import sso_settings
        sso_cfg = sso_settings(src.full_config, o.profile) if o.profile and not o.sso_start_url else None
        if sso_cfg and sso_cfg["start_url"]:      # an SSO profile: every account x role the login reaches, not just its own
            o.sso_start_url, o.sso_region = sso_cfg["start_url"], o.sso_region or sso_cfg["region"]
        else:
            sso_cfg = None
        try:
            ident = caller_identity(f, src, owner="source")
        except Exception as e:  # noqa: BLE001
            if not sso_cfg:
                raise
            ident, ident_error = None, e      # no or expired SSO token: the SSO login below (device flow) resolves it
        if ident:
            self._set_caller(ident)
        configured = any([o.role, o.role_template, o.roles, o.hub, o.sso_start_url])
        if o.profile and not configured and not o.accounts:     # one IAM user or role: its own account only
            o.accounts = [ident["Account"]]
            self.banners.append(f"profile {o.profile} is a single IAM principal: scanning account {ident['Account']} only")
        collect_caller = bool(o.ambient or (o.profile and not sso_cfg) or not configured)
        kind = "profile" if o.profile else ("ambient" if o.ambient else "caller")
        cp = None
        if ident:
            cp = CallerPrincipal(src, ident["Account"], ident["Arn"], id=f"{kind}:{o.profile}" if o.profile else kind,
                                 kind=kind, rank=60, collect=collect_caller)
            self.planner.add(cp)
        if ident and o.profile and not sso_cfg and ":assumed-role/" not in ident["Arn"]:
            self.banners.append("long-lived access keys via profile")
        if o.role:
            from ..access.role import RolePrincipal
            self.planner.add(RolePrincipal(src, o.role, external_id=o.external_id, rank=10, method="standalone_role"))
        for i, arn in enumerate(o.roles or []):
            from ..access.role import RolePrincipal
            self.planner.add(RolePrincipal(src, arn, external_id=o.external_id, rank=20 + i))
        if o.role_template:
            from ..access.roleset import RoleSetPrincipal
            self.roleset = RoleSetPrincipal(src, o.role_template, self.partition, o.external_id, rank=10)
            self.planner.add(self.roleset)
        if o.hub:
            from ..access.hubchain import HubChainPrincipal
            self.planner.add(HubChainPrincipal(src, o.hub, o.spoke_role or "cloudmap-readonly", self.partition,
                                               o.external_id, rank=10))
        if o.sso_start_url:
            from ..access.sso import SSOProvider
            try:
                ps = SSOProvider(f, src, o.sso_start_url, o.sso_region or "us-east-1", cache_dir=o.sso_cache_dir,
                                 session_name=sso_cfg and sso_cfg["session_name"], readonly_role=o.role_template).principals()
            except Exception as e:  # noqa: BLE001  (never stop: the other principals still scan)
                ps, msg = [], self.redactor.redact_text(str(e)[:300])
                self.banners.append(f"SSO NOT READ: {type(e).__name__}: {msg}; scanned without SSO principals")
                self.add_gap(make_gap("capture_gap", "sso|*|principals", severity="major",
                                      detail={"error": type(e).__name__, "message": msg,
                                              "meaning": "accounts only SSO reaches were not read: unknown, not empty"}))
            ex = set(o.sso_exclude or [])
            out = {(p.account, p.role_name) for p in ps if p.role_name in ex or f"{p.account}:{p.role_name}" in ex}
            if o.choose_roles and ps:
                out |= set(o.choose_roles([(p.account, p.role_name) for p in ps if (p.account, p.role_name) not in out]))
            if out:
                self.banners.append("SSO roles not used (left out by the operator): "
                                    + ", ".join(f"{a}:{r}" for a, r in sorted(out)))
            ps = [p for p in ps if (p.account, p.role_name) not in out]
            own = src.full_config["profiles"][o.profile] if sso_cfg else {}
            if cp and (own.get("sso_account_id"), own.get("sso_role_name")) in out:   # left out: not for discovery either
                self.planner.principals.remove(cp)
                ident, ident_error = None, RefusedCredentials("no SSO role left in use could be opened")
            if not ps and cp and sso_cfg and not out:  # the SSO listing failed: the profile's own role still scans
                cp.collect = collect_caller = True
            self.planner.add(*ps)             # the banner names those that stay client-side only (banner_lines)
            for p in ps if not ident else ():
                try:
                    ident = caller_identity(f, p.open(p.account, f), owner=p.id)
                    self._set_caller(ident)
                    break
                except Exception:  # noqa: BLE001
                    continue
        if not ident:
            raise ident_error
        if collect_caller:
            self.banners.append(f"collecting with the caller's own credentials ({kind}); read-only is enforced client-side")

    def _set_caller(self, ident: dict) -> None:
        refuse_root(ident["Arn"])
        self.caller = ident
        self.factory.caller_account = ident["Account"]

    def _on_renewal_failed(self, rec: dict) -> None:
        """SessionFactory listener: a role session could not be renewed. Every principal that reaches the account
        through that role leaves its reach, so its remaining calls go to the next principal (or become gaps)."""
        acct, arn = rec["account_id"], rec["role_arn"]
        for p in list(self.planner.principals if self.planner else []):
            try:
                parn = p.role_arn(acct)
            except Exception:  # noqa: BLE001
                continue
            if parn == arn or (not p.client_side_only and getattr(p, "chain_arn", None) == arn):
                self.planner.drop(acct, p.id, rec.get("error_code") or "", rec.get("error_message") or "")

    def renewal_gaps(self) -> None:
        """One capture_gap per session that could not be renewed: who, the error, and where its calls went."""
        seen = set()
        for rec in sorted(self.factory.renewal_failures, key=lambda r: (r["account_id"], r["role_arn"])):
            acct, arn = rec["account_id"], rec["role_arn"]
            if (acct, arn) in seen:
                continue
            seen.add((acct, arn))
            dropped = [pid for pid, _ in self.planner.dropped_in(acct)]
            left = [p.id for p, _ in self.planner.reach(acct)]
            lost = sum(1 for u in self.engine.ledger.values()
                       if u.account_id == acct and u.state == "done" and u.error_code == "SessionRenewalFailed")
            self.add_gap(make_gap("capture_gap", f"{acct}|*|session:{arn}", account=acct, severity="major",
                                  detail={"role_arn": arn, "kind": rec.get("kind"), "error_code": rec.get("error_code"),
                                          "error_message": rec.get("error_message"), "principals_dropped": dropped,
                                          "fallback": left, "calls_not_read": lost,
                                          "meaning": "the session could not be renewed: later calls went to the next "
                                                     "principal" + ("" if left else " (none left: not read, unknown)")},
                                  principals_tried=[(pid, rec.get("error_code")) for pid in dropped]))

    # ------------------------------------------------------------ records
    def add_record(self, ctx, coll, key, res: Res, ukey, result):
        """Register a resource. Its uid is derived at seal time (finalize_records): collectors may still change
        provider_id / arn / uid_parts / region from later detail results."""
        if not isinstance(res, Res):
            return
        tier = getattr(coll, "tier", None) or res.tier or "curated"
        res.tier = tier
        ptr = find_pointer(result, res.configuration, ctx.__dict__.setdefault("_ptrcache", {}).setdefault(ukey, {}))
        name = getattr(coll, "name", None) or coll.service
        recs = ctx.__dict__.setdefault("_recs", {})
        if id(res) in recs:            # the same object registered twice (Emit + ctx.register): keep the first
            if key is not None:
                ctx.registry[key] = res
            return
        unit = self.engine.ledger.get(ukey) if ukey else None
        principal = (unit.attempts[-1].get("principal") if unit and unit.attempts else None) or ctx.principal
        seq = ctx.next_seq() if hasattr(ctx, "next_seq") else (9, "", 0, 0)
        rec = ResourceRecord(res, None, res.account or ctx.account, res.region or ctx.region, None, name,
                             str(getattr(coll, "version", None) or VERSION), tier, ukey, ptr, principal, seq)
        rec.ctx_account, rec.ctx_region = ctx.account, ctx.region
        with self.rec_lock:
            self.pending.append(rec)
        if key is not None:
            ctx.registry[key] = res
        recs[id(res)] = rec

    def finalize_records(self):
        """Seal-time uids; dedupe by uid with tier precedence (curated > discovery > modeldriven), then first in
        the canonical order (scope, Region, collector order, local order): never arrival order (W1 workers)."""
        self.records = {}
        for rec in sorted(self.pending, key=lambda r: (TIER_RANK.get(r.tier, 5), r.account or "", r.seq)):
            res = rec.res
            rec.account = res.account or rec.ctx_account
            rec.region = res.region or rec.ctx_region
            rec.type, rec.provider_id = res.type, res.provider_id
            parts = tuple(res.uid_parts) if res.uid_parts else (res.provider_id,)
            rec.id_parts = [str(p) for p in parts]
            rec.uid = mkuid(res.type, self.partition, rec.account, rec.region, *parts)
            self._redact_record(rec)
            old = self.records.get(rec.uid)
            if old is None:
                self.records[rec.uid] = rec
            elif old.tier == rec.tier and old.collector == rec.collector:
                for k, v in rec.supp_src.items():      # same resource emitted again (e.g. after resume): merge evidence
                    old.supp_src.setdefault(k, v)

    def _redact_record(self, rec) -> None:
        """Spec `redact` pointers over the resource row (configuration / supplementary / tags): capture already
        redacted the response; this covers values a collector or hook derived from it."""
        for (name, types), rules in self.res_redact.items():
            if rec.collector != name or rec.type not in types:
                continue
            doc = self.redactor.redact_pointers({"configuration": rec.res.configuration,
                                                 "supplementary": rec.res.supplementary, "tags": rec.res.tags}, rules)
            rec.res.configuration, rec.res.supplementary, rec.res.tags = \
                doc["configuration"], doc["supplementary"], doc["tags"]

    def _attempt(self, account, region, coll, rtype):
        k = (account, region, getattr(coll, "name", None) or coll.service, rtype)
        with self.att_lock:
            a = self.attempts.get(k)
            if a is None:
                a = self.attempts[k] = {"account": account, "region": region, "collector": k[2], "type": rtype,
                                        "root": [], "detail": [], "started_at": utcnow(), "t0": time.monotonic(),
                                        "items_denied": 0, "items_error": 0, "items_absent": 0, "errors": []}
            return a

    def add_gap(self, g: dict) -> None:
        with self.gap_lock:
            self.gaps.append(g)

    # ------------------------------------------------------------ collection
    def run_collector(self, coll, account, region, include_bootstrap=False, seq_base=None):
        if seq_base is None:
            seq_base = (SCOPE_RANK.get(getattr(coll, "scope", "regional"), 3), region, -1)
        ctx = ScopeCtx(self, account, region, coll, include_bootstrap, seq_base=seq_base)
        att = self._attempt(account, region, coll, coll.type)
        try:
            calls = list(coll.enumerate(ctx) or [])
        except Exception as e:  # noqa: BLE001
            att["errors"].append(("enumerate", repr(e)[:300]))
            self._collector_gap(coll, account, region, "enumerate", e)
            return ctx
        q = deque((c, True) for c in calls)
        while q:
            call, is_root = q.popleft()
            target = ctx.registry.get(call.key) if call.key else None
            before = {k: id(v) for k, v in target.supplementary.items()} if target is not None else None
            result = self.engine.execute(ctx, call, coll)
            ukey = ctx.current_ukey
            unit = self.engine.ledger.get(ukey)
            (att["root"] if is_root else att["detail"]).append(ukey)
            ctx.current_result = result
            try:
                emit = coll.on_result(ctx, call, result) or Emit()
            except Exception as e:  # noqa: BLE001
                att["errors"].append((f"{call.service}:{call.op}", repr(e)[:300]))
                self._collector_gap(coll, account, region, f"on_result {call.service}:{call.op}", e)
                emit = Emit()
            if target is not None:
                rec = ctx.__dict__.get("_recs", {}).get(id(target))
                if rec is not None:
                    cache = ctx.__dict__.setdefault("_ptrcache", {}).setdefault(ukey, {})
                    for k, v in target.supplementary.items():
                        if before.get(k) != id(v):
                            inner = v.get("value") if isinstance(v, dict) and "status" in v and set(v) <= {"status", "value", "error_code"} else v
                            rec.supp_src[k] = (ukey, find_pointer(result if not isinstance(result, CallError) else None, inner, cache))
                    if isinstance(result, CallError):
                        role = f"{call.service}:{call.op}"
                        absent = bool(unit and unit.absent)
                        rec.failed[role] = (ukey, "absent" if absent else result.outcome, result.code)
                        if absent:
                            att["items_absent"] += 1
                        elif result.outcome == "denied":
                            att["items_denied"] += 1
                        else:
                            att["items_error"] += 1
            for key, res in emit.resources:
                self.add_record(ctx, coll, key, res, ukey, result if not isinstance(result, CallError) else None)
            q.extend((c, False) for c in emit.calls)
        att["duration_ms"] = int((time.monotonic() - att["t0"]) * 1000)
        self._summary(coll, ctx, att)
        return ctx

    def _summary(self, coll, ctx, att) -> None:
        """Count-only collectors (spec `summarize: true`): `summary(ctx)` -> {"count": n, "gap": "summarized"} becomes a
        summarized gap per (account, Region, type), so the type stays visible though no rows were stored."""
        fn = getattr(coll, "summary", None)
        if not callable(fn):
            return
        try:
            s = fn(ctx)
        except Exception as e:  # noqa: BLE001
            self._collector_gap(coll, ctx.account, ctx.region, "summary", e)
            return
        if not s:
            return
        name = getattr(coll, "name", None) or coll.service
        region = s.get("region") or ctx.region
        self.add_gap(make_gap("summarized", f"{ctx.account}|{region}|{coll.type}", account=ctx.account,
                              region=region, rtype=coll.type, severity="info", call=(att["root"] or [None])[0],
                              detail={"collector": name, "count": s.get("count"), "mode": "count only (summarize: true)",
                                      "meaning": "resources counted, rows not stored", "note": s.get("note")}))

    def _collector_gap(self, coll, account, region, where, e):
        name = getattr(coll, "name", None) or getattr(coll, "service", None) or type(coll).__name__
        self.add_gap(make_gap("capture_gap", f"{account}|{region}|{getattr(coll, 'type', 'sweep')}#{name}:{where}",
                              account=account, region=region, rtype=getattr(coll, "type", None), severity="major",
                              detail={"collector": name, "where": where, "error": repr(e)[:500],
                                      "trace": traceback.format_exc(limit=3)[-800:]}))

    def run_sweep(self, sw, account, region, seq_base=None):
        """Sweeps run like collectors (same engine, same memo / guard / budgets) but return SweepRows, kept in
        `sweep_results` for the audit (reconciliation is the breadth agent's)."""
        name = getattr(sw, "name", None) or type(sw).__name__
        ctx = ScopeCtx(self, account, region, sw, seq_base=seq_base or (SCOPE_RANK["regional"], region, -1))
        try:
            calls = list(sw.plan(ctx) or [])
        except Exception as e:  # noqa: BLE001
            self._collector_gap(sw, account, region, "plan", e)
            return ctx
        q = deque(calls)
        absent_codes = set(getattr(sw, "absent_codes", None) or ())
        while q:
            call = q.popleft()
            result = self.engine.execute(ctx, call, sw)
            ukey = ctx.current_ukey
            try:
                rows = sw.on_result(ctx, call, result)
            except Exception as e:  # noqa: BLE001
                self._collector_gap(sw, account, region, f"on_result {call.service}:{call.op}", e)
                rows = None
            if isinstance(result, CallError) and result.code not in absent_codes \
                    and result.code not in ("BudgetExhausted", "SourceOverBudget"):
                u = self.engine.ledger.get(ukey)
                tried = [(a.get("principal"), a.get("error_code")) for a in (u.attempts if u else [])]
                self.add_gap(make_gap("source_unavailable", f"{account}|{call.region or region}|sweep:{name}",
                                      account=account, region=call.region or region, severity="major", call=ukey,
                                      detail={"source": name, "operation": f"{call.service}:{call.op}",
                                              "outcome": result.outcome, "error_code": result.code,
                                              "verdict": "unknown", "meaning": "unknown, not assumed clean"},
                                      principals_tried=tried))
            if isinstance(rows, SweepRows):
                if rows.status:
                    self.sweep_status[(name, account, region)] = (rows.status, rows.reason)
                if rows.status == "unavailable":
                    self.add_gap(make_gap("source_unavailable", f"{account}|{region}|sweep:{name}", account=account,
                                          region=region, severity="major", call=ukey,
                                          detail={"source": name, "reason": rows.reason, "verdict": "unknown"}))
                with self.sweep_lock:
                    out = self.sweep_results.setdefault(name, {})
                    for k, ids in rows.seen.items():
                        cur = out.setdefault(tuple(k), {"ids": set(), "completeness": rows.completeness})
                        cur["ids"] |= set(ids)
                q.extend(rows.calls or ())
        return ctx

    # ------------------------------------------------------------ phases
    def discover_org(self):
        """Organizations is read from the management account (or a delegated admin). Order of accounts tried:
        --management-account, the caller's own account, accounts of explicit roles. The first that answers
        DescribeOrganization wins; if its MasterAccountId differs and it cannot list accounts, the listing is
        retried from the management account through the planner.

        Partial access (W1 item 9) never stops discovery: DescribeOrganization denied -> the caller's account (and
        the accounts of explicit roles) as an organization of one, with a gap; the account list not readable -> the
        accounts the OU walk found, else the known ones, with a gap; ListPolicies / DescribePolicy /
        ListTargetsForPolicy denied -> guardrail gaps, SCP effects not evaluated (prediction UNKNOWN)."""
        caller_acct = self.caller["Account"]
        tries = []
        for a in [self.opts.management_account, caller_acct] + [getattr(p, "account", None) for p in self.planner.ranked(False)
                                                                 if p.kind == "role"]:
            if a and a not in tries:
                tries.append(a)
        ctx, d = None, None
        n = 0
        failed = []                         # OrgDiscovery runs whose DescribeOrganization failed
        for acct in tries:
            if not self.planner.reach(acct, include_bootstrap=True):
                continue
            d = OrgDiscovery()
            ctx = self.run_collector(d, acct, "global", include_bootstrap=True, seq_base=(SCOPE_RANK["discovery"], "global", n))
            n += 1
            self.org_account = acct
            if d.org:
                break
            failed.append((acct, d))
        self.org = d or OrgDiscovery()
        d = self.org
        role_accts = {p.account for p in self.planner.principals
                      if getattr(p, "account", None) and p.kind in ("role", "sso")}
        if d.org:
            self.org_id = d.org_id
            self.management_account = d.management_account
            if self.management_account and not d.accounts and self.planner.reach(self.management_account, True) \
                    and self.management_account not in tries[:1]:
                self.org = OrgDiscovery()
                self.run_collector(self.org, self.management_account, "global", include_bootstrap=True,
                                   seq_base=(SCOPE_RANK["discovery"], "global", n))
                self.org_account = self.management_account
                d = self.org
            if d.accounts:
                self.account_ids = set(d.accounts)
            else:
                tree = {a for a in d.parent_of if len(a) == 12 and a.isdigit()}
                self.account_ids = tree or ({caller_acct, self.management_account or caller_acct} | role_accts)
                self._org_gap(d, "ListAccounts", "org_tree", "minor" if tree else "major",
                              "member accounts not listed: accounts from the OU walk (ListAccountsForParent) were scanned"
                              if tree else "member accounts unknown: only the caller's, the management and the "
                                           "configured accounts were scanned")
            self._guardrail_gaps(d)
            self.mode = "organization"
        else:
            self.org_id = "standalone"
            self.mode = "standalone"
            self.management_account = None
            self.account_ids = {self.opts.management_account or caller_acct} | role_accts
            self.banners.append(f"standalone: organizations not readable ({d.standalone_reason})")
            for acct, fd in failed:
                if fd.mode_error is not None and fd.mode_error.outcome != "not_enabled":
                    self._org_gap(fd, "DescribeOrganization", "org_of_one", "major",
                                  "organization not readable: scanned as an organization of one (the caller's and the "
                                  "configured accounts); other member accounts, if any, are unknown", account=acct)
        if self.opts.accounts:
            self.in_scope = set(self.opts.accounts) & self.account_ids
            missing = set(self.opts.accounts) - self.account_ids
            self.account_ids |= missing
            self.in_scope |= missing
            self.mode = "subset" if self.mode == "organization" else self.mode
        else:
            self.in_scope = set(self.account_ids)
        return ctx

    def _unit_tried(self, ukey) -> list:
        u = self.engine.ledger.get(ukey) if ukey else None
        return [(a.get("principal"), a.get("error_code")) for a in (u.attempts if u else []) if a.get("principal")]

    def _org_gap(self, d, op, tag, severity, meaning, account=None, extra=None) -> None:
        e = d.error_of(op)
        if e is None:
            return
        acct = account or self.org_account or self.caller.get("Account")
        detail = {"operation": f"organizations:{op}", "outcome": e[2], "error_code": e[3], "meaning": meaning}
        detail.update(extra or {})
        self.add_gap(make_gap("blind_access_denied" if e[2] == "denied" else "capture_gap",
                              f"{acct}|global|organizations:{op}#{tag}", account=acct, region="global",
                              severity=severity, call=e[4], detail=detail,
                              principals_tried=self._unit_tried(e[4])))

    def _guardrail_gaps(self, d) -> None:
        """SCPs (and other policy types) not readable: the guardrails are unknown, SCP effects not evaluated."""
        acct = self.org_account or self.caller.get("Account")
        for ptype, (outcome, code, ukey) in sorted(d.policy_list_errors.items()):
            self.add_gap(make_gap("blind_access_denied" if outcome == "denied" else "capture_gap",
                                  f"{acct}|global|organizations:ListPolicies#{ptype}", account=acct, region="global",
                                  severity="major", call=ukey,
                                  detail={"operation": "organizations:ListPolicies", "guardrail": ptype,
                                          "outcome": outcome, "error_code": code, "scp_effects": "not evaluated",
                                          "meaning": f"{ptype} guardrails unknown: Region and action denies were not "
                                                     f"predicted (not assumed absent)"},
                                  principals_tried=self._unit_tried(ukey)))
        unread = sorted(pid for pid, p in d.policies.items() if p.get("read_status") not in (None, "ok"))
        if unread:
            first = d.policies[unread[0]]
            self.add_gap(make_gap("blind_access_denied" if first["read_status"] == "denied" else "capture_gap",
                                  f"{acct}|global|organizations:DescribePolicy#guardrails", account=acct,
                                  region="global", severity="major", call=first.get("call"),
                                  detail={"operation": "organizations:DescribePolicy", "policies": unread,
                                          "error_code": first.get("error_code"), "scp_effects": "not evaluated",
                                          "meaning": "policy content unknown: SCP effects not evaluated for the "
                                                     "accounts below these policies"},
                                  principals_tried=self._unit_tried(first.get("call"))))
        if d.target_errors:
            pid0 = sorted(d.target_errors)[0]
            outcome, code, ukey = d.target_errors[pid0]
            self.add_gap(make_gap("blind_access_denied" if outcome == "denied" else "capture_gap",
                                  f"{acct}|global|organizations:ListTargetsForPolicy#guardrails", account=acct,
                                  region="global", severity="major", call=ukey,
                                  detail={"operation": "organizations:ListTargetsForPolicy",
                                          "policies": sorted(d.target_errors), "error_code": code,
                                          "scp_effects": "not evaluated",
                                          "meaning": "policy attachments unknown: SCP effects not evaluated"},
                                  principals_tried=self._unit_tried(ukey)))

    def account_state(self, acct):
        if not self.org or acct not in self.org.accounts:
            return None
        return self.org.accounts[acct]["item"].get("State") or self.org.accounts[acct]["item"].get("Status")

    def prepare_account(self, acct):
        """Discovery for one account: scope / state checks, reach, Regions. Never raises (R2)."""
        try:
            self._prepare_account(acct)
        except WriterDied:
            raise
        except Exception as e:  # noqa: BLE001  (never stop)
            self.add_gap(make_gap("capture_gap", f"{acct}|*|*#engine", account=acct, severity="blocking",
                                  detail={"error": repr(e)[:500], "trace": traceback.format_exc(limit=5)[-1500:]}))
            self.status = "partial"

    def _prepare_account(self, acct):
        fallback = self.opts.regions or [self.factory.global_region()]
        if acct not in self.in_scope:
            self.planner.mark_skipped(acct, "not_in_scope")
            self.region_info[acct] = {"source": "assumed", "regions": {r: "UNKNOWN" for r in fallback}, "ukey": None,
                                      "skip": "skipped_config"}
            return
        st = (self.account_state(acct) or "ACTIVE").upper()
        if st in ("SUSPENDED", "CLOSED", "PENDING_CLOSURE"):
            self.planner.mark_skipped(acct, {"SUSPENDED": "skipped_suspended", "CLOSED": "skipped_closed",
                                             "PENDING_CLOSURE": "skipped_pending_closure"}[st])
            self.region_info[acct] = {"source": "assumed", "regions": {r: "UNKNOWN" for r in fallback}, "ukey": None,
                                      "skip": "not_scanned_account"}
            return
        reached = self.planner.reach(acct)
        if not reached:
            self.region_info[acct] = {"source": "assumed", "regions": {r: "UNKNOWN" for r in fallback}, "ukey": None,
                                      "skip": "not_scanned_account"}
            return
        base = ScopeCtx(self, acct, "global", regions_mod.DISCOVERY)
        info = regions_mod.discover(self.engine, base, fallback, self.factory.global_region())
        self.region_info[acct] = info
        known = info["regions"]
        wanted = self.opts.regions or sorted(r for r, s in known.items() if s in ("ENABLED_BY_DEFAULT", "ENABLED"))
        for r in wanted:
            if r not in known:
                known[r] = "UNKNOWN"
        scan_regions = [r for r in sorted(wanted) if known.get(r) not in ("DISABLED", "DISABLING", "ENABLING")]
        self.regions_for[acct] = scan_regions
        with self.rec_lock:
            self.prepared.add(acct)

    def _lane_steps(self, acct, lane) -> list[tuple[str, list]]:
        """The canonical scope order of one lane in one account: org (management account only), global, then each
        Region sorted. Each step is (scope Region, [(index, worker), ...])."""
        steps = []
        g = [(i, w) for i, w in lane if w.scope == "org" and acct == self.management_account] + \
            [(i, w) for i, w in lane if w.scope == "global"]
        if g:
            steps.append(("global", g))
        reg = [(i, w) for i, w in lane if w.scope == "regional"]
        if reg:
            for r in self.regions_for.get(acct, []):
                steps.append((r, reg))
        return steps

    def _run_step(self, acct, region, step, kind):
        for i, w in step:
            rank = SCOPE_RANK.get(w.scope, 3)
            try:
                if kind == "sweep":
                    self.run_sweep(w, acct, region, seq_base=(rank, region, i))
                else:
                    self.run_collector(w, acct, region, seq_base=(rank, region, i))
            except WriterDied:
                raise
            except Exception as e:  # noqa: BLE001  (never stop: an engine bug costs this collector, not the scan)
                self._collector_gap(w, acct, region, "engine", e)
                self.status = "partial"

    def _submit_lane(self, sched, acct, steps, kind, k=0):
        if k >= len(steps):
            return
        region, step = steps[k]

        def task():
            self._run_step(acct, region, step, kind)       # never raises except WriterDied / kill (fatal)
            self._submit_lane(sched, acct, steps, kind, k + 1)
        sched.submit((acct, region), task)

    def _enter(self, name, sched=None):
        self.phase = name
        self.phases.append(name)
        if self.progress:
            self.progress.set_phase(name, sched)

    def run_phase(self, name, workers, kind="collect", accounts=None):
        """One barrier phase: every account's lanes for `workers` (collectors or sweeps), in parallel."""
        sched = Scheduler(self.opts.workers, self.opts.per_scope, name=f"cmap-{name.replace(':', '-')}")
        self._enter(name, sched)
        self.queue.stage(name, "running")
        indexed = [(i, w) for i, w in enumerate(self.collectors if kind == "collect" else self.sweeps) if w in workers] \
            if kind in ("collect", "sweep") else []
        lanes = lanes_of(indexed)
        for acct in sorted(accounts if accounts is not None else self.prepared):
            for lane in lanes:
                steps = self._lane_steps(acct, lane)
                if steps:
                    sched.planned += len(steps)
                    self._submit_lane(sched, acct, steps, kind)
        sched.run()
        self.queue.stage(name, "done", {"steps": sched.done})

    def run_discovery(self):
        sched = Scheduler(self.opts.workers, 1, name="cmap-discovery")
        self._enter("discovery", sched)
        self.queue.stage("discovery", "running")
        self.discover_org()
        for acct in sorted(self.account_ids):
            sched.submit((acct, "*"), lambda a=acct: self.prepare_account(a))
        sched.run()
        try:
            self.scp_regions()
        except WriterDied:
            raise
        except Exception as e:  # noqa: BLE001  (never stop: without the probe every Region is simply scanned)
            self.add_gap(make_gap("capture_gap", "scp|*|probe#engine", severity="minor",
                                  detail={"error": repr(e)[:500], "trace": traceback.format_exc(limit=5)[-1500:],
                                          "meaning": "SCP Region prediction not applied: every Region was scanned"}))
            self.extra_notices.append({"kind": "scp_probe_failed", "account": None,
                                       "text": f"SCP REGION PROBE FAILED: {type(e).__name__}; every Region was scanned "
                                               f"(denied Regions show as denied calls, not as scp_denied_region)"})
        self.queue.stage("discovery", "done")

    # ------------------------------------------------------------ SCP Region probe (W1 item 8)
    def scp_predictions(self, regions_of) -> dict:
        """account -> regions_mod.predict(...) for every in-scope account (pure: stored SCPs only)."""
        d = self.org
        out = {}
        if d is None or not d.org:
            return out
        home = self.factory.global_region()
        for acct in sorted(self.in_scope):
            regs = sorted(set(regions_of(acct)) | {home})
            out[acct] = regions_mod.predict(d, acct, regs, self.management_account)
        return out

    def scp_regions(self) -> None:
        """Predict Region denies from the stored SCPs (aws:RequestedRegion), probe once per (policy chain, Region), or
        per account when the deny has other conditions, with ec2:DescribeRegions in that Region (the lowest account id; a
        control call in a Region the chain allows tells an SCP deny from a missing IAM permission), and hand
        confirmed denies to the engine, which skips the calls they cover (scp_denied_region gap naming the policy ARN).
        Inconclusive probes change nothing."""
        preds = self.scp_predictions(lambda a: self.regions_for.get(a, []))
        groups: dict[tuple, list] = {}
        for acct in sorted(self.prepared):
            p = preds.get(acct)
            for r in self.regions_for.get(acct, []):
                rp = (p or {}).get("regions", {}).get(r) if p else None
                pred = rp["prediction"] if rp else ("UNKNOWN" if self.org and self.org.org else "ALLOW")
                st = {"prediction": pred, "chain_key": (p or {}).get("chain_key"), "probe_action": None,
                      "probe_status": "not_probed", "probe_ukey": None, "deny_policy_arn": None, "scan_mode": "full",
                      "scp_denied": None if pred == "UNKNOWN" else 0, "counts": (0, 0, 0)}
                self.scp_status[(acct, r)] = st
                if rp and pred in ("DENY", "PARTIAL", "CONDITIONAL") and \
                        any(regions_mod.covers(x, regions_mod.PROBE_ACTION) for _, x in rp["statements"] + rp["conditional"]):
                    # a deny with other conditions (aws:PrincipalArn, ...) may spare one account: each is probed
                    sure = any(regions_mod.covers(x, regions_mod.PROBE_ACTION) for _, x in rp["statements"])
                    groups.setdefault((p["chain_key"], r, "" if sure else acct), []).append(acct)
        gate = ScpGate()
        for (ck, r, own), accts in sorted(groups.items()):
            rep_acct = accts[0]
            res = self._scp_probe(rep_acct, r, preds[rep_acct])
            self.scp_probes.append({"chain_key": ck, "region": r, "account": rep_acct, "accounts": list(accts), **res})
            for a in accts:
                st = self.scp_status[(a, r)]
                st.update(probe_action=regions_mod.PROBE_ACTION, probe_ukey=res["ukey"],
                          probe_status=res["status"] if a == rep_acct else "inherited_from_chain")
                if res["status"] != "scp_denied":
                    st["scp_denied"] = 0 if res["status"] == "ok" else None
                    continue
                rp = preds[a]["regions"][r]
                ents = [{"policy_id": pid, "arn": (self.org.policies.get(pid) or {}).get("arn"), "statement": x}
                        for pid, x in (rp["conditional"] if own else rp["statements"])
                        if regions_mod.covers(x, regions_mod.PROBE_ACTION)]
                if own and len(ents) > 1:       # which of them denied is unknown: skip nothing, every call is asked
                    st["scp_denied"] = None
                    continue
                gate.add(a, r, ents)
                arns = sorted({e["arn"] or e["policy_id"] for e in ents})
                blind = any(regions_mod.denies_everything(e["statement"]) for e in ents)
                st.update(scp_denied=1, deny_policy_arn=", ".join(arns), scan_mode="blind_scp" if blind else "partial_scp")
                self.add_gap(make_gap("scp_denied_region", f"{a}|{r}|*", account=a, region=r, severity="major",
                                      call=res["ukey"],
                                      detail={"policy_arns": arns, "policy_ids": sorted({e["policy_id"] for e in ents}),
                                              "statements": sorted({e["statement"]["sid"] for e in ents}),
                                              "scan_mode": st["scan_mode"], "prediction": rp["prediction"],
                                              "probe": {"action": regions_mod.PROBE_ACTION, "account": rep_acct,
                                                        "status": res["status"], "error_code": res["error_code"],
                                                        "control_region": res["control_region"]},
                                              "meaning": "calls the SCP denies in this Region were not made: unknown, "
                                                         "not empty"},
                                      principals_tried=res["tried"]))
        self._scp_counts(preds)
        self.engine.scp = gate if gate else None

    def _scp_probe(self, acct: str, region: str, pred: dict) -> dict:
        home = self.factory.global_region()
        allowed = [r for r, x in sorted(pred["regions"].items(), key=lambda kv: (kv[0] != home, kv[0]))
                   if x["prediction"] in ("ALLOW", "EXEMPT") and r != region]
        call = Call(regions_mod.PROBE[0], regions_mod.PROBE[1], {}, paginate=False)
        base = ScopeCtx(self, acct, region, SCP_PROBE, seq_base=(SCOPE_RANK["discovery"], region, -2))
        ctrl, control_region = None, (allowed[0] if allowed else None)
        if control_region:
            ctrl = self.engine.execute(base.with_region(control_region), call, SCP_PROBE)
        r = self.engine.execute(base, call, SCP_PROBE)
        ukey = base.current_ukey
        if not isinstance(r, CallError):
            status = "ok"
        elif r.outcome == "denied":
            if ctrl is not None and not isinstance(ctrl, CallError):
                status = "scp_denied"           # allowed in a Region the chain allows, denied here: the SCP
            elif ctrl is None and "service control polic" in (r.message or "").lower():
                status = "scp_denied"
            else:
                status = "denied_other"         # denied everywhere: a missing IAM permission, not the Region deny
        elif r.outcome == "opted_out":
            status = "region_disabled"
        else:
            status = "error"
        return {"status": status, "ukey": ukey, "error_code": r.code if isinstance(r, CallError) else None,
                "control_region": control_region,
                "control": None if ctrl is None else ("ok" if not isinstance(ctrl, CallError) else ctrl.code),
                "tried": self._unit_tried(ukey)}

    def _scp_counts(self, preds) -> None:
        """region_status scp_*_actions: how many allowlisted actions the prediction denies / allows / leaves
        conditional in each (account, Region); computed once per (chain, Region)."""
        allow = sorted(getattr(self.guard, "allow", ()) or ())
        cache: dict[tuple, tuple] = {}
        for (acct, r), st in sorted(self.scp_status.items()):
            p = preds.get(acct)
            rp = p["regions"].get(r) if p else None
            if rp is None or rp["prediction"] == "UNKNOWN":
                continue
            if not rp["statements"] and not rp["conditional"]:
                st["counts"] = (0, len(allow), 0)
                continue
            k = (p["chain_key"], r)
            if k not in cache:
                den = cond = 0
                for svc, op in allow:
                    a = self.engine.sar_action(svc, op)
                    if any(regions_mod.covers(x, a) for _, x in rp["statements"]):
                        den += 1
                    elif any(regions_mod.covers(x, a) for _, x in rp["conditional"]):
                        cond += 1
                cache[k] = (den, len(allow) - den - cond, cond)
            st["counts"] = cache[k]

    def run_cloudtrail_phase(self):
        """R8: CloudTrail reads run last, after configuration collection; the time budget drops this phase first.
        Only here are the log objects of stored trails readable (D7): `ctx.trails`, enforced by the guard."""
        trail = [s for s in self.sweeps if getattr(s, "phase", "sweeps") == "cloudtrail"]
        if not trail:
            self._enter("cloudtrail")
            self.queue.stage("cloudtrail", "done", {"sweeps": 0})
            return
        if self.budgets.time.expired():
            self._enter("cloudtrail")
            for sw in trail:
                name = getattr(sw, "name", None) or type(sw).__name__
                for acct in sorted(self.prepared):
                    self.add_gap(make_gap("source_over_budget", f"{acct}|*|source:{name}", account=acct, severity="minor",
                                          detail={"source": name, "budget": "time", "covered": "nothing",
                                                  "meaning": "CloudTrail phase dropped by the time budget (R8); "
                                                             "history unknown, not empty"}))
            self.queue.stage("cloudtrail", "skipped", {"reason": "time budget"})
            return
        owner = {r.res.provider_id: r.ctx_account for r in self.pending if r.res.type == "AWS::S3::Bucket"}
        self.trails = trail_scopes(list(self.engine.ledger.values()), owner, self.prepared)
        self.guard.trails = tuple(self.trails)
        try:
            self.run_phase("cloudtrail", trail, kind="sweep")
        finally:
            self.guard.trails = ()

    def _link_pass(self, name, fn, default=None):
        """fn(self), or `default` and a gap when it fails (the scan still seals; a dead writer still stops it)."""
        try:
            return fn(self)
        except WriterDied:
            raise
        except Exception as e:  # noqa: BLE001
            self.add_gap(make_gap("capture_gap", f"links:{name}", severity="minor", detail={"error": repr(e)[:500]}))
            return default

    def build_edges(self):
        from ..edges import xaccount
        self._link_pass("xaccount", xaccount.apply)      # one canonical row per resource, AZ ids (before the index)
        index = ResourceIndex(sorted(self.records.values(), key=lambda r: r.uid))
        index.coverage = ledger_coverage(self.engine.ledger)
        index.partition = self.partition
        extractors = list(load_extractors()) + list(self.opts.extra_extractors)
        for name, err in getattr(load_extractors, "errors", []):
            self.banners.append(f"edge module failed to load: {name}: {err[:200]}")
        if self.org is not None:
            extractors.insert(0, OrgEdges(self.org, self.partition))
        for ex in extractors:
            name = getattr(ex, "name", type(ex).__name__)
            try:
                for e in ex.extract(index) or ():
                    if not isinstance(e, EdgeOut):
                        continue
                    k = (e.src_uid, e.rel, e.dst_uid)
                    cur = self.edges.get(k)
                    if cur is None:
                        self.edges[k] = {"edge": e, "evidence": [e.evidence_pointer], "extractor": name}
                    else:
                        cur["evidence"].append(e.evidence_pointer)
                        cur["edge"] = merge_edge(cur["edge"], e)
            except Exception as ex_err:  # noqa: BLE001
                self.add_gap(make_gap("capture_gap", f"edges:{name}", severity="minor",
                                      detail={"extractor": name, "error": repr(ex_err)[:500],
                                              "trace": traceback.format_exc(limit=3)[-800:]}))
        self.index = index
        self.placeholders = {}
        try:
            from ..edges.outside import OutsideExtractor
            for ph in OutsideExtractor().placeholders(index, [it["edge"] for _, it in sorted(self.edges.items())]):
                self.placeholders[ph["uid"]] = ph
        except Exception as e:  # noqa: BLE001
            self.banners.append(f"placeholder builder failed: {repr(e)[:200]}")
        from .. import labels
        self._link_pass("labels", labels.apply)

    # ------------------------------------------------------------ banner, notices, exit code (W1 items 5, 18)
    def finish_report(self):
        from .notices import banner_lines, build_notices
        self.renewal_gaps()
        have = {(x["kind"], x["subject"]) for x in self.coverage["gaps"]}
        for g in self.gaps:      # gaps raised after the audit (session renewal) join the coverage list
            if (g["kind"], g["subject"]) not in have:
                have.add((g["kind"], g["subject"]))
                self.coverage["gaps"].append(g)
        for g in self.budgets.gaps():
            if (g["kind"], g["subject"]) not in {(x["kind"], x["subject"]) for x in self.coverage["gaps"]}:
                self.coverage["gaps"].append(g)
        self.coverage["gaps"].sort(key=lambda g: (g["kind"], g["subject"]))
        self.notices = build_notices(self)
        unaccepted = [g for g in self.coverage["gaps"] if not _accepted(g, self.opts.accept_gaps)]
        if self.opts.strict and unaccepted:
            self.exit_code = 3
        self.banners.extend(banner_lines(self, unaccepted))

    # ------------------------------------------------------------ --plan (W1 item 6)
    def plan(self) -> dict:
        """Org discovery (through the engine, as in a scan), then every remaining (account, Region, operation) with its
        IAM action and gate. Nothing else is called: no Region discovery, no reach check of member accounts, no
        collection. Regions come from --regions, else botocore's endpoint data for the partition (assumed)."""
        self.setup()
        try:
            try:
                self.build_principals()
            except (RefusedCredentials, WriterDied):
                raise
            except Exception as e:  # noqa: BLE001
                raise RefusedCredentials(f"cannot resolve the caller identity: {e}") from e
            self._enter("discovery")
            self.discover_org()
            return self.plan_rows()
        finally:
            q = getattr(self, "queue", None)
            if q is not None:
                q.close()
            if self.ephemeral_work:
                self._drop_work()

    def _drop_work(self) -> None:
        for suffix in ("", "-wal", "-shm", "-journal"):
            p = Path(str(self.work_path) + suffix)
            try:
                p.unlink(missing_ok=True)
            except OSError as e:
                print(f"cloudmap: could not delete the work DB {p} ({e}): it is not encrypted, delete it by hand",
                      file=sys.stderr)

    def plan_rows(self) -> dict:
        from . import guard as guard_mod
        o = self.opts
        if o.regions:
            regions, source = sorted(o.regions), "--regions"
        else:
            try:
                regions = sorted(new_session().get_available_regions("ec2", partition_name=self.partition))
            except Exception:  # noqa: BLE001
                regions = ["us-east-1"]
            source = "assumed: botocore endpoint data (enabled Regions are not read in --plan)"
        home = self.factory.global_region()
        preds = self.scp_predictions(lambda a: regions)
        rows: dict[tuple, dict] = {}

        def add(acct, region, svc, op, phase, note=""):
            k = (acct, region, f"{svc}:{op}")
            if k in rows:
                return
            gate = guard_mod.gate_of(svc, op)
            why = guard_mod.hard_denied(svc, op)
            if gate == "cloudtrail_logs":
                note = "only log objects of a trail DescribeTrails returned"
            elif why:
                note = f"refused: {why}"
            elif gate in guard_mod.GATES and not self.guard.gates.get(gate):
                note = f"refused: needs {guard_mod.GATE_FLAGS[gate]}"
            elif gate == "active_index":
                note = note or "only after ListIndexes shows an active, user-owned index in this Region"
            elif (svc, op) not in self.guard.allow:
                note = "refused: not in the compiled read-only allowlist"
            pr = (preds.get(acct) or {}).get("regions", {}).get(region if region != "global" else home)
            if pr and not note and pr["prediction"] in ("DENY", "PARTIAL", "CONDITIONAL"):
                act = self.engine.sar_action(svc, op)
                hit = sorted({pid for pid, x in pr["statements"] + pr["conditional"] if regions_mod.covers(x, act)})
                if hit:
                    note = f"SCP predicts {pr['prediction'].lower()} ({', '.join(hit)})"
            rows[k] = {"account": acct, "region": region, "operation": f"{svc}:{op}",
                       "iam_action": self.engine.sar_action(svc, op), "gate": gate or "", "phase": phase, "note": note}

        phases = [("collection:tier-a", [c for c in self.collectors if (getattr(c, "tier", None) or "curated") not in TIER_B]),
                  ("collection:tier-b", [c for c in self.collectors if (getattr(c, "tier", None) or "curated") in TIER_B]),
                  ("sweeps", [w for w in self.sweeps if getattr(w, "phase", "sweeps") != "cloudtrail"]),
                  ("cloudtrail", [w for w in self.sweeps if getattr(w, "phase", "sweeps") == "cloudtrail"])]
        for acct in sorted(self.in_scope):
            for pr in self.planner.ranked():
                if pr.hint(acct) is False:
                    continue
                arn = pr.role_arn(acct)
                if arn.startswith("arn:"):
                    add(acct, "global", "sts", "AssumeRole", "access", note=f"into {arn}")
                elif getattr(pr, "chain_arn", None):
                    add(acct, "global", "sts", "AssumeRole", "access", note=f"into {pr.chain_arn} (SSO, if it trusts it)")
            add(acct, "global", "sts", "GetCallerIdentity", "access")
            add(acct, "global", "account", "ListRegions", "discovery")
            add(acct, home, "ec2", "DescribeRegions", "discovery", note="fallback when account:ListRegions fails")
            for region, rp in sorted(((preds.get(acct) or {}).get("regions") or {}).items()):
                if region in regions and rp["prediction"] in ("DENY", "PARTIAL", "CONDITIONAL") and any(
                        regions_mod.covers(x, regions_mod.PROBE_ACTION) for _, x in rp["statements"] + rp["conditional"]):
                    pols = sorted({pid for pid, _ in rp["statements"] + rp["conditional"]})
                    add(acct, region, *regions_mod.PROBE, "scp-probe",
                        note=f"SCP predicts {rp['prediction'].lower()} ({', '.join(pols)}): one probe per policy chain")
            for phase, workers in phases:
                for w in workers:
                    scope = getattr(w, "scope", "regional")
                    if scope == "org" and acct != self.management_account:
                        continue
                    svc0 = getattr(w, "service", None) or (services_of(w) or ("",))[0]
                    ops = [(svc0, op) if isinstance(op, str) else tuple(op)[:2] for op in getattr(w, "ops", ()) or ()]
                    for region in (["global"] if scope in ("org", "global") else regions):
                        for svc, op in ops:
                            add(acct, region, svc, op, phase)
        made = sorted({f"{u.service}:{u.operation}" for u in self.engine.ledger.values() if u.state == "done"}
                      | ({"sts:AssumeRole"} if self.factory.issued else set()) | {"sts:GetCallerIdentity"})
        out = [rows[k] for k in sorted(rows)]
        return {"org_id": self.org_id, "mode": self.mode, "management_account": self.management_account,
                "accounts": sorted(self.in_scope), "regions": regions, "regions_source": source,
                "gates": self.guard.enabled_gates(), "calls_made": made, "rows": out,
                "counts": {"rows": len(out), "accounts": len(self.in_scope), "regions": len(regions)},
                "banners": list(dict.fromkeys(self.banners)),
                "scp": {a: {r: x["prediction"] for r, x in sorted(p["regions"].items()) if r in regions}
                        for a, p in sorted(preds.items())}}

    def run(self) -> dict:
        self.setup()
        try:
            try:
                self.build_principals()
            except RefusedCredentials:
                raise
            except WriterDied:
                raise
            except Exception as e:  # noqa: BLE001
                raise RefusedCredentials(f"cannot resolve the caller identity: {e}") from e
            if self.opts.progress:            # after the role question: the live line would overwrite it
                self.progress = Progress(self, self.opts.progress_stream, self.opts.progress_interval, clock=self.clock)
                self.progress.start()
            self.run_discovery()
            tier_a = [c for c in self.collectors if (getattr(c, "tier", None) or "curated") not in TIER_B]
            tier_b = [c for c in self.collectors if (getattr(c, "tier", None) or "curated") in TIER_B]
            self.run_phase("collection:tier-a", tier_a)
            from ..discovery import evidence
            tier_b = self._link_pass("evidence", lambda s: evidence.plan_tier_b(s, tier_b), tier_b)   # evidence sweeps first
            self.run_phase("collection:tier-b", tier_b)
            self._link_pass("rotation", evidence.finish)
            self.run_phase("sweeps", [s for s in self.sweeps if getattr(s, "phase", "sweeps") == "sweeps"], kind="sweep")
            self.run_cloudtrail_phase()
            self._enter("edges")
            self.finalize_records()
            from ..audit.reconcile import discover_only
            self._link_pass("discovered_only", discover_only)  # sightings nobody collected: discovered-only rows
            self.build_edges()
            self.queue.stage("edges", "done")
            self._enter("audit")
            from ..audit.completeness import audit
            self.coverage = audit(self)
            self.finish_report()
            self.queue.stage("audit", "done")
            from ..store.writer import write_inventory
            self._enter("seal")
            self.finished_at = utcnow()
            res = write_inventory(self, self.out_path)
            self.queue.stage("sealed", "done", {"content_sha256": res.get("content_sha256")})
            if res.get("export_error"):
                self.banners.append(f"EXPORT NOT WRITTEN: {res['export_error']}; the inventory is sealed")
                self.export_path = None
            self.ephemeral_work = bool(self.recipients)      # it holds the same data in clear
            return res
        finally:
            if self.progress:
                self.progress.stop()
            q = getattr(self, "queue", None)
            if q is not None:
                q.close()
            if self.ephemeral_work:
                self._drop_work()


def run_scan(opts: ScanOptions) -> tuple[int, dict]:
    s = Scan(opts)
    old = os.umask(0o077)                 # files 0600, directories 0700 wherever the filesystem allows it
    try:
        if opts.plan:
            return 0, {"plan": s.plan(), "scan": s}
        res = s.run()
    except RefusedCredentials as e:
        print(f"cloudmap: {e}", file=sys.stderr)
        return 2, {"error": str(e), "scan": s}
    except WriterDied as e:
        print(f"cloudmap: scan stopped: {e}. The work DB keeps every unit committed so far: "
              f"rerun with --resume to continue.", file=sys.stderr)
        return EXIT_STOPPED, {"error": str(e), "scan": s, "work": str(getattr(s, "work_path", ""))}
    finally:
        os.umask(old)
    res["scan"] = s
    return s.exit_code, res
