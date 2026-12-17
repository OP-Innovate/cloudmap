"""Scan orchestration. Phases run in a fixed order (R8):

  discovery (org, then Regions per account) -> configuration collection Tier A -> Tier B -> cheap sweeps ->
  CloudTrail phase -> edges -> completeness audit -> notices / banner -> sealed inventory.

The scan always completes; every failure becomes a row. Only a dead work-DB writer stops it (resumable).

Concurrency (W1): a pool of workers (default 32) runs *lane steps*. Collectors (and sweeps) that share a botocore
service form one lane per account; a lane walks its scopes in the canonical order (org, global, then Regions sorted)
one step at a time, so everything a service's calls share (account-wide deny cache, circuit breaker, memo) sees the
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
from ..edges.base import EdgeOut, ResourceIndex, load_extractors
from . import offline
from .budget import COST_MAX_REQUESTS, TRAIL_MAX_BYTES, TRAIL_MAX_PAGES, BudgetSet, TimeBudget
from .call import CallEngine
from .guard import Guard
from .queue import WorkQueue, WriterDied
from .ratelimit import CircuitBreaker, RateLimiter
from .redact import Redactor
from .sessions import SessionFactory

TIER_RANK = {"curated": 0, "discovery": 1, "modeldriven": 2}
TIER_B = ("modeldriven",)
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
    progress: bool = False                 # live progress line + ETA on stderr (the CLI turns it on)
    progress_stream: object = None
    progress_interval: float | None = None
    clock: object = None                   # tests: injected monotonic clock (time budget, progress)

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
        # TODO(core-safety merge): Guard.note_active_index lands with the guard-side gates; until then ListResources
        # stays outside the allowlist unless a sweep declares it.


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
        stack = [(container, "")]
        while stack:
            o, b = stack.pop()
            if o == target:
                return b
            if isinstance(o, dict):
                stack.extend((v, f"{b}/{str(k).replace('~', '~0').replace('/', '~1')}") for k, v in o.items())
            elif isinstance(o, list):
                stack.extend((v, f"{b}/{i}") for i, v in enumerate(o))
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
    """Live progress line and ETA on stderr: '\\r'-updated on a terminal, one line every `interval` otherwise."""

    def __init__(self, scan, stream=None, interval: float | None = None, clock=time.monotonic):
        self.scan, self.clock = scan, clock
        self.stream = stream or sys.stderr
        tty = bool(getattr(self.stream, "isatty", lambda: False)())
        self.tty = tty
        self.interval = interval if interval is not None else (1.0 if tty else float(os.environ.get("CMAP_PROGRESS_INTERVAL", "30")))
        self.t0 = clock()
        self.phase, self.phase_t0, self.sched = "setup", self.t0, None
        self._stop = threading.Event()
        self._thread = None
        self.lines: list[str] = []

    def set_phase(self, name: str, sched=None) -> None:
        self.phase, self.phase_t0, self.sched = name, self.clock(), sched

    def line(self) -> str:
        st = self.scan.engine.stats if getattr(self.scan, "engine", None) else None
        now = self.clock()
        parts = [f"cloudmap [{self.phase}]"]
        sch = self.sched
        eta = None
        if sch is not None:
            done, total = sch.done, sch.total
            parts.append(f"{done}/{total} steps")
            if done:
                eta = (now - self.phase_t0) / done * max(0, total - done)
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
                eta = min(eta, left) if eta is not None else None
                parts.append(f"budget left {_fmt_s(left)}")
        parts.append(f"ETA {_fmt_s(eta)}" if eta is not None else "ETA ?")
        return " | ".join(parts)

    def emit(self, final: bool = False) -> None:
        ln = self.line()
        self.lines.append(ln)
        try:
            if self.tty:
                self.stream.write("\r" + ln[:200].ljust(120) + ("\n" if final else ""))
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
    work = Path(opts.work).expanduser() if opts.work else default_work_path(opts.out)
    warnings = []
    for what, p in (("work DB", work), ("output", Path(opts.out))):
        if on_drvfs(p):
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
    od = Path(opts.out).expanduser().parent
    if not od.exists():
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

    # ------------------------------------------------------------ setup
    def setup(self):
        o = self.opts
        if o.endpoint_url and not offline.offline_enabled():
            raise RefusedCredentials("--endpoint-url is for tests only and requires CMAP_OFFLINE=1")
        work, warnings = startup_checks(o)
        self.work_path = work
        self.banners.extend(warnings)
        self.queue = WorkQueue(work, resume=o.resume)
        self.queue.start_writer()
        self.scan_id = self.queue.get_meta("scan_id") if o.resume else None
        if not self.scan_id:
            self.scan_id = uuid7()
            self.queue.set_meta("scan_id", self.scan_id)
            self.queue.set_meta("started_at", utcnow())
        self.started_at = self.queue.get_meta("started_at") or utcnow()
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
        allow = set(OrgDiscovery.ops and [("organizations", op) for op in OrgDiscovery.ops]) | set(regions_mod.OPS)
        for w in self.collectors + self.sweeps:
            svc = getattr(w, "service", None) or (services_of(w) or ("",))[0]
            for op in getattr(w, "ops", ()) or ():
                allow.add((svc, op) if isinstance(op, str) else tuple(op))
        refused = sorted(k for k in allow if gate_of(*k) and gate_of(*k) not in o.gates)
        allow -= set(refused)             # gated ops never join the allowlist while their gate is off (R1)
        self.gated_out = refused
        self.guard = self._make_guard(allow)
        self.factory = SessionFactory(self.guard, endpoint_url=o.endpoint_url, partition=self.partition,
                                      scan_tag=f"cloudmap-{self.scan_id[:8]}")
        self._test_hooks()
        self._chaos_hook()
        self.limiter = RateLimiter()
        self.breaker = CircuitBreaker()
        self.budgets = BudgetSet(TimeBudget(o.time_budget, clock=self.clock),
                                 {"cloudtrail": {"max_pages": o.trail_max_pages, "max_bytes": o.trail_max_bytes},
                                  "cost_explorer": {"max_requests": o.cost_max_requests}})
        kill_after = o.kill_after
        if kill_after is None and offline.offline_enabled() and os.environ.get("CMAP_KILL_AFTER"):
            kill_after = int(os.environ["CMAP_KILL_AFTER"])
        self.planner = Planner(self.factory, partition=self.partition)
        self.engine = CallEngine(self.factory, self.planner, self.queue, self.redactor, self.limiter, self.breaker,
                                 partition=self.partition, deadline=self.budgets.time.deadline, kill_after=kill_after,
                                 budgets=self.budgets, clock=self.clock)

    def _make_guard(self, allow) -> Guard:
        """Guard-side gates (allow_reports, deep_cloudcontrol, cost_evidence) when the guard supports them."""
        o = self.opts
        try:
            params = inspect.signature(Guard).parameters
        except (TypeError, ValueError):
            params = {}
        if "gates" in params:
            return Guard(allow, allow_reports=o.allow_reports, gates=set(o.gates))
        # TODO(core-safety merge): Guard(..., gates={...}) is added by core-safety; until then only --allow-reports
        # is enforced guard-side, and gated sweeps are simply not run (their ops never join the allowlist).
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
                import importlib.util
                sp = importlib.util.spec_from_file_location("cmap_test_hook_" + str(abs(hash(mod))), mod)
                m = importlib.util.module_from_spec(sp)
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
        self.factory.client_hooks.append(attach)

    def _load_collectors(self):
        groups = [g for g in self.opts.collectors if g in ("curated", "modeldriven")]
        cs = load_collectors(groups) if groups else []
        self.collector_load_errors = list(getattr(load_collectors, "errors", []))
        for name, err in self.collector_load_errors:
            self.banners.append(f"collector module failed to load: {name}: {err[:200]}")
        cs = cs + list(self.opts.extra_collectors)
        seen, out = set(), []
        for c in cs:
            k = (getattr(c, "name", None) or c.service, c.type, c.scope)
            if k in seen:
                continue
            seen.add(k)
            out.append(c)
        return out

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
            if (gate and gate not in o.gates) or (implied - set(o.gates)):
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
        ident = caller_identity(f, src, owner="source")
        refuse_root(ident["Arn"])
        self.caller = ident
        f.caller_account = ident["Account"]
        configured = any([o.role, o.role_template, o.roles, o.hub, o.sso_start_url])
        collect_caller = bool(o.ambient or o.profile or not configured)
        kind = "profile" if o.profile else ("ambient" if o.ambient else "caller")
        cp = CallerPrincipal(src, ident["Account"], ident["Arn"], id=f"{kind}:{o.profile}" if o.profile else kind,
                             kind=kind, rank=60, collect=collect_caller)
        self.planner.add(cp)
        if o.profile and ":assumed-role/" not in ident["Arn"]:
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
            prov = SSOProvider(f, src, o.sso_start_url, o.sso_region or "us-east-1", cache_dir=o.sso_cache_dir)
            ps = prov.principals()
            self.planner.add(*ps)
            if ps:
                self.banners.append("sso principals: client-side read-only only (no session policy possible)")
        if collect_caller:
            self.banners.append(f"collecting with the caller's own credentials ({kind}); read-only is enforced client-side")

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
            old = self.records.get(rec.uid)
            if old is None:
                self.records[rec.uid] = rec
            elif old.tier == rec.tier and old.collector == rec.collector:
                for k, v in rec.supp_src.items():      # same resource emitted again (e.g. after resume): merge evidence
                    old.supp_src.setdefault(k, v)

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
        return ctx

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
                if not tried and self.planner is not None:      # answered from the deny cache: who was denied before
                    tried = self.planner.tried(account, call.service, call.op)
                self.add_gap(make_gap("source_unavailable", f"{account}|{call.region or region}|sweep:{name}",
                                      account=account, region=call.region or region, severity="major", call=ukey,
                                      detail={"source": name, "operation": f"{call.service}:{call.op}",
                                              "outcome": result.outcome, "error_code": result.code,
                                              "verdict": "unknown", "meaning": "unknown, not assumed clean"},
                                      principals_tried=tried))
            if isinstance(rows, SweepRows):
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
        retried from the management account through the planner."""
        caller_acct = self.caller["Account"]
        tries = []
        for a in [self.opts.management_account, caller_acct] + [getattr(p, "account", None) for p in self.planner.ranked(False)
                                                                 if p.kind == "role"]:
            if a and a not in tries:
                tries.append(a)
        ctx, d = None, None
        n = 0
        for acct in tries:
            if not self.planner.reach(acct, include_bootstrap=True):
                continue
            d = OrgDiscovery()
            ctx = self.run_collector(d, acct, "global", include_bootstrap=True, seq_base=(SCOPE_RANK["discovery"], "global", n))
            n += 1
            if d.org:
                break
        self.org = d or OrgDiscovery()
        d = self.org
        if d.org:
            self.org_id = d.org_id
            self.management_account = d.management_account
            if self.management_account and not d.accounts and self.planner.reach(self.management_account, True) \
                    and self.management_account not in tries[:1]:
                self.org = OrgDiscovery()
                self.run_collector(self.org, self.management_account, "global", include_bootstrap=True,
                                   seq_base=(SCOPE_RANK["discovery"], "global", n))
                d = self.org
            self.account_ids = set(d.accounts) or {self.management_account or caller_acct}
            self.mode = "organization"
        else:
            self.org_id = "standalone"
            self.mode = "standalone"
            self.management_account = None
            self.account_ids = {self.opts.management_account or caller_acct}
            for p in self.planner.principals:
                if getattr(p, "account", None) and p.kind in ("role",):
                    self.account_ids.add(p.account)
            self.banners.append(f"standalone: organizations not readable ({d.standalone_reason})")
        if self.opts.accounts:
            self.in_scope = set(self.opts.accounts) & self.account_ids
            missing = set(self.opts.accounts) - self.account_ids
            self.account_ids |= missing
            self.in_scope |= missing
            self.mode = "subset" if self.mode == "organization" else self.mode
        else:
            self.in_scope = set(self.account_ids)
        return ctx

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
        fallback = self.opts.regions or ["us-east-1"]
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
        info = regions_mod.discover(self.engine, base, fallback)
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
        self.queue.stage("discovery", "done")

    def run_cloudtrail_phase(self):
        """R8: CloudTrail reads run last, after configuration collection; the time budget drops this phase first.
        W1 delivers the slot and the budgets (--trail-max-pages / --trail-max-bytes); readers come in W3."""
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
        self.run_phase("cloudtrail", trail, kind="sweep")

    def build_edges(self):
        index = ResourceIndex(sorted(self.records.values(), key=lambda r: r.uid))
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
                        if e.props and not cur["edge"].props:
                            cur["edge"] = e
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

    # ------------------------------------------------------------ banner, notices, exit code (W1 items 5, 18)
    def finish_report(self):
        from .notices import banner_lines, build_notices
        for g in self.budgets.gaps():
            if (g["kind"], g["subject"]) not in {(x["kind"], x["subject"]) for x in self.coverage["gaps"]}:
                self.coverage["gaps"].append(g)
        self.coverage["gaps"].sort(key=lambda g: (g["kind"], g["subject"]))
        self.notices = build_notices(self)
        unaccepted = [g for g in self.coverage["gaps"] if not _accepted(g, self.opts.accept_gaps)]
        if self.opts.strict and unaccepted:
            self.exit_code = 3
        self.banners.extend(banner_lines(self, unaccepted))

    def run(self) -> dict:
        self.setup()
        try:
            if self.opts.progress:
                self.progress = Progress(self, self.opts.progress_stream, self.opts.progress_interval, clock=self.clock)
                self.progress.start()
            try:
                self.build_principals()
            except RefusedCredentials:
                raise
            except WriterDied:
                raise
            except Exception as e:  # noqa: BLE001
                raise RefusedCredentials(f"cannot resolve the caller identity: {e}") from e
            self.run_discovery()
            tier_a = [c for c in self.collectors if (getattr(c, "tier", None) or "curated") not in TIER_B]
            tier_b = [c for c in self.collectors if (getattr(c, "tier", None) or "curated") in TIER_B]
            self.run_phase("collection:tier-a", tier_a)
            self.run_phase("collection:tier-b", tier_b)
            self.run_phase("sweeps", [s for s in self.sweeps if getattr(s, "phase", "sweeps") != "cloudtrail"], kind="sweep")
            self.run_cloudtrail_phase()
            self._enter("edges")
            self.finalize_records()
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
            res = write_inventory(self, self.opts.out)
            self.queue.stage("sealed", "done", {"content_sha256": res.get("content_sha256")})
            return res
        finally:
            if self.progress:
                self.progress.stop()
            q = getattr(self, "queue", None)
            if q is not None:
                q.close()


def run_scan(opts: ScanOptions) -> tuple[int, dict]:
    s = Scan(opts)
    old = os.umask(0o077)                 # files 0600, directories 0700 wherever the filesystem allows it
    try:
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
