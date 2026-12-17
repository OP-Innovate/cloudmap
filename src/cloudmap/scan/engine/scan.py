"""Scan orchestration: access -> discovery (org, regions) -> collection (per account, scopes in a fixed order) ->
edges -> completeness audit -> sealed inventory. The scan always completes; every failure becomes a row."""
from __future__ import annotations

import datetime as dt
import importlib
import os
import secrets
import sys
import threading
import time
import traceback
import uuid
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from ..access.base import AccessFailure, CallerPrincipal, RefusedCredentials, caller_identity, refuse_root
from ..access.planner import Planner
from ..collectors.base import Call, CallError, Emit, Res, load_collectors
from ..discovery import regions as regions_mod
from ..discovery.org import OrgDiscovery, OrgEdges
from ..edges.base import EdgeOut, ResourceIndex, load_extractors
from . import offline
from .call import CallEngine
from .guard import Guard
from .queue import WorkQueue
from .ratelimit import CircuitBreaker, RateLimiter
from .redact import Redactor
from .sessions import SessionFactory

TIER_RANK = {"curated": 0, "discovery": 1, "modeldriven": 2}
VERSION = "0.1.0"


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
    workers: int = 4
    org_key: str | None = None
    management_account: str | None = None
    argv: list = field(default_factory=list)
    kill_after: int | None = None
    extra_collectors: list = field(default_factory=list)     # objects (tests / plugins)
    extra_extractors: list = field(default_factory=list)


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
    def __init__(self, run, account, region, collector, include_bootstrap=False):
        self.run, self.account, self.region = run, account, region
        self.partition = run.partition
        self.collector = collector
        self.include_bootstrap = include_bootstrap
        self.registry: dict[str, Res] = {}
        self.current_ukey = None
        self.current_result = None
        cands = run.planner.reach(account, include_bootstrap) if run.planner else []
        self.principal = cands[0][0].id if cands else ""

    org_id = property(lambda s: s.run.org_id)
    management_account = property(lambda s: s.run.management_account)
    accounts = property(lambda s: sorted(s.run.account_ids))
    regions = property(lambda s: list(s.run.regions_for.get(s.account, [])))

    def with_region(self, region):
        c = ScopeCtx.__new__(ScopeCtx)
        c.__dict__.update(self.__dict__)
        c.region = region
        return c

    def resource(self, key: str) -> Res:
        return self.registry[key]

    def register(self, key: str, res: Res) -> None:
        self.run.add_record(self, self.collector, key, res, self.current_ukey, self.current_result)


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


class Scan:
    def __init__(self, opts: ScanOptions):
        self.opts = opts
        self.partition = "aws"
        self.org_id = "standalone"
        self.management_account = None
        self.account_ids: set[str] = set()
        self.regions_for: dict[str, list] = {}
        self.region_info: dict[str, dict] = {}
        self.records: dict[str, ResourceRecord] = {}
        self.pending: list[ResourceRecord] = []
        self.rec_lock = threading.Lock()
        self.seq = 0
        self.attempts: dict[tuple, dict] = {}       # (account, region, collector, type) -> attempt info
        self.att_lock = threading.Lock()
        self.gaps: list[dict] = []
        self.banners: list[str] = []
        self.edges: dict[tuple, dict] = {}
        self.collectors: list = []
        self.planner: Planner | None = None
        self.org: OrgDiscovery | None = None
        self.exit_code = 0
        self.status = "complete"
        self.caller = {}

    # ------------------------------------------------------------ setup
    def setup(self):
        o = self.opts
        if o.endpoint_url and not offline.offline_enabled():
            raise RefusedCredentials("--endpoint-url is for tests only and requires CMAP_OFFLINE=1")
        work = o.work or (o.out + ".work.sqlite")
        self.queue = WorkQueue(work, resume=o.resume)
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
        allow = set(OrgDiscovery.ops and [("organizations", op) for op in OrgDiscovery.ops]) | set(regions_mod.OPS)
        for c in self.collectors:
            for op in getattr(c, "ops", ()) or ():
                allow.add((c.service, op) if isinstance(op, str) else tuple(op))
        self.guard = Guard(allow, allow_reports=o.allow_reports)
        self.factory = SessionFactory(self.guard, endpoint_url=o.endpoint_url, partition=self.partition,
                                      scan_tag=f"cloudmap-{self.scan_id[:8]}")
        self._test_hooks()
        self._chaos_hook()
        self.limiter = RateLimiter()
        self.breaker = CircuitBreaker()
        deadline = (time.monotonic() + o.time_budget) if o.time_budget else None
        kill_after = o.kill_after
        if kill_after is None and offline.offline_enabled() and os.environ.get("CMAP_KILL_AFTER"):
            kill_after = int(os.environ["CMAP_KILL_AFTER"])
        self.planner = Planner(self.factory, partition=self.partition)
        self.engine = CallEngine(self.factory, self.planner, self.queue, self.redactor, self.limiter, self.breaker,
                                 partition=self.partition, deadline=deadline, kill_after=kill_after)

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
        with self.rec_lock:
            self.seq += 1
            rec = ResourceRecord(res, None, res.account or ctx.account, res.region or ctx.region, None, name,
                                 str(getattr(coll, "version", None) or VERSION), tier, ukey, ptr, principal, self.seq)
            rec.ctx_account, rec.ctx_region = ctx.account, ctx.region
            self.pending.append(rec)
        if key is not None:
            ctx.registry[key] = res
        recs[id(res)] = rec

    def finalize_records(self):
        """Seal-time uids; dedupe by uid with tier precedence (curated > discovery > modeldriven), then first seen
        (scopes of one account run in a fixed order, so 'first' is deterministic)."""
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

    # ------------------------------------------------------------ collection
    def run_collector(self, coll, account, region, include_bootstrap=False):
        ctx = ScopeCtx(self, account, region, coll, include_bootstrap)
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
        name = getattr(coll, "name", None) or coll.service
        self.gaps.append({"kind": "capture_gap", "subject": f"{account}|{region}|{coll.type}#{name}:{where}",
                          "account": account, "region": region, "rtype": coll.type, "severity": "major", "call": None,
                          "detail": {"collector": name, "where": where, "error": repr(e)[:500],
                                     "trace": traceback.format_exc(limit=3)[-800:]}})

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
        for acct in tries:
            if not self.planner.reach(acct, include_bootstrap=True):
                continue
            d = OrgDiscovery()
            ctx = self.run_collector(d, acct, "global", include_bootstrap=True)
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
                self.run_collector(self.org, self.management_account, "global", include_bootstrap=True)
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

    def scan_account(self, acct):
        try:
            self._scan_account(acct)
        except Exception as e:  # noqa: BLE001  (never stop)
            self.gaps.append({"kind": "capture_gap", "subject": f"{acct}|*|*#engine", "account": acct, "region": None,
                              "rtype": None, "severity": "blocking", "call": None,
                              "detail": {"error": repr(e)[:500], "trace": traceback.format_exc(limit=5)[-1500:]}})
            self.status = "partial"

    def _scan_account(self, acct):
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
        if acct == self.management_account:
            for c in self.collectors:
                if c.scope == "org":
                    self.run_collector(c, acct, "global")
        for c in self.collectors:
            if c.scope == "global":
                self.run_collector(c, acct, "global")
        for r in scan_regions:
            for c in self.collectors:
                if c.scope == "regional":
                    self.run_collector(c, acct, r)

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
                self.gaps.append({"kind": "capture_gap", "subject": f"edges:{name}", "account": None, "region": None,
                                  "rtype": None, "severity": "minor", "call": None,
                                  "detail": {"extractor": name, "error": repr(ex_err)[:500],
                                             "trace": traceback.format_exc(limit=3)[-800:]}})
        self.index = index
        self.placeholders = {}
        try:
            from ..edges.outside import OutsideExtractor
            for ph in OutsideExtractor().placeholders(index, [it["edge"] for _, it in sorted(self.edges.items())]):
                self.placeholders[ph["uid"]] = ph
        except Exception as e:  # noqa: BLE001
            self.banners.append(f"placeholder builder failed: {repr(e)[:200]}")

    def run(self) -> dict:
        self.setup()
        try:
            self.build_principals()
        except RefusedCredentials:
            raise
        except Exception as e:  # noqa: BLE001
            raise RefusedCredentials(f"cannot resolve the caller identity: {e}") from e
        self.queue.stage("discovery", "running")
        self.discover_org()
        self.queue.stage("discovery", "done")
        accts = sorted(self.account_ids)
        self.queue.stage("collection", "running")
        with ThreadPoolExecutor(max_workers=max(1, self.opts.workers)) as ex:
            list(ex.map(self.scan_account, accts))
        self.queue.stage("collection", "done")
        self.finalize_records()
        self.build_edges()
        from ..audit.completeness import audit
        self.coverage = audit(self)
        from ..store.writer import write_inventory
        self.finished_at = utcnow()
        res = write_inventory(self, self.opts.out)
        self.queue.stage("sealed", "done", {"content_sha256": res.get("content_sha256")})
        self.queue.close()
        return res


def run_scan(opts: ScanOptions) -> tuple[int, dict]:
    s = Scan(opts)
    try:
        res = s.run()
    except RefusedCredentials as e:
        print(f"cloudmap: {e}", file=sys.stderr)
        return 2, {"error": str(e)}
    res["scan"] = s
    return s.exit_code, res
