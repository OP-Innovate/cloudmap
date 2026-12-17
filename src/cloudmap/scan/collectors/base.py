"""Collector interfaces (SCANNER_CONTRACT.md). Fields may be ADDED, never renamed.

A collector declares every op it may call (`ops`, feeds the read-only allowlist), yields the
initial list calls from `enumerate(ctx)`, and turns each result (or CallError) into an `Emit`
of resources and follow-up detail calls. The engine does paging, retries, redaction, auth,
and records every call; a collector never touches boto3.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable, Protocol, runtime_checkable

OUTCOMES = ("denied", "throttled", "not_enabled", "opted_out", "unavailable", "not_found", "invalid", "error")


@dataclass(frozen=True)
class Call:
    service: str            # botocore service name, e.g. "ec2"
    op: str                 # PascalCase operation, e.g. "DescribeVpcs"
    params: dict = field(default_factory=dict, hash=False, compare=True)
    paginate: bool = True   # engine uses the botocore paginator when one exists and merges pages
    key: str | None = None  # links a detail call's result to a resource under construction
    optional: bool = False  # failure -> resource marked partial (field_status), not a gap for the type
    # ADDED: region override for a call (e.g. s3 GetBucketPolicy must go to the bucket's region,
    # global services pin us-east-1). None -> the context's region.
    region: str | None = None
    # ADDED (W1): name of a source budget the call is charged to ("cloudtrail", "cost_explorer"; engine/budget.py).
    # Over budget the engine returns CallError("skipped", "SourceOverBudget") without calling AWS and records a
    # source_over_budget gap. Not part of the unit key.
    budget: str | None = None


# ---------------------------------------------------------------- gap kinds (core owns this enum; LLD §7, 00-common)
class GapKind(str, Enum):
    """Every kind a gap row may carry. Request additions from the core agent; never rename a value.

    Every gap names the principals tried and their error codes (`make_gap(principals_tried=...)`)."""
    # existing (schema 1.0)
    UNREACHABLE_ACCOUNT = "unreachable_account"
    REGION_UNSCANNABLE = "region_unscannable"
    BLIND_ACCESS_DENIED = "blind_access_denied"
    CAPTURE_GAP = "capture_gap"
    PARTIAL_CAPTURE = "partial_capture"
    UNMODELED_TYPE = "unmodeled_type"
    COLLECTOR_MISSING_ITEMS = "collector_missing_items"
    UNRESOLVED_REFERENCE = "unresolved_reference"
    UNMODELED_FIELD = "unmodeled_field"
    SPEND_WITHOUT_COLLECTED_RESOURCES = "spend_without_collected_resources"
    ACTIVITY_WITHOUT_COLLECTOR = "activity_without_collector"
    NOT_ENUMERABLE = "not_enumerable"
    HISTORY_UNAVAILABLE = "history_unavailable"
    FOREIGN_REFERENCE = "foreign_reference"
    SUMMARIZED = "summarized"
    # new (W0/W1)
    SEEN_NOT_COLLECTED = "seen_not_collected"            # a sweep saw it, no collector read it
    MISSING_FROM_INVENTORY = "missing_from_inventory"    # reconciliation: a source lists it, the inventory has no row
    DANGLING_REFERENCE = "dangling_reference"            # an edge points at a uid that is not in the inventory
    SCP_DENIED_REGION = "scp_denied_region"              # an SCP denies aws:RequestedRegion (names the policy ARN)
    SOURCE_UNAVAILABLE = "source_unavailable"            # Config / Resource Explorer / CloudTrail / ... not readable
    SOURCE_OVER_BUDGET = "source_over_budget"            # a source stopped at its page / byte / request / time budget
    MISSED_BY_CHANGE_FEED = "missed_by_change_feed"      # continuous mode: a change the feed did not announce


GAP_KINDS = tuple(k.value for k in GapKind)
GAP_SEVERITIES = ("blocking", "major", "minor", "info")


def make_gap(kind, subject: str, *, account: str | None = None, region: str | None = None, rtype: str | None = None,
             severity: str = "major", call: str | None = None, detail: dict | None = None,
             principals_tried=None) -> dict:
    """The one gap shape every producer uses (engine, audit, sweeps, edges). `call` is a unit key (or None).
    `principals_tried`: iterable of (principal_id, error_code) or dicts {"principal", "error_code"}; stored in
    detail["principals_tried"], sorted, so every gap says who tried and what AWS answered."""
    k = kind.value if isinstance(kind, GapKind) else str(kind)
    if k not in GAP_KINDS:
        raise ValueError(f"unknown gap kind {k!r} (request additions from the core agent)")
    if severity not in GAP_SEVERITIES:
        raise ValueError(f"unknown gap severity {severity!r}")
    d = dict(detail or {})
    if principals_tried is not None:
        rows = []
        for p in principals_tried:
            if isinstance(p, dict):
                rows.append({"principal": p.get("principal"), "error_code": p.get("error_code")})
            else:
                pid, code = tuple(p)[:2]
                rows.append({"principal": pid, "error_code": code})
        d["principals_tried"] = sorted(rows, key=lambda r: (str(r["principal"]), str(r["error_code"])))
    return {"kind": k, "subject": subject, "account": account, "region": region, "rtype": rtype,
            "severity": severity, "call": call, "detail": d}


@dataclass
class CallError:
    outcome: str            # one of OUTCOMES
    code: str
    message: str
    # ADDED (filled by the engine): http status and the request id, if any
    http_status: int | None = None
    request_id: str | None = None


@dataclass
class Res:
    type: str               # AWS::EC2::VPC (CFN type) or botocore::<svc>::<Shape>
    provider_id: str        # vpc-..., ARN, name
    configuration: dict     # wire item, verbatim (already redacted by the engine)
    arn: str | None = None
    name: str | None = None
    tags: dict = field(default_factory=dict)
    supplementary: dict = field(default_factory=dict)   # e.g. {"BucketPolicy": {...}, "SecurityGroupRules": [...]}
    # Supplementary convention (matches build_sample/tfgen): key "<svc>:<Op>[#qualifier]", e.g.
    # "s3:GetBucketPolicy", "ec2:DescribeVpcAttribute#enableDnsSupport". Value: the raw detail result (or the
    # sub-object of it that matters). The writer wraps raw values as {"status": "ok", "value": v}; a value that
    # is already {"status": ..., ["value": ...], ["error_code": ...]} is kept as is. The engine records which
    # call produced each key (resource_evidence) by watching which keys change during on_result.
    region: str | None = None   # None -> the context's region ("global" types use "global" like build_sample)
    # ADDED (optional; collectors may set, engine fills the rest):
    uid_parts: tuple | None = None        # parts for mkuid(); default (provider_id,)
    account: str | None = None            # None -> the context's account
    field_status: dict = field(default_factory=dict)   # {"BucketPolicy": "denied", ...} for optional calls that failed
    tier: str | None = None               # "curated" | "modeldriven" (engine fills from the collector)
    parent_uid: str | None = None
    availability_zone: str | None = None  # default: configuration["AvailabilityZone"] when a string
    created_at: str | None = None         # RFC 3339; default: first of CreateTime/CreationDate/CreatedDate/LaunchTime/...
    unique_id: str | None = None          # generation id (RoleId, bucket CreationDate, ...)
    attrs: dict = field(default_factory=dict)          # {"vpc_id": "vpc-..", "sg_id": ["sg-a", "sg-b"]}; VpcId/SubnetId added automatically
    labels: list = field(default_factory=list)         # [(label, strength, rule_id)], e.g. ("is_default", "definitive", "ec2.vpc.is_default")


class Ctx:
    """Provided by the engine per (principal, account, region). Concrete class lives in engine."""
    account: str
    region: str
    partition: str
    principal: str

    # ADDED (W1): gates in force (subset of SWEEP_GATES), the scan's options, and the budgets
    gates: frozenset
    budgets: object                                     # engine.budget.BudgetSet

    def resource(self, key: str) -> Res: ...            # the Res registered under key (for detail results)

    def register(self, key: str, res: Res) -> None: ...

    def note_active_index(self, region: str | None = None) -> None: ...   # ADDED: RE ListIndexes saw an active index


@dataclass
class Emit:
    resources: list[tuple[str, Res]] = field(default_factory=list)   # (key, Res) newly found
    calls: list[Call] = field(default_factory=list)                   # follow-up detail calls


@runtime_checkable
class Collector(Protocol):
    """Optional attributes the engine also reads (ADDED): name (default: service; the api_call/collection_attempt
    collector name), version (default "0.1.0"), absent_codes (error codes meaning "setting not configured",
    e.g. {"NoSuchBucketPolicy"}: api_call.error_kind='absent', counted clean), types (all resource types it may emit,
    default (type,)), type_map ({resource_type: {terraform_type, owner_collector, id_props, set_pointers,
    volatile_pointers, modeled}} rows for types not already in the catalog)."""
    type: str
    service: str
    scope: str                                     # "org" | "global" | "regional"
    ops: tuple[str, ...]                           # every op it may call (feeds the allowlist)

    def enumerate(self, ctx: Ctx) -> list[Call]: ...

    def on_result(self, ctx: Ctx, call: Call, result: dict | CallError) -> Emit: ...


# ---------------------------------------------------------------- sweeps (W0: core defines the protocol)
SWEEP_COMPLETENESS = ("full", "tagged-only", "indexed-only")
SWEEP_PHASES = ("sweeps", "cloudtrail")
SWEEP_GATES = ("allow_reports", "deep_cloudcontrol", "cost_evidence")


@dataclass
class SweepRows:
    """What one sweep result says exists. `seen` maps (account, region, resource type) to the ARNs / ids seen;
    `completeness` says how much of the scope the source can see at all:
      full          every resource of the type (e.g. Config with a recorder for all types, Cloud Control lists)
      tagged-only   only resources that carry (or once carried) a tag (Resource Groups Tagging API)
      indexed-only  only what a Resource Explorer index holds
    ADDED: `calls` are follow-up calls (e.g. ListResources after ListIndexes shows an active index); `status`
    lets a sweep report that its source is unavailable even when the call itself succeeded (e.g. no recorder)."""
    seen: dict = field(default_factory=dict)          # (account, region, type) -> set of ARNs / ids
    completeness: str = "full"
    calls: list = field(default_factory=list)          # follow-up Calls (ADDED)
    status: str | None = None                          # None | "unavailable" (ADDED)
    reason: str | None = None                          # why unavailable (ADDED)

    def add(self, account: str, region: str, rtype: str, ident: str) -> None:
        self.seen.setdefault((account, region, rtype), set()).add(ident)

    def items(self):
        """Sorted ((account, region, type), sorted ids): the deterministic view."""
        return [(k, sorted(v)) for k, v in sorted(self.seen.items())]


@runtime_checkable
class Sweep(Protocol):
    """A cheap breadth source (Config, Resource Explorer, Tagging, Cloud Control lists, Cost Explorer, CloudTrail).
    Runs in the engine like a collector: `plan(ctx)` gives the root calls (never touches a client), each result
    (dict | CallError) goes to `on_result`, which is pure over the response. Every op it may call is declared in
    `ops` (strings for `service`, or (service, op) tuples) and feeds the read-only allowlist.

    Optional attributes the engine also reads: service (default: the first tuple op's service), version,
    absent_codes, phase ("sweeps" | "cloudtrail"; default "sweeps": the CloudTrail phase runs last and is dropped
    first by the time budget, R8), gate (None | "deep_cloudcontrol" | "cost_evidence" | "allow_reports": the
    sweep runs, and its ops join the allowlist, only when that gate is on)."""
    name: str
    ops: tuple
    scope: str                                     # "org" | "global" | "regional"

    def plan(self, ctx: Ctx) -> list[Call]: ...

    def on_result(self, ctx: Ctx, call: Call, result: dict | CallError) -> SweepRows: ...


def load_sweeps() -> list:
    """Module-level SWEEPS lists from cloudmap/scan/sweeps/*.py, plus the entry-point group `cloudmap.sweeps`.
    A missing sweeps package is not an error (no sweeps); import failures are reported, never fatal."""
    import importlib
    import pkgutil
    out, errors = [], []
    try:
        pkg = importlib.import_module("cloudmap.scan.sweeps")
    except ModuleNotFoundError as e:
        pkg = None
        if e.name not in ("cloudmap.scan.sweeps",):
            errors.append(("sweeps", repr(e)))
    except Exception as e:  # noqa: BLE001
        pkg = None
        errors.append(("sweeps", repr(e)))
    if pkg is not None and getattr(pkg, "__path__", None):
        for name in sorted(m.name for m in pkgutil.iter_modules(pkg.__path__)):
            try:
                mod = importlib.import_module(f"cloudmap.scan.sweeps.{name}")
            except Exception as e:  # noqa: BLE001
                errors.append((f"sweeps.{name}", repr(e)))
                continue
            got = getattr(mod, "SWEEPS", None)
            if callable(got) and not isinstance(got, (list, tuple)):
                try:
                    got = got()
                except Exception as e:  # noqa: BLE001
                    errors.append((f"sweeps.{name}", repr(e)))
                    got = None
            out.extend(got or [])
    try:
        from importlib.metadata import entry_points
        for ep in entry_points(group="cloudmap.sweeps"):
            try:
                obj = ep.load()
                out.extend(obj() if callable(obj) and not isinstance(obj, (list, tuple)) else obj)
            except Exception as e:  # noqa: BLE001
                errors.append((f"ep:{ep.name}", repr(e)))
    except Exception:  # noqa: BLE001
        pass
    load_sweeps.errors = errors
    return out


def services_of(worker) -> tuple[str, ...]:
    """Every botocore service a collector or sweep may call: its `service` plus the services of (service, op)
    tuples in `ops`. The engine runs workers that share a service in one lane (deterministic order)."""
    svcs = set()
    main = getattr(worker, "service", None)
    if main:
        svcs.add(main)
    for op in getattr(worker, "ops", ()) or ():
        if not isinstance(op, str):
            svcs.add(tuple(op)[0])
    return tuple(sorted(svcs))


def load_collectors(groups: Iterable[str] = ("curated", "modeldriven")) -> list:
    """Module-level COLLECTORS lists from collectors/curated/*.py (and modeldriven), plus the
    entry-point group `cloudmap.collectors`. Import failures are reported, never fatal."""
    import importlib
    import pkgutil
    out, errors = [], []
    groups = list(groups)
    for g in groups:
        try:
            pkg = importlib.import_module(f"cloudmap.scan.collectors.{g}")
        except Exception as e:  # noqa: BLE001
            errors.append((g, repr(e)))
            continue
        mods = sorted(m.name for m in pkgutil.iter_modules(pkg.__path__))
        for name in mods:
            try:
                mod = importlib.import_module(f"cloudmap.scan.collectors.{g}.{name}")
            except Exception as e:  # noqa: BLE001
                errors.append((f"{g}.{name}", repr(e)))
                continue
            got = getattr(mod, "COLLECTORS", None)
            if callable(got) and not isinstance(got, (list, tuple)):
                try:
                    got = got()
                except Exception as e:  # noqa: BLE001
                    errors.append((f"{g}.{name}", repr(e)))
                    got = None
            for c in got or []:
                if getattr(c, "tier", None) is None:
                    try:
                        setattr(c, "tier", g)
                    except Exception:  # noqa: BLE001
                        pass
                out.append(c)
    try:
        from importlib.metadata import entry_points
        for ep in entry_points(group="cloudmap.collectors"):
            try:
                obj = ep.load()
                out.extend(obj() if callable(obj) and not isinstance(obj, (list, tuple)) else obj)
            except Exception as e:  # noqa: BLE001
                errors.append((f"ep:{ep.name}", repr(e)))
    except Exception:  # noqa: BLE001
        pass
    load_collectors.errors = errors
    return out
