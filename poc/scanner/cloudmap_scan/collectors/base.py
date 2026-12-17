"""Collector interfaces (SCANNER_CONTRACT.md). Fields may be ADDED, never renamed.

A collector declares every op it may call (`ops`, feeds the read-only allowlist), yields the
initial list calls from `enumerate(ctx)`, and turns each result (or CallError) into an `Emit`
of resources and follow-up detail calls. The engine does paging, retries, redaction, auth,
and records every call; a collector never touches boto3.
"""
from __future__ import annotations

from dataclasses import dataclass, field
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

    def resource(self, key: str) -> Res: ...            # the Res registered under key (for detail results)

    def register(self, key: str, res: Res) -> None: ...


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


def load_collectors(groups: Iterable[str] = ("curated", "modeldriven")) -> list:
    """Module-level COLLECTORS lists from collectors/curated/*.py (and modeldriven), plus the
    entry-point group `cloudmap.collectors`. Import failures are reported, never fatal."""
    import importlib
    import pkgutil
    out, errors = [], []
    groups = list(groups)
    for g in groups:
        try:
            pkg = importlib.import_module(f"cloudmap_scan.collectors.{g}")
        except Exception as e:  # noqa: BLE001
            errors.append((g, repr(e)))
            continue
        mods = sorted(m.name for m in pkgutil.iter_modules(pkg.__path__))
        for name in mods:
            try:
                mod = importlib.import_module(f"cloudmap_scan.collectors.{g}.{name}")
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
