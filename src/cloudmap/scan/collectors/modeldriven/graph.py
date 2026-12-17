"""Tier B operation graph (design §5 step 2, §6.2).

Per botocore service:

* **Kinds** (resource types).  A *root* is a runtime-allowed read op with no required input.  A root whose
  output carries a list (the paginator's ``result_key`` when there is one, else the first top-level list
  member, else one nested level) enumerates a kind: its list items are resources.  The kind is named after
  the item shape (``Topic``, ``FunctionConfiguration``); for lists of strings after the singular member
  name minus its Url/Name/Arn/Id suffix (``QueueUrls`` -> ``Queue``, ``TableNames`` -> ``Table``).
  A root with no list in its output is a *singleton* (account/Region settings, e.g. ``GetAccountSettings``).
* **Detail ops** take every required input from a kind's item, in this order of preference:
  exact member name (``TopicArn``) > container-qualified id (``Buckets[].Name`` -> ``Bucket``/``BucketName``,
  ``Functions[].FunctionName``) > the scalar item itself (``QueueUrls[]`` -> ``QueueUrl``) > the resource's ARN
  for generic ARN parameters (``ResourceArn``, ``ResourceARN``, ``Resource``, ``Arn``).  List parameters
  are filled with one value (``Names`` <- ``Name``).  If an input is missing from the item, it may come from
  another detail op's output for the same resource (top level or one nested structure, e.g.
  ``DescribeTable.Table.TableArn``): that op becomes the dependency (``after``) and the detail runs in the
  second hop.
* **Child kinds**: a detail op that is itself a list op returning a *new* item shape enumerates a child kind
  (``ListAliases(FunctionName)`` -> ``AliasConfiguration`` under ``FunctionConfiguration``).  A detail op
  returning a shape that is already a root kind's (``ListSubscriptionsByTopic``) stays a detail of the parent.
  Children can have their own details (hop 2), whose inputs may also come from the child list call's params.
* **Hops**: root list = hop 0, root-kind details / child lists = hop 1, child details and after-dependent
  details = hop 2.  Nothing deeper.
* **Kind choice** for a detail op that several kinds could feed: kinds whose name prefixes the op's first
  required input win (``GetPolicy(FunctionName)`` -> functions); otherwise every kind at the best match
  specificity; generic-ARN-only ops attach to root kinds only.  Overrides pin it (``detail_of``).
* **Catalog skips**: public catalogs and price lists (``DescribeOrderable*``, ``*Offerings``, ``*EngineVersions``,
  ``DescribeSpotPriceHistory`` ...) are not called unless the override ``allow``s them.

Overrides (``overrides/<service>.yaml``) are data only; see ``overrides/README.yaml``.

``census()`` reproduces docs/working/scanner/tierb_census.py exactly (its looser all-names matching,
no type checks, flagged ops counted usable) so the design's published numbers stay testable; the runtime
graph is stricter (types must agree, flagged/streaming/extra-deny ops excluded).
"""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .classify import READ, DENY, DATA_HINT, ServiceOps, classify_service, sing

OVERRIDE_DIR = Path(__file__).with_name("overrides")

CATALOG = re.compile(
    r"^(Describe|List|Get)(Orderable\w*|Available\w*|\w*Offerings?|SpotPriceHistory|\w*EngineVersions|"
    r"\w*InstanceTypes?\w*|Regions|AvailabilityZones|AWSDefaultServiceQuotas|ServiceQuotas\w*|\w*Pricing\w*|"
    r"Products|ProductCatalog\w*|\w*Recommendations?|Images|Snapshots|PublicIpv4Pools|FoundationModels|"
    r"ManagedPrefixLists|\w*Templates?Catalog)$")
BARE = {"Id", "ID", "Key", "Name", "Arn", "ARN", "Type", "Value", "Identifier", "Version", "Path", "Prefix",
        "Status", "State", "Url", "URL"}
ARN_ALIASES = ("ResourceArn", "ResourceARN", "Resource", "Arn", "ARN", "ResourceIdentifier")
_STRIP = ("Summary", "Summaries", "ListItem", "ListEntry", "Entry", "Item", "Details", "Detail", "Info",
          "Configuration", "Description", "Metadata", "Reference", "Data", "Output", "Record", "Response")
_ID_SUFFIXES = ("Arn", "ARN", "Url", "URL", "Name", "Id", "ID", "Identifier")
_SKIP_LIST_MEMBERS = re.compile(r"^(Failures?|Unprocessed\w*|Errors?|Warnings?|FailedEntries|Failed\w*)$")
TOKEN_MEMBERS = {"NextToken", "nextToken", "Marker", "NextMarker", "IsTruncated", "ResponseMetadata",
                 "NextPageToken", "PaginationToken", "ContinuationToken", "NextContinuationToken"}


# ----------------------------------------------------------------------------------------- helpers
def strip_kind(n: str) -> str:
    for suf in _STRIP:
        if n.endswith(suf) and len(n) > len(suf) + 1:
            return n[: -len(suf)]
    return n


def strip_id(n: str) -> str:
    for suf in _ID_SUFFIXES:
        if n.endswith(suf) and len(n) > len(suf):
            return n[: -len(suf)]
    return n


def id_suffix(n: str) -> str:
    for suf in _ID_SUFFIXES:
        if n.endswith(suf):
            return {"ARN": "Arn", "URL": "Url", "ID": "Id"}.get(suf, suf)
    return ""


def _ucfirst(s: str) -> str:
    return s[:1].upper() + s[1:]


def load_override(service: str, override_dir: Path | None = None) -> dict:
    d = Path(override_dir) if override_dir else OVERRIDE_DIR
    for ext in (".yaml", ".yml", ".json"):
        p = d / f"{service}{ext}"
        if p.exists():
            txt = p.read_text()
            if ext == ".json":
                return json.loads(txt) or {}
            try:
                import yaml
            except ImportError as e:  # pragma: no cover
                raise RuntimeError(f"PyYAML needed for {p}") from e
            return yaml.safe_load(txt) or {}
    return {}


# ----------------------------------------------------------------------------------------- data model
@dataclass
class Source:
    """Where a parameter / identity value comes from at runtime."""
    kind: str                    # item | params | parent | arn | id | name | detail | const
    path: tuple = ()
    op: str | None = None        # for kind == 'detail'
    value: object = None         # for kind == 'const'
    wrap_list: bool = False      # parameter is a list; pass [value]
    score: int = 3               # 3 exact, 2 qualified/nested, 1 generic ARN

    def to_dict(self):
        d = {"kind": self.kind}
        if self.path:
            d["path"] = list(self.path)
        if self.op:
            d["op"] = self.op
        if self.kind in ("const", "composite"):
            d["value"] = self.value
        if self.wrap_list:
            d["wrap_list"] = True
        return d


@dataclass
class DetailOp:
    op: str
    bind: dict                   # param -> Source
    params: dict = field(default_factory=dict)   # constant params (overrides)
    hop: int = 1
    after: str | None = None     # detail op whose result is needed first
    paginated: bool = False
    child_kind: str | None = None


@dataclass
class Kind:
    name: str
    type: str
    list_ops: list               # op names that enumerate this kind
    list_key: tuple              # path to the list in the (merged) output
    item_shape: str | None       # botocore shape name of the item (None for scalar items)
    scalar_name: str | None      # for lists of strings: the singular member name (QueueUrl)
    parent: str | None = None
    id: Source | None = None
    arn: Source | None = None
    name_src: Source | None = None
    arn_template: str | None = None
    details: list = field(default_factory=list)
    hop: int = 0
    list_params: dict = field(default_factory=dict)   # per list op constant params
    list_keys: dict = field(default_factory=dict)     # per list op path to list
    ctx_names: tuple = ()


@dataclass
class ServiceGraph:
    service: str
    scope: str = "regional"                 # regional | global
    global_region: str | None = None        # signing/endpoint Region for global services
    regions: frozenset | None = None        # None -> no endpoint data: assume available everywhere
    kinds: dict = field(default_factory=dict)
    singletons: dict = field(default_factory=dict)  # op -> {"type":..., "params":...}
    unreachable: list = field(default_factory=list)
    skipped: dict = field(default_factory=dict)     # op -> reason
    classification: ServiceOps | None = None
    override: dict = field(default_factory=dict)
    paginated: frozenset = frozenset()

    @property
    def ops(self) -> set:
        s = set(self.singletons)
        for k in self.kinds.values():
            s.update(k.list_ops)
            s.update(d.op for d in k.details)
        return s

    def ops_for(self, exclude_types=()) -> set:
        s = set(self.singletons)
        ex = set(exclude_types)
        for k in self.kinds.values():
            if k.type in ex or (k.parent and self.kinds[k.parent].type in ex):
                continue
            s.update(k.list_ops)
            s.update(d.op for d in k.details)
        return s

    def available_in(self, region: str) -> bool:
        if self.scope == "global":
            return True
        return self.regions is None or region in self.regions

    def summary(self) -> dict:
        roots = [o for k in self.kinds.values() if k.hop == 0 for o in k.list_ops] + list(self.singletons)
        d1 = {d.op for k in self.kinds.values() for d in k.details if d.hop == 1}
        d2 = {d.op for k in self.kinds.values() for d in k.details if d.hop == 2} - d1
        return dict(service=self.service, scope=self.scope, kinds=len(self.kinds), roots=len(set(roots)),
                    detail1=len(d1), detail2=len(d2), unreachable=len(self.unreachable),
                    skipped=len(self.skipped), runtime=len(self.classification.runtime) if self.classification else 0)

    def describe(self) -> dict:
        """JSON-able description (for docs, debugging and tests)."""
        return dict(service=self.service, scope=self.scope, global_region=self.global_region,
                    singletons=self.singletons, unreachable=self.unreachable, skipped=self.skipped,
                    kinds={n: dict(type=k.type, list_ops=k.list_ops, list_key=list(k.list_key), parent=k.parent,
                                   hop=k.hop, id=k.id.to_dict() if k.id else None,
                                   arn=k.arn.to_dict() if k.arn else None, arn_template=k.arn_template,
                                   name=k.name_src.to_dict() if k.name_src else None,
                                   details=[dict(op=d.op, hop=d.hop, after=d.after, child_kind=d.child_kind,
                                                 paginated=d.paginated,
                                                 bind={p: s.to_dict() for p, s in d.bind.items()},
                                                 params=d.params) for d in k.details])
                           for n, k in self.kinds.items()})


# ----------------------------------------------------------------------------------------- session / endpoints
def make_session(extra_data_paths=()):
    """A botocore session whose loader reads ONLY botocore's bundled data plus explicit extra paths
    (never ~/.aws/models).  Extra paths come first, so a newer/added service model overrides the bundled one."""
    import botocore.session
    from botocore.loaders import Loader
    s = botocore.session.Session()
    builtin = os.path.join(os.path.dirname(__import__("botocore").__file__), "data")
    loader = Loader(extra_search_paths=[str(p) for p in extra_data_paths] + [builtin],
                    include_default_search_paths=False)
    s.register_component("data_loader", loader)
    return s


def endpoint_info(session, service_model, partition: str = "aws") -> tuple[str, str | None, frozenset | None]:
    """(scope, global_region, regions) from botocore's endpoints.json for the service's endpoint prefix."""
    try:
        data = session.get_component("data_loader").load_data("endpoints")
    except Exception:  # noqa: BLE001
        return "regional", None, None
    part = next((p for p in data.get("partitions", []) if p.get("partition") == partition), None)
    if part is None:
        return "regional", None, None
    svc = part.get("services", {}).get(service_model.endpoint_prefix)
    if svc is None:
        return "regional", None, None          # unknown (e.g. a brand-new model): assume everywhere
    eps = svc.get("endpoints", {})
    if svc.get("isRegionalized") is False and svc.get("partitionEndpoint"):
        pe = eps.get(svc["partitionEndpoint"], {})
        reg = pe.get("credentialScope", {}).get("region") or "us-east-1"
        return "global", reg, None
    known = set(part.get("regions", {}))
    regs = frozenset(r for r, v in eps.items() if r in known and not (v or {}).get("deprecated"))
    return "regional", None, regs


# ----------------------------------------------------------------------------------------- shape matching
def _type_ok(param_shape, member_shape) -> tuple[bool, bool]:
    """(compatible, wrap_list)."""
    pt, mt = param_shape.type_name, member_shape.type_name
    if pt == mt and pt not in ("structure", "list", "map"):
        return True, False
    if pt == "list" and param_shape.member.type_name == mt and mt not in ("structure", "list", "map"):
        return True, True
    if {pt, mt} <= {"integer", "long"}:
        return True, False
    return False, False


def _find_in_struct(shape, pname, pshape, ctx_names, nested: bool) -> Source | None:
    if shape is None or shape.type_name != "structure":
        return None
    mem = shape.members
    wanted = [(pname, 3)]
    if pshape.type_name == "list":
        wanted.append((sing(pname), 3))
    suf = id_suffix(pname)
    for ctx in ctx_names:
        for cand in (pname, sing(pname)):
            if cand == ctx:
                wanted += [("Name", 2), ("Id", 2), ("Identifier", 2), ("Arn", 2), ("ARN", 2)]
            elif suf and cand == ctx + suf:
                wanted += [({"Arn": "Arn", "Name": "Name", "Id": "Id", "Identifier": "Identifier",
                             "Url": "Url"}.get(suf, suf), 2)]
                if suf == "Arn":
                    wanted.append(("ARN", 2))
                if suf == "Id":
                    wanted.append(("Identifier", 2))
    for n, sc in wanted:
        if n in mem:
            ok, wrap = _type_ok(pshape, mem[n])
            if ok:
                return Source("item", (n,), wrap_list=wrap, score=sc)
    if nested and pname not in BARE:
        for mn, ms in mem.items():
            if ms.type_name == "structure":
                inner = _find_in_struct(ms, pname, pshape, ctx_names + (strip_kind(mn), mn), False)
                if inner is not None and inner.score >= 2:
                    return Source("item", (mn,) + inner.path, wrap_list=inner.wrap_list, score=2)
    return None


def _list_target(service_model, paginator_cfg: dict, op: str):
    """(list_key path, item shape) for a list-returning op, or (None, None)."""
    out = service_model.operation_model(op).output_shape
    if out is None:
        return None, None
    rk = (paginator_cfg.get(op) or {}).get("result_key")
    if rk:
        rk = rk[0] if isinstance(rk, list) else rk
        if re.fullmatch(r"[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*", rk):
            sh, ok = out, True
            path = tuple(rk.split("."))
            for p in path:
                if sh.type_name != "structure" or p not in sh.members:
                    ok = False
                    break
                sh = sh.members[p]
            if ok and sh.type_name == "list":
                return path, sh.member
    lists = [(n, s) for n, s in out.members.items() if s.type_name == "list" and not _SKIP_LIST_MEMBERS.match(n)]
    if lists:
        n, s = lists[0]
        return (n,), s.member
    structs = [(n, s) for n, s in out.members.items() if s.type_name == "structure"]
    if len(structs) == 1:
        n0, s0 = structs[0]
        inner = [(n, s) for n, s in s0.members.items() if s.type_name == "list" and not _SKIP_LIST_MEMBERS.match(n)]
        if len(inner) == 1:
            return (n0, inner[0][0]), inner[0][1]
    return None, None


def _child_list_op(op: str, pcfg: dict, item) -> bool:
    """A detail op enumerates a child kind only if it is a List op (or a paginated Describe/Search) and its
    items are not tags or similar key/value pairs."""
    if re.search(r"Tag", op):
        return False
    if set(item.members) <= {"Key", "Value", "key", "value", "TagKey", "TagValue"}:
        return False
    return op.startswith("List") or (op in pcfg and op.startswith(("Describe", "Search")))


def op_noun(op: str) -> str:
    n = re.sub(r"^(BatchGet|Get|Describe|List|Lookup|Search)", "", op)
    return re.sub(r"(By|For|Of)[A-Z]\w*$", "", n)


def _ident_candidates(names, ctx_names):
    for c in ctx_names:
        for suf in names:
            yield c + suf
    yield from names


def _expr_source(expr) -> Source:
    """Override expression -> Source.  $arn $id $name $item.A.B $params.X $parent.A $detail.Op.A.B, else literal."""
    if not isinstance(expr, str) or not expr.startswith("$"):
        return Source("const", value=expr, score=3)
    parts = expr[1:].split(".")
    head = parts[0]
    if head in ("arn", "id", "name", "id_basename"):
        return Source(head, score=3)
    if head in ("item", "params", "parent"):
        return Source(head, tuple(parts[1:]), score=3)
    if head == "detail":
        return Source("detail", tuple(parts[2:]), op=parts[1], score=3)
    raise ValueError(f"bad override expression {expr!r}")


# ----------------------------------------------------------------------------------------- type naming
# Known CloudFormation types for Tier B kinds: (service, kind) -> CFN type.  A kind not listed here becomes
# botocore::<service>::<Kind>.  Types in the inventory's type_map are also honoured by guess (see type_for).
CFN_TYPES = {
    ("sqs", "Queue"): "AWS::SQS::Queue",
    ("sns", "Topic"): "AWS::SNS::Topic", ("sns", "Subscription"): "AWS::SNS::Subscription",
    ("dynamodb", "Table"): "AWS::DynamoDB::Table", ("dynamodb", "GlobalTable"): "AWS::DynamoDB::GlobalTable",
    ("lambda", "FunctionConfiguration"): "AWS::Lambda::Function",
    ("lambda", "EventSourceMappingConfiguration"): "AWS::Lambda::EventSourceMapping",
    ("lambda", "AliasConfiguration"): "AWS::Lambda::Alias", ("lambda", "CodeSigningConfig"): "AWS::Lambda::CodeSigningConfig",
    ("lambda", "LayersListItem"): "AWS::Lambda::LayerVersion",
    ("s3", "Bucket"): "AWS::S3::Bucket",
    ("ecr", "Repository"): "AWS::ECR::Repository", ("ecs", "cluster"): "AWS::ECS::Cluster",
    ("ecs", "taskDefinition"): "AWS::ECS::TaskDefinition", ("eks", "cluster"): "AWS::EKS::Cluster",
    ("kms", "KeyListEntry"): "AWS::KMS::Key", ("kms", "AliasListEntry"): "AWS::KMS::Alias",
    ("secretsmanager", "SecretListEntry"): "AWS::SecretsManager::Secret",
    ("iam", "Role"): "AWS::IAM::Role", ("iam", "User"): "AWS::IAM::User", ("iam", "Group"): "AWS::IAM::Group",
    ("iam", "Policy"): "AWS::IAM::ManagedPolicy", ("iam", "InstanceProfile"): "AWS::IAM::InstanceProfile",
    ("rds", "DBInstance"): "AWS::RDS::DBInstance", ("rds", "DBCluster"): "AWS::RDS::DBCluster",
    ("rds", "DBSubnetGroup"): "AWS::RDS::DBSubnetGroup",
    ("ec2", "Vpc"): "AWS::EC2::VPC", ("ec2", "Subnet"): "AWS::EC2::Subnet",
    ("ec2", "SecurityGroup"): "AWS::EC2::SecurityGroup", ("ec2", "RouteTable"): "AWS::EC2::RouteTable",
    ("ec2", "InternetGateway"): "AWS::EC2::InternetGateway", ("ec2", "NatGateway"): "AWS::EC2::NatGateway",
    ("ec2", "NetworkAcl"): "AWS::EC2::NetworkAcl", ("ec2", "Reservation"): "AWS::EC2::Instance",
    ("ec2", "Address"): "AWS::EC2::EIP", ("ec2", "VpcEndpoint"): "AWS::EC2::VPCEndpoint",
    ("ec2", "TransitGateway"): "AWS::EC2::TransitGateway", ("ec2", "VpnConnection"): "AWS::EC2::VPNConnection",
    ("ec2", "VpnGateway"): "AWS::EC2::VPNGateway", ("ec2", "CustomerGateway"): "AWS::EC2::CustomerGateway",
    ("ec2", "TransitGatewayAttachment"): "AWS::EC2::TransitGatewayAttachment",
    ("ec2", "TransitGatewayRouteTable"): "AWS::EC2::TransitGatewayRouteTable",
    ("ec2", "Volume"): "AWS::EC2::Volume", ("ec2", "LaunchTemplate"): "AWS::EC2::LaunchTemplate",
    ("ec2", "NetworkInterface"): "AWS::EC2::NetworkInterface", ("ec2", "FlowLog"): "AWS::EC2::FlowLog",
    ("ec2", "DhcpOptions"): "AWS::EC2::DHCPOptions", ("ec2", "KeyPairInfo"): "AWS::EC2::KeyPair",
    ("ec2", "VpcPeeringConnection"): "AWS::EC2::VPCPeeringConnection",
    ("elbv2", "LoadBalancer"): "AWS::ElasticLoadBalancingV2::LoadBalancer",
    ("elbv2", "TargetGroup"): "AWS::ElasticLoadBalancingV2::TargetGroup",
    ("elbv2", "Listener"): "AWS::ElasticLoadBalancingV2::Listener",
    ("cloudtrail", "Trail"): "AWS::CloudTrail::Trail", ("route53", "HostedZone"): "AWS::Route53::HostedZone",
    ("guardduty", "Detector"): "AWS::GuardDuty::Detector",
    ("network-firewall", "FirewallMetadata"): "AWS::NetworkFirewall::Firewall",
    ("network-firewall", "FirewallPolicyMetadata"): "AWS::NetworkFirewall::FirewallPolicy",
    ("logs", "LogGroup"): "AWS::Logs::LogGroup", ("events", "Rule"): "AWS::Events::Rule",
    ("events", "EventBus"): "AWS::Events::EventBus", ("kinesis", "Stream"): "AWS::Kinesis::Stream",
    ("stepfunctions", "StateMachineListItem"): "AWS::StepFunctions::StateMachine",
    ("efs", "FileSystemDescription"): "AWS::EFS::FileSystem",
    ("elasticache", "CacheCluster"): "AWS::ElastiCache::CacheCluster",
    ("elasticache", "ReplicationGroup"): "AWS::ElastiCache::ReplicationGroup",
    ("cloudfront", "DistributionSummary"): "AWS::CloudFront::Distribution",
    ("acm", "CertificateSummary"): "AWS::CertificateManager::Certificate",
    ("apigateway", "RestApi"): "AWS::ApiGateway::RestApi", ("apigatewayv2", "Api"): "AWS::ApiGatewayV2::Api",
    ("cloudwatch", "MetricAlarm"): "AWS::CloudWatch::Alarm", ("ssm", "DocumentIdentifier"): "AWS::SSM::Document",
    ("cloudformation", "StackSummary"): "AWS::CloudFormation::Stack",
    ("firehose", "DeliveryStream"): "AWS::KinesisFirehose::DeliveryStream",
    ("backup", "BackupVaultListMember"): "AWS::Backup::BackupVault", ("backup", "BackupPlansListMember"): "AWS::Backup::BackupPlan",
    ("wafv2", "WebACLSummary"): "AWS::WAFv2::WebACL", ("ram", "ResourceShare"): "AWS::RAM::ResourceShare",
}


def load_inventory_types(path) -> set:
    """Resource types in an inventory's type_map table (e.g. POC/inventory/sample.cmap.sqlite)."""
    import sqlite3
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return {r[0] for r in con.execute("select resource_type from type_map")}
    finally:
        con.close()


def type_for(service: str, service_model, kind: str, known_types=frozenset()) -> str:
    t = CFN_TYPES.get((service, kind))
    if t:
        return t
    sid = re.sub(r"[^A-Za-z0-9]", "", service_model.metadata.get("serviceId", service))
    for cand in (kind, strip_kind(kind)):
        g = f"AWS::{sid}::{_ucfirst(cand)}"
        if g in known_types:
            return g
    return f"botocore::{service}::{kind}"


# ----------------------------------------------------------------------------------------- graph build
def build_graph(service: str, session=None, override: dict | None = None, known_types=frozenset(),
                partition: str = "aws", override_dir=None) -> ServiceGraph:
    s = session or make_session()
    model = s.get_service_model(service)
    ov = load_override(service, override_dir) if override is None else (override or {})
    try:
        pcfg = dict(s.get_paginator_model(service)._paginator_config)
    except Exception:  # noqa: BLE001
        pcfg = {}
    cls = classify_service(service, model, ov)
    scope, greg, regions = endpoint_info(s, model, partition)
    if ov.get("scope"):
        scope = ov["scope"]
        greg = ov.get("global_region", greg or "us-east-1") if scope == "global" else None
    g = ServiceGraph(service, scope, greg, regions, classification=cls, override=ov, paginated=frozenset(pcfg))
    allow = set(ov.get("allow", ()))
    runtime = []
    for o in cls.runtime:
        if CATALOG.match(o) and o not in allow:
            g.skipped[o] = "catalog"
            continue
        runtime.append(o)
    for o in cls.usable:
        if o not in cls.runtime and o not in g.skipped:
            g.skipped[o] = ("skip" if o in set(ov.get("skip", ())) else
                            "refused" if o in cls.refused else "flagged")
    ov_params = ov.get("params", {}) or {}
    ov_bind = ov.get("bind", {}) or {}
    ov_detail_of = ov.get("detail_of", {}) or {}
    ov_kinds = ov.get("kinds", {}) or {}

    def required(op):
        ins = model.operation_model(op).input_shape
        if ins is None:
            return []
        return [(r, ins.members[r]) for r in ins.required_members]

    # ---- roots
    roots, needs = [], {}
    for o in runtime:
        req = [r for r in required(o) if r[0] not in ov_params.get(o, {}) and r[0] not in ov_bind.get(o, {})]
        if not req and not ov_detail_of.get(o):
            roots.append(o)
        else:
            needs[o] = req
    shape_kind: dict[str, str] = {}

    def new_kind(op, path, item, parent=None, hop=0):
        if item.type_name == "structure":
            kname, scalar = item.name, None
            ctx = tuple(dict.fromkeys([sing(path[-1]), item.name, strip_kind(item.name), strip_kind(sing(path[-1]))]))
        elif item.type_name == "string":
            scalar = sing(path[-1])
            kname = _ucfirst(strip_id(scalar))
            ctx = tuple(dict.fromkeys([scalar, strip_id(scalar), _ucfirst(strip_id(scalar))]))
        else:
            return None
        base, i = kname, 2
        while kname in g.kinds:
            kname, i = f"{base}{i}", i + 1
        k = Kind(kname, "", [op], path, item.name if scalar is None else None, scalar, parent=parent, hop=hop,
                 ctx_names=ctx)
        k.list_keys[op] = path
        if op in ov_params:
            k.list_params[op] = dict(ov_params[op])
        _identity(k, item)
        g.kinds[kname] = k
        if scalar is None:
            shape_kind.setdefault(item.name, kname)
        return k

    def _identity(k: Kind, item):
        if k.scalar_name:
            k.id = Source("item", ())
            if id_suffix(k.scalar_name) == "Arn":
                k.arn = Source("item", ())
            if id_suffix(k.scalar_name) == "Name":
                k.name_src = Source("item", ())
            return
        mem = item.members
        str_mem = {n for n, sh in mem.items() if sh.type_name == "string"}
        for n in _ident_candidates(("Arn", "ARN"), k.ctx_names):
            if n in str_mem:
                k.arn = Source("item", (n,))
                break
        for n in _ident_candidates(("Name",), k.ctx_names):
            if n in str_mem:
                k.name_src = Source("item", (n,))
                break
        order = [c + s for c in k.ctx_names for s in ("Id", "ID", "Identifier", "Name")]
        order += ["Id", "ID", "Identifier", "Name"]
        order += [c + s for c in k.ctx_names for s in ("Arn", "ARN", "Url")] + ["Arn", "ARN", "Url", "Key"]
        for n in order:
            if n in str_mem:
                k.id = Source("item", (n,))
                break
        if k.id is None:
            for suf in (("Arn", "ARN"), ("Id", "ID", "Identifier"), ("Name",)):
                hits = sorted(n for n in str_mem if n.endswith(suf))
                if len(hits) == 1:
                    k.id = Source("item", (hits[0],))
                    break
                if 1 < len(hits) <= 3:
                    k.id = Source("composite", value=[[h] for h in hits])
                    break
        # else: no id field -> collector derives a stable content hash

    for o in roots:
        path, item = _list_target(model, pcfg, o)
        if path is None or item is None or item.type_name not in ("structure", "string"):
            g.singletons[o] = {"params": dict(ov_params.get(o, {}))}
            continue
        if item.type_name == "structure" and item.name in shape_kind:
            k = g.kinds[shape_kind[item.name]]
            k.list_ops.append(o)
            k.list_keys[o] = path
            if o in ov_params:
                k.list_params[o] = dict(ov_params[o])
            continue
        new_kind(o, path, item)

    # ---- kind overrides (type, identity)
    def apply_kind_override(k):
        kov = ov_kinds.get(k.name) or {}
        for fld, attr in (("id", "id"), ("arn", "arn"), ("name", "name_src")):
            if kov.get(fld):
                setattr(k, attr, _expr_source(kov[fld]))
        if kov.get("arn_template"):
            k.arn_template = kov["arn_template"]

    # ---- binding
    def bind_for(op, k: Kind, parent: Kind | None, phase1: list) -> tuple[dict, int, str | None] | None:
        """Bindings of op's required params against kind k; returns (bind, min_score, after_op)."""
        ins = model.operation_model(op).input_shape
        bind, after = {}, None
        for p, src in (ov_bind.get(op) or {}).items():
            bind[p] = _expr_source(src)
            if bind[p].kind == "detail":
                after = bind[p].op
        item_shape = model.shape_for(k.item_shape) if k.item_shape else None
        consts = ov_params.get(op, {}) or {}
        for p, ps in required(op):
            if p in bind or p in consts:
                continue
            src = None
            if k.scalar_name:
                if p == k.scalar_name or sing(p) == k.scalar_name or (
                        strip_id(p) in k.ctx_names and id_suffix(p) in ("", id_suffix(k.scalar_name))):
                    if ps.type_name == "string":
                        src = Source("item", (), score=3)
                    elif ps.type_name == "list" and ps.member.type_name == "string":
                        src = Source("item", (), wrap_list=True, score=3)
            else:
                src = _find_in_struct(item_shape, p, ps, k.ctx_names, nested=True)
            if src is None and k.parent and parent is not None:
                # same-named parameter actually passed to the child's list call
                passed = {}
                for d in parent.details:
                    if d.child_kind == k.name:
                        passed.update(d.bind)
                        passed.update({c: None for c in d.params})
                for lo, lp in k.list_params.items():
                    passed.update({c: None for c in lp})
                if p in passed:
                    lins = model.operation_model(k.list_ops[0]).input_shape
                    if lins is not None and p in lins.members and _type_ok(ps, lins.members[p])[0]:
                        src = Source("params", (p,), score=3)
            if src is None and parent is not None and parent.item_shape:
                ps_src = _find_in_struct(model.shape_for(parent.item_shape), p, ps, parent.ctx_names, nested=False)
                if ps_src is not None:
                    src = Source("parent", ps_src.path, wrap_list=ps_src.wrap_list, score=ps_src.score)
            if (src is None and p in ARN_ALIASES and ps.type_name == "string" and (k.arn or k.arn_template)
                    and (p not in ("Arn", "ARN") or op_noun(op) in k.ctx_names)):
                src = Source("arn", score=1)
                if k.arn and k.arn.kind == "detail":
                    if after not in (None, k.arn.op):
                        return None
                    after = k.arn.op
            if src is None:
                for d in phase1:
                    if d.op == op:
                        continue
                    outs = model.operation_model(d.op).output_shape
                    if p in BARE:
                        break
                    hit = _find_in_struct(outs, p, ps, k.ctx_names, nested=True)
                    if hit is not None and hit.score >= 2 and after in (None, d.op):
                        src = Source("detail", hit.path, op=d.op, wrap_list=hit.wrap_list, score=2)
                        after = d.op
                        break
            if src is None:
                return None
            bind[p] = src
        if not bind and not ov_detail_of.get(op):
            return None
        score = min((b.score for b in bind.values()), default=3)
        return bind, score, after

    def assign(ops, candidate_kinds, hop):
        placed = set()
        for op in sorted(ops):
            pinned = ov_detail_of.get(op)
            cands = []
            for k in candidate_kinds:
                if pinned and k.name not in pinned:
                    continue
                parent = g.kinds.get(k.parent) if k.parent else None
                phase1 = [d for d in k.details if d.after is None]
                r = bind_for(op, k, parent, phase1)
                if r is not None:
                    cands.append((k, *r))
            if not cands:
                continue
            first = required(op)[0][0] if required(op) else ""
            if not pinned:
                ident = [c for c in cands if any(first.startswith(n) and n for n in c[0].ctx_names)
                         and c[2] >= 2]
                if ident:
                    cands = ident
                else:
                    best = max(c[2] for c in cands)
                    cands = [c for c in cands if c[2] == best]
                    if best == 1:
                        cands = [c for c in cands if c[0].hop == hop - 1]
                if len(cands) > 1:   # tie-break: the kind whose name appears in the op name (longest wins)
                    def ml(c):
                        return max((len(n) for n in c[0].ctx_names if len(n) >= 3 and n in op), default=0)
                    top = max(ml(c) for c in cands)
                    if top:
                        cands = [c for c in cands if ml(c) == top]
            for k, bind, score, after in cands:
                path, item = _list_target(model, pcfg, op)
                d = DetailOp(op, bind, dict(ov_params.get(op, {})), hop=hop + (1 if after else 0),
                             after=after, paginated=op in pcfg)
                if d.hop > 2:
                    continue
                if (path is not None and item is not None and item.type_name == "structure"
                        and item.name not in shape_kind and k.hop == 0 and not after
                        and _child_list_op(op, pcfg, item)):
                    ck = new_kind(op, path, item, parent=k.name, hop=1)
                    if ck is not None:
                        ck.list_ops = [op]
                        d.child_kind = ck.name
                k.details.append(d)
                placed.add(op)
        return placed

    def _arn_from_details(k: Kind):
        if k.arn is not None or k.arn_template:
            return
        names = list(_ident_candidates(("Arn", "ARN"), k.ctx_names))
        for d in k.details:
            if d.after is not None:
                continue
            out = model.operation_model(d.op).output_shape
            if out is None:
                continue
            for n in names:
                if n in out.members and out.members[n].type_name == "string":
                    k.arn = Source("detail", (n,), op=d.op)
                    return
            for mn, ms in out.members.items():
                if ms.type_name == "structure":
                    for n in names:
                        if n in ms.members and ms.members[n].type_name == "string":
                            k.arn = Source("detail", (mn, n), op=d.op)
                            return

    for k in list(g.kinds.values()):
        apply_kind_override(k)
    pending = set(needs)
    # hop 1: phase-1 details (no dependency) first, so phase-2 can see their outputs; repeat once for 'after'
    root_kinds = [k for k in g.kinds.values() if k.hop == 0]
    placed = assign(pending, root_kinds, 1)
    pending -= placed
    for k in root_kinds:
        _arn_from_details(k)
    placed = assign(pending, root_kinds, 1)          # second pass: ops depending on detail outputs
    pending -= placed
    child_kinds = [k for k in g.kinds.values() if k.hop == 1]
    for k in child_kinds:
        apply_kind_override(k)
        # the parent's list op is the child's enumerator; drop it from the child's details
    placed = assign(pending, child_kinds, 2)
    pending -= placed
    g.unreachable = sorted(pending)
    # detail ops that need the arn but the kind's arn comes from a detail op: identity known later
    for k in g.kinds.values():
        k.type = (ov_kinds.get(k.name) or {}).get("type") or type_for(service, model, k.name, known_types)
    for o, meta in g.singletons.items():
        noun = re.sub(r"^(Get|Describe|List|Lookup|Search|BatchGet)", "", o) or o
        meta["type"] = (ov.get("singletons", {}) or {}).get(o, {}).get("type") or f"botocore::{service}::{noun}"
    return g


# ----------------------------------------------------------------------------------------- census (reference)
def _census_members(shape, depth=0, acc=None, ctx=None):
    acc = acc if acc is not None else {}
    if shape is None or depth > 5:
        return acc
    t = shape.type_name
    if t == "structure":
        for n, c in shape.members.items():
            acc.setdefault(n, c.type_name)
            if ctx and n in ("Name", "Id", "Arn", "ARN", "Identifier"):
                for k in (ctx, ctx + n, ctx + "Name", ctx + "Id", ctx + "Arn", ctx + "Identifier"):
                    acc.setdefault(k, "alias")
            if n.endswith(("Arn", "ARN")):
                for k in ("ResourceArn", "ResourceARN", "ResourceName", "Arn"):
                    acc.setdefault(k, "alias")
            if c.type_name == "list":
                acc.setdefault(sing(n), "alias")
                _census_members(c.member, depth + 1, acc, sing(n))
            else:
                _census_members(c, depth + 1, acc, None)
    elif t == "list":
        _census_members(shape.member, depth + 1, acc, ctx)
    elif t == "map":
        _census_members(shape.value, depth + 1, acc, ctx)
    return acc


def census_service(service: str, session=None) -> dict:
    s = session or make_session()
    m = s.get_service_model(service)
    reads = [o for o in m.operation_names if READ.match(o)]
    usable = [o for o in reads if (service, o) not in DENY]
    roots, need = [], {}
    for o in usable:
        om = m.operation_model(o)
        req = list(om.input_shape.required_members) if om.input_shape else []
        if not req:
            roots.append(o)
        else:
            need[o] = req
    avail = {}
    for o in roots:
        avail.update(_census_members(m.operation_model(o).output_shape))
    d1 = [o for o, r in need.items() if all(x in avail for x in r)]
    avail2 = dict(avail)
    for o in d1:
        avail2.update(_census_members(m.operation_model(o).output_shape))
    d2 = [o for o, r in need.items() if o not in d1 and all(x in avail2 for x in r)]
    un = [o for o in need if o not in d1 and o not in d2]
    return dict(service=service, read=len(reads), roots=len(roots), detail1=len(d1), detail2=len(d2),
                unreach=len(un), deny=len(reads) - len(usable),
                flag=len([o for o in usable if DATA_HINT.search(o)]))


def census(session=None) -> dict:
    s = session or make_session()
    tot = dict(services=0, read=0, roots=0, detail1=0, detail2=0, unreach=0, deny=0, flag=0)
    for svc in sorted(s.get_available_services()):
        r = census_service(svc, s)
        tot["services"] += 1
        for k in tot:
            if k != "services":
                tot[k] += r[k]
    return tot


def runtime_totals(session=None) -> dict:
    """Totals of the strict runtime graph over every service (reported in the final notes)."""
    s = session or make_session()
    tot = dict(services=0, kinds=0, roots=0, detail1=0, detail2=0, unreachable=0, skipped=0, runtime=0, errors=0)
    for svc in sorted(s.get_available_services()):
        try:
            sm = build_graph(svc, s).summary()
        except Exception:  # noqa: BLE001
            tot["errors"] += 1
            continue
        tot["services"] += 1
        for k in tot:
            if k in sm and k != "service" and k != "scope" and k != "services":
                tot[k] += sm[k]
    return tot
