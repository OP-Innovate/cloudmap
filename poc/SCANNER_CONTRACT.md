# cloudmap scanner build: shared contract (read first)

POC = /tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/poc
SP  = POC/..
Design (approved direction): /mnt/c/Users/miace/Desktop/personalProjects/cloudmap/docs/scanner-design.html (read §3 access, §4–5 tiers, §7 completeness, §8 engine, §9 edges, §11 read-only, §12 modules; §6.1 lists the exact calls per type).
Python: `SP/motoenv/bin/python` (boto3/botocore 1.44.6, moto 5.2.5). Run scripts with `-I` or set `PYTHONPATH` explicitly.

## Goal of this build (design steps 1–3, plus Tier B and the view-model builder)
`cloudmap scan` reads a (moto) AWS organization into the **existing inventory schema** (`POC/inventory/schema.sql`, 39 tables, read by `POC/inventory/reader.py`), so that the existing Terraform generator (`POC/terraform/tfgen.py`) and a new view-model builder (→ `cmap-view/1` → `POC/generator/cloudmap_map.py`) both run on a REAL scan. `POC/inventory/build_sample.py` is the reference for what correct rows look like (it hand-builds what the scanner must produce). Mirror its row shapes: api_call, body, redaction, resource (configuration = wire item; supplementary), edge (+ edge_evidence), gap, collection_attempt, operation_coverage, access_path/access_session, provenance.

## HARD SAFETY RULES
- NEVER contact real AWS. NEVER read ~/.aws. Every test sets `AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true` and uses moto (`mock_aws` in-process or a ThreadedMotoServer on 127.0.0.1).
- The engine has an **offline switch**: when `CMAP_OFFLINE=1`, any request whose endpoint host is not 127.0.0.1/localhost or which is not inside a moto mock raises before signing. Every test runs with it on.
- Read-only: a botocore `before-call` guard allows only the compiled allowlist (ops declared by enabled collectors + access ops `sts:AssumeRole`, `sts:GetCallerIdentity`, `sso:ListAccounts/ListAccountRoles/GetRoleCredentials`). Writes raise `ReadOnlyViolation` before signing. (Prototype: `SP/build/scan-core/exp/guard_proto.py`, `SP/build/scan-core/review/tripwire_check.py`.) Fixture code that BUILDS the moto estate uses its own separate clients and never goes through the scanner.
- Secrets never touch disk: redact at capture (botocore `sensitive` shapes + pattern rules: EC2 user data, Lambda env values, VPN PSKs/CGW config, RDS master username) into the inventory's marker format (see `POC/inventory/reader.py` parse_marker/find_markers and `build_sample.py` secret()). EC2 user data IS read (DescribeInstanceAttribute userData) and stored only as a marker.
- Never publish anything. Write only your own files.

## Package layout (POC/scanner/)
```
POC/scanner/
  cloudmap_scan/
    __init__.py  cli.py                         # core agent
    engine/   queue.py call.py ratelimit.py guard.py redact.py offline.py sessions.py   # core agent
    access/   base.py role.py roleset.py hubchain.py profile.py sso.py planner.py       # core agent
    discovery/ org.py regions.py                                                          # core agent
    store/    writer.py                                                                   # core agent (inventory rows)
    collectors/
      base.py                                   # core agent (interfaces below; write it FIRST, within your first steps)
      curated/<area>.py                         # collectors agent
      modeldriven/ graph.py classify.py collector.py overrides/*.yaml   # tier-b agent
    edges/    base.py generic_ref.py network.py policy.py sso.py stitch.py outside.py      # collectors agent (base.py by core)
    audit/    completeness.py                   # core agent (minimal: operation ledger + coverage rows + gaps)
  fixtures/   estate.py chaos.py                # fixture agent: the invented org built in moto; fault injection
  tests/      test_*.py                         # each agent its own files, prefixed: test_core_*, test_cur_*, test_tb_*, test_fx_*, test_e2e_*
POC/viewmodel/  build_view.py tests/            # view-model agent: inventory -> cmap-view/1
```

## Interfaces (collectors/base.py and edges/base.py; core agent writes these exactly, may ADD fields, must not rename)
```python
@dataclass(frozen=True)
class Call:
    service: str            # botocore service name, e.g. "ec2"
    op: str                 # PascalCase operation, e.g. "DescribeVpcs"
    params: dict = field(default_factory=dict)
    paginate: bool = True   # engine uses the botocore paginator when one exists and merges pages
    key: str | None = None  # links a detail call's result to a resource under construction
    optional: bool = False  # failure -> resource marked partial (field_status), not a gap for the type

@dataclass
class CallError:
    outcome: str            # denied | throttled | not_enabled | opted_out | unavailable | not_found | invalid | error
    code: str; message: str

@dataclass
class Res:
    type: str               # AWS::EC2::VPC (CFN type) or botocore::<svc>::<Shape>
    provider_id: str        # vpc-..., ARN, name
    configuration: dict     # wire item, verbatim (already redacted by the engine)
    arn: str | None = None
    name: str | None = None
    tags: dict = field(default_factory=dict)
    supplementary: dict = field(default_factory=dict)   # e.g. {"BucketPolicy": {...}, "SecurityGroupRules": [...]}
    region: str | None = None   # None -> the context's region ("global" types use "global" like build_sample)

class Ctx:   # provided by the engine per (principal, account, region)
    account: str; region: str; partition: str; principal: str
    def resource(self, key: str) -> Res: ...            # the Res registered under key (for detail results)
    def register(self, key: str, res: Res) -> None: ...

@dataclass
class Emit:
    resources: list[tuple[str, Res]] = field(default_factory=list)   # (key, Res) newly found
    calls: list[Call] = field(default_factory=list)                   # follow-up detail calls

class Collector(Protocol):
    type: str; service: str; scope: str            # "org" | "global" | "regional"
    ops: tuple[str, ...]                           # every op it may call (feeds the allowlist)
    def enumerate(self, ctx: Ctx) -> list[Call]: ...
    def on_result(self, ctx: Ctx, call: Call, result: dict | CallError) -> Emit: ...

class EdgeExtractor(Protocol):
    name: str
    def extract(self, index: "ResourceIndex") -> Iterable["EdgeOut"]: ...
# EdgeOut(src_uid, rel, dst_uid, evidence_pointer, props: dict, basis="api", certainty="definite")
# rel must exist in the inventory's edge_kind table (POC/inventory/schema.sql seeds 31); add new kinds via a documented list, the writer inserts them.
# ResourceIndex: by_uid, by_type, by_provider_id(account, region, id), by_arn, all()
```
Collectors are registered by a module-level `COLLECTORS = [...]` per curated/*.py file, and also through the entry-point group `cloudmap.collectors` (plugin path). Edge extractors likewise `EXTRACTORS = [...]` / `cloudmap.edges`.

UIDs and types follow `build_sample.py`'s `mkuid()` and the `type_map` table, so tfgen works unchanged.

## CLI (core agent)
```
python -m cloudmap_scan scan --out scan.cmap.sqlite [--work work.sqlite] [--resume]
     [--role ARN | --role-template 'arn:aws:iam::{account}:role/cloudmap-readonly' | --hub ARN --spoke-role NAME | --profile NAME | --sso-start-url URL --sso-region R]
     [--regions us-east-1,...] [--accounts ...] [--collectors curated,modeldriven] [--time-budget 8h] [--allow-reports]
     [--endpoint-url http://127.0.0.1:PORT]   # tests only; requires CMAP_OFFLINE=1
```
The scan ALWAYS completes and seals the inventory, whatever fails. Exit 0 with gaps recorded; exit 2 only for unusable input.

## The invented org (fixture agent builds it in moto; matches the sample inventory)
Read `POC/inventory/build_sample.py` and reproduce its estate in moto as faithfully as moto allows: management + 7 member accounts in OUs, SCPs (region-deny etc.), VPCs/subnets/route tables/IGW/NAT/TGW + attachments (moto supports cross-account TGW poorly; document), SGs, NACLs, VPN, instances with user data, ALB/listener/TG, RDS, S3 buckets with policies (artifacts NetworkPerimeter deny with aws:SourceVpce), IAM roles incl. ci-deploy OIDC trust with :aud only, KMS, CloudTrail, GuardDuty, Route53 zones/records, Identity Center if moto supports it. Accounts are reached by `sts:AssumeRole` into `arn:aws:iam::<acct>:role/cloudmap-readonly` (moto multi-account). Provide `fixtures/estate.py build(endpoint=None) -> EstateInfo` and a list of what moto could NOT build (document; those stay sample-only). `fixtures/chaos.py`: a botocore event hook to inject AccessDenied/Throttling/opt-in errors per (account, region, service, op) and to kill the process mid-scan (for resume tests).

## Acceptance (end to end, the e2e test owned by the core agent once others land)
1. `scan` of the moto estate completes with chaos on (denials on some calls, throttling, one account unreachable): every failure is an outcome row / gap; nothing aborts; `--resume` after a mid-scan kill produces an identical inventory (minus timestamps).
2. The inventory opens with `reader.open_inventory`, passes its integrity checks, has 0 secrets in plaintext (scan with known planted secret strings; grep the file).
3. `tfgen.py` runs on it and `terraform validate` passes offline (`sh SP/build/terraform-repro/tfenv.sh SP/bin/terraform ...`).
4. `viewmodel/build_view.py` turns it into a valid cmap-view/1 and `generator/cloudmap_map.py` renders it.
5. A write attempt through the scanner's clients raises `ReadOnlyViolation` before signing.
6. Tier B collects at least one service that has no curated collector (e.g. SQS, SNS, DynamoDB in the moto estate), and the generic reference extractor links it.

Coordinate through files only. Others are working in parallel: if you need an interface change, add it compatibly and note it in your final report.
