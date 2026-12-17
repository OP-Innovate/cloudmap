# Scanner build: shared brief (every agent reads this first)

This brief, plus your own area brief, replaces the design documents. **Do not open `docs/*.html`.**
The design and LLD are about 70k tokens, and everything you need from them is here. If something is missing, ask the
lead in one line, and the lead will look it up. Sources, for disputes only: `docs/scanner-design.html` (design §n),
`docs/scanner-lld.html` (LLD §n), `docs/working/build/plan_v1.json` (master plan).

## Goal
`cloudmap scan` reads every reachable AWS account, Region and service through **read-only** APIs. It writes one sealed
inventory file (`<org>-<scan>.cmap.sqlite`, schema 1.0: `poc/inventory/schema.sql`, 39 tables, read by
`poc/inventory/reader.py`). The map and Terraform generators read that file and never call AWS. The scanner
**never changes anything in AWS**, and it **never fails because permissions are missing**: it takes everything it can read
and records everything it could not read as a gap with a reason.

- Product package: `src/cloudmap/scan/`, ported from `poc/scanner/cloudmap_scan/`. The PoC stays frozen as a reference.
- Python ≥3.12. At runtime **botocore only** (1.44.6). boto3 and moto (5.2.5) are used in tests only.

## Hard rules
- **R1 Read-only.** Every call goes through the CallEngine and a client from `SessionFactory`, nothing else. Declare every
  operation you call in your collector's, sweep's or provider's `ops`. The guard compiles the allowlist from those
  declarations and refuses anything else before signing. Never call:
  - write verbs. The only exceptions are `sts:AssumeRole` and `sso:GetRoleCredentials`, which are planned ARNs only.
  - data-plane or credential reads: `s3:GetObject` (one scoped exception: CloudTrail log objects, `core.md` §3), `dynamodb:GetItem/Scan/Query`, `secretsmanager:GetSecretValue`,
    `ssm:GetParameter(s)` with decryption, `kms:Decrypt`, `logs:GetLogEvents`, `kinesis:GetRecords`, `sqs:ReceiveMessage`,
    `ecr:GetAuthorizationToken`, `sts:GetSessionToken/GetFederationToken`, `rds:GenerateDbAuthToken`,
    `lambda:GetFunction`, `ec2:GetPasswordData/GetConsoleOutput`, `cloudformation:GetTemplate`.
  - side-effecting reads, except behind their gate. See "Gated calls" in `core.md`.
- **R2 Never stop.** `CallEngine.execute` returns a `dict` or a `CallError` and never raises for problems on the AWS side.
  Your code must handle `CallError` on every call. Your own exceptions become a `capture_gap`. Never `sys.exit`, never
  swallow an error silently, and never record a denied read as empty.
- **R3 Unscanned is never clean.** Anything you could not read becomes a gap or a status row. A source that is
  unavailable yields the verdict "unknown", never "ok".
- **R4 No secrets on disk.** Redaction happens at capture (`engine/redact.py`), before the work DB or the inventory
  sees a value. Add a redaction rule for any new field that can hold a secret or PII.
- **R5 Offline tests.** Every test runs with `AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing
  AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CMAP_OFFLINE=1`. Use moto,
  either `mock_aws` or a ThreadedMotoServer on 127.0.0.1. Never contact real AWS, and never read `~/.aws`.
- **R6 Ownership.** Write only the paths you own (see the table below). Shared interfaces may gain fields but must never
  be renamed. Ask the lead for any change outside your paths.
- **R8 Current configuration first (user rule, 17 Dec).** The current configuration of the environment matters most, and
  CloudTrail is secondary.
  - CloudTrail reads (`LookupEvents` and org-trail log objects) run in the **last phase**, after configuration collection has
    finished. They never compete with it.
  - The time budget drops CloudTrail first.
  - CloudTrail has its own budgets (pages and bytes). Over budget, **stop that source**, record `source_over_budget` and
    print a "TOO LARGE" notice that says how much was covered. The rest of the scan continues and seals.
- **R9 Tell the user what to grant.** A denial that costs data must end up as a "PERMISSION REQUIRED" notice in the banner,
  the `scan` table and `--json`. The notice names the exact IAM action(s), the resource and the account that would fix it.
- **R7 Determinism.** Iterate in sorted order. Use no timestamps or randomness in anything that reaches
  the sealed file, except the documented volatile columns. Two scans of the same responses must seal identically.

## Working cheaply (token rules)
- **Navigate with the graph, not by reading whole files.** Run graphify from the **main checkout root**, which holds
  `graphify-out/`. Worktrees don't have it.
  `graphify outline FILE` · `graphify def NAME` · `graphify callers NAME [--depth 2]` · `graphify callees NAME` ·
  `graphify importers MODULE` · `graphify tests NAME`. Then `Read` only the line ranges those commands point to.
- `poc/scanner/` is excluded from the graph (`.graphifyignore`), so results show `src/` and `tests/` only.
- **Run tests quietly:** `make test` (about 4 minutes) and `make e2e` (about 1.5 minutes). They print only the summary lines,
  and the full logs go to `~/.cache/cloudmap/test-logs/`. To run one module:
  `cd tests/scan && env <R5 env> ~/.venvs/cloudmap-toolchain/motoenv/bin/python -W ignore -m unittest <module> 2>&1 | grep -E '^(Ran |OK|FAILED|FAIL: |ERROR: )'`.
  Tests are unittest modules that import `test_core__env` / `test_tb__env` / `test_cur__driver` first. Don't paste full logs anywhere.
- **Report back in 150 words or less:**
  - files changed
  - tests (passed / failed / skipped)
  - blockers
  - interface requests

  No code in the report.
- **Don't rewrite working code to make it prettier.** Port it, extend it, and fix only what a test or a brief item requires.

## Layout and owners (`src/cloudmap/scan/`)
```
cli.py  __main__.py                        core
engine/  queue call ratelimit sessions guard redact offline budget    core
access/  base role roleset hubchain profile sso planner               core
discovery/ org regions                     core
discovery/ evidence                        breadth
collectors/ base.py                        core (interfaces)
collectors/ curated/  (*.py + spec loader + specs/*.yaml)   collectors (+ spec-writer for specs)
collectors/ modeldriven/                   breadth
sweeps/   cloudcontrol resourceexplorer config tagging cloudtrail cost   breadth
edges/    base generic_ref network policy sso stitch outside observed    links
edges/    declared.py (edges declared in YAML specs)                     collectors
labels/   fingerprints managed_by attribution defaults                   links
audit/    completeness coverage reconcile                                breadth
store/    writer.py (seal)                 core
store/    snapshots.py diff.py             links
continuous/ changefeed scheduler           links
tests/scan/  test_core_* test_col_* test_brd_* test_lnk_* test_e2e_* (lead)   fixtures/: estate.py (shared, append-only), chaos.py (core)
tools/gen_policy.py  deploy/iam/            core
```

## Shared interfaces (from the PoC: keep the names)
```python
Call(service, op, params={}, paginate=True, key=None, optional=False, region=None)
CallError(outcome, code, message, http_status=None, request_id=None)
Res(type, provider_id, configuration, arn=None, name=None, tags={}, supplementary={}, region=None, uid_parts=None,
    account=None, field_status=None, tier=None, parent_uid=None, availability_zone=None, created_at=None,
    unique_id=None, attrs=None, labels=None)
Emit(resources=[(key, Res)], calls=[Call])
class Collector:  type, service, scope ("org"|"global"|"regional"), ops: tuple, absent_codes: tuple
    def enumerate(self, ctx) -> list[Call]            # root calls; never touches a client
    def on_result(self, ctx, call, result) -> Emit    # result: dict | CallError; pure over the response
class EdgeExtractor:  name;  def extract(self, index: ResourceIndex) -> Iterable[EdgeOut]   # pure, offline
EdgeOut(src_uid, rel, dst_uid, evidence_pointer, props={}, basis="api", certainty="definite", rule_id=None,
        dst_class=None, confirmed_by=None)
ResourceIndex: by_uid, by_type, by_provider_id(account, region, id), by_arn, all()
class Principal: id, kind, method, rank=100, client_side_only=False, collect=True
    role_arn(account), hint(account), open(account) -> botocore.Session, hop() -> dict
```
- **NEW in W0 (core defines it):** `class Sweep: name, ops, scope; plan(ctx) -> list[Call]; on_result(ctx, call, result) -> SweepRows`.
  `SweepRows` holds the ARNs/ids seen per (account, Region, type), plus `completeness`: "full", "tagged-only" or "indexed-only".
- **Detail calls** carry `key=` of the resource they enrich, and `ctx.resource(key)` returns it. With `optional=True`, a failure marks
  that field partial instead of producing a type-level gap.
- **Supplementary form:** `{"svc:Op": {"status": "ok", "value": …}}` or `{"status": "absent", "error_code": …}`.
- **uid** is `mkuid(type, partition, account, region, *uid_parts)` and is derived at seal time. Precedence: curated > discovery > modeldriven.

## Outcome classes (assigned by the engine; LLD §7)
| outcome | meaning → effect |
|---|---|
| `ok` | body stored |
| `denied` | the next principal is tried and the deny is cached; if every principal fails, the gap is `blind_access_denied` |
| `throttled` | the bucket slows and the call is retried |
| `opted_out` | the Region is disabled; the breaker opens |
| `not_enabled` | recorded as a status (a finding, not a failure) |
| `unavailable` | 5xx, unsupported or a connection error; the breaker opens |
| `not_found` | "absent" when the code is in the collector's `absent_codes` |
| `invalid` | `capture_gap` |
| `error` | `capture_gap` |
| `skipped` | the breaker is open, the time budget is spent, or the account is out of scope |

## Gap kinds
- **Existing:** `unreachable_account` · `region_unscannable` · `blind_access_denied` · `capture_gap` · `partial_capture`.
- **New, proposed:** `seen_not_collected` · `missing_from_inventory` · `dangling_reference` · `scp_denied_region` · `summarized` ·
  `source_unavailable` · `source_over_budget` · `missed_by_change_feed`. The **core** agent owns this enum: request additions there, and every gap
  carries the principals tried and their error codes.

## Exit codes
- **0:** an inventory was sealed, complete or partial. This is the case whenever permissions are missing.
- **2:** unusable input: bad flags, invalid or root credentials, or `--endpoint-url` without `CMAP_OFFLINE=1`.
- **3:** only with `--strict`, when gaps that nobody accepted remain (`--accept-gap` accepts one).
- **4:** the work-DB writer died or stalled. Nothing was sealed, and `--resume` continues.
