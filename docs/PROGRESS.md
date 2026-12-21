# Scanner build: progress (lead hand-off file)

Read this file and `docs/scanner-build-plan.md` at the start of every lead session. Add one line per event, newest last.

## User rules (17 Dec)
- The repo stays on `/mnt/c` (D6).
- Assume read access to the org CloudTrail bucket. Handle a denial by telling the user which permission is required (D7).
- If CloudTrail is too big, at runtime or in the build, **stop and tell the user**. The current configuration of the environment matters much more (D8, rule R8).

## Log
- 2026-12-17 · W0 · Briefs written: `docs/spec/00-common.md`, `core.md`, `collectors.md` (Tier A table generated from the design), `breadth.md`, `links.md`. Lean plan rewritten.
- 2026-12-17 · W0 · D6, D7 and D8 recorded in the plan and briefs. CloudTrail work moved to W3 behind a checkpoint.
- 2026-12-17 · W0 · Toolchain at `~/.venvs/cloudmap-toolchain`: Python 3.14.7, botocore 1.44.6, boto3 1.44.6, moto 5.2.5.
- 2026-12-17 · W0 · Baseline of the PoC in place: 120/120 (1 skipped), plus e2e 6/7. The e2e failure is test_3: no hermetic Terraform or provider mirror on this machine.
- 2026-12-17 · W0 · Git: baseline commit `c537ff1`.
- 2026-12-17 · W0 · Port: `src/cloudmap/scan` (imports renamed), `src/cloudmap/inventory` (schema.sql, canon, proto, reader, plus `catalog.json` vendored from the sample, so the writer no longer reads `poc/`), and `tests/scan` with fixtures. Five path spots patched.
- 2026-12-17 · W0 · Result after the port is identical: 120/120 (1 skipped) and e2e 6/7, with the same test_3 environment gap.
- 2026-12-17 · W0 · Graph: `graphify update . --force` dropped 6,434 nodes from generated `poc/out` and one example-account doc node. `.graphifyignore` excludes `poc/scanner/`. 11,599 nodes now; lookups return only `src/` and `tests/`. Backup: `graphify-out/graph.json.bak-2026-12-17`.

- 2026-12-17 · W1 · Launched core-engine (Opus), core-safety (Opus) and collectors (Sonnet), each in its own worktree. Core is split in two because its W1 list was too large for one context.
- 2026-12-17 · W1 · collectors merged (`0c5e30e`): `spec_loader.py` (COLLECTORS is a callable; load errors in `LOAD_ERRORS`), `edges/declared.py`, `test_col_specs` (13 tests). Proof: RAM ResourceShare and RDS DBInstance rows are identical between YAML and Python. make test 133 OK (1 skip); e2e 6/7 (test_3 env gap).

- 2026-12-17 · W1 · core-safety merged: SAR check (5,715 pairs, 195 KB, fetched once from the public servicereference host), hard-deny list, AST client test, 6 generated IAM policies plus SecurityAudit, redaction rules and canaries, guard gates. **Found and closed a live read-only violation in the PoC's Tier B:** stepfunctions:GetActivityTask pulls a real task off a worker queue. Six ops are now refused.
- 2026-12-17 · W1 · core-engine batch 1 merged: Sweep protocol and GapKind, workers per (account, service group), supervised writer, budget and ETA (ETA removed 2026-12-20: steps are too uneven to predict), startup checks, exit codes (new: 4 = writer died, resumable), PERMISSION REQUIRED and TOO LARGE notices, scan phases with CloudTrail last.
- 2026-12-17 · W1 · Lead integration fixes: spec_loader now gets its session from sessions.new_session (the AST test caught it); the engine passes gates to Guard as a dict. Unit suite: 213 run, all fixed; e2e 6/7 (test_3 env gap).

## Decisions taken in W1 (reported to the user)
- Concurrency is per (account, service group), not per Region, to keep resume and seals deterministic. The cap of 32 total and 4 per (account, Region) still holds.
- Organizations calls share one bucket at 2/s per scan, which slows discovery for big orgs.
- New gap kinds are stored under the nearest schema-1.0 kind, with the real kind in `detail.gap_kind`. This keeps the existing map and Terraform readers working. A schema bump waits for the inventory owner.
- Generated IAM policies: SecurityAudit plus 6 managed policies = 7 of the default 10 attachments. Wildcards are used only where SAR shows List/Read for every match.
- The generated policy denies kms:Decrypt flatly, so D7 (SSE-KMS org trail) needs a narrowing in W3.

## Open
- core-engine batch 2 (with items 6–10):
  - read `spec_loader.LOAD_ERRORS` into the banner and a capture_gap.
  - call `collector.summary(ctx)` to produce the `summarized` gap.
  - apply the spec `redact` pointers.
  - `sessions.py` passes `account=` to `harden_client`.
  - `enabled_gates()` goes in the banner.
- W2 breadth:
  - call `note_active_index` after ListIndexes.
  - Tier B refuses whatever guard.hard_denied/gate_of refuse.
  - glue: send `HidePassword=true`.
  - move Tier B model loading behind sessions.py.
  - map the skip reason `source_over_budget` in the audit.
- W2 links: add spec types that have declared edges to generic_ref's `TYPED` set.
- W2 collectors: curated `sso.py` declares `ListAccounts` under sso-admin, which has no such op. Fix it.
- W3 CloudTrail readers: set `phase="cloudtrail"` and `Call(budget="cloudtrail")`.
- e2e test_3 needs Terraform 1.17.2 and a hashicorp/aws 6.73.0 provider mirror under `$CMAP_TOOLCHAIN/build/terraform-repro/` (tfenv.sh and tf.rc). This is on the Terraform side, not the scanner's. Ask the user whether to set it up; the provider download is large.

## Next action
- **Build complete on main (`af34024`), 2026-12-18.** W0-W4 merged; Opus reviews #1 (10 findings) and #2 (12 findings) fixed with regression tests (`test_core_review1`, `test_core_review2`).
- Final gate: `make test` 367 OK (1 skipped); `make e2e` 7/7 after the toolchain setup: the system Terraform 1.15.7 (tfgen needs >= 1.12) plus a hashicorp/aws 6.73.0 filesystem mirror under `$CMAP_TOOLCHAIN/build/terraform-repro/` (tfenv.sh, tf.rc, mirror/), outside the repo.
- User decisions applied: a denial counts only for the exact request; org-trail logs readable (D7) with size-first TOO LARGE; CloudTrail last and lowest priority (R8).
- IAM: SecurityAudit + 7 generated policies = 8 attachments; attach all of them (the Deny is spread over several files). The 3 D7 actions (s3:ListBucket/GetObject on the trail bucket, kms:Decrypt via S3) are not granted: the notice names them.
- Snapshot sharing: every shareable snapshot is read (user removed the 50 cap 2026-12-18; one call per snapshot). Open: (1) throughput is unproven: moto capped at 18 calls/s, target 1.4M calls/day needs ~49/s, re-measure on a real org.
- Not yet done anywhere: a run against real AWS.
- 2026-12-18 · Credential choice (user request): with no access flag on a terminal, the scan asks which config profile to use. A plain IAM user/role profile scans only its own account. An SSO profile scans every account x role its login reaches (`--sso-exclude`, or the interactive list, leaves some out; default all); a missing/expired SSO token goes to the device flow instead of exit 2. Several roles in one account: a role already denied for an operation there is not asked again while another role is left (`--robust` asks every role on every request). This trades the exact-request rule for speed between roles only: a single principal is always asked. Tests: `test_core_profiles.py`; the exact-request tests now run with `robust=True`.
- 2026-12-20 · 3D map (user request; Explorer and Matrix not built): `python -m cloudmap.visualize <scan>.cmap.sqlite [-o map.html]` (or `cloudmap-visualize`) reads a sealed inventory and writes one offline HTML file (CSP by hash, no requests, mode 0600) with the four planes, OU-ordered account strips, VPCs, the internet globe with outside parties, on-prem, findings, attack paths and coverage notes; unread data is marked unknown, never safe. Checked: tests/visualize, 481 test inventories, the real 8-account scan (5 s), light/dark/400 px, keyboard; 200-account synthetic estate (47k resources + 300k detail rows) 19.7 s CPU, 0.7 GB, 13.6 MB HTML, at the plan's 20 s limit. The scanner follow-ups the map could not fix were fixed on 2026-12-21 (next line).
- 2026-12-21 · Scanner gaps fixed (user request): (1) a relation stated by several statements merges their props and the weakest way in wins (a protection stays only where every statement has it, a Deny only where it holds every statement back; actions, Sids and weaknesses are united; definite if any is); (2) NotAction gives actions `*` plus `not_actions` (NotResource: all but its list), so trust, PassRole and data access are no longer lost, and a Deny NotAction can constrain a grant; (3) Tier B SQS queue, SNS topic and ECR repository policies give `grants_access` and `perimeter_allows` like bucket policies; (4) `ListGrants` per customer managed KMS key gives `grants_access` via `kms_grant`; (5) `GetBucketAcl` per bucket gives other scanned accounts `grants_access` via `bucket_acl` (both held back by the key or bucket policy's Denies); (6) `DescribeRules` per HTTP(S) listener gives rule forwards, an `ip` target resolves to the instance or interface holding the address, and Tier B no longer calls DescribeRules; (7) permission sets also ask their customer managed policy references and boundary (no boundary = absent), and a reserved role matches only its exact set name; (8) the partition follows the configured Region, else the SSO Region (aws, aws-cn, aws-us-gov; others exit 2). New redaction rules cover the KMS, S3 and load balancer reads (core.md §4); the allowlist gains the new read ops through the collectors, guard code and IAM policy files are unchanged, and SAR data and manifest counts were rebuilt for the two sso-admin reads. The map reads the new data (KMS grant and access-list lines, access lists open to everyone or to unknown accounts, permission-set customer policies and boundary, listener-rule rows); older inventories keep their not-asked lines. Tests: `test_lnk_w2`, `test_cur_edges`, `test_cur_collectors`, `test_core_sec_redact`, `test_core_sec_canary`, `test_tb_graph`, `test_tb_collect`, `test_brd_w2`, `test_e2e_scan`, `test_core_partition` (new), `tests/visualize`.
- 2026-12-21 · Map declutter (user request: the map was "messy and not intelligible"; merge the lines to 0.0.0.0 and the WWW, set the important apart): the map opens in a Risks view (toolbar Show: Risks | All; All is the earlier view). Findings name the lines they are about (`rules.py` `edges`, carried through token merges). `model.py` `rank()`: 2 on an attack path or with a critical/high finding (a line: on a path or named by such a finding); 1 another finding or what it names, exposed now, not read, an unidentified party, a missing or unknown control on a line from outside or of any kind but a trust inside the org, or an end of such a line; else context. In Risks: rank-1 lines at .6, context lines at .1, context tokens at .3; context-only lines (pins, hierarchy, DNS, route associations) and medium/low badges show on selection; rank-2 items are named at rest (critical ones even over an icon); the lines of one kind between the outside and one VPC (or account) merge into one line with a ×N pill: lines to addresses (network ranges, DNS targets) into the globe, or into their party when a critical/high finding names them; other lines per party and only when nothing is found about them (there the plan's "UNIDENTIFIED, weak-gate and hazard lines are never merged" holds; for addresses the user's request wins); attack-path lines never merge. A merged line shows its worst control, ends in its members' VPC box (or on its one party); a click draws its lines on their own and lists them (Escape, a selection, the plane view or the Show switch closes it). One line under the map says what was faded, merged and held back. Tests: `test_what_is_loud_at_rest`, `test_rank_rule_by_rule`, `test_a_merge_carries_the_lines_a_finding_is_about` (14 broken versions of the rule, all caught).

## W4 scale
Tool: `tools/scale_run.py` (moto, in process, real engine; `--twice`, `--resume-check`, `--throttle`, `--retry`). Fast regression: `tests/scan/test_core_scale.py` (6 accounts, about 30 s: moto builds an account backend in about 1.3 s, so "a few seconds" is not reachable). The 200-account run is not in `make test`.
- **200 accounts, 2 Regions, probe collectors (VPC, subnet, bucket), 32 workers:** exit 0, sealed (`verify` all PASS), 3,226 engine calls in 175 s = **18.4 calls/s**, peak RSS 1.3 GB. Two runs of the same estate: identical semantic fingerprint. Kill at half the calls then `--resume`: 1,196 units reused, same fingerprint.
- **Full catalogue (curated + modeldriven), 10 accounts:** about 540 calls per account (5,410 calls), 23 calls/s.
- **Projection:** 1.4M calls in an 8-hour day needs 48.6 calls/s. moto in one process (GIL, about 20 ms of serialisation per call, 1.3 s per new account) tops out at 18 to 29 calls/s here, so moto cannot show 48.6/s; 18 to 29 calls/s would take 14 to 21 h for 1.4M. The engine's own CPU is small (cProfile of a 1-account run: 0.4 ms of engine time per call; the rest is moto, botocore and the token buckets' sleeps). On real AWS the limit is latency: 32 workers at about 150 ms per call is about 200 calls/s before the per-(account, Region, service) buckets, so the target is plausible but **not proven by this run**. Re-measure on a real organization.
- **Retry mode: keep `standard`.** With every 5th EC2 request throttled below botocore's retry layer (6 accounts, 2 Regions): same requests and same sealed result in both modes, wall 18.5 s and 19.8 s standard against 23.4 s adaptive. Adaptive adds a client-side limiter on top of the engine's own per-scope AIMD buckets and was never faster. Small sample (43 EC2 requests), so the evidence is modest.
- **Bottlenecks fixed:** one shared botocore `Loader` for all sessions (`sessions.new_session`). One loader per session re-parsed the service models for every account: peak RSS for 20 accounts 1,269 MB to 551 MB. Moto's preloaded AMI snapshots and IAM managed policies (about 1,300 snapshots and 1,000 policies per account) must be off for a scale run (`MOTO_EC2_LOAD_DEFAULT_AMIS=false`, no `MOTO_IAM_LOAD_MANAGED_POLICIES`): without it 10 accounts took 2.5 GB.
- **Not fixed, measured:** `SessionFactory.client` creates botocore clients under one lock. Moving creation outside the lock gave no measurable change in moto (the wait is moto's backend creation), so it was left alone; check it on a real run.

## Snapshots: public and shared (W4)
`collectors/curated/snapshots.py` replaces the three count-only specs. Counts stay in the `summarized` gap, whose note now says how many snapshots were read for sharing. Rows only for snapshots that are public or shared (or whose posture could not be read: `Sharing.Known=false`, `field_status` denied, never "private").
- EBS: `DescribeSnapshots(OwnerIds=self, RestorableByUserIds=all)` lists exactly the owned public snapshots (all are read); then the full owned list; `DescribeSnapshotAttribute createVolumePermission` for every owned snapshot (no cap since 2026-12-18).
- RDS: one `DescribeDB[Cluster]Snapshots` list; automated snapshots cannot be shared and are not read; `DescribeDB[Cluster]SnapshotAttributes` (restore) for every manual one (no cap since 2026-12-18). `IncludePublic` is not used: it lists every public snapshot of every account.
- Finding: label `public` (definitive); `grants_access` edge from each sharing account (outside-organization accounts get the existing `outside_org` placeholder) via `edges/policy.py`.
- No cap: one attribute call per snapshot (AWS has no filter for shared ones); `MAX_SHARE_CHECKS` can set one. Inbound shares (snapshots others shared with us) are out of scope.
- Tests: `tests/scan/test_col_snapshots.py` (RDS in moto, EBS canned: moto ignores OwnerIds and RestorableByUserIds). SAR and policies rebuilt (one new pair, `DescribeSnapshotAttribute`); attachments still 8 with SecurityAudit.
