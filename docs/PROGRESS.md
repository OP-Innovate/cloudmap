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
- 2026-12-17 · W1 · core-engine batch 1 merged: Sweep protocol and GapKind, workers per (account, service group), supervised writer, budget and ETA, startup checks, exit codes (new: 4 = writer died, resumable), PERMISSION REQUIRED and TOO LARGE notices, scan phases with CloudTrail last.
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
- W1 gate passed on `701d85b`: 238 OK, 1 skip. Opus review #1 found 10 confirmed bugs; fixes are on branch `w1-review-fixes`, not merged yet.
- User decision: a denial counts only for the exact request (Region, bucket, key) that was denied. No account-wide deny cache, no threshold.
- W2 links merged. Absence (dangling, takeover candidate, deleted principal) is claimed only when the listing completed (`index.listed`).
- W2 collectors running. W2 breadth starts after `w1-review-fixes` merges (both touch `audit/`).
- To do at the W2 merge: `organizations:DescribeEffectivePolicy` in the generated IAM policy; `ledger_coverage` must treat a truncated listing as incomplete.
- Then: full suite plus e2e, W3, W4 (kill/resume and double-seal tests, scale run, Opus review #2).
