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

## Open
- Interface requests from collectors, to do at the end of W1:
  - core-engine batch 2: read `spec_loader.LOAD_ERRORS` into the banner and a capture_gap.
  - core-engine batch 2: call `collector.summary(ctx)` to produce the `summarized` gap.
  - core-safety: apply the spec `redact` pointers in `redact.py`.
  - links (W2): add spec types that have declared edges to generic_ref's `TYPED` set, so no duplicate `references` edges appear.
- e2e test_3 needs Terraform 1.17.2 and a hashicorp/aws 6.73.0 provider mirror under `$CMAP_TOOLCHAIN/build/terraform-repro/` (tfenv.sh and tf.rc). This is on the Terraform side, not the scanner's. Ask the user whether to set it up; the provider download is large.

## Next action
W1: launch **core** (Opus 5.5, `core.md` W1: the `Sweep` protocol and gap kinds first, then items 1–19) and **collectors** (Sonnet 5.5, `collectors.md` §2: spec loader, `edges/declared.py`, the 2-type proof) in one message, each with `isolation: "worktree"`.
