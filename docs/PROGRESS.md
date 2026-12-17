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

## Open
- e2e test_3 needs Terraform 1.17.2 and a hashicorp/aws 6.73.0 provider mirror under `$CMAP_TOOLCHAIN/build/terraform-repro/` (tfenv.sh and tf.rc). This is on the Terraform side, not the scanner's. Ask the user whether to set it up; the provider download is large.

## Next action
W1: launch **core** (Opus 5.5, `core.md` W1: the `Sweep` protocol and gap kinds first, then items 1–19) and **collectors** (Sonnet 5.5, `collectors.md` §2: spec loader, `edges/declared.py`, the 2-type proof) in one message, each with `isolation: "worktree"`.
