# Scanner build: progress (lead hand-off file)

Read this file and `docs/scanner-build-plan.md` at the start of every lead session. Add one line per event, newest last.

## User rules (17 Dec)
- The repo stays on `/mnt/c` (D6).
- Assume read access to the org CloudTrail bucket. Handle a denial by telling the user which permission is required (D7).
- If CloudTrail is too big, at runtime or in the build, **stop and tell the user**. The current configuration of the environment matters much more (D8, rule R8).

## Log
- 2026-12-17 · W0 · Briefs written: `docs/spec/00-common.md`, `core.md`, `collectors.md` (Tier A table generated from the design), `breadth.md`, `links.md`. Lean plan rewritten.
- 2026-12-17 · W0 · D6, D7 and D8 recorded in the plan and briefs. CloudTrail work moved to W3 behind a checkpoint.

## Next action
The rest of W0: git init, toolchain, port, `graphify update`, and the 127 tests passing in the new location.
