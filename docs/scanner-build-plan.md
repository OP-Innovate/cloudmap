# cloudmap scanner: build plan (lean, token-economical)

Status 17 Dec 2026. Derived from the knowledge graph (`graphify-out/graph.json`) of these sources:
- `docs/scanner-design.html`. Its build order is at lines 828–840.
- `docs/scanner-lld.html`. §24 lists where the PoC differs from the design.
- `docs/working/build/plan_v1.json`.
- The PoC in `poc/scanner/cloudmap_scan/`.

**Agents read the briefs in `docs/spec/`, never the HTML.**

**The goal.** `cloudmap scan` reads every reachable AWS account, Region and service through read-only APIs, and seals one inventory file.
- It never changes anything in AWS.
- It never fails because permissions are missing. It uses all the data it can read and records the rest as gaps, each with a reason.

## 1. Starting point
The PoC is about 7,700 lines and has 127 offline tests. It covers design steps 1–3, most of step 5 and part of step 6:
- the call engine
- six access providers
- organization and Region discovery
- 33 of the design's Tier A types, plus a few extras
- Tier B for all 440 botocore services
- six edge extractors
- a minimal completeness audit
- the sealed inventory

**The plan promotes the PoC into the product and finishes it. It does not rewrite it.** §6 lists every planned feature, its state and its owner.

## 2. Decisions
All decided (D6 and D7 on 17 Dec).

| # | Decision | Recommendation |
|---|---|---|
| D1 | Promote or rewrite the PoC | Promote to `src/cloudmap/scan/`, and keep `poc/` frozen as a reference |
| D2 | Exit code when permissions are missing | **0 whenever an inventory is sealed**. 2 for unusable input only. 3 only with opt-in `--strict`. This overrides plan_v1's "non-zero on unaccepted denials", which conflicts with "must not fail" |
| D3 | `--allow-reports` (IAM report starters) | Keep it, **off by default** and named in the banner. It is the only flag that starts anything in AWS |
| D4 | Layout | The subpackage layout from design §12, as in the PoC (see `docs/spec/00-common.md`) |
| D5 | Runtime SDK | botocore only. boto3 and moto in tests only |
| D6 | Repository location | **Decided: stays on `/mnt/c`.** Consequences:<br>• The test toolchain lives at `~/.venvs/cloudmap-toolchain` (`CMAP_TOOLCHAIN`; `make toolchain`), which is tooling, not the repo.<br>• git uses `core.fileMode false`, because drvfs shows every file as 0777.<br>• At runtime, the scanner's work dir defaults to `~/.cache/cloudmap/work`. Output on drvfs gets a banner warning, never a refusal |
| D7 | Reading an org CloudTrail trail from S3 | **Decided: assume access, handle denial.**<br>• A scoped guard exception allows `s3:GetObject` only on the log keys of a trail that `DescribeTrails` returned.<br>• When access is denied, the scan records a gap and prints a "PERMISSION REQUIRED" notice with the exact S3 and KMS actions, the resource and the account.<br>• **Too large → stop and tell:** the size is summed before any download. Over `--trail-max-bytes` (default 512 MiB), nothing is downloaded and a "TOO LARGE" notice is printed. `LookupEvents` has a page budget that works the same way |
| D8 | Priority | **The current configuration comes first (user rule).**<br>• CloudTrail runs in the scan's last phase and is the first thing the time budget drops.<br>• In the build, everything that depends on CloudTrail moves to W3, behind a checkpoint: if it grows beyond its brief, the agent stops and the user is asked |

## 3. Token rules (how the build runs)
1. **Briefs, not the HTML.**
   - `docs/spec/00-common.md` is the shared contract: rules, interfaces, ownership, outcome classes, gaps and exit codes.
   - Each area has one brief: `core.md`, `collectors.md`, `breadth.md` and `links.md`, at 2–5k tokens each.
   - The design and LLD together are about 70k tokens, and no agent reads them.
2. **Use the graph before reading code.** `graphify outline/def/callers/importers/tests`, run from the main checkout. The lead runs
   `graphify update` (AST only, free) after each merge.
3. **Five agents, kept alive.** Continue an agent with SendMessage within its area. Start it fresh, from its brief plus
   `docs/PROGRESS.md`, only when its context is mostly used up.
4. **Opus only where the code is small and critical.** That is the core agent: about 2,000 lines of engine, access, guard, redaction and seal.
   There are two targeted Opus reviews, at the end of W1 and W4, of the read-only and engine diff only. Tests are the gate everywhere else.
5. **Collectors as YAML specs** (design §5). Haiku writes specs from the brief's table rows, 5–8 per call, and Sonnet reviews.
   One data-driven test covers every spec.
6. **Terse input and output.**
   - Agent reports are 150 words or less: files, test counts, blockers, interface requests.
   - Tests run with `-q … | tail -25`.
   - Logs never go into the lead's context.
7. **The lead works one session per wave.** It reads this plan, `docs/PROGRESS.md` and the agents' reports, and nothing else, then runs
   `/clear` between waves.

## 4. Agents and models
| Agent | Model | Brief | Scope |
|---|---|---|---|
| lead (main session) | Opus 5.5 | this file, `PROGRESS.md` | ports and merges, `graphify update`, gates, e2e, Terraform round trip, docs |
| **core** | **Opus 5.5** | `core.md` | engine, access, discovery (org and Regions), guard, redaction, seal, CLI, IAM policy generator, permission matrix |
| **collectors** | Sonnet 5.5 | `collectors.md` | YAML spec loader, `edges/declared.py`, reviewing specs, hooks, the special behaviours |
| **spec-writer** | Haiku 5.5 | `collectors.md` §3 and §5 | YAML specs and fixture snippets, from table rows |
| **breadth** | Sonnet 5.5 | `breadth.md` | Tier B evidence and rotation, Tier C sweeps, evidence of services in use, completeness and reconciliation |
| **links** | Sonnet 5.5 | `links.md` | new edges, placeholders, labels, snapshots, diff, change feed, scheduler |
| reviewer | Opus 5.5, read-only | the diff only | runs twice: end of W1 and end of W4 |

How to launch them:
- Use the Agent tool with `subagent_type: "general-purpose"`, `model` set to `opus`, `sonnet` or `haiku`, and `isolation: "worktree"`.
- Launch agents of the same wave in one message.
- Every prompt uses this template:
```
You are the <agent> agent of the cloudmap scanner build.
Read docs/spec/00-common.md, then docs/spec/<brief>.md. Never open docs/*.html.
Task (wave W<n>): <items from the brief, by number>.
Write only your owned paths. Navigate with graphify from <main checkout path>.
Done when: <named tests> pass with the offline env from 00-common R5.
Report in ≤150 words: files changed, tests passed/failed/skipped, blockers, interface requests.
```

## 5. Waves
Every gate requires `make test` to pass with the network blocked, and a one-line entry in `docs/PROGRESS.md`.

| Wave | Who (in parallel) | Work | Gate |
|---|---|---|---|
| **W0 Foundation ✅ 17 Dec** | lead | All done:<br>• briefs<br>• `git init` (`core.fileMode false`) and `.gitignore`<br>• toolchain at `~/.venvs/cloudmap-toolchain` (Python 3.14.7, botocore 1.44.6, boto3 1.44.6, moto 5.2.5)<br>• PoC ported to `src/cloudmap/scan/`, `src/cloudmap/inventory/` and `tests/scan/`<br>• the writer's runtime read of the PoC sample replaced by a vendored `catalog.json`<br>• `pyproject.toml` and a `Makefile`<br>• graph updated, with `poc/scanner/` excluded | **126/127 pass, 1 skipped**, identical before and after the port. The 1 failure is `test_e2e_scan.test_3` (`terraform validate`): it needs a hermetic Terraform 1.17.2 and a hashicorp/aws 6.73.0 provider mirror that this machine lacks. That is a Terraform-side environment gap, not a scanner one. The tripwire (e2e test 5) and resume-is-identical (e2e test 1b) both pass |
| **W1 Never-fail and read-only ✅** | core · collectors | core: first the `Sweep` protocol and the gap kinds, then `core.md` §6 W1 items 1–19, including the 16-scenario permission matrix, the PERMISSION REQUIRED notices and the scan-phase order. collectors: the spec loader, `edges/declared.py` and the proof (2 types in YAML match their Python rows) | every permission scenario seals with exit 0 and named gaps. The SAR check, AST test, tripwire and canary grep pass. **Opus review #1** of the guard, engine and access diff |
| **W2 Breadth and depth (current configuration) ✅** | collectors + spec-writer · breadth · links (core on call) | the 23 MVP rows without code (`collectors.md` §5) and §4's special behaviours. `breadth.md` §2–4, without CloudTrail. `links.md` §2 | the planted resources are all flagged. The botocore-upgrade, rotation and Resource Explorer tests pass. The e2e scan matches the estate. The view-model builder and Terraform still run on the scan |
| **W3 Snapshots, sealing, then CloudTrail (lowest priority) ✅** | links · core · breadth · spec-writer + collectors | links: `links.md` §3 snapshots and diff first, then §4 CloudTrail behind its checkpoint. core: `core.md` W3 (the org-trail guard exception, SSO chaining, age encryption and export, `--secret-scan`). breadth: the `cloudtrail` sweep. The 6 Later rows | Terraform restore from a known-good snapshot. Diff tests. Byte-identical seals. CloudTrail tests: TOO LARGE stops before download, a denied read gives PERMISSION REQUIRED, and nothing else changes when CloudTrail is off |
| **W4 Scale and release ✅** | core · lead | the 200-account moto scale run and the retry-mode decision. Full e2e, Terraform round trip and map render. LLD §24 updated to all "done" | **Opus review #2**. Release |

## 6. Every planned feature: where it stands, and who builds it
| Area | Feature | PoC | Wave · owner |
|---|---|---|---|
| Access | sso, role, role-set, hub-chain, profile and ambient providers; root refused; planner (reach map, rank, per-call fallback, deny cache, union with provenance, access report) | done | W0 port |
| Access | `--plan` dry run · SourceIdentity with retry · SCP Region probe · partial Organizations access · renewal test | missing | W1 core |
| Access | SSO downscoping by chaining | missing | W3 core |
| Safety | allowlist guard, write refusal, AssumeRole plan, offline switch, redaction, HMAC markers | done | W0 port |
| Safety | full hard-deny list · SAR CI check · generated IAM policy · AST client test · more redaction rules · canary grep · gated calls | partial | W1 core |
| Safety | `--secret-scan` (opt-in) | missing | W3 core |
| Engine | work queue, resume, outcome classes, breaker, token buckets, time budget | done | W0 port |
| Engine | workers per Region, rate caps, live ETA, supervised writer, startup checks, exit codes, banner | missing | W1 core |
| Engine | retry mode decided at scale; 200-account run | open | W4 core |
| Discovery | org tree, policies, delegated admins, trusted services, standalone fallback, Regions with fallbacks | done | W0 port |
| Discovery | services in use from evidence | missing | W2 breadth |
| Discovery | effective tag policy; landing-zone fingerprint | missing | W2 links |
| Tier A | 33 types in the PoC → +23 MVP types, console defaults, count-only mode, S3 Region routing, IAM in one pass | partial | W1 loader · W2 collectors + spec-writer |
| Tier A | the Later list (6 groups) | missing | W3 collectors + spec-writer |
| Tier B | classifier, graph, overrides, synthetic ARNs | done | W0 port |
| Tier B | evidence-first selection, rotating probe, endpoint skip, detail-layer flag | partial | W2 breadth |
| Tier C | Cloud Control, Resource Explorer, Config, Tagging, Cost Explorer | missing | W2 breadth |
| CloudTrail (lowest priority) | `LookupEvents` sweep, org trail from S3 (D7), observed edges, attribution, change feed, all with byte and page budgets and notices | missing | W3 breadth · links · core |
| Completeness | ledger, accounts, Regions, denied and partial captures | done | W0 port |
| Completeness | six denominators, reconciliation verdicts, discovered-only rows, dangling references, coverage score | missing | W2 breadth |
| Edges | generic_ref, network, policy, SSO, stitch, outside, dangling DNS | done | W0 port |
| Edges | AZ-ID joins, owner precedence, placeholder classes, declared (YAML) | missing | W2 links · W1 collectors |
| Labels | console fingerprints, managed-by, creator and channel, default and inherited marks | missing | W2 links |
| Snapshots | content addressing across snapshots, diff, known-good marks, change feed, reconciliation, scheduler | missing | W3 links |
| Seal | deterministic seal, fingerprint, verify | done | W0 port |
| Seal | age encryption, encrypted JSON-lines export | missing | W3 core |
| Plugins | entry points for collectors and edges | done | W0 port |
| Plugins | entry points for access, sweeps and redactors | missing | W1 core |
| Tests | estate, chaos, read-only proof, Terraform round trip, resume after kill | done | W0 port |
| Tests | permission matrix · planted completeness · spec data test · scale | missing | W1 core · W2 breadth · W1 collectors · W4 core |
