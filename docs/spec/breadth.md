# Brief: breadth (Sonnet 5.5)

**Owns:** `collectors/modeldriven/`, `sweeps/`, `discovery/evidence.py`, `audit/`, `test_brd_*`. Read `00-common.md` first.
Every sweep is a `Sweep` (defined by core in W0) and declares its `ops`. Gated calls (`core.md` §3) are declared with their gate.

## 1. Tier B as built (LLD §14)
Tier B already works, built from botocore 1.44.6: 440 services, 7,899 ops cleared, 2,808 resource kinds and 5,600 allowlist pairs, with none refused.
- **`classify_service`:** read verbs (List, Describe, Get, BatchGet, Search, Lookup), minus the census deny list, minus extra denies
  (streaming outputs; data-plane, credential and billing services; patterns such as `GetCost*` and `Query*`), minus the review
  list. An override may enable a review-listed op, never a refused one.
- **`build_graph`:** roots are reads with no required input. Detail ops get their inputs from root output, by member name, then
  singular form (`QueueUrls`→`QueueUrl`), then container (`Buckets[].Name`→`Bucket`), then `*Arn`→`ResourceArn`, in one or two hops.
  Scope comes from endpoint data, and the CloudFormation type from `type_for`.
- **`ModelDrivenCollector`:** one per service. Type `modeldriven::<svc>`. Configuration is the list item verbatim plus one key per
  detail op. The uid comes from an ARN field, otherwise `arn:cmap:<svc>:<region>:<account>:<shape>/<id>`.
- **Selection (`build_collectors`):** explicit services, evidence and a long-tail slice. Curated types are excluded. Knobs:
  `CMAP_TIERB`, `_SERVICES`, `_EXCLUDE_SERVICES`, `_FORCE_TYPES`, `_EVIDENCE`, `_SLICE`, `_TYPE_MAP`.
- **Overrides** live in `overrides/<svc>.yaml`. They exist for sqs, sns, dynamodb, s3, lambda, secretsmanager and ec2, and can rename
  params, add calls, skip ops, choose the id/arn/name field, and add sensitive pointers.

## 2. W2 work items
1. **`discovery/evidence.py`: which services are in use, per (account, Region).** The sources, all free:
   - CloudTrail event sources: **optional**, added in W3 from the CloudTrail phase. Evidence-first selection must work without them.
   - Resource Explorer, behind its gate.
   - Config `GetDiscoveredResourceCounts`, only from an existing customer recorder.
   - Tagging API ARNs.
   - Optional Cost Explorer spend by service and Region (`--cost-evidence`, budget 10 requests, from the management account).
     It is the one source that can show spend in a disabled Region.
2. **Evidence-first Tier B.** Services with evidence get full collection. Every scan also probes a **rotating slice** of the rest across
   all accounts and Regions, sized so the rotation completes within N scans (default 7). Anything found is promoted to active.
   - The scan summary always prints the position, for example "long-tail probe 3 of 7: 61 services not yet probed this cycle".
   - Store the rotation state in the inventory's `scan` metadata, so the next scan continues from it.
3. **Endpoint skip.** Use botocore endpoint data to skip services that don't exist in a Region.
4. **Noise.** Mark Tier B rows (tier=`modeldriven`) so the map shows them only in its "detail" layer. This is a scanner flag only.
5. **More overrides** for services the graph can't reach on its own ("unreachable without override"), driven by test findings.

## 3. Tier C sweeps (`sweeps/`)
Each sweep records how complete its numbers are (`completeness`). These are cross-checks that enumerate. They rarely add
configuration.

| Sweep | Calls | Rules |
|---|---|---|
| `tagging` | `tag:GetResources`, `GetTagKeys`, `GetTagValues` | completeness `tagged-only`: it never returns resources that were never tagged |
| `resourceexplorer` | `resource-explorer-2:ListIndexes`, then `ListResources` | **ListResources only if ListIndexes shows an active, user-owned index**, because a first call can create an index and view. **Never `Search`**. Completeness `indexed-only`: absence proves nothing |
| `config` | `config:DescribeConfigurationRecorders`, `GetDiscoveredResourceCounts`, `SelectResourceConfig` (advanced query) | only when an existing recorder is on. Never create anything |
| `cloudcontrol` | `cloudformation:ListResources` (identifier sweep of listable types **with no collector**) | `--deep cloudcontrol` adds `GetResource`, skipping types whose read handler needs data-plane or billable permissions (exclusion list built from the pinned CloudFormation schemas) |
| `cloudtrail` (**W3, lowest priority, R8**) | `cloudtrail:LookupEvents` | runs in the CloudTrail phase only. Reads management write events, newest first, up to 90 days, plus a second pass filtered by EventName for `AssumeRole`, `AssumeRoleWithWebIdentity` and `AssumeRoleWithSAML`. Rate limit 2/s per account and Region. **Page budget `--trail-max-pages` (default 100 pages, about 5,000 events, per account and Region)**. When the budget is hit, stop: `source_over_budget` plus a TOO LARGE notice naming the window covered ("events back to <time>"). The links agent consumes the stored responses |
| `cost` | `ce:GetCostAndUsage` grouped by linked account and Region | opt-in only, with a request budget |

## 4. Completeness: six denominators (`audit/`)
Each denominator produces coverage rows `(status ∈ ok|partial|denied|not_enabled|unknown, reason)`.

| Denominator | Source of truth | Gap when |
|---|---|---|
| Accounts | the Organizations account list, all states | an account was not reached by any principal (`unreachable_account`). Suspended or invited accounts are known but unscanned |
| Regions | `account:ListRegions`, every opt-in state | a Region was not read. A disabled Region is recorded as blind, because it keeps its resources and its bill |
| Services in use | evidence (§2.1) | activity exists but no collector ran there: `seen_not_collected` |
| Resources | per-type counts from each tier and sweep | any tier saw an ARN the inventory lacks: `missing_from_inventory`, listing the ARNs |
| References | every ARN or id mentioned in any configuration or policy | it points into an org account but is missing: `dangling_reference` |
| Attributes | each collector's declared detail calls | one failed: `partial_capture`, listing the missing JSON pointers |

- **Reconciliation verdict** per (account, Region, type): `match` · `collector_missing_items` · `unmodelled_type` ·
  `activity_without_collector` · `unknown`. The verdict is `unknown` when the comparing source is unavailable or has partial
  completeness, and never `match`.
- **Discovered-only rows.** Sightings that no collector produced become discovered-only resource rows (tier `sweep`, no configuration),
  so the map can say "14 ElastiCache clusters not analysed".
- **Coverage score** per account × Region × service, rolled up from the operation ledger (`operation_coverage`).
- **Settings coverage per resource:**
  - captured: every field in the raw responses
  - expected: the declared detail calls
  - reproducible: filled later by the Terraform side; leave the column

## 5. Tests (`test_brd_*`)
- **Planted resources:** each one must be flagged.
  - a service with no collector (gives `seen_not_collected`, or a discovered-only row)
  - a resource in a disabled Region (Region blind)
  - a dangling reference to a deleted SG or a missing bucket
  - an untagged resource that only Cloud Control lists
- **The botocore-upgrade test** (exists: `test_tb_upgrade`) must keep passing: a fake new service is collected with no code.
- **Rotation:** after N scans every service has been probed once, and the summary prints the right position.
- **Permission-matrix #16:** a denied Config, Resource Explorer or CloudTrail gives `source_unavailable` and the verdict `unknown`.
- **Resource Explorer with no index:** `ListResources` is never called. Assert it with the guard ledger.
