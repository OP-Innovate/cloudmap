# Brief: links (Sonnet 5.5)

**Owns:**
- `edges/`, except `declared.py`
- `labels/`
- `store/snapshots.py`, `store/diff.py`
- `continuous/`
- `test_lnk_*`

Read `00-common.md` first. Everything you write is **pure and offline** over the `ResourceIndex` and the stored CloudTrail
responses, so it can be re-run on a saved scan with no AWS calls. The one exception is the change feed (§4), which issues
calls through the engine.

## 1. Edge pipeline as built (LLD §16)
1. Build a `ResourceIndex` over the records, sorted by uid.
2. Run `OrgEdges`, then every extractor in `EXTRACTORS` and the `cloudmap.edges` entry point. `generic_ref` runs only
   for types that have no typed extractor.
3. Dedupe by (src_uid, rel, dst_uid), merging the evidence pointers and the props (`edges/base.py` `merge_edge`): the weakest way
   in wins. A protection or narrowing (`conditions`, `constraints`, `external_id`) keeps only what every statement has (lists and
   condition blocks: the common entries; an exact encryption context only when equal). `not_actions` keeps the items no statement
   allows. `constrained_by` stays only when every statement is held back, as the union of their Denies, with `satisfiable`
   (`constrained` when they differ). What is allowed and each weakness (`action`, `actions`, `audience_only`,
   `missing_conditions`, `permissions`, `port`, `resource`, `sid`, `takeover_candidate`, `value`) is the union in first-seen
   order; a scalar becomes a list when statements differ. `certainty` is `definite` when any statement's is. Other props
   (`grant_id` too: the evidence names every grant) and fields come from the first edge with props.
4. An extractor that throws produces `capture_gap edges:<name>`, and the other extractors continue.
5. `OutsideExtractor.placeholders()` creates referenced-only rows for outside principals, account ids and IPs. The dangling-DNS check needs
   `CMAP_AWS_IP_RANGES` (an offline ip-ranges file); without it, the check is skipped and that is noted.
6. New edge kinds are added to `NEW_EDGE_KINDS`, and the writer inserts them into `edge_kind`.

`evidence_pointer` is a JSON pointer into the source resource (`/configuration/…` or `/supplementary/<role>/value/…`),
or a list of (side, uid, pointer).

| Extractor | Finds | State |
|---|---|---|
| generic_ref | any ARN, or an id with a known prefix (`vpc-`, `subnet-`, `sg-`, `eni-`, `i-`, `tgw-attach-`, …), that resolves → `references` | built |
| network | containment, route → target, RT associations, SG rule → SG or CIDR, NACL, TGW attachments/associations/propagations, peering (both sides), endpoints and PrivateLink, VPN and DX, Network Firewall, DNS alias → target | built (extend as new Tier A types land) |
| policy | parses identity, resource, trust, SCP/RCP, boundary, KMS key, bucket and endpoint policies, the SQS queue, SNS topic and ECR repository policies of Tier B rows, KMS grants (via `kms_grant`) and bucket ACL grants to other scanned accounts (via `bucket_acl`) → `trust`, `grant` and `data_access` edges with their conditions; feeds the effective-permission resolver | built. `edges/declared.py` calls its parser for YAML `from_policy` |
| sso | permission set → assignment → account → reserved role → user or group (pseudonymised) | built |
| stitch | TGW owner ↔ spokes, RAM shares, peering requester/accepter, shared VPC subnets, PHZ associations | built |
| outside | principals, account ids, IPs and domains outside the org → outside-party nodes | built |
| **observed** | CloudTrail events: who actually assumed what, and who called what, marked `basis="observed"` next to the possible edges | **W2 new** |

## 2. W2 work items
1. *(Moved to W3 by R8: observed edges and creator/channel attribution depend on CloudTrail. See §4.)*
2. **Join across accounts by AZ ID, never by AZ name.** Each account maps AZ names to physical zones differently. Organization
   membership comes from Organizations data. Ignore RAM's own "external" flag.
3. **Owner precedence.** Each resource has one canonical row, owned by its account and filled from the owner's own view. Other accounts'
   views of it become observations (`provenance` rows), RAM shares become edges, and conflicts are kept with their source.
4. **Placeholder classes** for unresolved targets, each with a reason and a gap:
   - `other_account`
   - `aws_managed`
   - `service_principal`
   - `outside_party`
   - `dangling`: a deleted SG or a missing bucket. Flag it as a takeover candidate.
   - `deleted_principal`: a unique id such as `AROA…` with no match
5. **Find and label (`labels/`).** Every label carries its evidence and a strength (`hint` | `definitive`). A name pattern alone is only a `hint`.
   - **Console fingerprints:** `launch-wizard-N` SGs, `rds-ec2-N` SG pairs, `<function>-role-<random>` Lambda roles, console-created KMS key policies.
   - **Managed-by engine:** CloudFormation (`aws:cloudformation:stack-*` tags), Control Tower, Elastic Beanstalk, Auto Scaling and EKS.
     This stops Terraform adoption from creating two owners.
   - **Creator and channel** (console, CLI, SDK, IaC, root), from API creation fields in W2. CloudTrail is added in W3. Otherwise the
     label reads "unknown (older than 90 days, no trail or Config)".
   - **Effective-value marks:** whether a value is an AWS default or inherited, for example S3 default encryption since 2023, or log
     retention set by an account policy. The map must never credit a control nobody configured.
   - **Organization labels:** each account's effective tag policy (`organizations:DescribeEffectivePolicy`), and the landing-zone
     fingerprint (Control Tower, LZA, AFT or hand-built) from org data and member artifacts.

## 3. W3: snapshots and diff (`store/`)
- **Content addressing.** Resource bodies are addressed by the SHA-256 of their canonical JSON (`poc/inventory/canon.py`), so an
  unchanged resource costs nothing in a new snapshot. A year of daily snapshots must stay small.
- **Snapshot catalog.** A sealed inventory per scan, plus an index of them. **Known-good marks** are kept in the catalog, never written
  into the sealed file.
- **`cloudmap diff A B`.** Lists resources added, removed and changed, per setting (JSON pointer).
  - The diff is **coverage-aware**: a resource that falls in a gap in B is reported as `unknown`, not `removed`.
  - Redaction markers are compared by fingerprint, which needs a stable `CMAP_FP_KEY` across scans; warn if the key changed.
- Terraform restore mode reads a known-good snapshot. The gate test lives with the lead.

## 4. W3: CloudTrail and always current (`continuous/`, `edges/observed.py`): lowest priority (R8)
**Build checkpoint (user rule).** CloudTrail is secondary to the current configuration. If this section needs more than the
modules named here, a schema change, or changes outside your owned paths, **stop and report to the lead**, who asks the user before
anything continues.

All CloudTrail reads run in the CloudTrail phase (`core.md` W1 item 19) and within its budgets.

- **`edges/observed.py`.** Read the stored CloudTrail responses and emit observed `assumed` and `called` edges, with the event id as
  evidence, marked `basis="observed"`.
- **Attribution.** Creator and channel from CloudTrail events, filling labels that W2 left "unknown".
- **`changefeed.py`, source 1: org trail in S3 (D7: assume access, handle denial).**
  1. Pick the trail from the stored `DescribeTrails` responses, preferring `IsOrganizationTrail`. Note `S3BucketName`, `S3KeyPrefix`
     and `KmsKeyId`, and the account that owns the bucket (the log archive). Use a principal that reaches that account.
  2. **Size first.** `ListObjectsV2` over the window's date prefixes (since the last scan, otherwise 24 h), summing `Size`. If the total is
     over `--trail-max-bytes` (default 512 MiB compressed), download **nothing**: record `source_over_budget` and a TOO LARGE notice
     ("org trail window <from>–<to> is <N> GB, over <limit>; current configuration is unaffected; raise --trail-max-bytes to read it").
     Then go to source 2.
  3. Stream each object and gunzip it in memory. Keep only `eventTime`, `eventID`, `eventSource`, `eventName`, `awsRegion`,
     `recipientAccountId`, `readOnly`, `resources[]` and `userIdentity.type`/`arn`, after redaction. **Never store raw log objects**:
     their request parameters can hold secrets.
  4. **Denied** (ListBucket, GetObject, or KMS decryption of an SSE-KMS trail): record `source_unavailable` and a PERMISSION REQUIRED
     notice naming `s3:ListBucket` on `arn:<partition>:s3:::<bucket>` (prefix `<prefix>`), `s3:GetObject` on `arn:<partition>:s3:::<bucket>/<prefix>/AWSLogs/*`,
     `kms:Decrypt` on `<KmsKeyId>` when the trail is encrypted, and the bucket's account. Then go to source 2.
- **Source 2: `LookupEvents`** per account and Region, within `--trail-max-pages`.
- **Source 3: Config change history**, only where the customer already records it.
- **Re-collect.** Map each write event to the resources it touched, and re-collect only those through the normal engine and
  collectors.
- **Reconcile.** Every full scan diffs against the incremental view, and anything the feed missed becomes `missed_by_change_feed`.
  This measures how far to trust the feed. Never trust the feed alone: it covers 90 days and has no data events.
- **`scheduler.py`.** A cron-friendly entry point: a nightly full scan plus the feed between scans. **cloudmap never creates trails,
  Config rules or EventBridge targets.**

## 5. Tests (`test_lnk_*`)
- Edge reproduction against the sample stays at 229/229 (`test_cur_edges`).
- One test per new item, with placeholder classes covered by one fixture each.
- Diff: add, remove and change a setting, and a resource in a gap → `unknown`.
- Change feed: a planted write event re-collects only the touched resource, and a missed event is caught by reconciliation.
- Labels: each fingerprint has one positive and one negative fixture. A name pattern alone never produces `definitive`.
