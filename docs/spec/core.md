# Brief: core (Opus 5.5)

**Owns:** `cli.py`, `engine/`, `access/`, `discovery/org.py`, `discovery/regions.py`, `collectors/base.py` (interfaces),
`store/writer.py`, the gap-kind enum, `tools/gen_policy.py`, `deploy/iam/`, `tests/scan/fixtures/chaos.py` and `test_core_*`.

**Starts from:** the PoC modules of the same names, which are built and tested. See `graphify outline` for each. Read
`00-common.md` first.

## 1. Call engine (built; LLD §6)
`execute(ctx, call, collector)`:
1. Redact params against the input shape, canonicalise them and compute `ukey = sha256(account␟region␟service␟op␟params)`.
2. Memo: a hit in the ledger or the work DB returns the cached unit, replaying its outcome into the breaker.
3. If the breaker is open, return a skipped `CircuitOpen` unit. Past the deadline, return a skipped `BudgetExhausted` unit.
4. Candidates are the principals that reach the account, in rank order, on every call. If there are none, return
   `denied NoPrincipal`.
5. For each candidate: `bucket.acquire()`, call through the paginator (`build_full_result()`) if one exists, otherwise a
   single call whose next-page token is followed. Source budgets are checked after every page; an answer cut before its last
   page is marked `truncated` and becomes a gap.
   - On `denied`, try the next candidate.
   - On `throttled`, slow the bucket, back off (`CMAP_BACKOFF·2ⁿ`) and retry.
   - Any other outcome ends the loop.
6. Redact the body against the output shape, then commit one unit in one transaction, with the body stored as a blob by sha256.
   Feed the breaker and append to the ledger.

**Work DB** (`--work`, WAL, `secure_delete=ON`) has four tables:
- `run_meta`
- `unit(ukey PK, account_id, region, call_region, service, operation, params, collector, state, outcome, body_sha256, error_code, error_message, attempts JSON, pages, seq)`
- `blob(sha256 PK, raw_len, z)`
- `stage(name PK, status, detail)`

`--resume` replays the whole pipeline from the cache, so a resumed scan produces the same inventory as an uninterrupted one.

**Rate limits.** There is one token bucket per (account, Region, service). Seed rates in calls per second:

| ec2 | s3 | kms | iam | sts | rds | elbv2 | sso-admin | guardduty | lambda | cloudtrail | sso | account | organizations | route53 | default |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 20 | 20 | 20 | 10 | 10 | 10 | 10 | 10 | 10 | 10 | 5 | 5 | 5 | 4 | 4 | 10 |

- Burst is 2× the rate.
- On throttling the rate halves, down to a floor of 0.5/s. Each success multiplies it by 1.05 and adds 0.05, up to the seed rate.
- The breaker opens after 4 hopeless outcomes in a row (`unavailable`, `not_enabled` or `opted_out`). A connection error opens it at once.
- Clients use botocore's standard retry mode with 3 attempts.

## 2. Access (built; LLD §9)
**Providers.**
- `RolePrincipal`: AssumeRole with session policy `PolicyArns=[ReadOnlyAccess, SecurityAudit]`. The policy's sha256 is recorded.
- `RoleSetPrincipal`: an `arn:{partition}:iam::{account}:role/NAME` template plus explicit ARNs.
- `HubChainPrincipal`: hub, then spoke. The session lasts 1 hour and is renewed before it expires.
- `SSOProvider`: CLI cache or device flow, then ListAccounts and ListAccountRoles, then GetRoleCredentials. SSO credentials are
  `client_side_only`.
- `profile_principal` (named profiles only) and `ambient_principal` (`--ambient`).
- `CallerPrincipal`, used for bootstrap only.

`refuse_root` exits 2.

**Partition.** It follows the configured Region (`AWS_DEFAULT_REGION` or the profile's region, then `AWS_REGION`, then
`--sso-region` or the first `--regions` value, then the SSO profile's `sso_region` unless env keys win over an unnamed profile;
`aws` when none is set). The identity and Region-discovery calls, uids, placeholders, the ARNs the scanner builds
and the default Tier B set use it. Only `aws`, `aws-cn` and `aws-us-gov` are scanned; another partition exits 2.

**Planner.**
- The reach map is built lazily per account with `sts:GetCallerIdentity`, and failures are kept with their reasons.
- A denial is about the exact request only (Region, resource, parameters): nothing is inferred for another request, and an
  exact repeat is answered from its stored unit. The unit's attempts feed the text of each gap.
- `access_path` and `access_session` rows go into the inventory.

## 3. Guard and offline switch (built; LLD §10)
- **Allowlist:** the ops of every enabled collector, sweep and provider, plus `ACCESS_OPS`, plus `REPORT_OPS` only with `--allow-reports`.
- **Refused always:** the hard-deny list and write verbs, except `WRITE_EXCEPTIONS` (AssumeRole, GetRoleCredentials). AssumeRole is allowed
  only into ARNs from `plan_assume`.
- **Hooks:** the guard runs on `provide-client-params` and `before-call`. The offline switch runs on `before-call` and `before-send`.
  A violation never leaves the process: it becomes an `error` unit plus a banner, and the scan continues.

**Gated calls.** Collectors, sweeps and providers declare these with a gate, and the guard enforces it:

| Call | Gate |
|---|---|
| `resource-explorer-2:Search` | never |
| `resource-explorer-2:ListResources` | only after `ListIndexes` shows an active, user-owned index in that Region |
| `cloudformation:GetResource` (Cloud Control deep sweep) | `--deep cloudcontrol` |
| `ce:*` (Cost Explorer) | `--cost-evidence`, with a request budget (default 10) |
| `iam:GenerateCredentialReport`, `GenerateServiceLastAccessedDetails`, `GenerateOrganizationsAccessReport`, `accessanalyzer:StartResourceScan` | `--allow-reports` (off by default, named in the banner) |
| `s3:ListObjectsV2` and `s3:GetObject` on a CloudTrail log bucket (**D7: the only GetObject exception**) | CloudTrail phase only. The bucket and prefix must come from a trail that `cloudtrail:DescribeTrails` returned (`S3BucketName`, `S3KeyPrefix`), and keys must match `<prefix>/AWSLogs/<org-or-account>/…/CloudTrail/<region>/YYYY/MM/DD/*.json.gz`. Any other bucket or key is refused before signing. Byte budget: `--trail-max-bytes`, default 512 MiB compressed |

## 4. Redaction (built; LLD §11)
Redaction applies to request params and to every response.
- **Pattern rules:** EC2 user data, VPN PSKs and customer gateway config, Lambda env values, RDS master username, Organizations
  account emails (PII: keep the domain and an environment token), KMS grant encryption-context values (keys kept), S3 owner and
  grantee display names and grantee e-mails (PII; canonical ids and group URIs kept), and load balancer header and query-string
  values, OIDC client secrets, JWT claim values, fixed-response bodies and URL-rewrite replacements (`elbv2.rewrite_value`), from
  `DescribeRules` and listener default actions.
- **botocore sensitive shapes:** sensitive maps keep their keys.
- **Value detectors:** AWS key ids and PEM private keys.
- **Marker:** `cmap:redacted:v1:<kind>:hmac-sha256:<kid>:<32hex>:len=<bucket>:rule=<rule_id>[:pii=..:domain=..:env=..]`.
  - The key is `CMAP_FP_KEY`, or else a random key per scan, kept in the work DB only.
  - A wire value that already looks like a marker is itself replaced, so markers can't be forged.
  - Org account names are not redacted.

## 5. Writer and seal (built; LLD §18)
- `write_inventory` fills all schema 1.0 tables in canonical order: calls are ordered by (account, Region, service, op, params,
  attempt), bodies by sha256, and rows by primary key, with indexes built last.
- `fingerprint(path, semantic=True)` and `verify(path)` exist.
- Only the volatile columns may differ between two seals of the same responses: scan ids, timestamps, request ids, durations
  and retry counts.

## 6. Work items
### W0 (with the lead)
- Port the PoC to `src/cloudmap/scan/` and the tests to `tests/scan/`.
- Define the `Sweep` protocol and the new gap kinds.
- Make the 127 PoC tests pass with the network blocked.

### W1: never-fail and read-only hardening
1. **Concurrency.** Workers per (account, Region): about 32 in total and at most 4 per account and Region, keeping
   the deterministic order inside each scope. Cap AssumeRole at 50/s and Organizations at half its seed rate.
2. **Supervised single writer thread.** If the writer dies, the scan stops with a resumable work DB. It never hangs.
3. **Live progress line and ETA.** When the time budget runs out, the remaining units become skipped "not reached (time budget)",
   and the scan still seals.
4. **Startup checks.** Python ≥3.12 and SQLite ≥3.37.
   - The default work dir is `~/.cache/cloudmap/work`, on the Linux filesystem.
   - A work dir or output on drvfs (`/mnt/[a-z]/`) gets a **warning** in the banner ("0600 cannot be enforced here"),
     never a refusal. D6: the repo stays on `/mnt/c`.
   - Files are 0600 in a 0700 dir wherever the filesystem allows it.
5. **Exit codes.** 0 when sealed, 2 for unusable input, and 3 only with `--strict`. Put a banner on stdout and in the `scan` table
   listing gaps, `client_side_only` principals and enabled gates.
6. **`--plan`.** Run org discovery, then print every remaining (account, Region, op) and its IAM action. Make no other calls.
7. **SourceIdentity `cloudmap-<operator>-<run>`** on every AssumeRole. If AssumeRole is denied, retry once without it and record
   that in `access_session`. A missing tag must never cost an account.
8. **SCP Region probe.** Evaluate org SCPs (deny on `aws:RequestedRegion`) to predict denied Regions. Probe once per
   (policy chain, Region), or per account when the deny has other conditions. If the deny is confirmed, mark the remaining units skipped with the gap `scp_denied_region`, naming the
   policy ARN.
9. **Partial Organizations access.** If the tree is readable but `ListPolicies` or `DescribePolicy` is denied, record a guardrail gap
   and continue. If DescribeOrganization is denied, the caller's account becomes an organization of one, with a gap.
10. **Session renewal.** Test renewal at about 45 minutes with an injected clock. If renewal fails, that principal's remaining units
    fall back to the next principal or become gaps.
11. **SAR CI check (`test_core_sar.py`).** Vendor a snapshot of AWS's Service Authorization Reference as data, then map each allowlisted
    (service, op) to its IAM action. The access level must be List or Read, except for the documented exceptions.
12. **Hard-deny list.** Complete it from `00-common.md` R1. Also deny `ssm:GetParameter*` when `WithDecryption=true`, by checking
    the params.
13. **AST test.** Fail if `botocore.session`, `create_client` or `boto3` appears in `src/` outside `engine/sessions.py`.
14. **`tools/gen_policy.py`.** Generate `deploy/iam/cloudmap-readonly.json` from the compiled allowlist: `SecurityAudit` plus the missing
    read actions, with an explicit Deny of the hard-deny list.
15. **More redaction rules.** SNS email and SMS endpoints (keyed fingerprint), CloudFormation stack parameters, and ECS task-definition
    container environment values.
16. **Canary grep.** Plant canary secrets in the estate, then grep every output (work DB, inventory, export, logs). Zero hits are allowed.
17. **Permission matrix.** Add the 16 scenarios below as chaos rules in `fixtures/chaos.py`, with end-to-end tests in `test_core_perm_*.py`.
18. **Notices (R9).** Roll the gaps up into "PERMISSION REQUIRED" lines. Each line gives the IAM action (from the SAR mapping), the
    resource ARN or pattern, the account, the principals tried and how many items it cost. Notices are deduplicated and sorted, and
    printed at the end of the run and in `--json`, plus "TOO LARGE" lines from `source_over_budget`.
19. **Scan phases (R8).** The order is discovery → configuration collection (Tier A, then Tier B) → cheap sweeps → **CloudTrail phase** →
    edges → audit → seal. The CloudTrail phase gets only the time left after the others, and the time budget drops it first.
    W1 delivers the phase slot and the budget plumbing (`--trail-max-pages`, `--trail-max-bytes`); the CloudTrail readers come in W3.

**Do this first, before item 1:** define the `Sweep` protocol and the gap-kind enum (`00-common.md`), so breadth and links can start against them.

### W3
- **Guard exception for org-trail logs (D7).**
  - The scope is computed from the stored `DescribeTrails` responses only: bucket, prefix and key pattern, as in §3.
  - A test shows that `GetObject` on any other bucket, prefix or suffix is refused before signing.
  - If the trail's KMS key denies decryption, S3 returns AccessDenied or KMS.AccessDenied. Classify that as `denied`, and add
    `kms:Decrypt` on the trail's `KmsKeyId` to the notice. The client never calls `kms:Decrypt` itself.
- **SSO downscoping.** If the permission-set role can assume a read-only role (its own role, or `cloudmap-readonly`), chain into it with
  the session policy. Otherwise keep `client_side_only` and put it in the banner.
- **`--encrypt-to <age recipient>`** (pyrage) writes `<org>-<scan>.cmap.age`. `--export` writes JSON lines, encrypted to the same recipients.
- **`--secret-scan`** (opt-in): scan user data and env markers in memory only, and stamp a banner on every output. Code is never stored.

### W4
- Run a 200-account moto scale test (reuse `docs/working/build/quality-release/exp_moto_scale.py`).
- Measure calls per second against the target of about 1.4M calls in a working day.
- Decide between standard and adaptive retry mode.

## 7. Permission matrix
Every scenario must seal and exit 0, and every gap must name the principal(s), the action and the error code.

| # | Scenario | Expected |
|---|---|---|
| 1 | Only `sts:GetCallerIdentity` works | Sealed inventory; every call is `blind_access_denied` or the account is unreachable |
| 2 | ViewOnlyAccess only (no `Get*Policy`) | Resources present; policies are `partial_capture`; edges that need a policy show a gap |
| 3 | SecurityAudit only | Everything that policy allows; the rest are gaps |
| 4 | Member-account caller with no Organizations access | Organization of one, plus a gap |
| 5 | Tree readable, `ListPolicies` denied | Guardrail gap; SCP effects "not evaluated" |
| 6 | Member role missing, or trust mismatch, in 1 of 3 accounts | That account is `unreachable_account` with every principal tried; the others are complete |
| 7 | Role denied S3, SSO allowed | S3 read through SSO, with provenance; no gap |
| 8 | An SCP denies a Region | One probe, then `scp_denied_region` |
| 9 | ListRegions denied, or ListRegions and DescribeRegions both denied | DescribeRegions fallback, or the configured list marked assumed |
| 10 | A bucket policy denies detail calls on one bucket | That bucket is partial; the others are complete |
| 11 | A KMS key policy denies DescribeKey | The key is listed and marked partial |
| 12 | Trust doesn't allow SourceIdentity | Retried without it, and recorded |
| 13 | A throttling storm and a short budget | Back-off, then "not reached (time budget)"; the scan seals |
| 14 | A session expires and renewal fails | Fallback to the next principal, or gaps |
| 15 | SIGKILL mid-scan | `--resume` produces the same inventory |
| 16 | Config, Resource Explorer or CloudTrail denied | `source_unavailable`; reconciliation "unknown" (the breadth agent asserts this) |
