-- org-deploy tables in the sealed inventory (<org>-<scan_id>.cmap.sqlite). SQLite 3.37 features only:
-- STRICT tables (3.37.0), json_extract/json_each, no '->>' / JSONB / unixepoch() / RIGHT JOIN / concat().
-- Every row carries partition, org_id ('standalone' for an organization of one) and account_id.

CREATE TABLE IF NOT EXISTS scanner_identity (          -- one row per scan: who scanned, how, with what
  scan_id            TEXT NOT NULL PRIMARY KEY,
  partition          TEXT NOT NULL,
  org_id             TEXT NOT NULL,                     -- o-... | 'standalone' | 'unknown' (member, org unreadable)
  org_mode           TEXT NOT NULL CHECK (org_mode IN ('organization','standalone','member_only','unknown')),
  caller_arn_fp      TEXT NOT NULL,                     -- keyed HMAC of the operator ARN (raw ARN never stored)
  caller_type        TEXT NOT NULL,                     -- sso_role | assumed_role | instance_profile | iam_user
  source_identity    TEXT NOT NULL,                     -- cloudmap-<operator>-<run8> exactly as sent to STS
  session_name_tmpl  TEXT NOT NULL,                     -- cm-<kind>-<account>-<run8>
  user_agent         TEXT NOT NULL,                     -- cloudmap/<version> read-only
  sts_region         TEXT NOT NULL,                     -- regional endpoint used for every AssumeRole
  hub_role_arn       TEXT,                              -- NULL in standalone mode
  mgmt_role_arn      TEXT,
  member_role_name   TEXT NOT NULL,
  policy_bundle_sha  TEXT NOT NULL,                     -- sha256 of generated policies this cloudmap version expects
  template_version   TEXT NOT NULL,
  flags_json         TEXT NOT NULL DEFAULT '{}',        -- canonical JSON: opt-in flags, fallback flag, scope
  started_at         TEXT NOT NULL,
  ended_at           TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS access_path (               -- LZ-6: exactly one row per known account
  scan_id            TEXT NOT NULL,
  partition          TEXT NOT NULL,
  org_id             TEXT NOT NULL,
  account_id         TEXT NOT NULL,
  account_state      TEXT NOT NULL,                     -- ACTIVE | SUSPENDED | PENDING_CLOSURE | CLOSED | INVITED
  joined_method      TEXT,                              -- CREATED | INVITED
  method             TEXT NOT NULL CHECK (method IN ('member_role','mgmt_role','hub_self','standalone_direct',
                                                     'bootstrap_fallback','none')),
  role_arn           TEXT,
  status             TEXT NOT NULL CHECK (status IN ('ok','no_role_or_trust_mismatch','hub_scp_blocks_assume',
                        'member_rcp_blocks_assume','hub_policy_missing_target','hub_boundary_blocks_assume',
                        'session_policy_blocks_assume','vpce_policy_blocks_assume','sts_region_disabled',
                        'source_credentials_expired','throttled','session_token_too_large','error',
                        'skipped_suspended','skipped_closed','skipped_pending_closure','skipped_by_config',
                        'skipped_by_tag','not_in_scope')),
  deny_policy_type   TEXT,                              -- from the AccessDenied message when AWS names it
  deny_policy_arn    TEXT,
  stackset_status    TEXT,                              -- e.g. 'CURRENT/SUCCEEDED', 'OUTDATED/FAILED:<reason>'
  template_version   TEXT,                              -- role tag cloudmap:template-version (if readable)
  policy_drift       TEXT CHECK (policy_drift IN ('none','missing_actions','extra_risky_actions',
                                                  'trust_drift','unknown')),
  session_policy_sha TEXT,                              -- bootstrap fallback only
  first_attempt_at   TEXT,
  assumed_at         TEXT,
  refreshes          INTEGER NOT NULL DEFAULT 0,
  evidence_call_id   INTEGER,                           -- api_call row of the last AssumeRole attempt
  gap_id             INTEGER,                           -- gap row when status <> 'ok'
  PRIMARY KEY (scan_id, account_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS region_status (             -- LZ-6: account x Region, never 'empty' for a blind cell
  scan_id            TEXT NOT NULL,
  partition          TEXT NOT NULL,
  org_id             TEXT NOT NULL,
  account_id         TEXT NOT NULL,
  region             TEXT NOT NULL,
  opt_status         TEXT NOT NULL,                     -- ENABLED | ENABLED_BY_DEFAULT | DISABLED | ENABLING | DISABLING
  opt_source         TEXT NOT NULL,                     -- account:ListRegions | ec2:DescribeRegions | config
  scp_prediction     TEXT NOT NULL CHECK (scp_prediction IN ('ALLOW','PARTIAL','DENY','CONDITIONAL','UNKNOWN')),
  scp_chain_key      TEXT,                              -- hash(policy ids per level + referenced key values)
  denied_actions     INTEGER NOT NULL DEFAULT 0,
  allowed_actions    INTEGER NOT NULL DEFAULT 0,
  probe_action       TEXT,                              -- e.g. ec2:DescribeAvailabilityZones
  probe_status       TEXT CHECK (probe_status IN ('ok','scp_denied','rcp_denied','denied_other','not_probed',
                                                  'inherited_from_chain','error')),
  probe_call_id      INTEGER,
  deny_policy_arn    TEXT,
  scan_mode          TEXT NOT NULL CHECK (scan_mode IN ('full','partial_scp','blind_scp','blind_disabled',
                                                        'skipped_config','not_scanned_account')),
  PRIMARY KEY (scan_id, account_id, region)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS access_session (            -- every STS AssumeRole the scan made (initial + refresh)
  scan_id            TEXT NOT NULL,
  account_id         TEXT NOT NULL,
  seq                INTEGER NOT NULL,
  role_arn           TEXT NOT NULL,
  session_name       TEXT NOT NULL,
  issued_at          TEXT NOT NULL,
  expires_at         TEXT NOT NULL,
  sts_endpoint       TEXT NOT NULL,
  request_id         TEXT,
  token_utilization  INTEGER,                           -- SessionTokenUtilization (%)
  PRIMARY KEY (scan_id, account_id, seq)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS ix_access_path_status ON access_path(scan_id, status);
CREATE INDEX IF NOT EXISTS ix_region_status_mode ON region_status(scan_id, scan_mode);

-- doctor runs are NOT scans: they go to ~/.local/state/cloudmap/doctor/<org>-<ts>.json (0600), never into an
-- inventory. Removal plans are printed, never executed.
