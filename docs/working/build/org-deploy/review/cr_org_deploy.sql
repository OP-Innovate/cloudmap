-- Change request CR-OD-1..3 against inventory schema 1.0 (owned by the inventory part).
-- Replaces org-deploy/sql/org_deploy.sql. Rules followed: STRICT, rowid tables (no WITHOUT ROWID), no scan_id
-- column (one file per scan), TEXT PKs NOT NULL, schema expressions only json_valid()/length()/GLOB, no ->>.
CREATE TABLE access_path (
  account_id            TEXT NOT NULL CHECK (length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'),
  partition             TEXT NOT NULL,
  org_id                TEXT NOT NULL,
  role_arn              TEXT NOT NULL,       -- '' for the caller's own credentials (method 'caller')
  hop                   INTEGER NOT NULL DEFAULT 2 CHECK (hop IN (0,1,2)),   -- 0 caller, 1 hub, 2 target
  method                TEXT NOT NULL CHECK (method IN ('hub','member_role','hub_self','mgmt_role','standalone_role',
                                                         'caller','bootstrap_fallback','none')),
  status                TEXT NOT NULL CHECK (status IN ('ok','denied','no_role','trust_mismatch','no_role_or_trust_mismatch',
                                                         'expired','throttled','error','not_attempted','skipped')),
  reason                TEXT CHECK (reason IS NULL OR reason IN ('hub_scp_blocks_assume','member_rcp_blocks_assume',
                          'hub_policy_missing_target','hub_boundary_blocks_assume','session_policy_blocks_assume',
                          'vpce_policy_blocks_assume','role_trust_denies','sts_region_disabled','sts_region_token_invalid',
                          'source_credentials_expired','session_token_too_large','skipped_suspended','skipped_closed',
                          'skipped_pending_closure','skipped_pending_activation','skipped_by_config','skipped_by_tag',
                          'not_in_scope','mgmt_role_declined','invited_without_role','stackset_instance_failed',
                          'hub_recreated_trust_stale','bootstrap_not_allowed')),
  error_code            TEXT,
  error_message         TEXT,                -- redacted (account ids kept, ARNs of operator sessions fingerprinted)
  deny_policy_type      TEXT CHECK (deny_policy_type IS NULL OR deny_policy_type IN ('service control','resource control',
                          'identity-based','resource-based','session','permissions boundary','VPC endpoint','role trust')),
  deny_policy_arn       TEXT,
  sts_region            TEXT,
  session_name          TEXT,
  session_policy_sha256 TEXT,
  session_tags          TEXT CHECK (session_tags IS NULL OR json_valid(session_tags)),
  stackset_status       TEXT,                -- 'CURRENT/SUCCEEDED' | 'OUTDATED/FAILED' | 'INOPERABLE/...' | 'absent' | NULL
  template_version      TEXT,
  policy_drift          TEXT CHECK (policy_drift IS NULL OR policy_drift IN ('none','missing_actions','extra_risky_actions','trust_drift','unknown')),
  first_attempt_at      TEXT,
  assumed_at            TEXT,
  assumed_n             INTEGER NOT NULL DEFAULT 0,
  call_id               INTEGER,             -- api_call row of the last AssumeRole (body_form 'none': credentials never stored)
  gap_kind              TEXT,
  gap_subject           TEXT,
  CHECK (status <> 'ok' OR reason IS NULL),
  CHECK (reason IS NULL OR reason NOT GLOB 'skipped_*' OR status = 'skipped'),
  CHECK (status <> 'skipped' OR reason GLOB 'skipped_*' OR reason IN ('not_in_scope','mgmt_role_declined','bootstrap_not_allowed')),
  PRIMARY KEY (account_id, role_arn)
) STRICT;

CREATE TABLE region_status (
  account_id              TEXT NOT NULL,
  partition               TEXT NOT NULL,
  org_id                  TEXT NOT NULL,
  region                  TEXT NOT NULL,
  opt_status              TEXT NOT NULL CHECK (opt_status IN ('ENABLED_BY_DEFAULT','ENABLED','ENABLING','DISABLING','DISABLED','UNKNOWN')),
  source                  TEXT NOT NULL CHECK (source IN ('account:ListRegions','ec2:DescribeRegions','assumed')),
  scannable               INTEGER NOT NULL CHECK (scannable IN (0,1)),
  scp_denied              INTEGER CHECK (scp_denied IS NULL OR scp_denied IN (0,1)),
  scp_prediction          TEXT NOT NULL CHECK (scp_prediction IN ('ALLOW','PARTIAL','DENY','CONDITIONAL','UNKNOWN','EXEMPT')),
  scp_chain_key           TEXT,
  scp_denied_actions      INTEGER NOT NULL DEFAULT 0,
  scp_allowed_actions     INTEGER NOT NULL DEFAULT 0,
  scp_conditional_actions INTEGER NOT NULL DEFAULT 0,
  probe_action            TEXT,
  probe_status            TEXT CHECK (probe_status IS NULL OR probe_status IN ('ok','scp_denied','rcp_denied','denied_other',
                            'region_disabled','not_probed','inherited_from_chain','error')),
  probe_call_id           INTEGER,
  deny_policy_type        TEXT,
  deny_policy_arn         TEXT,
  scan_mode               TEXT NOT NULL CHECK (scan_mode IN ('full','partial_scp','blind_scp','blind_disabled','skipped_config','not_scanned_account')),
  call_id                 INTEGER,
  CHECK (scannable = (scan_mode IN ('full','partial_scp'))),
  CHECK (scan_mode <> 'blind_disabled' OR opt_status IN ('DISABLED','DISABLING','ENABLING')),
  PRIMARY KEY (account_id, region)
) STRICT;

CREATE TABLE access_session (
  account_id          TEXT NOT NULL,
  partition           TEXT NOT NULL,
  org_id              TEXT NOT NULL,
  seq                 INTEGER NOT NULL,      -- 0 = initial AssumeRole, 1.. = refreshes
  kind                TEXT NOT NULL CHECK (kind IN ('hub','acct','mgmt','boot','doc')),
  role_arn            TEXT NOT NULL,
  session_name        TEXT NOT NULL CHECK (length(session_name) BETWEEN 2 AND 64),
  access_key_id       TEXT NOT NULL CHECK (access_key_id GLOB 'ASIA*'),   -- not secret; SecretAccessKey/SessionToken never stored
  issued_at           TEXT NOT NULL,
  expires_at          TEXT NOT NULL,
  sts_endpoint        TEXT NOT NULL,
  request_id          TEXT,
  token_utilization   INTEGER CHECK (token_utilization IS NULL OR token_utilization BETWEEN 0 AND 100),
  call_id             INTEGER,
  PRIMARY KEY (account_id, seq)
) STRICT;
