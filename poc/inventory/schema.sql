-- cloudmap inventory schema 1.0 (src/cloudmap/inventory/schema.sql)
-- One sealed, immutable file per scan: <org>-<scan_id>.cmap.sqlite
-- Contract: SQLite 3.37 features only (STRICT needs 3.37.0); runtime floor 3.37.2, because 3.35.0-3.37.1 can corrupt a
-- database when a SAVEPOINT is rolled back under temp_store=MEMORY. No ->/->>, no jsonb, no generated columns,
-- no stored views or triggers, no RIGHT/FULL JOIN, no IS DISTINCT FROM, no ORDER BY inside aggregates.
-- Rowid tables only (no WITHOUT ROWID): DuckDB 2.0.0's sqlite scanner fails count(*) on WITHOUT ROWID tables (+6% size, measured).
-- Every TEXT PRIMARY KEY is declared NOT NULL (STRICT also rejects NULL keys).
-- Every column that holds an api_call id declares REFERENCES api_call(call_id): schema.py derives the seal's
-- renumbering map and verify's foreign-key check from these declarations, so an undeclared call column would be corrupted.
-- Schema expressions use only json_valid(), json_type(), length() and GLOB.
-- JSON columns hold canonical text (cmap-canon/1 = RFC 8785 with exact big integers, see canon.py). A nullable JSON
-- column never holds the text 'null' (top-level JSON null is stored as SQL NULL), so every export line is unambiguous.
-- Table order below is the canonical order used by the seal, the content hash and the JSON lines export.
PRAGMA application_id = 1129136464;   -- 0x434D4150 'CMAP'
PRAGMA user_version   = 1000;         -- major*1000 + minor (1.0)

-- ---------------------------------------------------------------- header
CREATE TABLE meta (
  key   TEXT NOT NULL PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

CREATE TABLE scan (
  scan_id            TEXT NOT NULL PRIMARY KEY CHECK (length(scan_id) = 36),   -- UUIDv7
  org_key            TEXT NOT NULL,          -- short name used in the file name
  partition          TEXT NOT NULL,          -- aws | aws-cn | aws-us-gov | ...
  org_id             TEXT NOT NULL,          -- o-... or 'standalone'
  provider           TEXT NOT NULL DEFAULT 'aws',
  tenant_id          TEXT NOT NULL,          -- = org_id for AWS; reserved for connectors
  mode               TEXT NOT NULL CHECK (mode IN ('organization','standalone','subset')),
  status             TEXT NOT NULL CHECK (status IN ('complete','partial','failed')),
  started_at         TEXT NOT NULL,
  finished_at        TEXT NOT NULL,
  caller_account     TEXT,
  caller_arn_fp      TEXT,                   -- ARN with the session name replaced by a keyed fingerprint
  hub_role_arn       TEXT,
  source_identity_fp TEXT,
  plan_sha256        TEXT NOT NULL,          -- canonical access plan
  policy_sha256      TEXT,                   -- generated scanner policy in force
  config_sha256      TEXT,                   -- cloudmap.toml digest
  tool               TEXT NOT NULL CHECK (json_valid(tool)),   -- versions: cloudmap, python, botocore, sqlite, zlib, collectors
  args               TEXT NOT NULL CHECK (json_valid(args)),
  budget             TEXT CHECK (budget IS NULL OR json_valid(budget)),
  cost_usd           REAL NOT NULL DEFAULT 0,
  exit_code          INTEGER NOT NULL,
  banners            TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(banners))
) STRICT;

-- ---------------------------------------------------------------- organization
CREATE TABLE account (
  account_id         TEXT NOT NULL PRIMARY KEY CHECK (length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'),
  partition          TEXT NOT NULL,
  org_id             TEXT NOT NULL,
  provider           TEXT NOT NULL DEFAULT 'aws',
  tenant_id          TEXT NOT NULL,
  name               TEXT,
  email_fp           TEXT,                   -- hmac-sha256:<kid>:<32 hex> of the local part
  email_domain       TEXT,
  email_env_token    TEXT,                   -- 'prod' from aws+prod-pay@...
  state              TEXT CHECK (state IS NULL OR state IN ('PENDING_ACTIVATION','ACTIVE','SUSPENDED','PENDING_CLOSURE','CLOSED')),
  joined_method      TEXT CHECK (joined_method IS NULL OR joined_method IN ('INVITED','CREATED')),
  joined_at          TEXT,
  parent_id          TEXT,                   -- r-... or ou-...
  paths              TEXT CHECK (paths IS NULL OR json_valid(paths)),
  is_management      INTEGER NOT NULL DEFAULT 0 CHECK (is_management IN (0,1)),
  is_delegated_admin INTEGER NOT NULL DEFAULT 0 CHECK (is_delegated_admin IN (0,1)),
  in_scope           INTEGER NOT NULL CHECK (in_scope IN (0,1)),
  reachability       TEXT NOT NULL CHECK (reachability IN ('ok','no_role','trust_mismatch','denied','suspended','closed','skipped','not_attempted','error')),
  tags               TEXT CHECK (tags IS NULL OR json_valid(tags)),
  uid                TEXT                    -- AWS::Organizations::Account row; NULL when standalone
) STRICT;

CREATE TABLE region_status (               -- CR-OD-2 (org-deploy) adopted
  account_id              TEXT NOT NULL REFERENCES account(account_id),
  partition               TEXT NOT NULL,
  org_id                  TEXT NOT NULL,      -- o-... or 'standalone' (every scoped row carries partition and org)
  region                  TEXT NOT NULL,
  opt_status              TEXT NOT NULL CHECK (opt_status IN ('ENABLED_BY_DEFAULT','ENABLED','ENABLING','DISABLING','DISABLED','UNKNOWN')),
  source                  TEXT NOT NULL CHECK (source IN ('account:ListRegions','ec2:DescribeRegions','assumed')),
  scannable               INTEGER NOT NULL CHECK (scannable IN (0,1)),
  scp_denied              INTEGER CHECK (scp_denied IS NULL OR scp_denied IN (0,1)),
  scp_prediction          TEXT NOT NULL CHECK (scp_prediction IN ('ALLOW','PARTIAL','DENY','CONDITIONAL','UNKNOWN','EXEMPT')),
  scp_chain_key           TEXT,               -- sha256 of the canonical SCP chain that produced the prediction
  scp_denied_actions      INTEGER NOT NULL DEFAULT 0,
  scp_allowed_actions     INTEGER NOT NULL DEFAULT 0,
  scp_conditional_actions INTEGER NOT NULL DEFAULT 0,
  probe_action            TEXT,
  probe_status            TEXT CHECK (probe_status IS NULL OR probe_status IN ('ok','scp_denied','rcp_denied','denied_other',
                            'region_disabled','not_probed','inherited_from_chain','error')),
  probe_call_id           INTEGER REFERENCES api_call(call_id),
  deny_policy_type        TEXT,
  deny_policy_arn         TEXT,
  scan_mode               TEXT NOT NULL CHECK (scan_mode IN ('full','partial_scp','blind_scp','blind_disabled','skipped_config','not_scanned_account')),
  call_id                 INTEGER REFERENCES api_call(call_id),
  CHECK (scannable = (scan_mode IN ('full','partial_scp'))),
  CHECK (scan_mode <> 'blind_disabled' OR opt_status IN ('DISABLED','DISABLING','ENABLING')),
  PRIMARY KEY (account_id, region)
) STRICT;

CREATE TABLE org_node (
  node_id      TEXT NOT NULL PRIMARY KEY,    -- o-..., r-..., ou-..., or a 12-digit account id
  kind         TEXT NOT NULL CHECK (kind IN ('organization','root','ou','account')),
  parent_id    TEXT,
  name         TEXT,
  arn          TEXT,
  path         TEXT,                         -- Organizations Path, e.g. o-x/r-y/ou-y-z/
  depth        INTEGER NOT NULL,
  uid          TEXT REFERENCES resource(uid),
  call_id      INTEGER REFERENCES api_call(call_id),
  json_pointer TEXT
) STRICT;

CREATE TABLE org_policy (
  policy_id      TEXT NOT NULL PRIMARY KEY,
  policy_type    TEXT NOT NULL,              -- SERVICE_CONTROL_POLICY, RESOURCE_CONTROL_POLICY, TAG_POLICY, ...
  name           TEXT,
  aws_managed    INTEGER NOT NULL CHECK (aws_managed IN (0,1)),
  read_status    TEXT NOT NULL CHECK (read_status IN ('ok','denied','error','not_attempted')),
  content_sha256 TEXT,                       -- of the canonical document; NULL unless read_status = 'ok'
  uid            TEXT REFERENCES resource(uid),
  call_id        INTEGER REFERENCES api_call(call_id)
) STRICT;

CREATE TABLE org_policy_target (
  policy_id   TEXT NOT NULL REFERENCES org_policy(policy_id),
  target_id   TEXT NOT NULL,
  target_kind TEXT NOT NULL CHECK (target_kind IN ('ROOT','ORGANIZATIONAL_UNIT','ACCOUNT')),
  call_id     INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (policy_id, target_id)
) STRICT;

CREATE TABLE org_delegated_admin (
  account_id            TEXT NOT NULL,
  service_principal     TEXT NOT NULL,
  delegation_enabled_at TEXT,
  call_id               INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (account_id, service_principal)
) STRICT;

CREATE TABLE org_trusted_service (
  service_principal TEXT NOT NULL PRIMARY KEY,
  enabled_at        TEXT,
  call_id           INTEGER REFERENCES api_call(call_id)
) STRICT;

CREATE TABLE org_effective_policy (
  account_id  TEXT NOT NULL,
  policy_type TEXT NOT NULL,
  read_status TEXT NOT NULL CHECK (read_status IN ('ok','denied','error','not_attempted','not_applicable')),
  content     TEXT CHECK (content IS NULL OR json_valid(content)),
  call_id     INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (account_id, policy_type)
) STRICT;

CREATE TABLE landing_zone_evidence (
  engine       TEXT NOT NULL CHECK (engine IN ('control_tower','lza','aft','custom','hand_built','unknown')),
  signal       TEXT NOT NULL,
  subject      TEXT NOT NULL,                -- 'org', an account id or a uid
  strength     TEXT NOT NULL CHECK (strength IN ('hint','definitive')),
  call_id      INTEGER REFERENCES api_call(call_id),
  json_pointer TEXT,
  detail       TEXT CHECK (detail IS NULL OR json_valid(detail)),
  PRIMARY KEY (engine, signal, subject)
) STRICT;

CREATE TABLE access_path (                 -- CR-OD-1 (org-deploy) adopted
  account_id            TEXT NOT NULL CHECK (length(account_id) = 12 AND account_id NOT GLOB '*[^0-9]*'),
  partition             TEXT NOT NULL,
  org_id                TEXT NOT NULL,      -- o-... or 'standalone' (every scoped row carries partition and org)
  role_arn              TEXT NOT NULL,      -- '' for the caller's own credentials (method 'caller')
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
  error_message         TEXT,               -- Redacted (account ids kept, operator session names fingerprinted)
  deny_policy_type      TEXT CHECK (deny_policy_type IS NULL OR deny_policy_type IN ('service control','resource control',
                          'identity-based','resource-based','session','permissions boundary','VPC endpoint','role trust')),
  deny_policy_arn       TEXT,
  sts_region            TEXT,
  session_name          TEXT,               -- only names cloudmap generated; an operator's own session name is fingerprinted
  session_policy_sha256 TEXT,
  session_tags          TEXT CHECK (session_tags IS NULL OR json_valid(session_tags)),
  stackset_status       TEXT,               -- 'CURRENT/SUCCEEDED' | 'OUTDATED/FAILED' | 'INOPERABLE/...' | 'absent' | NULL
  template_version      TEXT,
  policy_drift          TEXT CHECK (policy_drift IS NULL OR policy_drift IN ('none','missing_actions','extra_risky_actions','trust_drift','unknown')),
  first_attempt_at      TEXT,
  assumed_at            TEXT,
  assumed_n             INTEGER NOT NULL DEFAULT 0,
  call_id               INTEGER REFERENCES api_call(call_id),   -- last AssumeRole (body_form 'none': credentials never stored)
  gap_kind              TEXT,
  gap_subject           TEXT,
  CHECK (status <> 'ok' OR reason IS NULL),
  CHECK (reason IS NULL OR reason NOT GLOB 'skipped_*' OR status = 'skipped'),
  CHECK (status <> 'skipped' OR reason GLOB 'skipped_*' OR reason IN ('not_in_scope','mgmt_role_declined','bootstrap_not_allowed')),
  PRIMARY KEY (account_id, role_arn)
) STRICT;

CREATE TABLE access_session (              -- CR-OD-3 (org-deploy) adopted: one row per AssumeRole issue or refresh
  account_id        TEXT NOT NULL,
  partition         TEXT NOT NULL,
  org_id            TEXT NOT NULL,
  seq               INTEGER NOT NULL,       -- 0 = initial AssumeRole, 1.. = refreshes
  kind              TEXT NOT NULL CHECK (kind IN ('hub','acct','mgmt','boot','doc')),
  role_arn          TEXT NOT NULL,
  session_name      TEXT NOT NULL CHECK (length(session_name) BETWEEN 2 AND 64),
  access_key_id     TEXT NOT NULL CHECK (access_key_id GLOB 'ASIA*'),   -- an identifier, not a secret; SecretAccessKey/SessionToken never stored
  issued_at         TEXT NOT NULL,
  expires_at        TEXT NOT NULL,
  sts_endpoint      TEXT NOT NULL,
  request_id        TEXT,
  token_utilization INTEGER CHECK (token_utilization IS NULL OR token_utilization BETWEEN 0 AND 100),
  call_id           INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (account_id, seq)
) STRICT;

-- ---------------------------------------------------------------- evidence tier
CREATE TABLE body (
  body_id INTEGER PRIMARY KEY,               -- renumbered in sha256 order at seal
  sha256  TEXT NOT NULL UNIQUE,              -- of the canonical, redacted JSON text (never of compressed bytes)
  raw_len INTEGER NOT NULL,
  codec   TEXT NOT NULL CHECK (codec IN ('identity','zlib')),
  data    BLOB NOT NULL
) STRICT;

CREATE TABLE api_call (
  call_id            INTEGER PRIMARY KEY,    -- 1..N in canonical order at seal
  provider           TEXT NOT NULL DEFAULT 'aws',
  tenant_id          TEXT NOT NULL,
  account_id         TEXT NOT NULL,
  partition          TEXT NOT NULL,
  org_id             TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region             TEXT NOT NULL,          -- 'global' for global endpoints
  service            TEXT NOT NULL,          -- botocore service name
  operation          TEXT NOT NULL,
  iam_action         TEXT NOT NULL,
  protocol           TEXT NOT NULL CHECK (protocol IN ('json','rest-json','rest-xml','query','ec2','smithy-rpc-v2-cbor','other')),
  params             TEXT NOT NULL CHECK (json_valid(params)),   -- canonical, redacted, pagination token removed
  page_token_fp      TEXT,                   -- first 16 hex of sha256(input token)
  first_page_call_id INTEGER REFERENCES api_call(call_id),
  page_no            INTEGER NOT NULL DEFAULT 0,
  http_status        INTEGER,
  request_id         TEXT,
  outcome            TEXT NOT NULL CHECK (outcome IN ('ok','error')),
  error_code         TEXT,
  error_kind         TEXT CHECK (error_kind IS NULL OR error_kind IN ('absent','access_denied','throttled','not_found','opt_in_required','not_enabled','unsupported','validation','expired_token','server','network','other')),
                                             -- 'absent' = an error code the collector manifest declares as "setting not configured"
                                             -- (NoSuchBucketPolicy, ResourceNotFoundException on GetPolicy ...); coverage counts it as clean
  error_message      TEXT,
  deny_policy_type   TEXT,
  deny_policy_arn    TEXT,
  retries            INTEGER NOT NULL DEFAULT 0,
  started_at         TEXT NOT NULL,
  duration_ms        INTEGER NOT NULL,
  body_form          TEXT NOT NULL CHECK (body_form IN ('wire_json','parsed_xml','parsed_other','empty','none')),
  body_id            INTEGER REFERENCES body(body_id),
  unmodeled          TEXT CHECK (unmodeled IS NULL OR json_valid(unmodeled)),
  parse_note         TEXT,
  collector          TEXT NOT NULL,
  collector_version  TEXT NOT NULL
) STRICT;

CREATE TABLE redaction (
  call_id      INTEGER NOT NULL REFERENCES api_call(call_id),
  part         TEXT NOT NULL CHECK (part IN ('params','body','error_message')),
  json_pointer TEXT NOT NULL,
  rule_id      TEXT NOT NULL,
  kind         TEXT NOT NULL CHECK (kind IN ('secret','pii','network_secret','marker_collision')),
  fp           TEXT,                         -- hmac-sha256:<kid>:<32 hex>
  len_bucket   TEXT NOT NULL CHECK (len_bucket IN ('0','1-7','8-15','16-31','32-63','64-127','128+')),
  PRIMARY KEY (call_id, part, json_pointer)
) STRICT;

-- ---------------------------------------------------------------- resource tier (AWS Config item shape)
CREATE TABLE resource (
  uid                TEXT NOT NULL PRIMARY KEY,   -- <type>|<partition>|<account>|<region>|<id parts>, parts %-escaped
  provider           TEXT NOT NULL DEFAULT 'aws',
  tenant_id          TEXT NOT NULL,              -- org id (or 'standalone'); reserved for connectors
  partition          TEXT NOT NULL,
  account_id         TEXT NOT NULL,              -- owner; 'aws' for AWS-owned placeholders
  org_id             TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region             TEXT NOT NULL,
  resource_type      TEXT NOT NULL,
  id_parts           TEXT NOT NULL CHECK (json_valid(id_parts) AND json_type(id_parts) = 'array'),
  primary_id         TEXT NOT NULL,
  arn                TEXT,
  unique_id          TEXT,                       -- generation id: RoleId, UserId, bucket CreationDate, ...
  name               TEXT,
  parent_uid         TEXT,
  capture_status     TEXT NOT NULL CHECK (capture_status IN ('recorded','partial','discovered_only','referenced_only','summarized','failed')),
  placeholder_reason TEXT CHECK (placeholder_reason IS NULL OR placeholder_reason IN ('other_account_unscanned','other_account_not_found','aws_managed','service_principal','outside_org','dangling','deleted_principal_id','not_enumerable')),
  iac_status         TEXT NOT NULL DEFAULT 'unknown',
  discovered_by      TEXT NOT NULL CHECK (json_valid(discovered_by)),
  configuration      TEXT CHECK (configuration IS NULL OR json_valid(configuration)),
  supplementary      TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(supplementary)),
  tags               TEXT CHECK (tags IS NULL OR json_valid(tags)),
  availability_zone  TEXT,
  az_id              TEXT,
  created_at         TEXT,
  captured_at        TEXT NOT NULL,
  config_sha256      TEXT NOT NULL,              -- sha256 of canonical {configuration, supplementary, tags}; computed by the writer
  stable_sha256      TEXT NOT NULL,              -- same, after removing type_map.volatile_pointers (RoleLastUsed ...); feeds state_sha256 and diff
  collector          TEXT,
  collector_version  TEXT,
  source_call_id     INTEGER REFERENCES api_call(call_id),
  source_pointer     TEXT
) STRICT;

CREATE TABLE resource_evidence (
  uid          TEXT NOT NULL REFERENCES resource(uid),
  role         TEXT NOT NULL,                -- 'primary' | '<service>:<Operation>' | 'tags' | 'observed_by:<source>'
  call_id      INTEGER REFERENCES api_call(call_id),
  json_pointer TEXT,
  status       TEXT NOT NULL CHECK (status IN ('ok','absent','denied','error','not_applicable','skipped','not_requested')),
  error_code   TEXT,
  PRIMARY KEY (uid, role)
) STRICT;

CREATE TABLE field_status (
  uid          TEXT NOT NULL REFERENCES resource(uid),
  json_pointer TEXT NOT NULL,                -- into the resource row, e.g. /configuration/UserData
  kind         TEXT NOT NULL CHECK (kind IN ('denied','error','not_returned','write_only','inherited','aws_default','summarized','redacted','unmodeled')),
  call_id      INTEGER REFERENCES api_call(call_id),
  detail       TEXT CHECK (detail IS NULL OR json_valid(detail)),
  PRIMARY KEY (uid, json_pointer)
) STRICT;

CREATE TABLE attr (
  uid   TEXT NOT NULL REFERENCES resource(uid),
  key   TEXT NOT NULL,                       -- vpc_id, subnet_id, az_id, sg_id, kms_key_arn, role_arn, public_ip ...
  value TEXT NOT NULL,
  PRIMARY KEY (uid, key, value)
) STRICT;

CREATE TABLE label (
  uid      TEXT NOT NULL REFERENCES resource(uid),
  label    TEXT NOT NULL,                    -- is_default | aws_managed | managed_by:<engine> | clickops:<signal> | ...
  strength TEXT NOT NULL CHECK (strength IN ('hint','definitive')),
  rule_id  TEXT NOT NULL,
  evidence TEXT NOT NULL CHECK (json_valid(evidence)),
  PRIMARY KEY (uid, label)
) STRICT;

CREATE TABLE provenance (
  uid                  TEXT NOT NULL PRIMARY KEY REFERENCES resource(uid),
  created_at           TEXT,
  created_at_source    TEXT NOT NULL CHECK (created_at_source IN ('api_field','cloudtrail_90d','config','unknown')),
  creator_arn_fp       TEXT,
  creator_channel      TEXT CHECK (creator_channel IS NULL OR creator_channel IN ('console','cli','sdk','iac','service','root','unknown')),
  last_changed_at      TEXT,
  last_changed_by_fp   TEXT,
  last_changed_channel TEXT,
  writes_90d           TEXT CHECK (writes_90d IS NULL OR json_valid(writes_90d))
) STRICT;

CREATE TABLE observation (
  uid                 TEXT NOT NULL REFERENCES resource(uid),
  observer_account_id TEXT NOT NULL,
  observer_region     TEXT NOT NULL,
  call_id             INTEGER NOT NULL REFERENCES api_call(call_id),
  json_pointer        TEXT NOT NULL,
  view_kind           TEXT NOT NULL,
  fields              TEXT NOT NULL CHECK (json_valid(fields)),
  conflicts           TEXT CHECK (conflicts IS NULL OR json_valid(conflicts)),
  PRIMARY KEY (uid, observer_account_id, observer_region, call_id, json_pointer)
) STRICT;

-- ---------------------------------------------------------------- facts: edges
CREATE TABLE edge_kind (
  rel         TEXT NOT NULL PRIMARY KEY,
  category    TEXT NOT NULL CHECK (category IN ('containment','network','identity','data','org','share','reference')),
  traversable INTEGER NOT NULL CHECK (traversable IN (0,1)),
  description TEXT NOT NULL
) STRICT;

CREATE TABLE edge (
  src_uid       TEXT NOT NULL REFERENCES resource(uid),
  rel           TEXT NOT NULL REFERENCES edge_kind(rel),
  dst_uid       TEXT NOT NULL REFERENCES resource(uid),
  basis         TEXT NOT NULL CHECK (basis IN ('api','inferred')),
  certainty     TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown')),
  dst_class     TEXT NOT NULL CHECK (dst_class IN ('in_inventory','other_account','aws_managed','service_principal','outside_org','dangling','deleted_principal_id')),
  cross_account INTEGER NOT NULL CHECK (cross_account IN (0,1)),
  confirmed_by  TEXT NOT NULL CHECK (confirmed_by IN ('src','dst','both','none')),
  props         TEXT CHECK (props IS NULL OR json_valid(props)),
  PRIMARY KEY (src_uid, rel, dst_uid)
) STRICT;

CREATE TABLE edge_evidence (
  src_uid      TEXT NOT NULL,
  rel          TEXT NOT NULL,
  dst_uid      TEXT NOT NULL,
  seq          INTEGER NOT NULL,             -- 1..n in (call_id, json_pointer) order
  side         TEXT NOT NULL CHECK (side IN ('src','dst','third')),
  call_id      INTEGER NOT NULL REFERENCES api_call(call_id),
  json_pointer TEXT NOT NULL,
  rule_id      TEXT,                         -- inference rule when edge.basis = 'inferred'
  PRIMARY KEY (src_uid, rel, dst_uid, seq),
  FOREIGN KEY (src_uid, rel, dst_uid) REFERENCES edge(src_uid, rel, dst_uid)
) STRICT;

CREATE TABLE activity (
  account_id   TEXT NOT NULL,
  partition    TEXT NOT NULL,
  org_id       TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region       TEXT NOT NULL,
  event_source TEXT NOT NULL,
  event_name   TEXT NOT NULL,
  n_90d        INTEGER NOT NULL,
  first_seen   TEXT,
  last_seen    TEXT,
  console_n    INTEGER NOT NULL DEFAULT 0,
  cli_n        INTEGER NOT NULL DEFAULT 0,
  sdk_n        INTEGER NOT NULL DEFAULT 0,
  iac_n        INTEGER NOT NULL DEFAULT 0,
  service_n    INTEGER NOT NULL DEFAULT 0,
  root_n       INTEGER NOT NULL DEFAULT 0,
  principals   TEXT CHECK (principals IS NULL OR json_valid(principals)),   -- fingerprinted principals
  PRIMARY KEY (account_id, region, event_source, event_name)
) STRICT;

-- ---------------------------------------------------------------- coverage
CREATE TABLE collection_attempt (
  account_id         TEXT NOT NULL,
  partition          TEXT NOT NULL,
  org_id             TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region             TEXT NOT NULL,
  collector          TEXT NOT NULL,
  resource_type      TEXT NOT NULL DEFAULT '*',
  status             TEXT NOT NULL,          -- see coverage statuses; unknown values count as NOT clean
  items              INTEGER,
  pages              INTEGER,
  calls              INTEGER,
  truncated          INTEGER NOT NULL DEFAULT 0 CHECK (truncated IN (0,1)),
  retries            INTEGER NOT NULL DEFAULT 0,
  items_denied       INTEGER NOT NULL DEFAULT 0,   -- per-item supplementary calls denied (status 'partial' explains itself)
  items_error        INTEGER NOT NULL DEFAULT 0,
  items_absent       INTEGER NOT NULL DEFAULT 0,   -- declared absence, e.g. buckets without a bucket policy (clean)
  error_code         TEXT,
  error_message      TEXT,
  deny_policy_type   TEXT,
  deny_policy_arn    TEXT,
  skip_reason        TEXT CHECK (skip_reason IS NULL OR skip_reason IN ('not_attempted','denied_by_policy','excluded_by_config',
                       'opt_in_region','dependency_failed','account_unreachable','budget_exhausted','side_effect_guard')),
  accepted_exception TEXT CHECK (accepted_exception IS NULL OR json_valid(accepted_exception)),
  started_at         TEXT,
  duration_ms        INTEGER,
  first_call_id      INTEGER REFERENCES api_call(call_id),
  last_call_id       INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (account_id, region, collector, resource_type),
  CHECK (status IN ('ok','ok_empty','partial','summarized','access_denied','region_disabled','region_not_offered',
                    'opt_in_required','not_enabled','not_implemented','throttled','error','skipped'))
) STRICT;

CREATE TABLE operation_coverage (
  account_id       TEXT NOT NULL,
  partition        TEXT NOT NULL,
  org_id           TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region           TEXT NOT NULL,
  service          TEXT NOT NULL,
  operation        TEXT NOT NULL,
  status           TEXT NOT NULL CHECK (status IN ('ok','ok_empty','partial','access_denied','throttled','error','skipped','not_implemented','opt_in_required','not_enabled')),
  calls            INTEGER NOT NULL DEFAULT 0,
  pages            INTEGER NOT NULL DEFAULT 0,
  errors           INTEGER NOT NULL DEFAULT 0,
  first_error_code TEXT,
  skip_reason      TEXT,
  PRIMARY KEY (account_id, region, service, operation)
) STRICT;

CREATE TABLE source_capability (
  account_id TEXT NOT NULL,
  partition  TEXT NOT NULL,
  org_id     TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region     TEXT NOT NULL,
  source     TEXT NOT NULL CHECK (source IN ('resource_explorer','tagging_api','config','cloud_control','cost_explorer',
                                             'cloudtrail_lookup','iam_last_accessed','credential_report','service_quotas')),
  state      TEXT NOT NULL CHECK (state IN ('available','partial','not_enabled','access_denied','not_offered','error','skipped','skipped_side_effect')),
  quality    TEXT CHECK (quality IS NULL OR quality IN ('complete','partial','lower_bound','approximate','billable_only','window_90d')),
  requests   INTEGER NOT NULL DEFAULT 0,
  cost_usd   REAL NOT NULL DEFAULT 0,
  detail     TEXT CHECK (detail IS NULL OR json_valid(detail)),
  PRIMARY KEY (account_id, region, source)
) STRICT;

CREATE TABLE source_observation (
  source        TEXT NOT NULL,
  account_id    TEXT NOT NULL,
  partition     TEXT NOT NULL,
  org_id        TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region        TEXT NOT NULL,
  raw_type      TEXT NOT NULL,
  raw_id        TEXT NOT NULL,
  resource_type TEXT,
  arn           TEXT,
  uid           TEXT REFERENCES resource(uid),
  call_id       INTEGER REFERENCES api_call(call_id),
  json_pointer  TEXT,
  props         TEXT CHECK (props IS NULL OR json_valid(props)),
  PRIMARY KEY (source, account_id, region, raw_type, raw_id)
) STRICT;

CREATE TABLE reconciliation (
  account_id    TEXT NOT NULL,
  partition     TEXT NOT NULL,
  org_id        TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region        TEXT NOT NULL,
  resource_type TEXT NOT NULL,
  collector_n   INTEGER, re_n INTEGER, tagging_n INTEGER, config_n INTEGER, cc_n INTEGER,
  ct_write_n_90d INTEGER, usage_qty REAL,
  verdict       TEXT NOT NULL CHECK (verdict IN ('match','collector_missing_items','second_source_partial','unmodeled_type',
                 'spend_without_collected_resources','spend_in_unscannable_region','activity_without_collector','blind_access_denied')),
  detail        TEXT CHECK (detail IS NULL OR json_valid(detail)),
  PRIMARY KEY (account_id, region, resource_type)
) STRICT;

CREATE TABLE gap (
  kind          TEXT NOT NULL CHECK (kind IN ('unmodeled_type','collector_missing_items','unresolved_reference','partial_capture',
                 'unmodeled_field','blind_access_denied','region_unscannable','spend_without_collected_resources',
                 'activity_without_collector','unreachable_account','not_enumerable','summarized','history_unavailable',
                 'capture_gap','foreign_reference')),
  subject       TEXT NOT NULL,               -- uid | 'account|region|type' | 'service:Operation#/pointer'
  account_id    TEXT,
  partition     TEXT NOT NULL,
  org_id        TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region        TEXT,
  resource_type TEXT,
  severity      TEXT NOT NULL CHECK (severity IN ('blocking','major','minor','info')),
  call_id       INTEGER REFERENCES api_call(call_id),
  detail        TEXT CHECK (detail IS NULL OR json_valid(detail)),
  PRIMARY KEY (kind, subject)
) STRICT;

CREATE TABLE cost_signal (
  account_id    TEXT NOT NULL,
  partition     TEXT NOT NULL,
  org_id        TEXT NOT NULL,                -- o-... or 'standalone' (every scoped row carries partition and org)
  region        TEXT NOT NULL,
  service       TEXT NOT NULL,
  period        TEXT NOT NULL,
  usage_qty     REAL,
  unblended_usd REAL,
  call_id       INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (account_id, region, service, period)
) STRICT;

-- ---------------------------------------------------------------- self-description (copied from the packaged catalog)
CREATE TABLE type_map (
  resource_type           TEXT NOT NULL PRIMARY KEY,
  modeled                 INTEGER NOT NULL CHECK (modeled IN (0,1)),
  id_recipe               TEXT NOT NULL,     -- 'cfn:primaryIdentifier' or 'cloudmap:<recipe>'
  id_props                TEXT NOT NULL CHECK (json_valid(id_props)),
  cc_list                 TEXT CHECK (cc_list IS NULL OR cc_list IN ('direct','parent','none','not_provisionable')),
  config_type             TEXT, re_type TEXT, tagging_type TEXT, ce_service TEXT, cloudtrail_event_source TEXT,
  terraform_type          TEXT, awscc_type TEXT,
  view_name               TEXT,              -- TEMP view created at open, e.g. aws_ec2_instance
  owner_collector         TEXT,              -- the one collector allowed to write recorded rows of this type
  set_pointers            TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(set_pointers)),      -- arrays compared as multisets by diff
  volatile_pointers       TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(volatile_pointers))  -- excluded from stable_sha256 and diff
) STRICT;

-- ---------------------------------------------------------------- reserved for extensions (empty in v1)
CREATE TABLE consent (
  consent_id  TEXT NOT NULL PRIMARY KEY,
  provider    TEXT NOT NULL,
  tenant_id   TEXT NOT NULL,
  scopes      TEXT NOT NULL CHECK (json_valid(scopes)),
  approved_by_fp TEXT NOT NULL,
  approved_at TEXT NOT NULL,
  expires_at  TEXT,
  detail      TEXT CHECK (detail IS NULL OR json_valid(detail))
) STRICT;

CREATE TABLE egress_event (
  seq         INTEGER NOT NULL PRIMARY KEY,
  tier        TEXT NOT NULL CHECK (tier IN ('0b','1','2')),
  destination TEXT NOT NULL,
  purpose     TEXT NOT NULL,
  bytes_out   INTEGER NOT NULL,
  bytes_in    INTEGER NOT NULL,
  approved_by_fp TEXT NOT NULL,
  at          TEXT NOT NULL,
  detail      TEXT CHECK (detail IS NULL OR json_valid(detail))
) STRICT;

CREATE TABLE party_evidence (
  provider     TEXT NOT NULL,                -- 'aws' (attestation snapshot) | connector provider | 'recon'
  tenant_id    TEXT NOT NULL,
  party_key    TEXT NOT NULL,                -- registry/catalog key, or 'unidentified:<principal>'
  kind         TEXT NOT NULL,                -- e.g. 'oidc_subject_policy', 'mfa_enforced', 'attestation'
  observed_at  TEXT NOT NULL,
  value        TEXT NOT NULL CHECK (json_valid(value)),
  source       TEXT NOT NULL,                -- 'connector:<name>' | 'attestation:cloudmap.toml' | 'recon:<tier>'
  call_id      INTEGER REFERENCES api_call(call_id),
  PRIMARY KEY (provider, tenant_id, party_key, kind)
) STRICT;

CREATE TABLE sibling_inventory (
  provider       TEXT NOT NULL,
  tenant_id      TEXT NOT NULL,
  content_sha256 TEXT NOT NULL,
  scan_id        TEXT NOT NULL,
  relation       TEXT NOT NULL CHECK (relation IN ('connector','recon','baseline')),
  PRIMARY KEY (provider, tenant_id, content_sha256)
) STRICT;

-- ---------------------------------------------------------------- indexes (created after the data at seal time)
CREATE INDEX org_node_parent        ON org_node(parent_id);
CREATE INDEX org_policy_target_t    ON org_policy_target(target_id);
CREATE INDEX api_call_scope         ON api_call(account_id, region, service, operation);
CREATE INDEX api_call_body          ON api_call(body_id);
CREATE INDEX resource_type_scope    ON resource(resource_type, account_id, region);
CREATE INDEX resource_scope         ON resource(account_id, region);
CREATE INDEX resource_arn           ON resource(arn);
CREATE INDEX resource_unique        ON resource(unique_id);
CREATE INDEX resource_parent        ON resource(parent_uid);
CREATE INDEX resource_evidence_call ON resource_evidence(call_id);
CREATE INDEX attr_kv                ON attr(key, value);
CREATE INDEX label_label            ON label(label);
CREATE INDEX observation_observer   ON observation(observer_account_id, observer_region);
CREATE INDEX edge_dst               ON edge(dst_uid, rel);
CREATE INDEX edge_evidence_call     ON edge_evidence(call_id);
CREATE INDEX source_observation_uid ON source_observation(uid);
CREATE INDEX gap_scope              ON gap(account_id, region);
