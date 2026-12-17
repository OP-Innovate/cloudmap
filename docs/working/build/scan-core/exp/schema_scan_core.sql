-- scan-core working + coverage tables. SQLite 3.37 floor: STRICT ok; no ->, ->>, unixepoch(), format(), jsonb.
PRAGMA foreign_keys = ON;
CREATE TABLE scan_stage (
  scan_id TEXT NOT NULL, stage TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','running','done','failed','interrupted')),
  started_at TEXT, finished_at TEXT, attempt INTEGER NOT NULL DEFAULT 0, detail TEXT,
  PRIMARY KEY (scan_id, stage)) STRICT;
CREATE TABLE scan_task (
  task_id INTEGER PRIMARY KEY, scan_id TEXT NOT NULL, scope_key TEXT NOT NULL,
  partition TEXT NOT NULL, org_id TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL,
  collector TEXT NOT NULL, operation TEXT NOT NULL, item_key TEXT NOT NULL DEFAULT '',
  parent_task INTEGER REFERENCES scan_task(task_id), priority INTEGER NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('pending','running','done','failed','skipped','deferred')),
  attempts INTEGER NOT NULL DEFAULT 0, not_before TEXT, outcome TEXT, error_code TEXT,
  pages INTEGER NOT NULL DEFAULT 0, items INTEGER, started_at TEXT, finished_at TEXT,
  UNIQUE (scan_id, account_id, region, collector, operation, item_key)) STRICT;
CREATE INDEX scan_task_ready ON scan_task(scan_id, state, priority, task_id);
CREATE INDEX scan_task_scope ON scan_task(scope_key, state);
CREATE TABLE api_call (
  call_id INTEGER PRIMARY KEY, task_id INTEGER NOT NULL REFERENCES scan_task(task_id),
  partition TEXT NOT NULL, org_id TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL,
  service TEXT NOT NULL, operation TEXT NOT NULL, page INTEGER NOT NULL, attempt INTEGER NOT NULL,
  params TEXT NOT NULL, http_status INTEGER, request_id TEXT, error_code TEXT,
  body_sha256 TEXT, committed INTEGER NOT NULL DEFAULT 0 CHECK (committed IN (0,1)),
  UNIQUE (task_id, page, attempt)) STRICT;
CREATE TABLE body_blob (sha256 TEXT PRIMARY KEY, zbody BLOB NOT NULL, raw_len INTEGER NOT NULL) STRICT;
CREATE TABLE collection_attempt (
  partition TEXT NOT NULL, org_id TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL,
  collector TEXT NOT NULL, operation TEXT NOT NULL, resource_type TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok','empty','access_denied','region_disabled','not_enabled','throttled','error',
    'skipped_denied_by_policy','skipped_excluded','skipped_opt_in','skipped_dependency','unsupported','summarized','partial','unscanned')),
  item_count INTEGER, pages INTEGER NOT NULL DEFAULT 0, attempts INTEGER NOT NULL DEFAULT 1,
  items_denied INTEGER NOT NULL DEFAULT 0, items_error INTEGER NOT NULL DEFAULT 0, items_absent INTEGER NOT NULL DEFAULT 0,
  error_code TEXT, error_message_redacted TEXT, deny_policy_type TEXT, deny_policy_arn TEXT,
  first_call_id INTEGER, last_call_id INTEGER, started_at TEXT NOT NULL, finished_at TEXT NOT NULL,
  accepted_exception TEXT, collector_version TEXT NOT NULL,
  CHECK ((status IN ('ok','empty','summarized','partial')) = (item_count IS NOT NULL)),
  PRIMARY KEY (partition, org_id, account_id, region, collector, operation)) STRICT;
CREATE TABLE region_status (
  partition TEXT NOT NULL, org_id TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL,
  opt_status TEXT, opt_source TEXT, scp_prediction TEXT, scp_chain_hash TEXT,
  probe_status TEXT, probe_call_id INTEGER, deny_policy_type TEXT, deny_policy_arn TEXT,
  decision TEXT NOT NULL CHECK (decision IN ('scan','skip_denied_by_policy','skip_disabled','skip_excluded','skip_unreachable')),
  PRIMARY KEY (partition, org_id, account_id, region)) STRICT;
CREATE TABLE access_path (
  partition TEXT NOT NULL, org_id TEXT NOT NULL, account_id TEXT NOT NULL, hop INTEGER NOT NULL,
  principal_arn TEXT, role_arn TEXT, kind TEXT NOT NULL CHECK (kind IN ('base','hub','member','mgmt','fallback')),
  session_name TEXT, source_identity TEXT, session_tags TEXT,
  status TEXT NOT NULL CHECK (status IN ('ok','access_denied','region_disabled','error','not_attempted')),
  error_code TEXT, sts_region TEXT, first_ok_at TEXT, refreshes INTEGER NOT NULL DEFAULT 0, session_policy_arns TEXT,
  PRIMARY KEY (partition, org_id, account_id, hop)) STRICT;
