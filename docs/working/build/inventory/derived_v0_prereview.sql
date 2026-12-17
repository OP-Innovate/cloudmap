-- cloudmap derived.db schema 1 (src/cloudmap/inventory/derived.sql)
-- Mutable sidecar in the scan folder, WAL mode. Attaches the sealed inventory read-only as schema "inv"
-- (file:...?mode=ro&immutable=1, or the decrypted memfd). Never writes to the inventory.
-- table_class: rebuildable tables are dropped and rebuilt when their build kind re-runs or the schema moves;
-- durable tables (repro_run, idmap, ledger_event, acceptance history, import_*) are migrated, never dropped.
PRAGMA application_id = 1129136452;   -- 0x434D4144 'CMAD'
PRAGMA user_version   = 1;

CREATE TABLE meta (key TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;

CREATE TABLE inventory_ref (
  alias          TEXT NOT NULL PRIMARY KEY,   -- 'main' | 'baseline' | 'sibling:<provider>:<tenant>'
  content_sha256 TEXT NOT NULL,
  scan_id        TEXT NOT NULL,
  org_key        TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  path_hint      TEXT,                        -- basename only, never an absolute path
  attached_at    TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE build (
  build_id          INTEGER PRIMARY KEY,
  kind              TEXT NOT NULL CHECK (kind IN ('facts','graph','checks','facets','parties','paths','policy','recon0a',
                                                 'terraform','ledger_static','readback','repro_verify','import','diff')),
  table_class       TEXT NOT NULL CHECK (table_class IN ('rebuildable','durable')),
  status            TEXT NOT NULL CHECK (status IN ('running','ok','failed','superseded')),
  inventory_sha256  TEXT NOT NULL,
  baseline_sha256   TEXT,
  tool_version      TEXT NOT NULL,
  rules_version     TEXT,
  generator_version TEXT,
  pins              TEXT CHECK (pins IS NULL OR json_valid(pins)),   -- botocore, providers, cfn schemas, mappings, datasets
  config_sha256     TEXT,
  params            TEXT CHECK (params IS NULL OR json_valid(params)),
  started_at        TEXT NOT NULL,
  finished_at       TEXT
) STRICT;

CREATE TABLE dataset (
  name          TEXT NOT NULL,                -- fsbp_map, cis_5_0_0_map, pathfinding_paths, party_catalog, ip_ranges ...
  version       TEXT NOT NULL,
  sha256        TEXT NOT NULL,
  snapshot_date TEXT,
  source        TEXT,
  PRIMARY KEY (name, version)
) STRICT, WITHOUT ROWID;

CREATE TABLE acceptance (
  acceptance_id TEXT NOT NULL PRIMARY KEY,    -- [[accept]] id in cloudmap.toml
  kind          TEXT NOT NULL CHECK (kind IN ('coverage_gap','finding','ledger','party')),
  selector      TEXT NOT NULL CHECK (json_valid(selector)),
  approver      TEXT NOT NULL,
  reason        TEXT NOT NULL,
  expires_at    TEXT,
  toml_sha256   TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE finding (
  finding_id      TEXT NOT NULL PRIMARY KEY,  -- sha256(check_id|subject|variant)[:32], stable across scans
  build_id        INTEGER NOT NULL REFERENCES build(build_id),
  check_id        TEXT NOT NULL,
  check_version   TEXT NOT NULL,
  status          TEXT NOT NULL CHECK (status IN ('fail','pass','unknown','not_evaluated')),
  severity        TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  certainty       TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown','inconclusive')),
  subject_uid     TEXT,
  account_id      TEXT,
  region          TEXT,
  title           TEXT NOT NULL,
  detail          TEXT CHECK (detail IS NULL OR json_valid(detail)),
  frameworks      TEXT CHECK (frameworks IS NULL OR json_valid(frameworks)),
  score           REAL,
  runtime_context TEXT NOT NULL DEFAULT 'unknown',
  acceptance_id   TEXT REFERENCES acceptance(acceptance_id),
  first_seen_scan TEXT
) STRICT;

CREATE TABLE finding_evidence (
  finding_id   TEXT NOT NULL REFERENCES finding(finding_id),
  seq          INTEGER NOT NULL,
  kind         TEXT NOT NULL CHECK (kind IN ('call','resource','edge','field','coverage','finding','path')),
  call_id      INTEGER,                       -- inv.api_call
  uid          TEXT,                          -- inv.resource
  json_pointer TEXT,
  ref          TEXT,
  note         TEXT,
  PRIMARY KEY (finding_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE check_run (
  build_id             INTEGER NOT NULL REFERENCES build(build_id),
  check_id             TEXT NOT NULL,
  check_version        TEXT NOT NULL,
  evaluated            INTEGER NOT NULL CHECK (evaluated IN (0,1)),
  not_evaluated_reason TEXT,
  n_fail               INTEGER NOT NULL DEFAULT 0,
  n_pass               INTEGER NOT NULL DEFAULT 0,
  n_unknown            INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (build_id, check_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE ledger (
  entry_id      TEXT NOT NULL PRIMARY KEY,    -- sha256(uid|json_pointer)[:32]
  uid           TEXT NOT NULL,
  json_pointer  TEXT NOT NULL,
  setting       TEXT NOT NULL,
  gap_class     TEXT NOT NULL CHECK (gap_class IN ('provider_lag','write_only','create_only','secret','data','kms_key_material',
                 'global_name','managed_by_other_engine','capture_gap','intentional_deviation','not_settable','unmapped','az_mapping','rewrite')),
  fill_strategy TEXT NOT NULL CHECK (fill_strategy IN ('terraform','awscc','cfn_stack','sdk_step','rewrite','manual','not_reproduced')),
  severity      TEXT NOT NULL CHECK (severity IN ('security','functional','cosmetic')),
  status        TEXT NOT NULL CHECK (status IN ('predicted','confirmed','refuted','unverifiable','resolved','accepted')),
  tier          TEXT NOT NULL CHECK (tier IN ('static','readback','repro')),
  reason_code   TEXT NOT NULL,
  detail        TEXT CHECK (detail IS NULL OR json_valid(detail)),
  pins          TEXT NOT NULL CHECK (json_valid(pins)),
  build_id      INTEGER NOT NULL REFERENCES build(build_id),
  acceptance_id TEXT REFERENCES acceptance(acceptance_id)
) STRICT;
CREATE UNIQUE INDEX ledger_setting ON ledger(uid, json_pointer);

CREATE TABLE ledger_event (
  entry_id    TEXT NOT NULL,
  seq         INTEGER NOT NULL,
  at          TEXT NOT NULL,
  from_status TEXT,
  to_status   TEXT NOT NULL,
  build_id    INTEGER NOT NULL REFERENCES build(build_id),
  actor       TEXT NOT NULL,                  -- static | readback | repro:<run_id> | human:<approver>
  note        TEXT,
  PRIMARY KEY (entry_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE tf_address (
  uid              TEXT NOT NULL PRIMARY KEY,
  root_module      TEXT NOT NULL,             -- account id
  owner            TEXT NOT NULL CHECK (owner IN ('aws','awscc','cfn_stack','sdk_step','data','adopt_default','reference_only','excluded')),
  address          TEXT,
  import_identity  TEXT CHECK (import_identity IS NULL OR json_valid(import_identity)),
  file             TEXT,
  line             INTEGER,
  exclusion_reason TEXT,
  build_id         INTEGER NOT NULL REFERENCES build(build_id)
) STRICT, WITHOUT ROWID;
CREATE UNIQUE INDEX tf_address_addr ON tf_address(root_module, address);

CREATE TABLE repro_run (
  run_id                   TEXT NOT NULL PRIMARY KEY,
  target_account           TEXT NOT NULL,
  region_map               TEXT NOT NULL CHECK (json_valid(region_map)),
  plan_sha256              TEXT,
  status                   TEXT NOT NULL CHECK (status IN ('planned','preflight_ok','applied','verified','failed','destroyed')),
  sandbox_inventory_sha256 TEXT,
  started_at               TEXT NOT NULL,
  finished_at              TEXT,
  fidelity                 TEXT CHECK (fidelity IS NULL OR json_valid(fidelity))
) STRICT, WITHOUT ROWID;

CREATE TABLE idmap (
  run_id     TEXT NOT NULL REFERENCES repro_run(run_id),
  source_uid TEXT NOT NULL,
  target_uid TEXT,
  target_id  TEXT,
  via        TEXT NOT NULL CHECK (via IN ('tf_state','stack_output','sdk_step','rescan_match','manual')),
  confidence TEXT NOT NULL CHECK (confidence IN ('exact','matched','ambiguous')),
  PRIMARY KEY (run_id, source_uid)
) STRICT, WITHOUT ROWID;

CREATE TABLE facet (
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('organization','ou','account','region','vpc','workload')),
  scope_id   TEXT NOT NULL,
  facet      TEXT NOT NULL,
  value      TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK (confidence IN ('high','medium','low','unknown')),
  evidence   TEXT NOT NULL CHECK (json_valid(evidence)),
  build_id   INTEGER NOT NULL REFERENCES build(build_id),
  PRIMARY KEY (scope_kind, scope_id, facet)
) STRICT, WITHOUT ROWID;

CREATE TABLE pipe (
  pipe_id     TEXT NOT NULL PRIMARY KEY,
  party_key   TEXT NOT NULL,
  party_name  TEXT,
  name_source TEXT NOT NULL CHECK (name_source IN ('registry','scanned_org','catalog','community','unidentified')),
  kind        TEXT NOT NULL CHECK (kind IN ('aws_account','oidc','saml','ip_range','vpn','direct_connect','service')),
  breadth     TEXT NOT NULL,
  gate        TEXT CHECK (gate IS NULL OR json_valid(gate)),
  reach       TEXT CHECK (reach IS NULL OR json_valid(reach)),
  evidence    TEXT NOT NULL CHECK (json_valid(evidence)),
  build_id    INTEGER NOT NULL REFERENCES build(build_id)
) STRICT, WITHOUT ROWID;

CREATE TABLE graph_edge (
  src       TEXT NOT NULL,
  rel       TEXT NOT NULL,
  dst       TEXT NOT NULL,
  variant   TEXT NOT NULL DEFAULT '',
  certainty TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown')),
  reason    TEXT NOT NULL,
  evidence  TEXT NOT NULL CHECK (json_valid(evidence)),
  props     TEXT CHECK (props IS NULL OR json_valid(props)),
  build_id  INTEGER NOT NULL REFERENCES build(build_id),
  PRIMARY KEY (src, rel, dst, variant)
) STRICT, WITHOUT ROWID;
CREATE INDEX graph_edge_dst ON graph_edge(dst, rel);

CREATE TABLE import_source (
  import_id   INTEGER PRIMARY KEY,
  tool        TEXT NOT NULL CHECK (tool IN ('securityhub','inspector','access_analyzer','prowler_ocsf','steampipe')),
  file_sha256 TEXT NOT NULL,
  file_name   TEXT,
  imported_at TEXT NOT NULL,
  rows        INTEGER NOT NULL
) STRICT;

CREATE TABLE import_finding (
  import_id    INTEGER NOT NULL REFERENCES import_source(import_id),
  external_id  TEXT NOT NULL,
  rule_id      TEXT,
  product      TEXT,
  resource_ref TEXT,
  uid          TEXT,
  status       TEXT,
  severity     TEXT,
  raw          TEXT NOT NULL CHECK (json_valid(raw)),
  PRIMARY KEY (import_id, external_id)
) STRICT;

CREATE TABLE diff_change (
  baseline_sha256 TEXT NOT NULL,
  target_sha256   TEXT NOT NULL,
  subject         TEXT NOT NULL,
  change          TEXT NOT NULL CHECK (change IN ('added','removed','changed','replaced','not_observed','newly_observed')),
  fields          TEXT CHECK (fields IS NULL OR json_valid(fields)),
  coverage_note   TEXT,
  PRIMARY KEY (baseline_sha256, target_sha256, subject)
) STRICT, WITHOUT ROWID;

CREATE TABLE part_table (
  table_name          TEXT NOT NULL PRIMARY KEY,   -- e.g. policy_decision (resolver), recon_indicator (tier 0a)
  part                TEXT NOT NULL,
  part_schema_version INTEGER NOT NULL,
  table_class         TEXT NOT NULL CHECK (table_class IN ('rebuildable','durable')),
  ddl_sha256          TEXT NOT NULL
) STRICT, WITHOUT ROWID;
