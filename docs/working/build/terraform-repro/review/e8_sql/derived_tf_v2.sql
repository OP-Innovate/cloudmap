-- terraform-repro part tables in derived.db (src/cloudmap/terraform/derived_tf.sql), schema 2.
-- SQLite 3.37 floor: STRICT, WITHOUT ROWID, json_valid/json_extract only (no ->, ->>, unixepoch(), JSONB).
-- Authoritative for the gap ledger, the uid->address map and the rebuild ID map; replaces the inventory part's
-- placeholder tables ledger, ledger_event, tf_address, repro_run and idmap. Registered in part_table (part='terraform').

CREATE TABLE tf_generation (
  generation_id          TEXT NOT NULL PRIMARY KEY,   -- sha256(inventory_hash|generator_version|bundle_hash|options_json)
  build_id               INTEGER NOT NULL REFERENCES build(build_id),   -- build.kind = 'terraform'
  inventory_hash         TEXT NOT NULL,
  generator_version      TEXT NOT NULL,
  bundle_hash            TEXT NOT NULL,
  aws_provider           TEXT NOT NULL,              -- 'hashicorp/aws 6.73.0'
  awscc_provider         TEXT NOT NULL,
  flavor                 TEXT NOT NULL CHECK (flavor IN ('terraform','opentofu')),
  profile                TEXT NOT NULL CHECK (profile IN ('adoption','repro','readback')),
  layout                 TEXT NOT NULL CHECK (layout IN ('account','account-stack','org')),
  options_json           TEXT NOT NULL CHECK (json_valid(options_json)),  -- RFC 8785; includes previous_generation_id, rewrite_map_hash
  previous_generation_id TEXT REFERENCES tf_generation(generation_id),
  output_tree_hash       TEXT NOT NULL,
  created_at             TEXT NOT NULL               -- excluded from every hash
) STRICT;

CREATE TABLE tf_owner (
  generation_id TEXT NOT NULL REFERENCES tf_generation(generation_id),
  uid           TEXT NOT NULL,
  owner         TEXT NOT NULL CHECK (owner IN ('aws','awscc','cfn_stack','sdk_step','manual','excluded','reference_only','data_source')),
  reason_code   TEXT NOT NULL,
  module_path   TEXT NOT NULL,
  badge         TEXT NOT NULL CHECK (badge IN ('full','procedural','partial','manual','irreproducible','not_applicable')),
  PRIMARY KEY (generation_id, uid)
) STRICT, WITHOUT ROWID;

CREATE TABLE tf_address (
  generation_id    TEXT NOT NULL REFERENCES tf_generation(generation_id),
  uid              TEXT NOT NULL,
  part             TEXT NOT NULL DEFAULT '',
  address          TEXT NOT NULL,
  tf_type          TEXT NOT NULL,
  module_path      TEXT NOT NULL,
  file             TEXT NOT NULL,
  import_kind      TEXT NOT NULL CHECK (import_kind IN ('identity','id','id@region','none')),
  import_json      TEXT CHECK (import_json IS NULL OR json_valid(import_json)),
  consumed_json    TEXT NOT NULL CHECK (json_valid(consumed_json)),
  previous_address TEXT,
  readback_blind   INTEGER NOT NULL DEFAULT 0 CHECK (readback_blind IN (0,1)),
  PRIMARY KEY (generation_id, uid, part),
  UNIQUE (generation_id, module_path, address)
) STRICT, WITHOUT ROWID;

CREATE TABLE gap_ledger (
  generation_id  TEXT NOT NULL REFERENCES tf_generation(generation_id),
  entry_id       TEXT NOT NULL,                -- sha256(uid|pointer|gap_class)[:32]; stable across generations
  inventory_hash TEXT NOT NULL,
  uid            TEXT NOT NULL,
  account_id     TEXT NOT NULL,
  region         TEXT NOT NULL,
  cfn_type       TEXT NOT NULL,
  pointer        TEXT NOT NULL,                -- RFC 6901 into the resource row: /configuration/..., /supplementary/..., /tags/...; '' = whole object
  field_class    TEXT NOT NULL CHECK (field_class IN ('security','functional','cosmetic')),
  expressibility TEXT NOT NULL CHECK (expressibility IN ('expressible','partial','not_expressible')),
  essential      INTEGER NOT NULL DEFAULT 0 CHECK (essential IN (0,1)),   -- the object's identity depends on it (imported key material, EIP address)
  gap_class      TEXT NOT NULL CHECK (gap_class IN ('provider_lag','write_only','create_only','secret','data','kms_key_material',
                   'global_name','managed_by_other_engine','capture_gap','intentional_deviation','aws_managed','default_adoption',
                   'foreign_owner','physical','org_layer','region_unavailable','emulator_blind','unmapped','unexplained')),
  reason_code    TEXT NOT NULL,
  fill_strategy  TEXT NOT NULL CHECK (fill_strategy IN ('terraform','awscc','cfn_stack','sdk_step','rewrite','manual','not_reproduced')),
  severity       TEXT NOT NULL CHECK (severity IN ('security','functional','cosmetic')),
  status         TEXT NOT NULL CHECK (status IN ('predicted','confirmed','refuted','unverifiable','resolved','accepted')),
  evidence_tier  TEXT NOT NULL CHECK (evidence_tier IN ('static','readback','rebuild')),
  value_digest   TEXT,
  value_preview  TEXT,
  tf_address     TEXT,
  api_call_id    INTEGER,
  detail         TEXT NOT NULL,
  acceptance_id  TEXT REFERENCES acceptance(acceptance_id),
  approver       TEXT,
  accepted_until TEXT,
  versions_json  TEXT NOT NULL CHECK (json_valid(versions_json)),
  PRIMARY KEY (generation_id, entry_id),
  CHECK (status <> 'accepted' OR (acceptance_id IS NOT NULL AND approver IS NOT NULL AND approver <> '' AND accepted_until IS NOT NULL)),
  CHECK (value_preview IS NULL OR gap_class NOT IN ('secret','write_only','data','kms_key_material'))
) STRICT, WITHOUT ROWID;
CREATE INDEX gap_ledger_by_uid ON gap_ledger(generation_id, uid);
CREATE INDEX gap_ledger_by_class ON gap_ledger(generation_id, gap_class, severity, status);

CREATE TABLE gap_ledger_event (                -- durable: history spans generations, so no FK to one generation's row
  entry_id      TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  generation_id TEXT NOT NULL,
  tier          TEXT NOT NULL CHECK (tier IN ('static','readback','rebuild','review')),
  old_status    TEXT,
  new_status    TEXT NOT NULL,
  run_id        TEXT,
  note          TEXT,
  at            TEXT NOT NULL,
  PRIMARY KEY (entry_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE tf_type_coverage (
  bundle_hash     TEXT NOT NULL,
  cfn_type        TEXT NOT NULL,
  tf_types_json   TEXT NOT NULL CHECK (json_valid(tf_types_json)),
  captured_fields INTEGER NOT NULL,
  mapped_fields   INTEGER NOT NULL,              -- consumed with no ledger row
  observed_fields INTEGER NOT NULL,
  ledgered_fields INTEGER NOT NULL,              -- any ledger row, including expressible-with-caveat
  mapping_status  TEXT NOT NULL CHECK (mapping_status IN ('curated','generic_awscc','generic_cfn','none')),
  PRIMARY KEY (bundle_hash, cfn_type),
  CHECK (captured_fields = mapped_fields + observed_fields + ledgered_fields)
) STRICT, WITHOUT ROWID;

CREATE TABLE tf_readback (
  run_id                TEXT NOT NULL PRIMARY KEY,
  build_id              INTEGER NOT NULL REFERENCES build(build_id),   -- build.kind = 'readback'
  generation_id         TEXT NOT NULL REFERENCES tf_generation(generation_id),
  account_id            TEXT NOT NULL,
  role_arn              TEXT NOT NULL,
  session_policy_sha256 TEXT NOT NULL,
  started_at            TEXT NOT NULL,
  finished_at           TEXT,
  plan_json_hash        TEXT,
  plan_errored          INTEGER CHECK (plan_errored IN (0,1)),
  imports               INTEGER, no_op INTEGER, updates INTEGER, replaces INTEGER, creates INTEGER,
  blind_excluded        INTEGER, errored_resources INTEGER,
  verdict               TEXT CHECK (verdict IN ('pass','fail','partial'))
) STRICT;

CREATE TABLE repro_run (
  run_id                  TEXT NOT NULL PRIMARY KEY,   -- 'r' + 10 hex; also the cloudmap:run-id tag value
  source_inventory        TEXT NOT NULL,
  generation_id           TEXT NOT NULL REFERENCES tf_generation(generation_id),
  sandbox_org_id          TEXT NOT NULL,
  account_map_json        TEXT NOT NULL CHECK (json_valid(account_map_json)),
  region_map_json         TEXT NOT NULL CHECK (json_valid(region_map_json)),
  rewrite_map_hash        TEXT NOT NULL,
  baseline_inventory_hash TEXT,                       -- pre-run scan of the sandbox accounts (preflight)
  rescan_inventory_hash   TEXT,
  preflight_json          TEXT CHECK (preflight_json IS NULL OR json_valid(preflight_json)),
  preflight_expires_at    TEXT,
  plan_sha256             TEXT,
  phase                   TEXT NOT NULL CHECK (phase IN ('planned','preflighted','applying','applied','verified','destroying','destroyed','failed')),
  started_at              TEXT NOT NULL,
  finished_at             TEXT
) STRICT;

CREATE TABLE repro_step (
  run_id      TEXT NOT NULL REFERENCES repro_run(run_id),
  seq         INTEGER NOT NULL,
  kind        TEXT NOT NULL CHECK (kind IN ('terraform_apply','cfn_stack','sdk_step','manual','terraform_destroy','cfn_delete',
                                            'sdk_undo','baseline_restore','tag_sweep','iam_sweep','journal_sweep')),
  target_acct TEXT NOT NULL,
  region      TEXT NOT NULL,
  ref         TEXT NOT NULL,
  status      TEXT NOT NULL CHECK (status IN ('pending','ok','failed','skipped','undone')),
  detail      TEXT,
  PRIMARY KEY (run_id, seq)
) STRICT, WITHOUT ROWID;

CREATE TABLE rebuild_id_map (
  run_id     TEXT NOT NULL REFERENCES repro_run(run_id),
  source_uid TEXT NOT NULL,
  part       TEXT NOT NULL DEFAULT '',
  target_uid TEXT,
  target_id  TEXT,
  target_arn TEXT,
  via        TEXT NOT NULL CHECK (via IN ('tf_state','cfn_output','sdk_journal','name_match','unmatched')),
  confidence TEXT NOT NULL CHECK (confidence IN ('exact','matched','ambiguous','none')),
  PRIMARY KEY (run_id, source_uid, part)
) STRICT, WITHOUT ROWID;

CREATE TABLE fidelity_result (
  run_id         TEXT NOT NULL REFERENCES repro_run(run_id),
  scope          TEXT NOT NULL,
  comparable     INTEGER NOT NULL,
  matched        INTEGER NOT NULL,
  explained      INTEGER NOT NULL,
  unexplained    INTEGER NOT NULL,
  unverifiable   INTEGER NOT NULL,
  weight_total   REAL NOT NULL,
  weight_matched REAL NOT NULL,
  PRIMARY KEY (run_id, scope),
  CHECK (comparable = matched + explained + unexplained)
) STRICT, WITHOUT ROWID;
