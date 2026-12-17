-- Prototype of the Terraform / gap-ledger / repro part of src/cloudmap/inventory/derived.sql.
-- SQLite 3.37 floor: STRICT tables (3.37.0) and json_extract only; no ->>, unixepoch(), format(), concat().
-- Every table carries the inventory hash it was derived from, so a rebuild of derived.db is detectable.

PRAGMA foreign_keys = ON;

-- One row per `cloudmap terraform` (or `repro plan`) generation.
CREATE TABLE tf_generation (
  generation_id     TEXT PRIMARY KEY,          -- sha256 of (inventory_hash, generator_version, bundle_hash, options)
  inventory_hash    TEXT NOT NULL,
  generator_version TEXT NOT NULL,
  bundle_hash       TEXT NOT NULL,             -- pinned schema bundle: botocore models + provider schemas + CFN schemas + mapping tables
  aws_provider      TEXT NOT NULL,             -- e.g. hashicorp/aws 6.73.0
  awscc_provider    TEXT NOT NULL,             -- e.g. hashicorp/awscc 1.110.0
  flavor            TEXT NOT NULL CHECK (flavor IN ('terraform','opentofu')),
  profile           TEXT NOT NULL CHECK (profile IN ('adoption','repro')),
  layout            TEXT NOT NULL CHECK (layout IN ('account','account-stack','org')),
  options_json      TEXT NOT NULL,             -- canonical JSON (RFC 8785)
  output_tree_hash  TEXT NOT NULL,             -- sha256 over sorted (path, sha256(file)) pairs
  created_at        TEXT NOT NULL              -- RFC 3339 UTC; excluded from every hash
) STRICT;

-- Which mechanism owns each inventory object (one owner per object).
CREATE TABLE tf_owner (
  generation_id TEXT NOT NULL REFERENCES tf_generation(generation_id),
  uid           TEXT NOT NULL,                 -- inventory resource uid
  owner         TEXT NOT NULL CHECK (owner IN ('aws','awscc','cfn_stack','sdk_step','excluded','reference_only','data_source')),
  reason_code   TEXT NOT NULL,                 -- e.g. COVERS_REQUIRED_AND_CREATE_ONLY, MANAGED_BY:controltower, AWS_MANAGED, FOREIGN_OWNER
  module_path   TEXT NOT NULL,                 -- terraform/<account>/ (or terraform/<account>/<stack>/)
  PRIMARY KEY (generation_id, uid)
) STRICT, WITHOUT ROWID;

-- uid -> Terraform address map (one inventory object can produce several blocks).
CREATE TABLE tf_address (
  generation_id TEXT NOT NULL REFERENCES tf_generation(generation_id),
  uid           TEXT NOT NULL,
  part          TEXT NOT NULL DEFAULT '',      -- '' for the primary block, e.g. 'versioning', 'inline:q', 'sgr-04a5...'
  address       TEXT NOT NULL,                 -- aws_s3_bucket.acme_reports_7c21d0
  tf_type       TEXT NOT NULL,
  module_path   TEXT NOT NULL,
  file          TEXT NOT NULL,                 -- us-east-1.storage.tf
  import_kind   TEXT NOT NULL CHECK (import_kind IN ('identity','id','id@region','none')),
  import_json   TEXT,                          -- the identity object or {"id": "..."}; NULL for repro output
  consumed_json TEXT NOT NULL,                 -- sorted JSON array of RFC 6901 pointers the block used
  previous_address TEXT,                       -- set when a moved block was emitted
  PRIMARY KEY (generation_id, uid, part),
  UNIQUE (generation_id, module_path, address)
) STRICT, WITHOUT ROWID;

-- The gap ledger: one entry per captured setting the output does not reproduce as captured.
CREATE TABLE gap_ledger (
  entry_id       TEXT PRIMARY KEY,             -- sha256(uid | pointer | gap_class)[:32]: stable across regenerations
  generation_id  TEXT NOT NULL REFERENCES tf_generation(generation_id),
  inventory_hash TEXT NOT NULL,
  uid            TEXT NOT NULL,
  account_id     TEXT NOT NULL,
  region         TEXT NOT NULL,
  cfn_type       TEXT NOT NULL,
  pointer        TEXT NOT NULL,                -- RFC 6901 into the Config-item-shaped resource row
  field_class    TEXT NOT NULL CHECK (field_class IN ('security','functional','cosmetic')),
  expressibility TEXT NOT NULL CHECK (expressibility IN ('expressible','partial','not_expressible')),
  gap_class      TEXT NOT NULL CHECK (gap_class IN ('provider_lag','write_only','create_only','secret','data','kms_key_material',
                   'global_name','managed_by_other_engine','capture_gap','intentional_deviation','aws_managed','default_adoption',
                   'foreign_owner','physical','org_layer','region_unavailable','emulator_blind','unmapped','unexplained')),
  reason_code    TEXT NOT NULL,                -- CFN IaC generator names where they fit: UNSUPPORTED_PROPERTIES, MUTUALLY_EXCLUSIVE_PROPERTIES,
                                               -- MUTUALLY_EXCLUSIVE_TYPES, EXCLUDED_PROPERTIES, EXCLUDED_RESOURCES; cloudmap codes otherwise (CM_*)
  fill_strategy  TEXT NOT NULL CHECK (fill_strategy IN ('terraform','awscc','cfn_stack','sdk_step','rewrite','manual','not_reproduced')),
  severity       TEXT NOT NULL CHECK (severity IN ('security','functional','cosmetic')),
  status         TEXT NOT NULL CHECK (status IN ('predicted','confirmed','refuted','unverifiable','resolved','accepted')),
  evidence_tier  TEXT NOT NULL CHECK (evidence_tier IN ('static','readback','rebuild')),
  value_digest   TEXT,                         -- sha256 of the canonical captured value; NULL for redacted values
  value_preview  TEXT,                         -- canonical JSON for non-secret values <= 256 bytes, else NULL
  tf_address     TEXT,                         -- the block that would carry it, if any
  api_call_id    INTEGER,                      -- evidence pointer into the sealed inventory's api_call table
  detail         TEXT NOT NULL,
  approver       TEXT,                         -- required when status = 'accepted'
  accepted_until TEXT,
  versions_json  TEXT NOT NULL,                -- {"botocore":"1.44.6","aws":"6.73.0","awscc":"1.110.0","cfn_schema":"...","mapping":"..."}
  CHECK (status <> 'accepted' OR (approver IS NOT NULL AND accepted_until IS NOT NULL))
) STRICT;
CREATE INDEX gap_ledger_by_uid ON gap_ledger(uid);
CREATE INDEX gap_ledger_by_class ON gap_ledger(gap_class, severity, status);

-- Append-only history: every status change of a ledger entry, per evidence tier.
CREATE TABLE gap_ledger_event (
  entry_id   TEXT NOT NULL REFERENCES gap_ledger(entry_id),
  seq        INTEGER NOT NULL,
  tier       TEXT NOT NULL CHECK (tier IN ('static','readback','rebuild','review')),
  old_status TEXT,
  new_status TEXT NOT NULL,
  run_id     TEXT,                             -- readback or repro run
  note       TEXT,
  at         TEXT NOT NULL,
  PRIMARY KEY (entry_id, seq)
) STRICT, WITHOUT ROWID;

-- Per-type attribute coverage for the pinned provider (generated from manifests + schemas, shown in the map).
CREATE TABLE tf_type_coverage (
  bundle_hash        TEXT NOT NULL,
  cfn_type           TEXT NOT NULL,
  tf_types_json      TEXT NOT NULL,            -- ["aws_s3_bucket","aws_s3_bucket_versioning",...]
  captured_fields    INTEGER NOT NULL,
  mapped_fields      INTEGER NOT NULL,
  observed_fields    INTEGER NOT NULL,         -- computed/read-only facts (IsDefault, LaunchTime, RoleLastUsed)
  ledgered_fields    INTEGER NOT NULL,
  mapping_status     TEXT NOT NULL CHECK (mapping_status IN ('curated','generic_awscc','generic_cfn','none')),
  PRIMARY KEY (bundle_hash, cfn_type),
  CHECK (captured_fields = mapped_fields + observed_fields + ledgered_fields)
) STRICT, WITHOUT ROWID;

-- Readback runs (`cloudmap terraform --readback`): the only generator step that calls AWS.
CREATE TABLE tf_readback (
  run_id         TEXT PRIMARY KEY,
  generation_id  TEXT NOT NULL REFERENCES tf_generation(generation_id),
  account_id     TEXT NOT NULL,
  started_at     TEXT NOT NULL,
  finished_at    TEXT,
  plan_json_hash TEXT,                         -- of the redacted plan JSON (kept on tmpfs, never written in clear)
  imports        INTEGER, no_op INTEGER, updates INTEGER, replaces INTEGER, errors INTEGER,
  verdict        TEXT CHECK (verdict IN ('pass','fail','partial'))
) STRICT;

-- Reproduction runs (written by cloudmap_repro through its own writer API, never by the scanner).
CREATE TABLE repro_run (
  run_id            TEXT PRIMARY KEY,          -- r + 6 hex, also the cloudmap:run-id tag value
  source_inventory  TEXT NOT NULL,             -- inventory hash
  generation_id     TEXT NOT NULL REFERENCES tf_generation(generation_id),
  sandbox_org_id    TEXT NOT NULL,
  account_map_json  TEXT NOT NULL,             -- {"<source>": "<sandbox>"}; lives here and in the 0600 run journal only
  region_map_json   TEXT NOT NULL,
  rewrite_map_hash  TEXT NOT NULL,
  preflight_json    TEXT,
  plan_sha256       TEXT,
  phase             TEXT NOT NULL CHECK (phase IN ('planned','preflighted','applying','applied','verified','destroying','destroyed','failed')),
  started_at        TEXT NOT NULL,
  finished_at       TEXT
) STRICT;

CREATE TABLE repro_step (
  run_id     TEXT NOT NULL REFERENCES repro_run(run_id),
  seq        INTEGER NOT NULL,
  kind       TEXT NOT NULL CHECK (kind IN ('terraform_apply','cfn_stack','sdk_step','manual','terraform_destroy','cfn_delete','sdk_undo','tag_sweep')),
  target_acct TEXT NOT NULL,
  region     TEXT NOT NULL,
  ref        TEXT NOT NULL,                    -- plan hash, stack name, step id
  status     TEXT NOT NULL CHECK (status IN ('pending','ok','failed','skipped','undone')),
  detail     TEXT,
  PRIMARY KEY (run_id, seq)
) STRICT, WITHOUT ROWID;

-- The rebuild ID map: source uid (+part) -> sandbox physical identifiers.
CREATE TABLE rebuild_id_map (
  run_id     TEXT NOT NULL REFERENCES repro_run(run_id),
  source_uid TEXT NOT NULL,
  part       TEXT NOT NULL DEFAULT '',
  target_uid TEXT,
  target_id  TEXT,
  target_arn TEXT,
  via        TEXT NOT NULL CHECK (via IN ('tf_state','cfn_output','sdk_journal','name_match','unmatched')),
  PRIMARY KEY (run_id, source_uid, part)
) STRICT, WITHOUT ROWID;

CREATE TABLE fidelity_result (
  run_id          TEXT NOT NULL REFERENCES repro_run(run_id),
  scope           TEXT NOT NULL,               -- 'run' | 'type:<cfn type>' | 'uid:<uid>'
  comparable      INTEGER NOT NULL,
  matched         INTEGER NOT NULL,
  explained       INTEGER NOT NULL,            -- diffs explained by a ledger entry
  unexplained     INTEGER NOT NULL,
  unverifiable    INTEGER NOT NULL,
  weight_total    REAL NOT NULL,
  weight_matched  REAL NOT NULL,
  PRIMARY KEY (run_id, scope),
  CHECK (comparable = matched + explained + unexplained)
) STRICT, WITHOUT ROWID;
