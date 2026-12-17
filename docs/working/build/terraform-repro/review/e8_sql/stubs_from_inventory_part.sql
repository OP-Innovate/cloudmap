-- Verbatim subset of the inventory part's derived.sql that the terraform part references (build, acceptance, part_table).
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
  pins              TEXT CHECK (pins IS NULL OR json_valid(pins)),
  config_sha256     TEXT,
  params            TEXT CHECK (params IS NULL OR json_valid(params)),
  started_at        TEXT NOT NULL,
  finished_at       TEXT
) STRICT;
CREATE TABLE acceptance (
  acceptance_id TEXT NOT NULL PRIMARY KEY,
  kind          TEXT NOT NULL CHECK (kind IN ('coverage_gap','finding','ledger','party')),
  selector      TEXT NOT NULL CHECK (json_valid(selector)),
  approver      TEXT NOT NULL,
  reason        TEXT NOT NULL,
  expires_at    TEXT,
  toml_sha256   TEXT NOT NULL
) STRICT, WITHOUT ROWID;
CREATE TABLE part_table (
  table_name          TEXT NOT NULL PRIMARY KEY,
  part                TEXT NOT NULL,
  part_schema_version INTEGER NOT NULL,
  table_class         TEXT NOT NULL CHECK (table_class IN ('rebuildable','durable')),
  ddl_sha256          TEXT NOT NULL
) STRICT, WITHOUT ROWID;
