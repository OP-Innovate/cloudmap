-- cloudmap derived.db core schema 1 (src/cloudmap/inventory/derived.sql)
-- Mutable sidecar in the scan folder, WAL mode, secure_delete=ON, file mode 0600.
-- It attaches the sealed inventory read-only as schema "inv": a plain file as file:...?mode=ro&immutable=1, a decrypted
-- inventory as a deserialized in-memory copy (memfd paths cannot be opened by SQLite). Writes to inv are refused by
-- INV_WRITE_DENY_AUTHORIZER; VACUUM INTO is refused too, because SQLite authorizes it as an ATTACH (measured).
-- This file holds only infrastructure owned by the inventory part. Part tables (findings, gap ledger, Terraform
-- addresses, repro runs and the rebuild ID map, facets, pipes, graph cache, imports, epr_*, recon_*, ui_*) are created
-- by DerivedDB.register_part_tables() from DDL that the owning part ships, so no table has two owners.
-- Rules for every derived.db table: STRICT; SQLite 3.37 features only; no views or triggers. WITHOUT ROWID is allowed
-- here (unlike the inventory), so DuckDB can project derived tables but cannot count(*) WITHOUT ROWID ones.
PRAGMA application_id = 1129136452;   -- 0x434D4144 'CMAD'
PRAGMA user_version   = 1;

CREATE TABLE meta (
  key   TEXT NOT NULL PRIMARY KEY,
  value TEXT NOT NULL
) STRICT;

CREATE TABLE inventory_ref (
  alias          TEXT NOT NULL PRIMARY KEY,   -- 'main' | 'baseline' | 'sibling:<provider>:<tenant>'
  content_sha256 TEXT NOT NULL,
  scan_id        TEXT NOT NULL,
  org_key        TEXT NOT NULL,
  schema_version TEXT NOT NULL,
  path_hint      TEXT,                        -- basename only, never an absolute path
  attached_at    TEXT NOT NULL
) STRICT;

CREATE TABLE part_table (
  table_name          TEXT NOT NULL PRIMARY KEY,   -- e.g. finding (map), gap_ledger (terraform), epr_policy (resolver), recon_indicator (recon0a)
  part                TEXT NOT NULL,               -- map | terraform | repro | policy | recon0a | ui | inventory
  build_kind          TEXT NOT NULL,               -- the build kind whose finish() replaces this table's rows
  part_schema_version INTEGER NOT NULL,
  table_class         TEXT NOT NULL CHECK (table_class IN ('rebuildable','durable')),
  ddl_sha256          TEXT NOT NULL,               -- sha256 of the normalized sqlite_schema.sql text
  registered_at       TEXT NOT NULL
) STRICT;

CREATE TABLE build (
  build_id          INTEGER PRIMARY KEY,
  kind              TEXT NOT NULL,                 -- validated in Python against part_table.build_kind and the core kinds
  part              TEXT NOT NULL,
  table_class       TEXT NOT NULL CHECK (table_class IN ('rebuildable','durable')),
  status            TEXT NOT NULL CHECK (status IN ('running','ok','failed','superseded','abandoned')),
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
CREATE INDEX build_kind_status ON build(kind, status);

CREATE TABLE dataset (
  name          TEXT NOT NULL,                -- fsbp_map, cis_5_0_0_map, pathfinding_paths, party_catalog, ip_ranges ...
  version       TEXT NOT NULL,                -- for ip-ranges.json: its syncToken
  sha256        TEXT NOT NULL,
  snapshot_date TEXT,                         -- for ip-ranges.json: its createDate
  source        TEXT,
  PRIMARY KEY (name, version)
) STRICT;

CREATE TABLE acceptance (
  acceptance_id TEXT NOT NULL PRIMARY KEY,    -- [[accept]] id in cloudmap.toml
  kind          TEXT NOT NULL CHECK (kind IN ('coverage_gap','finding','ledger','party')),
  selector      TEXT NOT NULL CHECK (json_valid(selector)),
  approver      TEXT NOT NULL,
  reason        TEXT NOT NULL,
  expires_at    TEXT,
  toml_sha256   TEXT NOT NULL
) STRICT;

CREATE TABLE migration_log (                  -- durable: every derived.db or part-table migration, for audit
  seq          INTEGER PRIMARY KEY,
  scope        TEXT NOT NULL,                 -- 'core' or the part name
  from_version INTEGER NOT NULL,
  to_version   INTEGER NOT NULL,
  backup_hint  TEXT,                          -- basename of the sqlite3 backup taken first
  at           TEXT NOT NULL
) STRICT;

CREATE TABLE diff_change (                    -- owned by inventory/diff.py; rebuildable cache of build kind 'diff'
  baseline_sha256 TEXT NOT NULL,
  target_sha256   TEXT NOT NULL,
  subject         TEXT NOT NULL,              -- uid, 'edge:<src>|<rel>|<dst>' or 'cell:<account>|<region>|<type>'
  change          TEXT NOT NULL CHECK (change IN ('added','removed','changed','replaced','not_observed','newly_observed','volatile_only')),
  fields          TEXT CHECK (fields IS NULL OR json_valid(fields)),
  coverage_note   TEXT,
  build_id        INTEGER NOT NULL REFERENCES build(build_id),
  PRIMARY KEY (baseline_sha256, target_sha256, subject)
) STRICT;
