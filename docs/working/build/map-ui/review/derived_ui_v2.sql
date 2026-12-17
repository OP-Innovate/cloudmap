-- map-ui tables in derived.db, schema 2 (review). SQLite >= 3.37.0: STRICT, WITHOUT ROWID, json_valid/json_extract only
-- (never -> / ->>, no JSONB, no unixepoch()). Registered in part_table: ui_layout_slot is 'durable' (survives derived.db
-- rebuilds, migrated never dropped); the other three are 'rebuildable'. No wall-clock columns, so derived content hashes stay stable.
CREATE TABLE IF NOT EXISTS ui_build(
  build_id               INTEGER PRIMARY KEY,
  inventory_sha256       TEXT    NOT NULL,
  baseline_sha256        TEXT,
  layout_memory_sha256   TEXT,                 -- sha256 over the ui_layout_slot rows read from the --baseline derived.db; NULL = canonical order
  input_digest           TEXT    NOT NULL CHECK (json_valid(input_digest)),   -- {table: row-count + sha256} of every derived/recon/epr table read
  profile                TEXT    NOT NULL CHECK (profile IN ('full','board','share')),
  detail                 TEXT    NOT NULL CHECK (detail IN ('auto','full','findings','none')),
  pseudonymized          INTEGER NOT NULL CHECK (pseudonymized IN (0,1)),
  pseudo_key_id          TEXT,                 -- id of the derived pseudonymization key, never the key
  tool_version           TEXT    NOT NULL,
  payload_format         TEXT    NOT NULL CHECK (payload_format LIKE 'cmap-ui/%'),
  layout_version         INTEGER NOT NULL,
  vendor_manifest_sha256 TEXT    NOT NULL,
  zlib_runtime           TEXT    NOT NULL,     -- zlib.ZLIB_RUNTIME_VERSION [+ ' ng ' + zlib.ZLIBNG_VERSION]
  payload_sha256         TEXT    NOT NULL,     -- sha256(cjson([[chunk_id, raw_len, raw_sha256], ...] in id order))
  html_sha256            TEXT    NOT NULL,
  html_bytes             INTEGER NOT NULL CHECK (html_bytes > 0)
) STRICT;
CREATE TABLE IF NOT EXISTS ui_layout_slot(
  view           TEXT    NOT NULL,
  container_uid  TEXT    NOT NULL,
  child_uid      TEXT    NOT NULL,
  slot           INTEGER NOT NULL CHECK (slot >= 0),
  layout_version INTEGER NOT NULL,
  PRIMARY KEY (view, container_uid, child_uid)
) STRICT, WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ui_scene_stat(
  build_id         INTEGER NOT NULL REFERENCES ui_build(build_id),
  view             TEXT    NOT NULL,
  tier             TEXT    NOT NULL CHECK (tier IN ('org','ou','account','region','vpc','subnet','resource','zone')),
  scope_uid        TEXT    NOT NULL,
  nodes            INTEGER NOT NULL,
  edges            INTEGER NOT NULL,
  aggregated_edges INTEGER NOT NULL,
  fallback         TEXT    NOT NULL CHECK (fallback IN ('none','topk','matrix')),
  bytes_gz         INTEGER NOT NULL,
  PRIMARY KEY (build_id, view, tier, scope_uid)
) STRICT;
CREATE TABLE IF NOT EXISTS ui_omitted_detail(
  build_id INTEGER NOT NULL REFERENCES ui_build(build_id),
  uid      TEXT    NOT NULL,
  what     TEXT    NOT NULL CHECK (what IN ('raw','normalized','evidence','terraform','policy_text')),
  reason   TEXT    NOT NULL CHECK (reason IN ('budget','profile','pseudonymized')),
  PRIMARY KEY (build_id, uid, what)
) STRICT, WITHOUT ROWID;
