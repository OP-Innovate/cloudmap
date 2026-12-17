-- map-ui tables in derived.db (SQLite 3.37: STRICT and WITHOUT ROWID; json_extract only, no ->>)
CREATE TABLE IF NOT EXISTS ui_build(
  build_id               INTEGER PRIMARY KEY,
  inventory_sha256       TEXT    NOT NULL,
  baseline_sha256        TEXT,
  profile                TEXT    NOT NULL CHECK (profile IN ('full','board','share')),
  detail                 TEXT    NOT NULL CHECK (detail IN ('auto','full','findings','none')),
  pseudonymized          INTEGER NOT NULL CHECK (pseudonymized IN (0,1)),
  tool_version           TEXT    NOT NULL,
  payload_format         TEXT    NOT NULL,              -- 'cmap-ui/1'
  layout_version         INTEGER NOT NULL,
  vendor_manifest_sha256 TEXT    NOT NULL,              -- hashes of inlined third-party JS
  zlib_runtime           TEXT    NOT NULL,              -- gzip bytes depend on the zlib build
  payload_sha256         TEXT    NOT NULL,              -- over canonical *uncompressed* chunks: platform-independent identity
  html_sha256            TEXT    NOT NULL,
  html_bytes             INTEGER NOT NULL
) STRICT;
CREATE TABLE IF NOT EXISTS ui_layout_slot(              -- mental-map memory: keeps unchanged things in place across scans
  view           TEXT    NOT NULL,
  container_uid  TEXT    NOT NULL,
  child_uid      TEXT    NOT NULL,
  slot           INTEGER NOT NULL,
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
CREATE TABLE IF NOT EXISTS ui_omitted_detail(           -- what the page says it left out, and why
  build_id INTEGER NOT NULL REFERENCES ui_build(build_id),
  uid      TEXT    NOT NULL,
  what     TEXT    NOT NULL CHECK (what IN ('raw','normalized','evidence','terraform')),
  reason   TEXT    NOT NULL CHECK (reason IN ('budget','profile','pseudonymized')),
  PRIMARY KEY (build_id, uid, what)
) STRICT, WITHOUT ROWID;
