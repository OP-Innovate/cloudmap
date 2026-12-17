-- Recon tier 0a tables in derived.db (prototype of the recon block of
-- src/cloudmap/inventory/derived.sql). SQLite 3.37 floor: STRICT tables (3.37.0),
-- json_extract/json_each only, no ->>, no unixepoch(), no RIGHT/FULL JOIN.
-- 128-bit addresses are fixed-width lowercase hex TEXT so they sort numerically.

CREATE TABLE IF NOT EXISTS recon_run (
  run_id            TEXT PRIMARY KEY,          -- sha256(inventory_hash|catalog_sha|dataset ids|engine)[:16]
  inventory_hash    TEXT NOT NULL,
  catalog_version   TEXT NOT NULL,
  catalog_sha256    TEXT NOT NULL,
  engine_version    TEXT NOT NULL,
  precedence        TEXT NOT NULL,             -- 'ours>declared>catalog>provider>special>unidentified'
  config_sha256     TEXT NOT NULL,             -- canonical [recon] + [parties] blocks of cloudmap.toml
  scan_time         TEXT NOT NULL,             -- from the inventory meta (never wall clock)
  egress_guard      TEXT NOT NULL CHECK (egress_guard IN ('raise','record'))
) STRICT;

CREATE TABLE IF NOT EXISTS recon_dataset (
  dataset_id        TEXT PRIMARY KEY,          -- sha256 of the original file bytes
  kind              TEXT NOT NULL,             -- aws-ip-ranges | gcp-cloud-json | azure-service-tags | generic-cidr-csv | builtin-*
  provider          TEXT NOT NULL,
  origin            TEXT NOT NULL CHECK (origin IN ('builtin','user')),
  file_name         TEXT,                      -- basename only; full paths stay out of shared outputs
  published         TEXT,                      -- provider's own date (createDate / creationTime / snapshot)
  sync_token        TEXT,                      -- syncToken / changeNumber
  md5               TEXT NOT NULL,             -- compare with the AmazonIpSpaceChanged SNS message
  byte_size         INTEGER NOT NULL,
  ranges_v4         INTEGER NOT NULL,
  ranges_v6         INTEGER NOT NULL,
  age_days_at_scan  INTEGER,
  status            TEXT NOT NULL CHECK (status IN ('ok','stale','superseded','invalid','missing')),
  terms_note        TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS recon_indicator (
  indicator_id      TEXT PRIMARY KEY,          -- sha256(kind || 0x00 || value)[:16]
  kind              TEXT NOT NULL CHECK (kind IN ('ip','cidr','account','org','hostname','bucket','invalid')),
  value             TEXT NOT NULL,             -- canonical form
  family            INTEGER CHECK (family IN (4,6)),
  start_hex         TEXT,
  end_hex           TEXT,
  prefixlen         INTEGER,
  UNIQUE (kind, value)
) STRICT;

CREATE TABLE IF NOT EXISTS recon_occurrence (
  occ_id            TEXT PRIMARY KEY,          -- sha256(indicator|uid|pointer)[:16]
  indicator_id      TEXT NOT NULL REFERENCES recon_indicator(indicator_id),
  resource_uid      TEXT NOT NULL,             -- inventory resource uid
  account_id        TEXT NOT NULL,
  region            TEXT NOT NULL,
  json_pointer      TEXT NOT NULL,             -- RFC 6901 pointer into the resource row
  position          TEXT NOT NULL,
  effect            TEXT NOT NULL CHECK (effect IN ('allow','deny','n/a')),
  ports             TEXT NOT NULL,
  extra             TEXT NOT NULL DEFAULT '{}' -- canonical JSON (RFC 8785)
) STRICT;
CREATE INDEX IF NOT EXISTS recon_occ_by_indicator ON recon_occurrence(indicator_id);
CREATE INDEX IF NOT EXISTS recon_occ_by_resource ON recon_occurrence(resource_uid);

CREATE TABLE IF NOT EXISTS recon_classification (
  indicator_id      TEXT PRIMARY KEY REFERENCES recon_indicator(indicator_id),
  class             TEXT NOT NULL CHECK (class IN ('ours','declared','catalog','provider','special','unidentified','mixed')),
  rank              INTEGER NOT NULL,
  label             TEXT NOT NULL,
  tenancy           TEXT NOT NULL,             -- rentable | multi_tenant | provider | single | private | n/a
  provider          TEXT NOT NULL DEFAULT '',
  service           TEXT NOT NULL DEFAULT '',
  region            TEXT NOT NULL DEFAULT '',
  dataset_id        TEXT,                      -- recon_dataset row that supplied a provider label
  source_ref        TEXT NOT NULL DEFAULT '',  -- resource uid, cloudmap.toml path or catalog entry id
  strength          TEXT NOT NULL,             -- definitive | declared | documented | community_claimed | heuristic
  also_matched      TEXT NOT NULL DEFAULT '[]',-- lower-ranked labels, canonical JSON
  conflict          TEXT                       -- e.g. cloudmap.toml claims a range the estate holds
) STRICT;

CREATE TABLE IF NOT EXISTS recon_composition (    -- CIDR indicators only
  indicator_id      TEXT NOT NULL REFERENCES recon_indicator(indicator_id),
  class             TEXT NOT NULL,
  label             TEXT NOT NULL,
  tenancy           TEXT NOT NULL,
  addr_count        TEXT NOT NULL,             -- decimal string (IPv6 counts exceed 2^63)
  share_ppm         INTEGER NOT NULL,          -- parts per million of the CIDR
  PRIMARY KEY (indicator_id, class, label)
) STRICT;

CREATE TABLE IF NOT EXISTS recon_dns_target (
  record_key        TEXT PRIMARY KEY,          -- sha256(zone_uid|name|type|set_id|target)[:16]
  zone_uid          TEXT NOT NULL,
  zone_name         TEXT NOT NULL,
  name              TEXT NOT NULL,
  rtype             TEXT NOT NULL,
  set_identifier    TEXT NOT NULL DEFAULT '',
  target_kind       TEXT NOT NULL CHECK (target_kind IN ('ip','hostname','alias')),
  target            TEXT NOT NULL,
  status            TEXT NOT NULL,
  detail            TEXT NOT NULL DEFAULT '',
  json_pointer      TEXT NOT NULL,
  check_id          TEXT
) STRICT;

CREATE TABLE IF NOT EXISTS recon_delegation (
  parent_uid        TEXT NOT NULL,             -- hosted zone or Route 53 Domains registration
  child_name        TEXT NOT NULL,
  parent_ns         TEXT NOT NULL,             -- canonical JSON array
  child_zone_uids   TEXT NOT NULL,             -- canonical JSON array
  child_ns          TEXT NOT NULL,             -- canonical JSON array of arrays
  verdict           TEXT NOT NULL,
  aws_scenario      INTEGER,                   -- 1-5 from the Route 53 dangling-delegation page
  json_pointer      TEXT NOT NULL,
  PRIMARY KEY (parent_uid, child_name)
) STRICT;

CREATE TABLE IF NOT EXISTS recon_gap (
  gap_key           TEXT PRIMARY KEY,
  scope             TEXT NOT NULL,             -- e.g. 'dataset:aws-ip-ranges' or 'account:111122223333/us-east-1/s3'
  reason            TEXT NOT NULL,             -- missing | stale | access_denied | not_scanned | summarized
  affects           TEXT NOT NULL,             -- canonical JSON array of check ids
  closes_with       TEXT NOT NULL              -- the flag, file or IAM action that would close it
) STRICT;

CREATE TABLE IF NOT EXISTS recon_label (          -- what the renderer draws; no URLs, plain text only
  subject           TEXT NOT NULL,             -- resource uid or indicator id
  chip_class        TEXT NOT NULL,             -- ours | declared | catalog | provider-rentable | provider-shared | special | unidentified | mixed
  chip_text         TEXT NOT NULL,
  tooltip           TEXT NOT NULL,
  evidence_occ      TEXT,                      -- recon_occurrence.occ_id
  PRIMARY KEY (subject, chip_text)
) STRICT;
