-- Revised recon block for src/cloudmap/inventory/derived.sql (part 'recon0a', part_schema_version 1).
-- SQLite 3.37 floor: STRICT, json_extract/json_each/json_valid only; no ->/->>, format(), unixepoch(), RIGHT/FULL JOIN.
-- All tables are table_class 'rebuildable' and registered in part_table; rowid tables (DuckDB-friendly).
CREATE TABLE recon_run (
  run_key          TEXT NOT NULL PRIMARY KEY,   -- sha256(inventory|catalog|sorted dataset ids|config|engine)[:32]
  build_id         INTEGER NOT NULL UNIQUE,     -- derived.db build row (kind 'recon0a'); excluded from golden hashes
  inventory_sha256 TEXT NOT NULL,
  catalog_version  TEXT NOT NULL,
  catalog_sha256   TEXT NOT NULL,
  engine_version   TEXT NOT NULL,
  precedence       TEXT NOT NULL,
  config_sha256    TEXT NOT NULL,
  scan_time        TEXT NOT NULL,
  egress_guard     TEXT NOT NULL CHECK (egress_guard IN ('raise','record'))
) STRICT;
CREATE TABLE recon_dataset (
  dataset_id       TEXT NOT NULL PRIMARY KEY,   -- sha256 of the original bytes
  kind             TEXT NOT NULL CHECK (kind IN ('aws-ip-ranges','gcp-cloud-json','azure-service-tags','generic-cidr-csv','builtin-special','builtin-provider-snapshot')),
  provider         TEXT NOT NULL,
  origin           TEXT NOT NULL CHECK (origin IN ('builtin','user')),
  file_name        TEXT,
  published        TEXT,
  sync_token       TEXT,
  md5              TEXT,
  byte_size        INTEGER NOT NULL,
  ranges_v4        INTEGER NOT NULL,
  ranges_v6        INTEGER NOT NULL,
  age_days_at_scan INTEGER,
  status           TEXT NOT NULL CHECK (status IN ('active','stale','superseded','refused','missing')),
  warnings         TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(warnings)),
  terms_note       TEXT
) STRICT;
CREATE TABLE recon_indicator (
  indicator_id TEXT NOT NULL PRIMARY KEY,       -- sha256(kind 0x00 value)[:16]
  kind         TEXT NOT NULL CHECK (kind IN ('ip','cidr','account','org','org_path','hostname','bucket','canonical_user','invalid')),
  value        TEXT NOT NULL,
  family       INTEGER CHECK (family IS NULL OR family IN (4,6)),
  start_hex    TEXT,
  end_hex      TEXT,
  prefixlen    INTEGER,
  UNIQUE (kind, value)
) STRICT;
CREATE TABLE recon_occurrence (
  occ_id       TEXT NOT NULL PRIMARY KEY,       -- sha256(indicator|uid|position|semantic_key)[:16], stable across scans
  indicator_id TEXT NOT NULL REFERENCES recon_indicator(indicator_id),
  resource_uid TEXT NOT NULL,
  account_id   TEXT NOT NULL,
  region       TEXT NOT NULL,
  position     TEXT NOT NULL,
  semantic_key TEXT NOT NULL,                   -- e.g. 'in|tcp|22|22' or 'stmt:sid=AllowVendor|aws:sourceip'
  json_pointer TEXT NOT NULL,                   -- RFC 6901, rooted at the resource row (/configuration/... or /supplementary/...)
  doc_pointer  TEXT,                            -- RFC 6901 inside an embedded policy document
  doc_encoding TEXT CHECK (doc_encoding IS NULL OR doc_encoding IN ('json','json_text','urlencoded_json_text')),
  effect       TEXT NOT NULL CHECK (effect IN ('allow','deny','n/a')),
  ports        TEXT NOT NULL,
  extra        TEXT NOT NULL DEFAULT '{}' CHECK (json_valid(extra))
) STRICT;
CREATE INDEX recon_occ_by_indicator ON recon_occurrence(indicator_id);
CREATE INDEX recon_occ_by_resource  ON recon_occurrence(resource_uid);
CREATE TABLE recon_occurrence_effective (
  occ_id     TEXT NOT NULL REFERENCES recon_occurrence(occ_id),
  class      TEXT NOT NULL,
  label      TEXT NOT NULL,
  tenancy    TEXT NOT NULL,
  addr_count TEXT NOT NULL,
  share_ppm  INTEGER NOT NULL,
  PRIMARY KEY (occ_id, class, label)
) STRICT;
CREATE TABLE recon_classification (
  indicator_id TEXT NOT NULL PRIMARY KEY REFERENCES recon_indicator(indicator_id),
  class        TEXT NOT NULL CHECK (class IN ('ours','declared','catalog','provider','special','unidentified','mixed')),
  rank         INTEGER NOT NULL,
  identified   INTEGER NOT NULL CHECK (identified IN (0,1)),   -- 1 only for ours/declared/catalog: CM-EXT-001 'named'
  label        TEXT NOT NULL,
  tenancy      TEXT NOT NULL,
  provider     TEXT NOT NULL DEFAULT '',
  service      TEXT NOT NULL DEFAULT '',
  region       TEXT NOT NULL DEFAULT '',
  dataset_id   TEXT,
  source_ref   TEXT NOT NULL DEFAULT '',
  strength     TEXT NOT NULL CHECK (strength IN ('definitive','declared','documented','community_claimed','heuristic')),
  also_matched TEXT NOT NULL DEFAULT '[]' CHECK (json_valid(also_matched)),
  conflict     TEXT
) STRICT;
CREATE TABLE recon_composition (
  indicator_id TEXT NOT NULL REFERENCES recon_indicator(indicator_id),
  class        TEXT NOT NULL,
  label        TEXT NOT NULL,
  tenancy      TEXT NOT NULL,
  addr_count   TEXT NOT NULL,
  share_ppm    INTEGER NOT NULL,
  PRIMARY KEY (indicator_id, class, label)
) STRICT;
CREATE TABLE recon_dns_target (
  record_key       TEXT NOT NULL PRIMARY KEY,   -- sha256(zone|name|type|set_id|target)[:16]
  zone_uid         TEXT NOT NULL,
  zone_name        TEXT NOT NULL,
  private_zone     INTEGER NOT NULL CHECK (private_zone IN (0,1)),
  name             TEXT NOT NULL,               -- canonical presentation form, \. and \\ kept escaped inside labels
  rtype            TEXT NOT NULL,
  set_identifier   TEXT NOT NULL DEFAULT '',
  wildcard         INTEGER NOT NULL CHECK (wildcard IN (0,1)),
  target_kind      TEXT NOT NULL CHECK (target_kind IN ('ip','hostname','alias','origin','glue')),
  target           TEXT NOT NULL,
  claim_mechanism  TEXT NOT NULL CHECK (claim_mechanism IN ('s3_host','eb_cname','ec2_address','glue_address','none')),
  effective_name   TEXT,                        -- the bucket S3 will look up (record name for CNAME/alias; origin label for CloudFront)
  status           TEXT NOT NULL CHECK (status IN ('ok','dangling_claimable','unheld_aws_address','stale_not_claimable','external',
                     'internal_nxdomain','private_in_public','loop','unknown_not_read')),
  detail           TEXT NOT NULL DEFAULT '',
  json_pointer     TEXT NOT NULL,
  check_id         TEXT
) STRICT;
CREATE INDEX recon_dns_by_zone ON recon_dns_target(zone_uid, status);
CREATE TABLE recon_delegation (
  parent_uid             TEXT NOT NULL,
  child_name             TEXT NOT NULL,
  parent_ns              TEXT NOT NULL CHECK (json_valid(parent_ns)),
  child_zone_uids        TEXT NOT NULL CHECK (json_valid(child_zone_uids)),
  child_ns               TEXT NOT NULL CHECK (json_valid(child_ns)),
  dangling_ns            TEXT NOT NULL CHECK (json_valid(dangling_ns)),   -- parent NS in no child delegation set
  verdict                TEXT NOT NULL CHECK (verdict IN ('parent_ns_not_child_set','no_zone_route53','reusable_set_without_zone',
                           'skips_level','registrar_ns_not_zone_set','external_provider','subset_of_child_set')),
  aws_scenarios          TEXT NOT NULL CHECK (json_valid(aws_scenarios)),  -- e.g. [1,2,5]: scenario 1 = Route 53 hold may protect
  private_zone_same_name INTEGER NOT NULL CHECK (private_zone_same_name IN (0,1)),
  dnssec                 TEXT NOT NULL CHECK (dnssec IN ('signing','not_signing','unknown','n/a')),
  json_pointer           TEXT NOT NULL,
  PRIMARY KEY (parent_uid, child_name)
) STRICT;
CREATE TABLE recon_gap (
  gap_key     TEXT NOT NULL PRIMARY KEY,
  scope       TEXT NOT NULL,
  reason      TEXT NOT NULL CHECK (reason IN ('missing','stale','refused','access_denied','partial','not_scanned','summarized',
                'collector_not_implemented','silently_filtered','ip_holder_not_collected')),
  affects     TEXT NOT NULL CHECK (json_valid(affects)),
  closes_with TEXT NOT NULL
) STRICT;
CREATE TABLE recon_label (
  subject      TEXT NOT NULL,
  chip_class   TEXT NOT NULL CHECK (chip_class IN ('ours','declared','catalog','community','provider-rentable','provider-shared','provider','special','unidentified','mixed')),
  chip_text    TEXT NOT NULL,
  tooltip      TEXT NOT NULL,
  evidence_occ TEXT,
  PRIMARY KEY (subject, chip_text)
) STRICT;
