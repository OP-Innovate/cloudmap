-- derived.db, analysis-owned tables (schema v1). SQLite 3.37+: STRICT tables, json_extract/json_each only,
-- no ->/->>, no JSONB, no stored views or triggers. All JSON columns hold canonical JSON (RFC 8785) text.
-- The gap ledger, rebuild ID map and Terraform address map are owned by the terraform part.

CREATE TABLE derived_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT;
-- keys: derived_schema, inventory_sha256, inventory_scan_id, rulepack_version, engine_version,
--       service_ref_snapshot, pathfinding_snapshot, party_catalog_snapshot, config_sha256, derived_content_sha256

CREATE TABLE analysis_run (
  stage TEXT PRIMARY KEY,               -- facts|graph|policy|reach|rules|paths|blast|facets|intent|parties
  engine_version TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('ok','partial','failed','skipped')),
  items INTEGER NOT NULL DEFAULT 0,
  limits_hit INTEGER NOT NULL DEFAULT 0,
  detail TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE rule (
  check_id TEXT PRIMARY KEY,
  version INTEGER NOT NULL,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  base_severity TEXT NOT NULL CHECK (base_severity IN ('critical','high','medium','low','info')),
  scope TEXT NOT NULL CHECK (scope IN ('resource','account','account_region','ou','org','path','party','zone_pair','scan')),
  phase TEXT NOT NULL,
  stages TEXT NOT NULL DEFAULT '[]',    -- analysis stages the rule consumes (replaces needs_sidecar)
  never_pass INTEGER NOT NULL DEFAULT 0,
  spec_sha256 TEXT NOT NULL
) STRICT;

CREATE TABLE rule_framework (
  check_id TEXT NOT NULL REFERENCES rule(check_id),
  framework TEXT NOT NULL,              -- fsbp | cis-aws-v5.0.0 | sra | cloudmap
  control_id TEXT NOT NULL,
  relation TEXT NOT NULL CHECK (relation IN ('equivalent','partial','superset','related')),
  PRIMARY KEY (check_id, framework, control_id)
) STRICT;

CREATE TABLE framework_coverage (        -- every requirement of a framework, covered or not
  framework TEXT NOT NULL, control_id TEXT NOT NULL,
  covered_by TEXT NOT NULL DEFAULT '[]', -- JSON list of check_ids
  coverage TEXT NOT NULL CHECK (coverage IN ('covered','partial','not_covered','manual_only')),
  PRIMARY KEY (framework, control_id)
) STRICT;

CREATE TABLE check_run (
  check_id TEXT PRIMARY KEY REFERENCES rule(check_id),
  status TEXT NOT NULL CHECK (status IN ('ran','skipped_phase','skipped_config','error')),
  n_fail INTEGER NOT NULL DEFAULT 0, n_pass INTEGER NOT NULL DEFAULT 0,
  n_unknown INTEGER NOT NULL DEFAULT 0, n_suppressed INTEGER NOT NULL DEFAULT 0,
  error TEXT
) STRICT;

CREATE TABLE check_scope (               -- aggregated results; per-resource PASS rows are optional at scale
  check_id TEXT NOT NULL REFERENCES rule(check_id),
  account_id TEXT NOT NULL, region TEXT NOT NULL,
  n_fail INTEGER NOT NULL, n_pass INTEGER NOT NULL, n_unknown INTEGER NOT NULL,
  PRIMARY KEY (check_id, account_id, region)
) STRICT;

CREATE TABLE suppression (
  suppression_id TEXT PRIMARY KEY,
  check_id TEXT NOT NULL,
  selector TEXT NOT NULL,               -- canonical JSON {"resource_uid":"glob","account":"...","tag":{...}}
  reason TEXT NOT NULL, owner TEXT NOT NULL, ticket TEXT, expires TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('active','expired','unmatched'))
) STRICT;

CREATE TABLE finding (
  finding_id TEXT PRIMARY KEY,          -- hex(sha256(check_id|scope_key|discriminator))[:32]
  check_id TEXT NOT NULL REFERENCES rule(check_id),
  status TEXT NOT NULL CHECK (status IN ('FAIL','PASS','UNKNOWN')),
  severity TEXT NOT NULL CHECK (severity IN ('critical','high','medium','low','info')),
  certainty TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown')),
  scope_key TEXT NOT NULL,
  resource_uid TEXT,
  partition TEXT, org_id TEXT, account_id TEXT, region TEXT,
  discriminator TEXT NOT NULL DEFAULT '',
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  score INTEGER,                        -- 0..10000 for path-like findings
  rolled_into TEXT,                     -- finding_id of the roll-up finding
  suppression_id TEXT REFERENCES suppression(suppression_id),
  intent_cell_id TEXT,
  runtime_context TEXT NOT NULL DEFAULT 'unknown'
) STRICT;
CREATE INDEX finding_by_check ON finding(check_id, status);
CREATE INDEX finding_by_scope ON finding(account_id, region);
CREATE INDEX finding_by_resource ON finding(resource_uid);

CREATE TABLE finding_evidence (
  finding_id TEXT NOT NULL REFERENCES finding(finding_id),
  seq INTEGER NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('api_call','resource_field','edge','statement','decision','path','gap','config','computed')),
  api_call_id INTEGER, resource_uid TEXT, json_pointer TEXT,
  edge_id INTEGER, decision_id TEXT, path_id TEXT, gap_id TEXT, statement_ref TEXT,
  note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (finding_id, seq)
) STRICT;

CREATE TABLE finding_gap (
  finding_id TEXT NOT NULL REFERENCES finding(finding_id),
  gap_id TEXT NOT NULL,
  gap_code TEXT NOT NULL CHECK (gap_code IN ('G-ACCT','G-REGION','G-DENIED','G-TRUNC','G-OPAQUE','G-ONPREM','G-COND','G-REDACT','G-UNSUPPORTED','G-UNMODELED')),
  PRIMARY KEY (finding_id, gap_id)
) STRICT;

CREATE TABLE graph_node (
  nid INTEGER PRIMARY KEY,
  uid TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL,
  resource_type TEXT,
  partition TEXT, org_id TEXT, account_id TEXT, region TEXT,
  label TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('observed','placeholder','discovered_only','synthetic','external')),
  env TEXT,
  criticality INTEGER NOT NULL DEFAULT 0 CHECK (criticality BETWEEN 0 AND 5),
  attrs TEXT NOT NULL DEFAULT '{}'
) STRICT;

CREATE TABLE graph_edge (
  eid INTEGER PRIMARY KEY,
  src INTEGER NOT NULL REFERENCES graph_node(nid),
  dst INTEGER NOT NULL REFERENCES graph_node(nid),
  kind TEXT NOT NULL,
  discriminator TEXT NOT NULL DEFAULT '',
  plane TEXT NOT NULL CHECK (plane IN ('containment','governance','identity','network','dns','data')),
  certainty TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown')),
  capability TEXT CHECK (capability IN ('control','write','read','execute','decrypt','resolve','reach')),
  cost INTEGER,                          -- milli-nats; NULL = not traversable by path search
  requirements TEXT NOT NULL DEFAULT '[]',
  source TEXT NOT NULL CHECK (source IN ('api','inferred','engine')),
  sides TEXT NOT NULL DEFAULT 'n/a' CHECK (sides IN ('one','both','n/a')),
  inv_edge_id INTEGER,
  decision_id TEXT
) STRICT;
CREATE INDEX edge_by_src ON graph_edge(src, kind);
CREATE INDEX edge_by_dst ON graph_edge(dst, kind);

CREATE TABLE edge_evidence (
  eid INTEGER NOT NULL REFERENCES graph_edge(eid),
  seq INTEGER NOT NULL,
  api_call_id INTEGER, resource_uid TEXT, json_pointer TEXT, statement_ref TEXT,
  note TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (eid, seq)
) STRICT;

CREATE TABLE policy_decision (
  decision_id TEXT PRIMARY KEY,          -- hex(sha256(principal_uid|action|resource_arn|context_profile))[:32]
  principal_uid TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_arn TEXT NOT NULL,
  context_profile TEXT NOT NULL,
  effect TEXT NOT NULL CHECK (effect IN ('ALLOW','DENY','CONDITIONAL')),
  allow_if TEXT NOT NULL,                -- JSON DNF of atoms
  unless_deny TEXT NOT NULL,             -- JSON DNF of atoms that would deny
  trace TEXT NOT NULL,                   -- JSON list of layer results in AWS evaluation order
  truncated INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE admin_principal (
  account_id TEXT NOT NULL,
  principal_uid TEXT NOT NULL,
  how TEXT NOT NULL CHECK (how IN ('direct','escalation','assume_chain','org_power')),
  actor_class TEXT NOT NULL CHECK (actor_class IN ('human','machine','external','unknown')),
  certainty TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown')),
  path_id TEXT,
  PRIMARY KEY (account_id, principal_uid)
) STRICT;

CREATE TABLE attack_path (
  path_id TEXT PRIMARY KEY,
  source_uid TEXT NOT NULL, target_uid TEXT NOT NULL,
  source_class TEXT NOT NULL CHECK (source_class IN ('internet','external_account','oidc_issuer','saml_issuer','party','breach_seed')),
  target_class TEXT NOT NULL CHECK (target_class IN ('crown_jewel','account_admin','mgmt_admin')),
  rank INTEGER NOT NULL,
  hops INTEGER NOT NULL,
  likelihood INTEGER NOT NULL CHECK (likelihood BETWEEN 0 AND 10000),
  impact INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 5),
  score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 10000),
  certainty TEXT NOT NULL CHECK (certainty IN ('definite','conditional','unknown')),
  factors TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('found','inconclusive'))
) STRICT;

CREATE TABLE path_hop (
  path_id TEXT NOT NULL REFERENCES attack_path(path_id),
  seq INTEGER NOT NULL,
  eid INTEGER NOT NULL REFERENCES graph_edge(eid),
  PRIMARY KEY (path_id, seq)
) STRICT;
CREATE INDEX hop_by_edge ON path_hop(eid);

CREATE TABLE choke_point (
  rank INTEGER PRIMARY KEY,
  eid INTEGER NOT NULL REFERENCES graph_edge(eid),
  paths_cut INTEGER NOT NULL,
  score_cut INTEGER NOT NULL,
  fix TEXT NOT NULL
) STRICT;

CREATE TABLE blast_radius (
  seed_uid TEXT NOT NULL,
  direction TEXT NOT NULL CHECK (direction IN ('out','in')),
  max_hops INTEGER NOT NULL,
  reached INTEGER NOT NULL, crown_jewels INTEGER NOT NULL, accounts INTEGER NOT NULL,
  upper_bound INTEGER NOT NULL DEFAULT 0,
  summary TEXT NOT NULL,
  PRIMARY KEY (seed_uid, direction, max_hops)
) STRICT;

CREATE TABLE account_blast (
  account_id TEXT PRIMARY KEY,
  br_score INTEGER NOT NULL,
  reach_1hop TEXT NOT NULL, reach_2hop TEXT NOT NULL,
  org_admin_equivalent INTEGER NOT NULL DEFAULT 0,
  upper_bound INTEGER NOT NULL DEFAULT 0
) STRICT;

CREATE TABLE env_label (
  scope_uid TEXT PRIMARY KEY,
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('ou','account','vpc','subnet','resource')),
  env TEXT,
  score INTEGER NOT NULL CHECK (score BETWEEN 0 AND 1000),
  level TEXT NOT NULL CHECK (level IN ('declared','definite','probable','possible','none')),
  evidence TEXT NOT NULL,
  conflict TEXT
) STRICT;

CREATE TABLE facet (
  scope_uid TEXT NOT NULL,
  scope_kind TEXT NOT NULL CHECK (scope_kind IN ('org','ou','account','region','vpc','workload')),
  facet TEXT NOT NULL CHECK (facet IN ('org_model','account_role','environment','separation','topology','ingress_egress','identity','logging','dr','delivery')),
  value TEXT NOT NULL,
  confidence TEXT NOT NULL CHECK (confidence IN ('definite','probable','possible','unknown')),
  capped_by_gap TEXT,
  evidence TEXT NOT NULL,
  PRIMARY KEY (scope_uid, facet)
) STRICT;

CREATE TABLE isolation_cell (
  src_scope TEXT NOT NULL, dst_scope TEXT NOT NULL,
  level TEXT NOT NULL CHECK (level IN ('attachment','vpc','account','ou','zone')),
  layer TEXT NOT NULL CHECK (layer IN ('network','identity','data','dns','service')),
  state TEXT NOT NULL CHECK (state IN ('open','conditional','latent','none','unknown')),
  gap_code TEXT, path_ref TEXT, evidence TEXT NOT NULL,
  PRIMARY KEY (src_scope, dst_scope, level, layer)
) STRICT;

CREATE TABLE intent_cell (
  cell_id TEXT PRIMARY KEY,
  from_zone TEXT NOT NULL, to_zone TEXT NOT NULL, layer TEXT NOT NULL,
  observed TEXT NOT NULL CHECK (observed IN ('open','conditional','latent','none','unknown')),
  declared TEXT NOT NULL,
  flow_id TEXT,
  verdict TEXT NOT NULL CHECK (verdict IN ('compliant','violation','broader_than_declared','unreviewed','unverifiable','waived','expect_unmet')),
  exception_id TEXT,
  gap_codes TEXT NOT NULL DEFAULT '[]',
  evidence TEXT NOT NULL
) STRICT;

CREATE TABLE party (
  party_id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  named_by TEXT NOT NULL CHECK (named_by IN ('registry','scanned_org','catalog','community_claimed','unidentified')),
  kind TEXT NOT NULL,                    -- aws_account|cidr|oidc_issuer|saml_issuer|onprem|vendor
  identifiers TEXT NOT NULL              -- JSON list (account ids, issuer URLs, CIDRs)
) STRICT;

CREATE TABLE pipe (
  pipe_id TEXT PRIMARY KEY,
  party_id TEXT NOT NULL REFERENCES party(party_id),
  entry_uid TEXT NOT NULL,               -- role, bucket, key, share ... on the AWS side
  gate TEXT NOT NULL,                    -- JSON: external_id, sub pattern, source ip, org condition
  breadth TEXT NOT NULL,                 -- subject|repo|tenant|platform|anyone
  impact INTEGER NOT NULL CHECK (impact BETWEEN 1 AND 4),
  exposure_best INTEGER NOT NULL CHECK (exposure_best BETWEEN 0 AND 4),
  exposure_worst INTEGER NOT NULL CHECK (exposure_worst BETWEEN 0 AND 4),
  evidence TEXT NOT NULL
) STRICT;

CREATE TABLE analysis_gap (                -- engine limits, never silent
  gap_id TEXT PRIMARY KEY,
  code TEXT NOT NULL,
  stage TEXT NOT NULL,
  scope TEXT NOT NULL,
  detail TEXT NOT NULL
) STRICT;
