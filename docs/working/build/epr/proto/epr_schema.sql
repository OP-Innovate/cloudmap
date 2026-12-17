-- cloudmap EPR (effective-policy-resolver) tables, prototype of the derived.db extension.
-- Constraints: SQLite 3.37 floor -> STRICT tables allowed (3.37.0+), json_extract/json_each only,
-- no ->/->>, no unixepoch(), no JSONB, no stored views or triggers (views are created TEMP at open time).
-- Every table is rebuildable from the sealed inventory; rows carry evidence_ref = 'api_call:<id>#<json-pointer>'.

PRAGMA foreign_keys = ON;

-- ---------------------------------------------------------------- provenance of this EPR build
CREATE TABLE epr_build (
  build_id         INTEGER PRIMARY KEY,
  inventory_sha256 TEXT NOT NULL,
  engine_version   TEXT NOT NULL,
  catalog_version  TEXT NOT NULL,          -- max(service modified epoch) + sha256 of the vendored bundle
  keycat_version   TEXT NOT NULL,          -- condition-key availability catalog snapshot date
  built_at         TEXT NOT NULL           -- ISO-8601 from the scan's meta, never wall clock (determinism)
) STRICT;

-- ---------------------------------------------------------------- organization
CREATE TABLE epr_org_node (
  node_id       TEXT PRIMARY KEY,           -- r-xxxx | ou-xxxx-yyyyyyyy | 123456789012
  kind          TEXT NOT NULL CHECK (kind IN ('ROOT','OU','ACCOUNT')),
  parent_id     TEXT REFERENCES epr_org_node(node_id),
  depth         INTEGER NOT NULL CHECK (depth BETWEEN 0 AND 6),   -- root=0, max 5 OU levels, account<=6
  org_path      TEXT NOT NULL,              -- o-xxx/r-yyy/ou-.../  (aws:PrincipalOrgPaths form)
  is_management INTEGER NOT NULL DEFAULT 0,
  account_state TEXT,
  evidence_ref  TEXT
) STRICT;

-- ---------------------------------------------------------------- policy store (all types)
CREATE TABLE epr_policy (
  policy_pk      INTEGER PRIMARY KEY,
  policy_type    TEXT NOT NULL CHECK (policy_type IN (
                   'IDENTITY_INLINE','IDENTITY_MANAGED','AWS_MANAGED','BOUNDARY','SCP','RCP','RESOURCE',
                   'TRUST','KMS_KEY_DEFAULT','KMS_KEY_AWS_RAM','VPCE','S3_ACCESS_POINT','SESSION',
                   'PS_INLINE','RAM_GENERATED')),
  policy_ref     TEXT NOT NULL,             -- ARN, org policy id, or <owner-uid>#<inline name>
  owner_account  TEXT,
  version_id     TEXT,
  doc_sha256     TEXT NOT NULL,             -- sha256 of canonical JSON (RFC 8785 style)
  canonical_json TEXT NOT NULL,
  version_2012   INTEGER NOT NULL,          -- 0 => policy variables are literal text
  parse_status   TEXT NOT NULL DEFAULT 'ok' CHECK (parse_status IN ('ok','unsupported_element','invalid')),
  evidence_ref   TEXT,
  UNIQUE (policy_type, policy_ref, version_id)
) STRICT;

CREATE TABLE epr_statement (
  stmt_pk        INTEGER PRIMARY KEY,
  policy_pk      INTEGER NOT NULL REFERENCES epr_policy(policy_pk),
  idx            INTEGER NOT NULL,
  sid            TEXT,
  effect         TEXT NOT NULL CHECK (effect IN ('Allow','Deny')),
  action_mode    TEXT NOT NULL CHECK (action_mode IN ('include','exclude')),   -- exclude = NotAction
  actions        TEXT NOT NULL,             -- JSON array, lower-cased, sorted, unique
  resource_mode  TEXT NOT NULL CHECK (resource_mode IN ('include','exclude','absent')),
  resources      TEXT NOT NULL,             -- JSON array
  principal_mode TEXT NOT NULL CHECK (principal_mode IN ('include','exclude','none')),
  principals     TEXT NOT NULL,             -- JSON array of [type, canonical value]
  conditions     TEXT NOT NULL,             -- JSON array of canonical atoms
  universal      INTEGER NOT NULL,          -- action '*' or NotAction: never expanded
  json_pointer   TEXT NOT NULL,
  UNIQUE (policy_pk, idx)
) STRICT;
CREATE INDEX epr_statement_by_policy ON epr_statement(policy_pk);

CREATE TABLE epr_attachment (
  policy_pk    INTEGER NOT NULL REFERENCES epr_policy(policy_pk),
  target_kind  TEXT NOT NULL CHECK (target_kind IN ('ORG_NODE','USER','ROLE','GROUP','RESOURCE','VPCE',
                                                    'PERMISSION_SET','ACCESS_POINT','KMS_KEY')),
  target_id    TEXT NOT NULL,
  attach_kind  TEXT NOT NULL CHECK (attach_kind IN ('inline','managed','boundary','scp','rcp','resource',
                                                    'trust','endpoint','key_default','key_ram','ps_inline',
                                                    'ps_managed','ps_cmp_ref','ps_boundary')),
  evidence_ref TEXT,
  PRIMARY KEY (policy_pk, target_kind, target_id, attach_kind)
) STRICT;
CREATE INDEX epr_attachment_by_target ON epr_attachment(target_kind, target_id);

-- ---------------------------------------------------------------- principals
CREATE TABLE epr_principal (
  principal_pk    INTEGER PRIMARY KEY,
  arn             TEXT NOT NULL UNIQUE,     -- role ARN with path; session ARNs are derived, not stored
  unique_id       TEXT,                     -- AROA/AIDA (trust policies store these)
  kind            TEXT NOT NULL CHECK (kind IN ('IAM_USER','IAM_ROLE','IAM_GROUP','ROOT','SLR',
                                                'SERVICE','ANONYMOUS','EXTERNAL_ACCOUNT','FEDERATED_PROVIDER')),
  account_id      TEXT,
  org_node_id     TEXT,                     -- account node; NULL for outside parties
  path            TEXT,
  origin          TEXT NOT NULL DEFAULT 'OTHER' CHECK (origin IN ('IDC_PS','AAM_ELIGIBLE','SLR','SERVICE_ROLE',
                                                                  'LZ_BOOTSTRAP','OTHER')),
  ps_arn          TEXT,                     -- set when origin = IDC_PS and the link is proven
  boundary_pk     INTEGER REFERENCES epr_policy(policy_pk),
  trust_pk        INTEGER REFERENCES epr_policy(policy_pk),
  tags            TEXT NOT NULL DEFAULT '{}',
  tag_session_open INTEGER NOT NULL DEFAULT 0, -- trust allows sts:TagSession => aws:PrincipalTag not inventory-fixed
  max_session_s   INTEGER,
  evidence_ref    TEXT
) STRICT;
CREATE INDEX epr_principal_by_account ON epr_principal(account_id, kind);

CREATE TABLE epr_group_member (
  group_pk INTEGER NOT NULL REFERENCES epr_principal(principal_pk),
  user_pk  INTEGER NOT NULL REFERENCES epr_principal(principal_pk),
  PRIMARY KEY (group_pk, user_pk)
) STRICT;

-- ---------------------------------------------------------------- Identity Center and people
CREATE TABLE epr_idc_permission_set (
  ps_arn     TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  session_s  INTEGER,
  evidence_ref TEXT
) STRICT;

CREATE TABLE epr_idc_ps_policy (
  ps_arn    TEXT NOT NULL REFERENCES epr_idc_permission_set(ps_arn),
  kind      TEXT NOT NULL CHECK (kind IN ('AWS_MANAGED','CMP_REF','INLINE','BOUNDARY_AWS','BOUNDARY_CMP')),
  ref       TEXT NOT NULL,                  -- managed ARN, 'path/name' for CMP refs, 'inline'
  policy_pk INTEGER REFERENCES epr_policy(policy_pk),
  PRIMARY KEY (ps_arn, kind, ref)
) STRICT;

CREATE TABLE epr_idc_provisioning (
  ps_arn     TEXT NOT NULL,
  account_id TEXT NOT NULL,
  status     TEXT NOT NULL CHECK (status IN ('LATEST_PERMISSION_SET_PROVISIONED',
                                             'LATEST_PERMISSION_SET_NOT_PROVISIONED','UNKNOWN')),
  role_pk    INTEGER REFERENCES epr_principal(principal_pk),   -- the live AWSReservedSSO role
  link_basis TEXT NOT NULL,                 -- 'path+name+saml-anchor' | 'path+name' | 'unlinked'
  PRIMARY KEY (ps_arn, account_id)
) STRICT;

CREATE TABLE epr_idc_assignment (
  account_id     TEXT NOT NULL,
  ps_arn         TEXT NOT NULL,
  principal_type TEXT NOT NULL CHECK (principal_type IN ('USER','GROUP')),
  principal_id   TEXT NOT NULL,
  PRIMARY KEY (account_id, ps_arn, principal_type, principal_id)
) STRICT;

CREATE TABLE epr_person (                   -- pseudonymous by default (plan open question 6, rec. 0)
  person_pk      INTEGER PRIMARY KEY,
  idstore_user_id TEXT NOT NULL UNIQUE,     -- stable key; never the username
  user_fp        TEXT NOT NULL,             -- hmac-sha256:k1:<hex> of the username local part
  email_domain   TEXT,
  status         TEXT NOT NULL CHECK (status IN ('ENABLED','DISABLED','UNKNOWN'))
) STRICT;

CREATE TABLE epr_idc_group (group_id TEXT PRIMARY KEY, name_fp TEXT NOT NULL) STRICT;
CREATE TABLE epr_person_group (
  group_id  TEXT NOT NULL REFERENCES epr_idc_group(group_id),
  person_pk INTEGER NOT NULL REFERENCES epr_person(person_pk),
  PRIMARY KEY (group_id, person_pk)
) STRICT;

CREATE TABLE epr_aam_entitlement (
  app_arn        TEXT NOT NULL,
  entitlement_id TEXT NOT NULL,
  account_id     TEXT NOT NULL,
  role_arn       TEXT NOT NULL,
  principal_type TEXT NOT NULL CHECK (principal_type IN ('USER','GROUP')),
  principal_id   TEXT NOT NULL,
  PRIMARY KEY (app_arn, entitlement_id)
) STRICT;

-- ---------------------------------------------------------------- memoised SCP/RCP chains (OU trie)
CREATE TABLE epr_formula (                  -- hash-consed residual DAG nodes
  formula_id INTEGER PRIMARY KEY,
  sha        TEXT NOT NULL UNIQUE,
  node       TEXT NOT NULL                  -- canonical JSON: ["AND",[ids]] | ["NOT",id] | ["ATOM",{...}] | ["T"] | ["F"]
) STRICT;

CREATE TABLE epr_chain_cell (
  layer        TEXT NOT NULL CHECK (layer IN ('SCP','RCP')),
  node_id      TEXT NOT NULL REFERENCES epr_org_node(node_id),
  action_class INTEGER NOT NULL,            -- class of actions with identical statement-match vectors
  allow_fid    INTEGER NOT NULL REFERENCES epr_formula(formula_id),  -- AND over levels root..node
  deny_fid     INTEGER NOT NULL REFERENCES epr_formula(formula_id),  -- OR over levels root..node
  label        TEXT NOT NULL CHECK (label IN ('ALLOW','DENY','CONDITIONAL','NA')),
  break_level  INTEGER,                     -- first level without an Allow (SCP), NULL if none
  deny_level   INTEGER,                     -- first level with an unconditional Deny
  PRIMARY KEY (layer, node_id, action_class)
) STRICT, WITHOUT ROWID;

CREATE TABLE epr_action_class (
  action_class INTEGER NOT NULL,
  action       TEXT NOT NULL PRIMARY KEY    -- 'svc:action' lower-case, catalog-known or literal
) STRICT, WITHOUT ROWID;

-- ---------------------------------------------------------------- derived edges and decisions
CREATE TABLE epr_can_enter (                -- person -> role (Identity Center or AAM)
  person_pk     INTEGER NOT NULL REFERENCES epr_person(person_pk),
  role_pk       INTEGER NOT NULL REFERENCES epr_principal(principal_pk),
  via           TEXT NOT NULL CHECK (via IN ('IDC_PS','AAM')),
  via_group     TEXT NOT NULL DEFAULT '',   -- '' = direct user assignment
  max_session_s INTEGER,
  flags         TEXT NOT NULL DEFAULT '[]', -- ["user_disabled","ps_stale","mgmt_account"]
  PRIMARY KEY (person_pk, role_pk, via, via_group)
) STRICT;

CREATE TABLE epr_decision (
  decision_pk     INTEGER PRIMARY KEY,
  query_kind      TEXT NOT NULL CHECK (query_kind IN ('can','who_can','what_can','why','what_if','precompute')),
  principal_pk    INTEGER REFERENCES epr_principal(principal_pk),
  action          TEXT NOT NULL,
  resource        TEXT NOT NULL,
  origin_sig      TEXT NOT NULL DEFAULT '*',
  stance          TEXT NOT NULL CHECK (stance IN ('exact','may','must')),
  label           TEXT NOT NULL CHECK (label IN ('ALLOW','DENY','CONDITIONAL')),
  deny_type       TEXT CHECK (deny_type IN ('explicit','implicit')),
  deciding_layer  TEXT,
  aws_phrase      TEXT,                     -- 'because no service control policy allows the X action'
  residual_fid    INTEGER REFERENCES epr_formula(formula_id),
  residual_kinds  TEXT NOT NULL DEFAULT '[]',
  trace           TEXT NOT NULL,            -- JSON gates G0..G8
  UNIQUE (query_kind, principal_pk, action, resource, origin_sig, stance)
) STRICT;
