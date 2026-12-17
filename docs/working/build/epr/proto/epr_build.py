"""EPR prototype, step 2: load the moto-collected mini inventory into the EPR tables, memoise SCP/RCP
chains on the OU trie, compile per-principal action bitsets, answer can / who-can / why-denied, and
check the SQL against the SQLite 3.37 feature floor. Stdlib only (no boto3)."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import kernel as K  # noqa: E402

HMAC_KEY = b"test-only-key-k1"          # the real key lives outside the inventory (plan: keyed HMAC)
ADMIN_DOC = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
AWS_MANAGED = {"arn:aws:iam::aws:policy/AdministratorAccess": ADMIN_DOC}   # vendored managed-policy bodies


def fp(s: str) -> str:
    return "hmac-sha256:k1:" + hmac.new(HMAC_KEY, s.encode(), hashlib.sha256).hexdigest()[:16]


# ------------------------------------------------------------------------------------------- SQL lint
FORBIDDEN = [(r"->>?", "JSON arrow operators need 3.38"), (r"\bunixepoch\s*\(", "unixepoch() needs 3.38"),
             (r"\bjsonb_?\w*\s*\(", "JSONB needs 3.45"), (r"\bstring_agg\s*\(", "string_agg needs 3.44"),
             (r"\bconcat(_ws)?\s*\(", "concat needs 3.44"), (r"\bformat\s*\(", "format() alias needs 3.38"),
             (r"\boctet_length\s*\(", "octet_length needs 3.43"), (r"\bunhex\s*\(", "unhex needs 3.41"),
             (r"\bCREATE\s+(TRIGGER|VIEW)\b(?!.*TEMP)", "no stored views/triggers in the sealed format")]


def lint_sql(sql: str) -> list[str]:
    body = re.sub(r"--[^\n]*", "", sql)
    return [msg for pat, msg in FORBIDDEN if re.search(pat, body, re.I)]


# ------------------------------------------------------------------------------------------- loader
class Store:
    def __init__(self, inv: dict, db_path: str):
        self.inv = inv
        if os.path.exists(db_path):
            os.remove(db_path)
        self.db = sqlite3.connect(db_path)
        schema = open(os.path.join(HERE, "epr_schema.sql")).read()
        problems = lint_sql(schema)
        assert not problems, problems
        self.db.executescript(schema)
        self.org_id = inv["meta"]["org_id"]
        self.mgmt = inv["meta"]["management_account"]
        self.nodes = {n["id"]: n for n in inv["org"]["nodes"]}
        self.policies = {}           # policy_ref -> (pk, type, stmts)
        self.principals = {}         # arn -> dict
        self.load()

    # ---- helpers
    def add_policy(self, ptype, ref, doc, owner=None, version=None, evidence=None):
        if ref in self.policies:
            return self.policies[ref][0]
        can = K.canonical_policy(doc)
        sha = K.doc_sha(doc)
        cur = self.db.execute(
            "INSERT INTO epr_policy(policy_type,policy_ref,owner_account,version_id,doc_sha256,canonical_json,"
            "version_2012,evidence_ref) VALUES (?,?,?,?,?,?,?,?)",
            (ptype, ref, owner, version, sha, json.dumps(can, sort_keys=True), int(can["Version"] == "2012-10-17"),
             evidence))
        pk = cur.lastrowid
        ktype = {"IDENTITY_INLINE": "IDENTITY", "IDENTITY_MANAGED": "IDENTITY", "AWS_MANAGED": "IDENTITY",
                 "PS_INLINE": "IDENTITY"}.get(ptype, ptype)
        stmts = K.statements(doc, ref, ktype)
        for i, s in enumerate(stmts):
            self.db.execute(
                "INSERT INTO epr_statement(policy_pk,idx,sid,effect,action_mode,actions,resource_mode,resources,"
                "principal_mode,principals,conditions,universal,json_pointer) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (pk, i, None, s.effect, "exclude" if s.not_act else "include", json.dumps(list(s.acts)),
                 "exclude" if s.not_res else "include", json.dumps(list(s.res)),
                 "none" if s.princ is None else ("exclude" if s.not_princ else "include"),
                 json.dumps([list(p) for p in (s.princ or ())]),
                 json.dumps([c.__dict__ for c in s.conds], sort_keys=True),
                 int(s.not_act or "*" in s.acts), s.pointer))
        self.policies[ref] = (pk, ptype, stmts)
        return pk

    def attach(self, pk, kind, tid, ak):
        self.db.execute("INSERT OR IGNORE INTO epr_attachment(policy_pk,target_kind,target_id,attach_kind) "
                        "VALUES (?,?,?,?)", (pk, kind, tid, ak))

    def load(self):
        inv, db = self.inv, self.db
        # org nodes with org paths (aws:PrincipalOrgPaths form)
        def path_of(nid):
            parts, n = [], self.nodes[nid]
            while n:
                if n["kind"] != "ACCOUNT":
                    parts.append(n["id"])
                n = self.nodes.get(n["parent"]) if n["parent"] else None
            return self.org_id + "/" + "/".join(reversed(parts)) + "/"
        def depth(nid):
            d, n = 0, self.nodes[nid]
            while n["parent"]:
                d += 1
                n = self.nodes[n["parent"]]
            return d
        for nid, n in sorted(self.nodes.items(), key=lambda kv: depth(kv[0])):
            db.execute("INSERT INTO epr_org_node(node_id,kind,parent_id,depth,org_path,is_management,account_state) "
                       "VALUES (?,?,?,?,?,?,?)", (nid, n["kind"], n["parent"], depth(nid), path_of(nid),
                                                  int(nid == self.mgmt), n.get("status")))
        for pid, p in inv["org"]["policies"].items():
            self.add_policy("SCP" if p["type"] == "SERVICE_CONTROL_POLICY" else "RCP", pid, p["content"],
                            evidence=f"organizations:DescribePolicy:{pid}")
        for a in inv["org"]["attachments"]:
            self.attach(self.policies[a["policy_id"]][0], "ORG_NODE", a["target"],
                        "scp" if a["type"] == "SERVICE_CONTROL_POLICY" else "rcp")
        # IAM per account from GetAccountAuthorizationDetails
        for acct, data in inv["accounts"].items():
            managed = {}
            for page in data["gaad"]:
                for mp in page.get("Policies", []):
                    ver = next(v for v in mp["PolicyVersionList"] if v.get("IsDefaultVersion"))
                    managed[mp["Arn"]] = (ver["Document"], mp["DefaultVersionId"])
            for arn, (doc, ver) in managed.items():
                self.add_policy("IDENTITY_MANAGED", arn, doc, acct, ver)
            for page in data["gaad"]:
                for g in page.get("GroupDetailList", []):
                    gp = self.add_principal(g["Arn"], "IAM_GROUP", acct, g.get("Path"), g.get("GroupId"))
                    for ip in g.get("GroupPolicyList", []):
                        pk = self.add_policy("IDENTITY_INLINE", f"{g['Arn']}#{ip['PolicyName']}", ip["PolicyDocument"], acct)
                        self.attach(pk, "GROUP", g["Arn"], "inline")
                    for mp in g.get("AttachedManagedPolicies", []):
                        self.attach(self.managed_pk(mp["PolicyArn"], managed, acct), "GROUP", g["Arn"], "managed")
                for r in page.get("RoleDetailList", []):
                    origin = "IDC_PS" if (r.get("Path", "").startswith("/aws-reserved/sso.amazonaws.com/")
                                          and r["RoleName"].startswith("AWSReservedSSO_")) else \
                             "LZ_BOOTSTRAP" if r["RoleName"] == "OrganizationAccountAccessRole" else "OTHER"
                    tpk = self.add_policy("TRUST", f"{r['Arn']}#trust", r["AssumeRolePolicyDocument"], acct)
                    bpk = None
                    if r.get("PermissionsBoundary"):
                        barn = r["PermissionsBoundary"]["PermissionsBoundaryArn"]
                        bdoc = managed.get(barn, (AWS_MANAGED.get(barn), None))[0]
                        bpk = self.add_policy("BOUNDARY", barn + "#boundary", bdoc, acct)
                    tag_open = any("sts:tagsession" in s.acts for s in self.policies[f"{r['Arn']}#trust"][2])
                    self.add_principal(r["Arn"], "IAM_ROLE", acct, r.get("Path"), r.get("RoleId"), origin=origin,
                                       trust_pk=tpk, boundary_pk=bpk, tag_open=tag_open)
                    for ip in r.get("RolePolicyList", []):
                        pk = self.add_policy("IDENTITY_INLINE", f"{r['Arn']}#{ip['PolicyName']}", ip["PolicyDocument"], acct)
                        self.attach(pk, "ROLE", r["Arn"], "inline")
                    for mp in r.get("AttachedManagedPolicies", []):
                        self.attach(self.managed_pk(mp["PolicyArn"], managed, acct), "ROLE", r["Arn"], "managed")
                for u in page.get("UserDetailList", []):
                    self.add_principal(u["Arn"], "IAM_USER", acct, u.get("Path"), u.get("UserId"))
                    for ip in u.get("UserPolicyList", []):
                        pk = self.add_policy("IDENTITY_INLINE", f"{u['Arn']}#{ip['PolicyName']}", ip["PolicyDocument"], acct)
                        self.attach(pk, "USER", u["Arn"], "inline")
                    for gname in u.get("GroupList", []):
                        garn = f"arn:aws:iam::{acct}:group/{gname}"
                        db.execute("INSERT INTO epr_group_member(group_pk,user_pk) VALUES (?,?)",
                                   (self.principals[garn]["pk"], self.principals[u["Arn"]]["pk"]))
            for rarn, doc in data["resource_policies"].items():
                pk = self.add_policy("RESOURCE", rarn + "#policy", doc, acct)
                self.attach(pk, "RESOURCE", rarn, "resource")
        self.load_idc()
        db.commit()

    def managed_pk(self, arn, managed, acct):
        if arn in managed:
            return self.policies[arn][0]
        return self.add_policy("AWS_MANAGED", arn, AWS_MANAGED[arn], None)

    def add_principal(self, arn, kind, acct, path, uid, origin="OTHER", trust_pk=None, boundary_pk=None,
                      tag_open=False, ps_arn=None, evidence=None):
        cur = self.db.execute(
            "INSERT INTO epr_principal(arn,unique_id,kind,account_id,org_node_id,path,origin,ps_arn,boundary_pk,"
            "trust_pk,tag_session_open,evidence_ref) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (arn, uid, kind, acct, acct, path, origin, ps_arn, boundary_pk, trust_pk, int(tag_open), evidence))
        self.principals[arn] = {"pk": cur.lastrowid, "kind": kind, "account": acct, "boundary_pk": boundary_pk,
                                "trust_pk": trust_pk}
        return cur.lastrowid

    def load_idc(self):
        idc, db = self.inv["idc"], self.db
        for psa, ps in idc["permission_sets"].items():
            db.execute("INSERT INTO epr_idc_permission_set(ps_arn,name,session_s) VALUES (?,?,?)",
                       (psa, ps["desc"]["Name"], 8 * 3600 if ps["desc"].get("SessionDuration") == "PT8H" else 3600))
            if ps["inline"]:
                pk = self.add_policy("PS_INLINE", psa + "#inline", ps["inline"])
                db.execute("INSERT INTO epr_idc_ps_policy VALUES (?,?,?,?)", (psa, "INLINE", "inline", pk))
            for mp in ps["managed"]:
                pk = self.add_policy("AWS_MANAGED", mp["Arn"], AWS_MANAGED[mp["Arn"]])
                db.execute("INSERT INTO epr_idc_ps_policy VALUES (?,?,?,?)", (psa, "AWS_MANAGED", mp["Arn"], pk))
        # moto gap (documented): CreateAccountAssignment does not mark the permission set provisioned, and no
        # AWSReservedSSO_* role is created in the member account. The fix-up overlay plants what real
        # provisioning creates, tagged source=overlay, so the join logic is exercised end to end.
        acc = self.inv["meta"]["accounts"]
        ps_by_name = {v["desc"]["Name"]: k for k, v in idc["permission_sets"].items()}
        users = {u["UserName"]: u for u in idc["users"]}
        groups = {g["DisplayName"]: g for g in idc["groups"]}
        overlay_assign = [(acc["P"], ps_by_name["DataAnalyst"], "GROUP", groups["DataEng"]["GroupId"]),
                          (acc["S"], ps_by_name["AdminPS"], "USER", users["carol"]["UserId"])]
        for a, psa, pt, pid in overlay_assign + [(x["AccountId"], x["PermissionSetArn"], x["PrincipalType"],
                                                  x["PrincipalId"]) for x in idc["assignments"]]:
            db.execute("INSERT OR IGNORE INTO epr_idc_assignment VALUES (?,?,?,?)", (a, psa, pt, pid))
        for (a, psa) in {(x[0], x[1]) for x in overlay_assign}:
            name = idc["permission_sets"][psa]["desc"]["Name"]
            suffix = hashlib.sha256((a + psa).encode()).hexdigest()[:16]
            arn = f"arn:aws:iam::{a}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_{name}_{suffix}"
            trust = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {
                "Federated": f"arn:aws:iam::{a}:saml-provider/AWSSSO_{suffix}_DO_NOT_DELETE"},
                "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
                "Condition": {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}}]}
            tpk = self.add_policy("TRUST", arn + "#trust", trust, a)
            rpk = self.add_principal(arn, "IAM_ROLE", a, "/aws-reserved/sso.amazonaws.com/", None, origin="IDC_PS",
                                     trust_pk=tpk, ps_arn=psa, tag_open=True, evidence="overlay")
            for row in db.execute("SELECT kind, ref, policy_pk FROM epr_idc_ps_policy WHERE ps_arn=?", (psa,)).fetchall():
                self.attach(row[2], "ROLE", arn, "ps_inline" if row[0] == "INLINE" else "ps_managed")
            db.execute("INSERT INTO epr_idc_provisioning VALUES (?,?,?,?,?)",
                       (psa, a, "LATEST_PERMISSION_SET_PROVISIONED", rpk, "path+name+saml-anchor"))
        for u in idc["users"]:
            db.execute("INSERT INTO epr_person(idstore_user_id,user_fp,email_domain,status) VALUES (?,?,?,?)",
                       (u["UserId"], fp(u["UserName"]), None, "ENABLED"))
        for g in idc["groups"]:
            db.execute("INSERT INTO epr_idc_group VALUES (?,?)", (g["GroupId"], fp(g["DisplayName"])))
            for m in idc["memberships"].get(g["GroupId"], []):
                ppk = db.execute("SELECT person_pk FROM epr_person WHERE idstore_user_id=?",
                                 (m["MemberId"]["UserId"],)).fetchone()[0]
                db.execute("INSERT INTO epr_person_group VALUES (?,?)", (g["GroupId"], ppk))
        # can_enter in SQL: direct user assignments UNION group assignments -> provisioned role
        db.execute("""
            INSERT INTO epr_can_enter(person_pk, role_pk, via, via_group, max_session_s, flags)
            SELECT p.person_pk, pv.role_pk, 'IDC_PS', '', ps.session_s, '[]'
              FROM epr_idc_assignment a JOIN epr_person p ON a.principal_type='USER' AND p.idstore_user_id=a.principal_id
              JOIN epr_idc_provisioning pv ON pv.ps_arn=a.ps_arn AND pv.account_id=a.account_id
              JOIN epr_idc_permission_set ps ON ps.ps_arn=a.ps_arn
            UNION ALL
            SELECT pg.person_pk, pv.role_pk, 'IDC_PS', a.principal_id, ps.session_s, '[]'
              FROM epr_idc_assignment a JOIN epr_person_group pg ON a.principal_type='GROUP' AND pg.group_id=a.principal_id
              JOIN epr_idc_provisioning pv ON pv.ps_arn=a.ps_arn AND pv.account_id=a.account_id
              JOIN epr_idc_permission_set ps ON ps.ps_arn=a.ps_arn""")

    # ---- layer assembly
    def chain_levels(self, layer, account):
        """Root..account levels of statement lists, from attachments (the direct path)."""
        path, n = [], self.nodes[account]
        while n:
            path.append(n["id"])
            n = self.nodes.get(n["parent"]) if n["parent"] else None
        levels = []
        for nid in reversed(path):
            rows = self.db.execute("SELECT p.policy_ref FROM epr_attachment a JOIN epr_policy p USING(policy_pk) "
                                   "WHERE a.target_kind='ORG_NODE' AND a.target_id=? AND a.attach_kind=? "
                                   "ORDER BY p.policy_ref", (nid, layer.lower())).fetchall()
            levels.append([s for (ref,) in rows for s in self.policies[ref][2]])
        return levels

    def identity_stmts(self, arn):
        p = self.principals[arn]
        targets = [("ROLE" if p["kind"] == "IAM_ROLE" else "USER", arn)]
        if p["kind"] == "IAM_USER":
            for (garn,) in self.db.execute(
                    "SELECT g.arn FROM epr_group_member m JOIN epr_principal g ON g.principal_pk=m.group_pk "
                    "JOIN epr_principal u ON u.principal_pk=m.user_pk WHERE u.arn=?", (arn,)):
                targets.append(("GROUP", garn))
        out = []
        for kind, t in targets:
            for (ref,) in self.db.execute("SELECT p.policy_ref FROM epr_attachment a JOIN epr_policy p USING(policy_pk) "
                                          "WHERE a.target_kind=? AND a.target_id=? AND a.attach_kind IN "
                                          "('inline','managed','ps_inline','ps_managed') ORDER BY 1", (kind, t)):
                out += self.policies[ref][2]
        return out

    def layers_for(self, arn, resource_arn=None, resource_account=None):
        p = self.principals[arn]
        acct = p["account"]
        L = K.Layers(identity=self.identity_stmts(arn))
        if p["boundary_pk"]:
            ref = self.db.execute("SELECT policy_ref FROM epr_policy WHERE policy_pk=?", (p["boundary_pk"],)).fetchone()[0]
            L.boundary = self.policies[ref][2]
        if acct != self.mgmt:                                   # SCPs never apply to the management account
            L.scp_levels = self.chain_levels("SCP", acct)
        if resource_account and resource_account != self.mgmt:  # RCPs: resource owner's chain
            L.rcp_levels = self.chain_levels("RCP", resource_account)
        if resource_arn:
            bucket = resource_arn.split("/")[0]
            if bucket + "#policy" in self.policies:
                L.resource = self.policies[bucket + "#policy"][2]
        return L

    def principal(self, arn):
        p = self.principals[arn]
        sess = None
        if p["kind"] == "IAM_ROLE":
            name = arn.split("/")[-1]
            sess = f"arn:aws:sts::{p['account']}:assumed-role/{name}/session"
        return K.Principal(arn=arn, account=p["account"], kind="ROLE_SESSION" if p["kind"] == "IAM_ROLE" else p["kind"],
                           session_arn=sess, is_mgmt_account=p["account"] == self.mgmt)

    def ctx_for(self, arn, extra_known=None, unknown=None, scenarios=None):
        p = self.principals[arn]
        acct = p["account"]
        path = self.db.execute("SELECT org_path FROM epr_org_node WHERE node_id=?", (acct,)).fetchone()[0]
        known = {"aws:principalarn": (arn,), "aws:principalaccount": (acct,), "aws:principalorgid": (self.org_id,),
                 "aws:principalorgpaths": (path,), "aws:principalisawsservice": ("false",),
                 "aws:viaawsservice": ("false",)}  # direct calls only in this prototype
        known.update(extra_known or {})
        return K.Ctx(known=known, unknown=unknown or {}, scenarios=scenarios)


# ------------------------------------------------------------------------------------------- chain memo
def chain_memo(store: Store, layer: str, actions: list[str], resource="*"):
    """value(node) = (AND(A_parent, OR(allow@node)), OR(D_parent, OR(deny@node))) per action class.
    Returns cells and evaluation counts (memoised vs naive) to compare work."""
    nodes = sorted(store.nodes.values(), key=lambda n: (store.db.execute(
        "SELECT depth FROM epr_org_node WHERE node_id=?", (n["id"],)).fetchone()[0], n["id"]))
    pr = K.Principal(arn="*", account="*", kind="ROLE_SESSION")
    # action classes: identical match vectors over all SCP/RCP statements of the layer
    stmts = [s for ref, (pk, t, ss) in store.policies.items() if t == layer for s in ss]
    vec = {}
    for a in actions:
        key = tuple(K.action_match(s, a) for s in stmts)
        vec.setdefault(key, []).append(a)
    classes = list(vec.values())
    memo, evals = {}, 0
    for n in nodes:
        rows = store.db.execute("SELECT p.policy_ref FROM epr_attachment a JOIN epr_policy p USING(policy_pk) "
                                "WHERE a.target_kind='ORG_NODE' AND a.target_id=? AND a.attach_kind=?",
                                (n["id"], layer.lower())).fetchall()
        here = [s for (ref,) in rows for s in store.policies[ref][2]]
        for ci, cls in enumerate(classes):
            a, d = K.layer_split(here, cls[0], resource, pr)
            evals += len(here)
            A_here = K.OR(*(f for _, f in a))
            D_here = K.OR(*(f for _, f in d))
            if n["parent"]:
                pa, pd, _, _ = memo[(n["parent"], ci)]
                lvl = store.db.execute("SELECT depth FROM epr_org_node WHERE node_id=?", (n["id"],)).fetchone()[0]
                brk = memo[(n["parent"], ci)][2]
                if brk is None and A_here == K.F:
                    brk = lvl
                memo[(n["id"], ci)] = (K.AND(pa, A_here), K.OR(pd, D_here), brk, None)
            else:
                memo[(n["id"], ci)] = (A_here, D_here, 0 if A_here == K.F else None, None)
    # naive cost: every account re-evaluates its whole path for every action
    naive = 0
    for n in nodes:
        if n["kind"] != "ACCOUNT":
            continue
        for lv in store.chain_levels(layer, n["id"]):
            naive += len(lv) * len(actions)
    return memo, classes, evals, naive


def label_of(allow, deny):
    if deny == K.T or allow == K.F:
        return "DENY"
    if allow == K.T and deny == K.F:
        return "ALLOW"
    return "CONDITIONAL"


# ------------------------------------------------------------------------------------------- main
def main():
    inv = json.load(open(os.path.join(HERE, "mini_inventory.json")))
    t0 = time.perf_counter()
    st = Store(inv, os.path.join(HERE, "derived_epr.db"))
    t_load = time.perf_counter() - t0
    P, S = inv["meta"]["accounts"]["P"], inv["meta"]["accounts"]["S"]
    db = st.db
    results = {}

    ACTIONS = ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "ec2:RunInstances", "ec2:DescribeInstances",
               "iam:CreateUser", "sts:AssumeRole", "organizations:LeaveOrganization", "kms:Decrypt",
               "bedrock:InvokeModel", "newsvc:BrandNewAction"]   # last one: not in any catalog
    memo, classes, evals, naive = chain_memo(st, "SCP", ACTIONS)
    results["scp_classes"] = len(classes)
    results["scp_evals_memo"] = evals
    results["scp_evals_naive"] = naive
    # persist chain cells with formula interning
    def fid(f):
        node = json.dumps(f, default=list)
        sha = hashlib.sha256(node.encode()).hexdigest()
        db.execute("INSERT OR IGNORE INTO epr_formula(sha,node) VALUES (?,?)", (sha, node))
        return db.execute("SELECT formula_id FROM epr_formula WHERE sha=?", (sha,)).fetchone()[0]
    for ci, cls in enumerate(classes):
        for a in cls:
            db.execute("INSERT INTO epr_action_class VALUES (?,?)", (ci, a.lower()))
    for (nid, ci), (A, D, brk, _) in memo.items():
        db.execute("INSERT INTO epr_chain_cell VALUES (?,?,?,?,?,?,?,?)",
                   ("SCP", nid, ci, fid(A), fid(D), label_of(A, D), brk, None))
    db.commit()

    # chain matrix for the OU-inheritance view (account x action, SCP only)
    matrix = {}
    for acct in (P, S):
        row = {}
        for a in ACTIONS:
            ci = db.execute("SELECT action_class FROM epr_action_class WHERE action=?", (a.lower(),)).fetchone()[0]
            lab, brk = db.execute("SELECT label, break_level FROM epr_chain_cell WHERE layer='SCP' AND node_id=? "
                                  "AND action_class=?", (acct, ci)).fetchone()
            row[a] = (lab, brk)
        matrix[acct] = row
    results["scp_matrix"] = matrix

    q = []
    def can(name, arn, action, resource, res_acct, **ctxkw):
        # actions without a resource type ('*'): no resource policy, no RCP; evaluate in the caller's account
        res_acct = res_acct or st.principals[arn]["account"]
        L = st.layers_for(arn, resource if resource != "*" else None, res_acct if resource != "*" else None)
        r = K.decide(action, resource, res_acct, st.principal(arn), L, st.ctx_for(arn, **ctxkw))
        q.append((name, r["label"], r.get("deny_type"), r.get("residual_text", ""), r.get("per_scenario"),
                  r.get("phrase")))
        return r

    app = f"arn:aws:iam::{P}:role/app"
    dev = f"arn:aws:iam::{S}:role/dev"
    bounded = f"arn:aws:iam::{P}:role/bounded"
    admin = f"arn:aws:iam::{P}:role/admin"
    obj = "arn:aws:s3:::prod-data/reports/q3.csv"
    vantage = [  # joint network scenarios from the map (never independent keys)
        {"aws:sourcevpce": ("vpce-0aaaabbbbcccc1111",), "aws:sourcevpc": ("vpc-0prod",), "aws:sourceip": None},
        {"aws:sourcevpce": None, "aws:sourcevpc": None, "aws:sourceip": ("203.0.113.10",)},   # NAT EIP
        {"aws:sourcevpce": ("vpce-0other0000000002",), "aws:sourcevpc": ("vpc-0prod",), "aws:sourceip": None}]
    region = {"aws:requestedregion": [("eu-west-1",), ("us-east-1",), ("ap-south-1",)]}
    r1 = can("app GetObject prod-data via 3 vantages", app, "s3:GetObject", obj, P, unknown=dict(region),
             scenarios=vantage)
    r2 = can("dev(S) GetObject prod-data cross-account", dev, "s3:GetObject", obj, P, unknown=dict(region),
             scenarios=vantage)
    r3 = can("dev(S) RunInstances", dev, "ec2:RunInstances", "*", None, unknown=dict(region))
    r4 = can("admin(P) RunInstances region unknown", admin, "ec2:RunInstances", "*", None, unknown=dict(region))
    r5 = can("bounded(P) PutObject", bounded, "s3:PutObject", "arn:aws:s3:::other/x", P,
             extra_known={"aws:requestedregion": ("eu-west-1",)})
    r6 = can("admin(P) LeaveOrganization", admin, "organizations:LeaveOrganization", "*", None)
    r7 = can("admin(P) brand-new action (catalog-unknown)", admin, "newsvc:BrandNewAction", "*", None,
             extra_known={"aws:requestedregion": ("us-east-1",)})

    # golden expectations (doc-derived)
    assert r1["label"] == "CONDITIONAL" and r1["per_scenario"][0] in ("ALLOW", "CONDITIONAL") \
        and r1["per_scenario"][1] == "DENY" and r1["per_scenario"][2] == "DENY", r1
    assert r2["label"] == "CONDITIONAL", r2              # cross-account: identity(S)+SCP(S) AND bucket grant(P) AND RCP(P)
    assert r3["label"] == "DENY" and r3["deny_type"] == "implicit" and \
        any("no service control policy allows" in x for x in r3["phrase"]), r3
    assert r4["label"] == "CONDITIONAL", r4              # RegionLock SCP: allowed only in eu-west-1/us-east-1
    assert r5["label"] == "DENY" and any("permissions boundary" in x for x in r5["phrase"]), r5
    assert r6["label"] == "DENY" and r6["deny_type"] == "explicit", r6
    assert r7["label"] == "ALLOW", r7                    # '*' matches actions newer than any catalog
    assert matrix[S]["ec2:RunInstances"] == ("DENY", 1), matrix[S]   # break at OU Sandbox (depth 1)
    assert matrix[P]["s3:GetObject"][0] == "CONDITIONAL"              # RegionLock conditional deny in the chain

    # who-can s3:GetObject on the object: bitset prefilter (identity layer, unconditional/conditional) then decide()
    principals = [arn for arn, p in st.principals.items() if p["kind"] in ("IAM_ROLE", "IAM_USER")]
    t1 = time.perf_counter()
    # Prefilter bitsets MUST over-approximate: action match only (resource, principal and conditions ignored).
    # A first version matched statements against resource '*' and silently dropped resource-scoped grants
    # (role/app vanished from who-can) - kept here as regression test R-WHO-1.
    bits_may, bits_must = {}, {}
    for i, a in enumerate(ACTIONS):
        for arn in principals:
            for s in st.identity_stmts(arn):
                if s.effect == "Allow" and K.action_match(s, a):
                    bits_may[arn] = bits_may.get(arn, 0) | (1 << i)
                    if not s.conds and not s.not_res and "*" in s.res:
                        bits_must[arn] = bits_must.get(arn, 0) | (1 << i)
    t_bits = time.perf_counter() - t1
    ai = ACTIONS.index("s3:GetObject")
    # resource-policy index: principals named by the bucket policy are candidates even without identity allow
    named = {v for s in st.policies["arn:aws:s3:::prod-data#policy"][2] if s.princ for t, v in s.princ if t == "AWS"}
    cands = [arn for arn in principals if (bits_may.get(arn, 0) >> ai) & 1 or arn in named]
    def who_can(cands_):
        out = []
        for arn in cands_:
            L = st.layers_for(arn, obj, P)
            r = K.decide("s3:GetObject", obj, P, st.principal(arn), L, st.ctx_for(arn, unknown=dict(region),
                                                                                    scenarios=vantage))
            if r["label"] != "DENY":
                out.append((arn.split(":")[-1], r["label"], tuple(r.get("per_scenario") or ())))
        return out
    who = who_can(cands)
    brute = who_can(principals)                   # property: index-backed who-can == brute force
    assert sorted(who) == sorted(brute), (who, brute)
    assert any(w[0] == "role/app" for w in who), who
    # people behind the roles (Identity Center), via SQL
    people = db.execute("""
        SELECT pr.arn, pe.user_fp, ce.via, CASE ce.via_group WHEN '' THEN 'direct' ELSE 'group' END
          FROM epr_can_enter ce JOIN epr_principal pr ON pr.principal_pk=ce.role_pk
          JOIN epr_person pe ON pe.person_pk=ce.person_pk ORDER BY 1,2""").fetchall()
    results.update({"t_load_s": round(t_load, 4), "t_bits_s": round(t_bits, 4), "who_can_GetObject": who,
                    "people_to_roles": people, "candidates": len(cands), "principals": len(principals)})
    # persist decisions
    for name, lab, dt, res, per, ph in q:
        db.execute("INSERT INTO epr_decision(query_kind,principal_pk,action,resource,origin_sig,stance,label,"
                   "deny_type,aws_phrase,trace) VALUES ('can',NULL,?,?,?,?,?,?,?,?)",
                   (name, "-", "*", "exact", lab, dt, json.dumps(ph), json.dumps({"residual": res, "per": per})))
    db.commit()
    # TEMP view created at open time (no stored views), json_extract only
    db.execute("""CREATE TEMP VIEW v_scp_breaks AS
        SELECT c.node_id, a.action, c.label, c.break_level FROM epr_chain_cell c
          JOIN epr_action_class a ON a.action_class=c.action_class
         WHERE c.layer='SCP' AND c.label<>'ALLOW'""")
    results["scp_non_allow_cells"] = db.execute("SELECT count(*) FROM v_scp_breaks").fetchone()[0]
    results["policy_rows"] = db.execute("SELECT count(*) FROM epr_policy").fetchone()[0]
    results["statement_rows"] = db.execute("SELECT count(*) FROM epr_statement").fetchone()[0]
    results["universal_statements"] = db.execute(
        "SELECT count(*) FROM epr_statement WHERE universal=1").fetchone()[0]
    results["json_extract_probe"] = db.execute(
        "SELECT json_extract(conditions,'$[0].key') FROM epr_statement WHERE conditions<>'[]' ORDER BY stmt_pk LIMIT 1"
    ).fetchone()[0]
    results["sqlite_version_used"] = sqlite3.sqlite_version
    print(json.dumps({"queries": q, **results}, indent=1, default=str))


if __name__ == "__main__":
    main()
