"""cloudmap.visualize: a sealed inventory becomes one offline HTML page.

Checked on the sample inventory and on a copy with rows of shapes a real scan holds: detail-layer rows, a queue whose policy is
for everyone, a role that two collectors read, a type the map does not know, a row without settings, a row seen but not read
and a name that tries to end the script block. Every row is counted once, every line, finding and path has its ends, the page
is the same twice and the scanned names cannot leave the data block."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import unittest
import unittest.mock
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from cloudmap.scan.edges import policy as scan_policy  # noqa: E402
from cloudmap.visualize import catalog, model, page  # noqa: E402
from cloudmap.visualize.__main__ import main  # noqa: E402

SAMPLE = REPO / "poc" / "inventory" / "sample.cmap.sqlite"
HOSTILE = "</script><script>alert(1)</script><!-- \u2028 x"
ACCT, REGION = "222200000005", "us-east-1"


def count_rows(p):
    with sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True) as c:
        return c.execute("SELECT count(*) FROM resource").fetchone()[0]


def problems(m, p) -> list[str]:
    """What must hold for any inventory."""
    ids = [x["id"] for x in m["nodes"] + m["globe"]["regions"]] + [m["globe"]["id"]] + ([m["onprem"]["id"]] if m["onprem"] else [])
    eids = [e["id"] for e in m["edges"]]
    bad = [f"{m['scan']['rows']} rows on the map, {count_rows(p)} in the inventory"] * (m["scan"]["rows"] != count_rows(p))
    bad += ["two things with one id"] * (len(set(ids)) < len(ids)) + ["two lines with one id"] * (len(set(eids)) < len(eids))
    bad += [f"line {e['id']} has a missing end" for e in m["edges"] if not {e["from"], e["to"]} <= set(ids)]
    bad += [f"finding {f['id']} is on nothing" for f in m["findings"] if f["node"] not in ids]
    bad += [f"path {q['id']} is broken" for q in m["paths"] if not set(q["steps"]) <= set(ids) or not set(q["edges"]) <= set(eids)]
    bad += [f"finding {f['id']} names a line that is gone" for f in m["findings"] if not set(f.get("edges", ())) <= set(eids)]
    return bad


def add_rows(p, recorded=None):
    """Rows of the shapes listed above, written into a copy of the sample. `recorded`: also a queue of the Tier B shape whose
    policy names an outside account and a role of ours, with (True) or without (False) the relations a scanner records for it."""
    def row(rtype, pid, cfg, name=None, arn=None, supp=None, acct=ACCT, region=REGION):
        return {"uid": f"{rtype}|aws|{acct}|{region}|{pid}", "tenant_id": org, "partition": "aws", "account_id": acct, "org_id": org,
                "region": region, "resource_type": rtype, "id_parts": "[]", "primary_id": pid, "arn": arn, "name": name,
                "capture_status": "recorded", "discovered_by": "[]", "configuration": None if cfg is None else json.dumps(cfg),
                "supplementary": json.dumps(supp or {}), "captured_at": "2026-12-20T00:00:00Z", "config_sha256": "0" * 64,
                "stable_sha256": "0" * 64}
    con = sqlite3.connect(p)
    org = con.execute("SELECT org_id FROM scan").fetchone()[0]
    role = con.execute("SELECT * FROM resource WHERE resource_type = 'AWS::IAM::Role' LIMIT 1").fetchone()
    q_arn = f"arn:aws:sqs:{REGION}:{ACCT}:open-queue"
    everyone = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": q_arn}]}
    rows = [row("AWS::Logs::LogGroup", f"/app/log-{i}", {"logGroupName": f"/app/log-{i}"}, f"/app/log-{i}") for i in range(3)]
    rows += [row("AWS::SQS::Queue", q_arn, {"QueueArn": q_arn, "Policy": json.dumps(everyone)}, "open-queue", q_arn),
             row("AWS::Foo::Bar", "odd-1", {"x": [None, {"y": 1}], "Arn": None}, HOSTILE),
             row("AWS::SNS::Topic", "no-settings", None, "no-settings"),
             row("sweep::lambda::function", "seen-1", None, "seen-1"),
             # ACLs on (ObjectWriter), Block Public Access off in account 222200000007: everyone may list, a stranger may write,
             # CloudFront writes its logs
             row("AWS::S3::Bucket", "acl-open", {"Name": "acl-open"}, "acl-open", "arn:aws:s3:::acl-open", acct="222200000007", region="global",
                 supp={"s3:GetBucketAcl": {"status": "ok", "value": {"Owner": {"ID": "a" * 64}, "Grants": [
                           {"Grantee": {"Type": "CanonicalUser", "ID": "a" * 64}, "Permission": "FULL_CONTROL"},
                           {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"},
                           {"Grantee": {"Type": "CanonicalUser", "ID": "c" * 64}, "Permission": "WRITE"},
                           {"Grantee": {"Type": "CanonicalUser", "ID": "c4c1ede66af53448b93c283ce9448c4ba468c9432aa01d700d3878632f77d2d0"},
                            "Permission": "FULL_CONTROL"}]}},
                       "s3:GetBucketOwnershipControls": {"status": "ok", "value": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}}},
                       "s3:GetPublicAccessBlock": {"status": "absent"}})]
    if recorded is not None:
        p_arn, out, app = f"arn:aws:sqs:{REGION}:{ACCT}:partner-queue", "777766665555", f"AWS::IAM::Role|aws|{ACCT}|global|app-role"
        names = [{"Effect": "Allow", "Principal": {"AWS": who}, "Action": "sqs:SendMessage"} for who in (f"arn:aws:iam::{out}:root",
                                                                                                         f"arn:aws:iam::{ACCT}:role/app-role")]
        rows.append(row("AWS::SQS::Queue", p_arn, {"GetQueueAttributes": {"Attributes": {"QueueArn": p_arn, "Policy": json.dumps(
            {"Version": "2012-10-17", "Statement": names})}}}, "partner-queue", p_arn))
        if recorded:
            ph = row("AWS::Account", out, None, out) | {"uid": f"AWS::Account|aws|{out}|global|{out}", "account_id": out, "region": "global",
                                                          "capture_status": "referenced_only", "placeholder_reason": "outside_org"}
            con.execute(f"INSERT INTO resource ({', '.join(ph)}) VALUES ({', '.join('?' * len(ph))})", list(ph.values()))
            con.executemany("INSERT INTO edge VALUES (?, 'grants_access', ?, 'api', 'definite', 'in_inventory', 0, 'dst', ?)",
                            [(src, rows[-1]["uid"], json.dumps({"actions": ["sqs:SendMessage"], "via": "queue_policy"})) for src in (ph["uid"], app)])
    for r in rows:
        con.execute(f"INSERT INTO resource ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})", list(r.values()))
    con.executemany("INSERT INTO attr VALUES (?, 'layer', 'detail')", [(r["uid"],) for r in rows if r["resource_type"] not in ("AWS::Foo::Bar", "AWS::S3::Bucket")])
    cols = [d[0] for d in con.execute("SELECT * FROM resource LIMIT 0").description]
    twin = dict(zip(cols, role)) | {"uid": role[0].replace("AWS::IAM::Role", "AWS::IAM::ServiceLinkedRole"),
                                    "resource_type": "AWS::IAM::ServiceLinkedRole"}
    con.execute(f"INSERT INTO resource ({', '.join(twin)}) VALUES ({', '.join('?' * len(twin))})", list(twin.values()))
    con.execute("UPDATE resource SET name = ? WHERE uid = (SELECT uid FROM resource WHERE resource_type = 'AWS::S3::Bucket' LIMIT 1)", (HOSTILE,))
    con.commit()
    con.close()
    return q_arn


def edited(tmp, name, *sql):
    """A copy of the sample changed by (statement, args) pairs: data of a newer or an older scanner."""
    p = tmp / name
    shutil.copyfile(SAMPLE, p)
    con = sqlite3.connect(p)
    for q, args in sql:
        con.execute(q, args)
    con.commit()
    con.close()
    return p


class VisualizeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="cmap-visualize-"))
        cls.odd = cls.tmp / "odd.cmap.sqlite"
        shutil.copyfile(SAMPLE, cls.odd)
        cls.queue = add_rows(cls.odd)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_sample_holds_together(self):
        m = model.build(SAMPLE)
        self.assertEqual(problems(m, SAMPLE), [])
        self.assertTrue(m["findings"] and m["paths"] and m["coverage"])
        self.assertIn("did not ask for bucket access lists", json.dumps(m["coverage"]), "an older scan never asked: say so")

    def test_what_is_loud_at_rest(self):
        """rank() on the sample: what a critical or high attack path or finding is about is loud (2); what a medium or low one
        is about, exposure, unidentified parties and a missing control on a line from outside are drawn (1)."""
        m = model.build(SAMPLE)
        things = {x["id"]: x for x in m["nodes"] + m["globe"]["regions"] + [m["onprem"]] * bool(m["onprem"])}
        out = {r["id"] for r in m["globe"]["regions"]} | {m["globe"]["id"]} | ({m["onprem"]["id"]} if m["onprem"] else set())
        lines = {e["id"]: e for e in m["edges"]}

        def rank(x):
            return (things.get(x) or lines.get(x) or {}).get("rank", 0)
        for f in m["findings"] + m["paths"]:
            for x in [f.get("node"), f.get("region")] + f.get("edges", []) + f.get("steps", []):
                if x:
                    self.assertGreaterEqual(rank(x), 2 if f["severity"] in ("critical", "high") else 1, (f["id"], x))
        # CM-XACCT-001 is about a trust inside the organization without a condition: such a line is loud only when named
        named = [lines[x] for f in m["findings"] if f["id"].startswith("CM-XACCT-001") for x in f.get("edges", [])]
        self.assertTrue(named and all(e["kind"] == "trust" and out.isdisjoint((e["from"], e["to"])) for e in named))
        unknown = {r["id"] for r in m["globe"]["regions"] if r["recon_class"] == "UNIDENTIFIED"}
        self.assertTrue(unknown and all(rank(x) for x in unknown))
        for e in lines.values():
            ends = (e["from"], e["to"])
            if e.get("rank"):
                self.assertTrue(all(rank(x) for x in ends if x != m["globe"]["id"]), e["id"])
            if not unknown.isdisjoint(ends) or (e.get("gate") or {}).get("state") in ("fail", "unknown") and not (
                    e["kind"] == "trust" and out.isdisjoint(ends)):
                self.assertTrue(e.get("rank"), e["id"])
        for n in m["nodes"]:
            if n["type"] == "unread" or str(n["attrs"].get("exposure", "")).startswith("exposed"):
                self.assertTrue(n.get("rank"), n["id"])
        quiet = [x for x in list(things.values()) + list(lines.values()) if not x.get("rank")]
        self.assertTrue(quiet and len(quiet) < len(things) + len(lines), "some things are context, some are not")

    def test_rank_rule_by_rule(self):
        B = types.SimpleNamespace(
            findings=[{"severity": "high", "node": "q", "edges": ["b"]}, {"severity": "medium", "node": "s", "region": "p-y", "edges": ["g"]}],
            paths=[{"severity": "medium", "steps": ["w"], "edges": ["h"]}, {"severity": "critical", "steps": ["v"], "edges": ["i"]}],
            onprem=None, is_outside=lambda x: x.startswith("p-"),
            nodes=[{"id": x, "type": t, "attrs": a} for x, t, a in (("r", "iam-role", {}), ("q", "iam-role", {}), ("s", "s3-bucket", {}),
                                                                     ("w", "ec2-instance", {"exposure": "exposed now"}), ("u", "unread", {}),
                                                                     ("v", "lambda-function", {}))],
            regions=[{"id": x, "recon_class": c} for x, c in (("p-x", "NAMED"), ("p-y", "NAMED"), ("p-u", "UNIDENTIFIED"), ("p-v", "UNIDENTIFIED"))],
            edges=[{"id": "a", "kind": "trust", "from": "p-x", "to": "r", "gate": {"state": "fail"}},       # missing control from outside
                   {"id": "b", "kind": "trust", "from": "r", "to": "q", "gate": {"state": "fail"}},         # inside, a finding is about it
                   {"id": "c", "kind": "trust", "from": "q", "to": "r", "gate": {"state": "fail"}},         # inside, nothing names it
                   {"id": "d", "kind": "grant", "from": "p-x", "to": "s", "gate": {"state": "unknown"}},    # unknown control from outside
                   {"id": "f", "kind": "grant", "from": "p-u", "to": "s", "gate": {"state": "pass"}},       # an unidentified party
                   {"id": "g", "kind": "data_access", "from": "r", "to": "s"},                             # a medium finding is about it
                   {"id": "h", "kind": "network", "from": "w", "to": "s"},                                 # on a medium path
                   {"id": "i", "kind": "data_access", "from": "v", "to": "s"},                             # on a critical path
                   {"id": "j", "kind": "data_access", "from": "q", "to": "s"}])                            # context
        model.rank(B)
        self.assertEqual({x["id"]: x.get("rank") for x in B.edges + B.nodes + B.regions},
                         {"a": 1, "b": 2, "c": None, "d": 1, "f": 1, "g": 1, "h": 1, "i": 2, "j": None, "r": 1, "q": 2, "s": 1, "w": 1,
                          "u": 1, "v": 2, "p-x": 1, "p-y": 1, "p-u": 1, "p-v": 1})

    def test_a_merge_carries_the_lines_a_finding_is_about(self):
        got = []
        with unittest.mock.patch.object(model, "rank", got.append):
            model.build(SAMPLE)
        B = got[0]
        f = next(f for f in B.findings if f["id"].startswith("CM-XACCT-001"))
        role = B.N[f["node"]]
        B._merge({role["id"]: next(n["id"] for n in B.nodes if n["type"] == role["type"] and n["id"] != role["id"])})
        self.assertTrue(f["edges"] and set(f["edges"]) <= set(B.E), f["edges"])

    def test_odd_rows_hold_together(self):
        m = model.build(self.odd)
        self.assertEqual(problems(m, self.odd), [])
        q = next(n for n in m["nodes"] if self.queue in json.dumps(n))
        self.assertNotIn("detail", q["layers"], "a detail row that lets everyone in is no noise")
        self.assertTrue(any(e["to"] == q["id"] and (e.get("gate") or {}).get("text") == "open to everyone" for e in m["edges"]))
        self.assertTrue(any(n["type"] == "unread" for n in m["nodes"]), "what was seen but not read has its own token")
        b = next(n for n in m["nodes"] if n["name"] == "acl-open")
        self.assertTrue(any(e["to"] == b["id"] and e["label"] == "an access list for everyone: READ" and e["gate"]["text"] == "open to everyone"
                            for e in m["edges"]))
        self.assertEqual({f["check"] for f in m["findings"] if f["node"] == b["id"] or "acl-open" in f["title"]}, {"CM-EXP", "CM-EXT"})
        self.assertIn("CloudFront log delivery: FULL_CONTROL", b["attrs"]["access list"])
        self.assertEqual([r["attrs"]["identifier"] for r in m["globe"]["regions"] if "canonical user id" in r["attrs"].get("type", "")],
                         ["c" * 64], "AWS's own log delivery is no stranger")
        self.assertEqual(catalog.ACL_ACTIONS, scan_policy.ACL_ACTIONS, "the map reads an access list as the scanner does")
        self.assertNotIn("bucket access lists", json.dumps(m["coverage"]))

    def test_grant_with_no_actions_reads_as_everything(self):
        """A scanner older than not_actions kept actions [] for a NotAction grant: with the policy withheld it is everything."""
        b = "AWS::S3::Bucket|aws|222200000004|us-east-1|artifacts"
        p = edited(self.tmp, "notaction.cmap.sqlite",
                   ("UPDATE edge SET props = json_set(props, '$.actions', json('[]')) WHERE rel = 'grants_access' AND dst_uid = ?", (b,)),
                   ("UPDATE resource SET supplementary = json_set(supplementary, '$.\"s3:GetBucketPolicy\".value.Policy', ?) WHERE uid = ?",
                    ("cmap:redacted:v1:secret:hmac-sha256:k:" + "0" * 32 + ":len=1k:rule=x", b)))
        grant = next(e for e in model.build(p)["edges"] if e["kind"] == "grant" and e["to"] == b)
        self.assertEqual((grant["label"], grant.get("gate")), ("resource policy: *", {"state": "fail", "text": "write access"}))

    def test_a_deny_that_spares_an_action_leaves_the_grant_live(self):
        """The sample's partner grant is dormant behind the perimeter's Deny of s3:*. Behind a Deny that spares an action the
        grant covers (NotAction), the partner still gets in from anywhere: nothing is dormant, and a Deny for outsiders stops nothing."""
        b = "AWS::S3::Bucket|aws|222200000004|us-east-1|artifacts"
        with sqlite3.connect(f"file:{SAMPLE}?mode=ro&immutable=1", uri=True) as c:
            policy = json.loads(c.execute("SELECT supplementary FROM resource WHERE uid = ?", (b,)).fetchone()[0])["s3:GetBucketPolicy"]["value"]["Policy"]
        self.assertEqual([f["id"] for f in model.build(SAMPLE)["findings"] if f["id"].startswith("CM-EPR-013")], ["CM-EPR-013"])
        outsiders = {"StringNotEquals": {"aws:PrincipalOrgID": "o-a1b2c3d4e5"}}
        for i, (grant, spared, cond) in enumerate([("s3:*", "s3:GetObject", None), ("s3:*Object", "s3:Get*", None), ("s3:*", "s3:GetObject", outsiders)]):
            doc = json.loads(policy)
            partner, deny = doc["Statement"][1:]             # PartnerDeploy and the NetworkPerimeter Deny
            partner["Action"] = grant
            del deny["Action"]
            deny["NotAction"] = spared
            deny["Condition"] = cond or deny["Condition"]
            p = edited(self.tmp, f"spared{i}.cmap.sqlite",
                       ("UPDATE resource SET supplementary = json_set(supplementary, '$.\"s3:GetBucketPolicy\".value.Policy', ?) WHERE uid = ?",
                        (json.dumps(doc), b)),
                       ("UPDATE edge SET props = json_set(props, '$.actions', json(?)) WHERE rel = 'grants_access' AND dst_uid = ?", (json.dumps([grant]), b)))
            m = model.build(p)
            self.assertEqual([f["id"] for f in m["findings"] if f["id"].startswith("CM-EPR-013")], [], grant)
            self.assertEqual({(e.get("gate") or {}).get("text") for e in m["edges"] if e["kind"] == "grant" and e["from"] == "p-999988887777"},
                             {"write access"}, grant)

    def test_a_trust_that_allows_no_assume_draws_no_line(self):
        """A trust statement for sts:TagSession only lets nobody assume the role."""
        role, trusts = f"AWS::IAM::Role|aws|{ACCT}|global|ci-deploy", {"777766665555": "sts:TagSession", "666655554444": "sts:AssumeRole"}
        p = edited(self.tmp, "tag-only.cmap.sqlite", *[
            ("UPDATE resource SET configuration = json_insert(configuration, '$.AssumeRolePolicyDocument.Statement[#]', json(?)) WHERE uid = ?",
             (json.dumps({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{a}:root"}, "Action": act}), role)) for a, act in trusts.items()])
        self.assertEqual({r["id"] for r in model.build(p)["globe"]["regions"]} & {f"p-{a}" for a in trusts}, {"p-666655554444"})

    def test_a_relation_the_scanner_recorded_is_drawn_once(self):
        for recorded in (False, True):
            p = self.tmp / f"partner-{recorded}.cmap.sqlite"
            shutil.copyfile(SAMPLE, p)
            add_rows(p, recorded)
            m = model.build(p)
            self.assertEqual(problems(m, p), [])
            q = next(n["id"] for n in m["nodes"] if n.get("name") == "partner-queue")
            grants = sorted(e["from"] for e in m["edges"] if e["kind"] == "grant" and e["to"] == q)
            # an older inventory: the map reads the policy for the outsider; a newer one: the scanner's relations, the outsider once
            self.assertEqual(grants, sorted(["p-777766665555"] + [f"AWS::IAM::Role|aws|{ACCT}|global|app-role"] * recorded))

    def test_listener_rules_and_address_targets(self):
        """A rule the listener holds is not 'seen but not read'; an address held by an interface without an instance is a line
        to the VPC that lists the interface, never a hop on a path."""
        p = self.tmp / "rules.cmap.sqlite"
        shutil.copyfile(SAMPLE, p)
        con = sqlite3.connect(p)
        ln, lb = con.execute("SELECT l.uid, b.uid FROM resource l JOIN resource b ON b.resource_type = "
                             "'AWS::ElasticLoadBalancingV2::LoadBalancer' WHERE l.resource_type = 'AWS::ElasticLoadBalancingV2::Listener'").fetchone()
        rule = ln.split("|")[-1].replace(":listener/", ":listener-rule/") + "/9f8e7d6c5b4a3210"
        cols = [d[0] for d in con.execute("SELECT * FROM resource LIMIT 0").description]
        base = dict(zip(cols, con.execute("SELECT * FROM resource WHERE uid = ?", (lb,)).fetchone()))
        for rtype, pid in (("sweep::elasticloadbalancing::listener-rule/app", rule), ("AWS::EC2::NetworkInterface", "eni-0b1c")):
            r = base | {"uid": f"{rtype}|aws|{ACCT}|{REGION}|{pid}", "resource_type": rtype, "primary_id": pid, "arn": None, "name": pid,
                        "supplementary": "{}", "configuration": None if rtype.startswith("sweep") else json.dumps({"VpcId": base["vpc_id"]
                        if "vpc_id" in base else json.loads(base["configuration"])["VpcId"]})}
            con.execute(f"INSERT INTO resource ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})", list(r.values()))
        con.execute("INSERT INTO attr VALUES (?, 'layer', 'detail')", (f"sweep::elasticloadbalancing::listener-rule/app|aws|{ACCT}|{REGION}|{rule}",))
        tg = con.execute("SELECT uid FROM resource WHERE resource_type = 'AWS::ElasticLoadBalancingV2::TargetGroup'").fetchone()[0]
        con.execute("INSERT INTO edge VALUES (?, 'targets', ?, 'inferred', 'definite', 'in_inventory', 0, 'src', '{}')",
                    (tg, f"AWS::EC2::NetworkInterface|aws|{ACCT}|{REGION}|eni-0b1c"))
        con.commit()
        m = model.build(p)
        self.assertEqual(problems(m, p), [])
        self.assertTrue(any(n["type"] == "unread" for n in m["nodes"]), "an old inventory: the rule was not read")
        self.assertTrue(any(c["reason"] == "not asked" and "rules of 1 listener" in c["detail"] for c in m["coverage"]))
        self.assertEqual(sorted(q["id"] for q in m["paths"]), sorted(q["id"] for q in model.build(SAMPLE)["paths"]))
        con.execute("UPDATE resource SET supplementary = ? WHERE uid = ?",
                    (json.dumps({"elbv2:DescribeRules": {"status": "ok", "value": {"Rules": [{"RuleArn": rule}]}}}), ln))
        con.commit()
        con.close()
        m = model.build(p)
        self.assertFalse(any(n["type"] == "unread" for n in m["nodes"]), "the listener holds the rule")
        self.assertFalse(any("rules of" in c["detail"] for c in m["coverage"]))

    def test_page_is_the_same_twice_and_keeps_the_data_in_its_block(self):
        m = model.build(self.odd)
        html = page.render(m)
        self.assertEqual(html, page.render(model.build(self.odd)))
        self.assertEqual(html.count("</script"), 2, "a scanned name ended a script block")
        data = re.search(r'<script type="application/json" id="cmap-view">(.*?)</script>', html, re.S)[1]
        self.assertEqual(json.loads(data), json.loads(json.dumps(m)))
        self.assertIn(HOSTILE, json.dumps(json.loads(data), ensure_ascii=False), "the name is shown as it is")
        script = re.search(r"<script>(.*)</script>", html, re.S)[1]
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'", html)

    def test_kms_grants_asked_or_not(self):
        """An older scan never asked for KMS grants and keeps saying so; a scan that did draws them."""
        def not_asked(m):
            return next(c["detail"] for c in m["coverage"] if c["reason"] == "not asked" and "bucket access lists" in c["detail"])
        self.assertIn("KMS grants", not_asked(model.build(SAMPLE)))
        p = self.tmp / "grants.cmap.sqlite"
        shutil.copyfile(SAMPLE, p)
        con = sqlite3.connect(p)
        key, outsider = con.execute("SELECT uid FROM resource WHERE resource_type = 'AWS::KMS::Key' ORDER BY uid").fetchone()[0], "999988887777"
        con.execute("UPDATE resource SET supplementary = json_set(supplementary, '$.\"kms:ListGrants\"', json(?)) WHERE resource_type = 'AWS::KMS::Key'",
                    (json.dumps({"status": "ok", "value": {"Grants": [{"GrantId": "g1", "GranteePrincipal": f"arn:aws:iam::{outsider}:role/etl",
                                                                       "Operations": ["Decrypt"]}]}}),))
        con.execute("INSERT INTO edge VALUES (?, 'grants_access', ?, 'api', 'definite', 'in_inventory', 1, 'dst', ?)",
                    (f"AWS::Account|aws|{outsider}|global|{outsider}", key, json.dumps({"via": "kms_grant", "actions": ["kms:Decrypt"]})))
        con.commit()
        con.close()
        m = model.build(p)
        self.assertEqual(problems(m, p), [])
        self.assertNotIn("KMS grants", not_asked(m))
        self.assertTrue(any(e["to"] == key and e.get("label") == "KMS grant: Decrypt" for e in m["edges"]))

    def test_one_relation_for_several_ways_in(self):
        """The scanner merges what a key policy and a KMS grant, or a bucket policy and an access list, give one party into one
        relation: its line shows every action, and a condition only when each way in asks one."""
        out, logs = "999988887777", "222200000001"
        key, trail = (f"AWS::KMS::Key|aws|{k}" for k in ("222200000004|us-east-1|1495944f-8f93-4865-8dbd-5d2dde11faae",
                                                          "222200000001|us-east-1|85259d77-56e1-452e-8a5e-4b8ea208d1f3"))
        lake, artifacts = (f"AWS::S3::Bucket|aws|222200000004|us-east-1|{b}" for b in ("datalake", "artifacts"))
        supp = "UPDATE resource SET supplementary = json_set(supplementary, ?, json(?)) WHERE uid = ?"

        def answer(value, status="ok"):
            return json.dumps({"status": status, "value": value})

        def policy(who, action, cond):
            return answer({"Policy": json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{who}:root"},
                                                                 "Action": action, "Condition": {"StringEquals": cond}}]})})

        def grant(ops, **kw):
            return answer({"Grants": [{"GrantId": "g", "GranteePrincipal": f"arn:aws:iam::{out}:role/etl", "Operations": ops, **kw}]})

        def relation(src, dst, **props):
            return "INSERT INTO edge VALUES (?, 'grants_access', ?, 'api', 'definite', 'in_inventory', 1, 'dst', ?)", (src, dst, json.dumps(props))
        writer = answer({"OwnershipControls": {"Rules": [{"ObjectOwnership": "ObjectWriter"}]}})
        tenant = {"EncryptionContextEquals": {"tenant": "acme"}}
        p = edited(self.tmp, "merged.cmap.sqlite",
                   # the key policy lets the outsider decrypt through S3 only; a grant lets its role decrypt with no condition
                   (supp, ('$."kms:GetKeyPolicy"', policy(out, "kms:Decrypt", {"kms:ViaService": "s3.us-east-1.amazonaws.com"}), key)),
                   (supp, ('$."kms:ListGrants"', grant(["Decrypt", "GenerateDataKey"]), key)),
                   relation(f"AWS::Account|aws|{out}|global|{out}", key, via="key_policy", actions=["kms:Decrypt", "kms:GenerateDataKey"], grant_id="g"),
                   # a grant that holds for one encryption context only
                   (supp, ('$."kms:ListGrants"', grant(["Decrypt"], Constraints=tenant), trail)),
                   relation(f"AWS::Account|aws|{out}|global|{out}", trail, via="kms_grant", actions=["kms:Decrypt"], grant_id="g", constraints=tenant),
                   # the bucket policy lets log-archive read with a tag; the access list lets it list and write (it owns its own buckets)
                   (supp, ('$."s3:GetBucketPolicy"', policy(logs, "s3:GetObject", {"aws:PrincipalTag/team": "audit"}), lake)),
                   (supp, ('$."s3:GetBucketOwnershipControls"', writer, lake)),
                   (supp, ('$."s3:GetBucketAcl"', answer({"Owner": {"ID": "d" * 64}, "Grants": [{"Grantee": {"ID": "e" * 64}, "Permission": x}
                                                                                                for x in ("READ", "WRITE")]}), lake)),
                   (supp, ('$."s3:GetBucketAcl"', answer({"Owner": {"ID": "e" * 64}, "Grants": []}), f"AWS::S3::Bucket|aws|{logs}|us-east-1|org-trail-logs")),
                   relation(f"AWS::Organizations::Account|aws|111100000000|global|{logs}", lake, via="bucket_policy",
                            actions=["s3:GetObject", "s3:ListBucket", "s3:PutObject"], permissions=["READ", "WRITE"]),
                   # an access list that could not be read, under IgnorePublicAcls: it can still let another account in
                   (supp, ('$."s3:GetBucketOwnershipControls"', writer, artifacts)),
                   (supp, ('$."s3:GetBucketAcl"', json.dumps({"status": "denied", "error_code": "AccessDenied"}), artifacts)))
        m = model.build(p)
        self.assertEqual(problems(m, p), [])
        self.assertEqual({e["to"]: e["label"] for e in m["edges"] if e["kind"] == "grant" and e["to"] in (key, trail, lake) and e["from"] in (f"p-{out}", logs)},
                         {key: "resource policy: Decrypt + GenerateDataKey", trail: "KMS grant: Decrypt if kms:EncryptionContext:tenant",
                          lake: "resource policy: Get + ListBucket + Put"})
        self.assertNotIn("GrantId", next(n for n in m["nodes"] if n["id"] == key)["attrs"], "a grant is a line, no setting of the key")
        acl = {n["name"]: n["attrs"].get("access list") for n in m["nodes"] if n["type"] == "s3-bucket"}
        self.assertEqual((acl["datalake"], acl["artifacts"]), ("log-archive: READ + WRITE", "in use, not read"))

    def test_permission_set_customer_managed_policy(self):
        """An inventory from before the scanner asked keeps saying so; a newer one finds the policy in the account."""
        said = "the customer managed policies of permission sets"
        self.assertIn(said, json.dumps(model.build(SAMPLE)["coverage"]))
        p = self.tmp / "cmp.cmap.sqlite"
        shutil.copyfile(SAMPLE, p)
        con = sqlite3.connect(p)
        uid, supp = con.execute("SELECT uid, supplementary FROM resource WHERE resource_type = 'AWS::SSO::PermissionSet'").fetchone()
        refs = {"CustomerManagedPolicyReferences": [{"Name": "corp-admin", "Path": "/corp/"}]}
        supp = json.loads(supp) | {"sso-admin:ListManagedPoliciesInPermissionSet": {"status": "ok", "value": {"AttachedManagedPolicies": []}},
                                   "sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet": {"status": "ok", "value": refs}}
        con.execute("UPDATE resource SET supplementary = ? WHERE uid = ?", (json.dumps(supp), uid))
        con.execute("DELETE FROM edge WHERE rel = 'provisions' AND dst_uid LIKE ?", (f"AWS::IAM::Role|aws|{ACCT}|%",))  # role not read
        arn = f"arn:aws:iam::{ACCT}:policy/corp/corp-admin"
        doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        row = dict(zip([d[0] for d in con.execute("SELECT * FROM resource LIMIT 0").description],
                       con.execute("SELECT * FROM resource WHERE uid = ?", (uid,)).fetchone()))
        row |= {"uid": f"AWS::IAM::ManagedPolicy|aws|{ACCT}|global|{arn}", "account_id": ACCT, "region": "global", "arn": arn,
                "resource_type": "AWS::IAM::ManagedPolicy", "primary_id": arn, "name": "corp-admin", "supplementary": "{}",
                "configuration": json.dumps({"Arn": arn, "PolicyName": "corp-admin", "Path": "/corp/",
                                             "PolicyVersionList": [{"IsDefaultVersion": True, "Document": doc}]})}
        con.execute(f"INSERT INTO resource ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
        con.commit()
        con.close()
        m = model.build(p)
        self.assertEqual(problems(m, p), [])
        self.assertNotIn(said, json.dumps(m["coverage"]))
        ps = next(n for n in m["nodes"] if n["type"] == "permission-set" and n["account"] == ACCT)
        self.assertEqual((ps["attrs"]["policies"], ps["attrs"]["privilege"].split()[0]), ("corp-admin", "admin"))
        # a permissions boundary caps what the set gives; one that could not be read is said to be unknown
        for boundary, privilege in (({"status": "ok", "value": {"PermissionsBoundary": {"ManagedPolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}}},
                                     "read (read-only actions, by its permissions boundary)"),
                                    ({"status": "denied", "error_code": "AccessDeniedException"},
                                     "admin (Allow * on *; its permissions boundary was not read)")):
            con = sqlite3.connect(p)
            con.execute("UPDATE resource SET supplementary = json_set(supplementary, '$.\"sso-admin:GetPermissionsBoundaryForPermissionSet\"', "
                        "json(?)) WHERE uid = ?", (json.dumps(boundary), uid))
            con.commit()
            con.close()
            ps = next(n for n in model.build(p)["nodes"] if n["type"] == "permission-set" and n["account"] == ACCT)
            self.assertEqual(ps["attrs"]["privilege"], privilege)

    def test_cli_writes_the_same_bytes_whatever_the_hash_seed(self):
        out = []
        for seed in ("0", "1"):
            f = self.tmp / f"map-{seed}.html"
            env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(REPO / "src")}
            subprocess.run([sys.executable, "-m", "cloudmap.visualize", str(self.odd), "-o", str(f)], env=env, check=True,
                           capture_output=True)
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            out.append(f.read_bytes())
        self.assertEqual(out[0], out[1])

    def test_cli_refuses_what_it_cannot_use(self):
        before = self.odd.read_bytes()
        with open(os.devnull, "w") as quiet, unittest.mock.patch("sys.stderr", quiet):
            self.assertEqual(main([str(self.tmp / "missing.cmap.sqlite")]), 2)
            with self.assertRaises(SystemExit):
                main([str(self.odd), "-o", str(self.odd)])
        self.assertEqual(self.odd.read_bytes(), before, "the inventory is never written")


if __name__ == "__main__":
    unittest.main()
