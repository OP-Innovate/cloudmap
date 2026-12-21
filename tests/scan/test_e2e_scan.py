"""End-to-end: scan the moto estate (fixtures/estate.py on a ThreadedMotoServer at 127.0.0.1) with chaos on.

Acceptance (SCANNER_CONTRACT.md):
  1. the scan completes with denials, throttling and one unreachable account; every failure is an outcome row or a
     gap; a run killed mid-scan (SIGKILL) and resumed seals the same inventory (minus volatile columns);
  2. reader.open_inventory opens it, proto.verify passes, no planted secret is on disk;
  3. tfgen.py runs on it and `terraform validate` passes offline (hermetic tfenv.sh, provider mirror only);
  4. viewmodel/build_view.py -> cmap-view/1 -> generator/cloudmap_map.py renders it;
  5. a write through the scanner's clients raises ReadOnlyViolation before signing;
  6. Tier B collects services without a curated collector;
  7. the answers relations are built from are kept (bucket ACLs, KMS grants, listener rules, permission-set policy
     references and boundaries), and a queue policy becomes a relation.

    SP/motoenv/bin/python -m unittest test_e2e_scan -v       (from POC/scanner/tests; several minutes)
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import unittest
from pathlib import Path

from cloudmap.scan.store.writer import fingerprint, verify

OUT = env.scratch("e2e")
TEMPLATE = "arn:aws:iam::{account}:role/cloudmap-readonly"
REGIONS = "us-east-1,eu-west-1"
TIERB = "sqs,sns,dynamodb"
TIME_VARYING = {("iam", "GetAccountAuthorizationDetails"), ("iam", "GetRole"), ("iam", "ListRoles"),
                ("cloudtrail", "GetTrailStatus"), ("rds", "DescribeDBInstances")}


def _env(extra=None):
    e = {k: v for k, v in os.environ.items() if not k.startswith(("AWS_", "CMAP_"))}
    e.update(env.SAFE_ENV)
    e["PYTHONPATH"] = os.pathsep.join([str(env.SRC), str(env.HERE)])
    e["CMAP_TIERB_SERVICES"] = TIERB
    e["CMAP_AWS_IP_RANGES"] = str(OUT / "ip-ranges.json")
    e.update(extra or {})
    return e


class E2E(unittest.TestCase):
    srv = None

    @classmethod
    def setUpClass(cls):
        from moto.server import ThreadedMotoServer
        from fixtures import estate
        for p in OUT.iterdir():
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()
        (OUT / "ip-ranges.json").write_text(json.dumps({"prefixes": [
            {"ip_prefix": "3.0.0.0/9", "region": "us-east-1", "service": "EC2"},
            {"ip_prefix": "52.0.0.0/10", "region": "us-east-1", "service": "AMAZON"},
            {"ip_prefix": "54.0.0.0/8", "region": "eu-west-1", "service": "EC2"}]}))
        cls.srv = ThreadedMotoServer(ip_address="127.0.0.1", port=0, verbose=False)
        cls.srv.start()
        host, port = cls.srv.get_host_and_port()
        cls.ep = f"http://{host}:{port}"
        estate.reset_server(cls.ep)
        cls.info = estate.build(endpoint_url=cls.ep)
        I = cls.info
        ids = I.account_ids
        cls.unreachable = ids["sandbox-1"]
        cls.denied_acct = ids["prod"]
        rules = {"rules": [
            {"account": cls.unreachable, "service": "sts", "op": "AssumeRole", "error": "AccessDenied"},
            {"caller_account": cls.denied_acct, "service": "ec2", "op": "DescribeNatGateways", "error": "AccessDenied",
             "code": "UnauthorizedOperation"},
            {"caller_account": cls.denied_acct, "service": "s3", "op": "GetBucketPolicy", "error": "AccessDenied"},
            {"caller_account": ids["network"], "service": "ec2", "op": "DescribeSubnets", "error": "Throttling", "times": 3},
            {"caller_account": ids["dev"], "region": "eu-west-1", "service": "ec2", "op": "DescribeVpcs",
             "error": "OptInRequired"},
        ]}
        cls.rules_path = OUT / "chaos.json"
        cls.rules_path.write_text(json.dumps(rules))
        cls.base_cmd = [env.PY, "-m", "cloudmap.scan", "scan", "--role-template", TEMPLATE, "--management-account",
                        I.management_account, "--regions", REGIONS, "--endpoint-url", cls.ep, "--json", "--org-key", "acme"]
        # A: uninterrupted scan with chaos
        cls.a_out, cls.a_work = OUT / "a.cmap.sqlite", OUT / "a.work.sqlite"
        cls.a = cls._scan(["--out", str(cls.a_out), "--work", str(cls.a_work)], {"CMAP_CHAOS": str(cls.rules_path)})
        cls.a_summary = json.loads(cls.a.stdout.strip().splitlines()[-1]) if cls.a.returncode == 0 else {}
        # B: killed mid-scan (SIGKILL from the chaos kill switch), then resumed
        cls.b_out, cls.b_work = OUT / "b.cmap.sqlite", OUT / "b.work.sqlite"
        n = max(20, int((cls.a_summary.get("api_calls") or 400) * 0.5))
        cls.b_killed = cls._scan(["--out", str(cls.b_out), "--work", str(cls.b_work)],
                                 {"CMAP_CHAOS": str(cls.rules_path), "CMAP_CHAOS_KILL_AFTER": str(n),
                                  "CMAP_CHAOS_KILL_MODE": "sigkill"})
        cls.b_sealed_after_kill = cls.b_out.exists()
        cls.b = cls._scan(["--out", str(cls.b_out), "--work", str(cls.b_work), "--resume"],
                          {"CMAP_CHAOS": str(cls.rules_path)})
        cls.b_summary = json.loads(cls.b.stdout.strip().splitlines()[-1]) if cls.b.returncode == 0 else {}

    @classmethod
    def tearDownClass(cls):
        if cls.srv:
            cls.srv.stop()

    @classmethod
    def _scan(cls, args, extra):
        p = subprocess.run(cls.base_cmd + args, env=_env(extra), capture_output=True, text=True, timeout=1800,
                           cwd=str(env.SCANNER))
        (OUT / f"log-{Path(args[1]).stem}-{len(list(OUT.glob('log-*')))}.txt").write_text(p.stdout + "\n----\n" + p.stderr)
        return p

    # ------------------------------------------------------------ 1
    def test_1a_scan_completes_with_chaos(self):
        self.assertEqual(self.a.returncode, 0, self.a.stderr[-3000:])
        import reader
        inv = reader.open_inventory(self.a_out)
        gaps = {(g["kind"], g["subject"]) for g in inv.gaps()}
        self.assertIn(("unreachable_account", self.unreachable), gaps)
        acc = {a["account_id"]: a for a in inv.accounts()}
        self.assertEqual(acc[self.unreachable]["reachability"], "denied")
        self.assertEqual(len(acc), 8)
        self.assertEqual(sum(1 for a in acc.values() if a["reachability"] == "ok"), 7)
        con = sqlite3.connect(self.a_out)
        denied = con.execute("SELECT count(*) FROM api_call WHERE account_id=? AND operation='DescribeNatGateways' "
                             "AND error_kind='access_denied'", (self.denied_acct,)).fetchone()[0]
        self.assertGreaterEqual(denied, 1)
        st = dict(con.execute("SELECT region, status FROM operation_coverage WHERE account_id=? AND service='ec2' AND "
                              "operation='DescribeNatGateways'", (self.denied_acct,)).fetchall())
        self.assertEqual(set(st.values()), {"access_denied"})
        self.assertTrue(any(k == "blind_access_denied" and s.startswith(self.denied_acct) for k, s in gaps))
        # throttled calls were retried and succeeded; the opt-in Region is an outcome, not an abort
        thr = con.execute("SELECT sum(retries) FROM api_call WHERE account_id=? AND operation='DescribeSubnets'",
                          (self.info.account_ids["network"],)).fetchone()[0]
        self.assertGreaterEqual(thr or 0, 1)
        opt = con.execute("SELECT error_kind FROM api_call WHERE account_id=? AND region='eu-west-1' AND "
                          "operation='DescribeVpcs'", (self.info.account_ids["dev"],)).fetchall()
        self.assertIn(("opt_in_required",), opt)
        # every failed call is an outcome row with an error kind
        self.assertEqual(con.execute("SELECT count(*) FROM api_call WHERE outcome='error' AND error_kind IS NULL").fetchone()[0], 0)
        n_res = con.execute("SELECT count(*) FROM resource WHERE capture_status IN ('recorded','partial')").fetchone()[0]
        self.assertGreater(n_res, 100)

    def test_1b_resume_after_kill_is_identical(self):
        self.assertEqual(self.b_killed.returncode, -9, (self.b_killed.returncode, self.b_killed.stderr[-2000:]))
        self.assertFalse(self.b_sealed_after_kill, "a killed run must not leave a sealed inventory")
        self.assertEqual(self.b.returncode, 0, self.b.stderr[-3000:])
        self.assertGreater(self.b_summary["cached_units"], 0)
        # moto (like AWS) changes a few values between two scans minutes apart (RoleLastUsed after our own
        # AssumeRole, trail delivery times, RDS LatestRestorableTime). Those are the only raw bodies allowed to
        # differ; everything else, including every stable resource hash, must be identical.
        def bodies(p):
            con = sqlite3.connect(p)
            return {r[:5]: r[5] for r in con.execute("SELECT a.account_id, a.region, a.service, a.operation, a.params, "
                                                     "b.sha256 FROM api_call a LEFT JOIN body b ON a.body_id = b.body_id")}
        ba, bb = bodies(self.a_out), bodies(self.b_out)
        self.assertEqual(set(ba), set(bb), "the same calls (incl. failures) were recorded")
        changed = {(k[2], k[3]) for k in ba if ba[k] != bb[k]}
        self.assertLessEqual(changed, TIME_VARYING, changed - TIME_VARYING)
        self.assertEqual(fingerprint(self.a_out, semantic=True), fingerprint(self.b_out, semantic=True),
                         "resumed scan differs from the uninterrupted one")

    # ------------------------------------------------------------ 2
    def test_2_reader_integrity_and_no_secrets(self):
        import reader
        inv = reader.open_inventory(self.a_out)
        self.assertEqual(inv.scan()["regions_read"], ["eu-west-1", "us-east-1"])
        res = verify(self.a_out)
        self.assertTrue(all(r[1] == "PASS" for r in res), res)
        text = env.all_inventory_text(self.a_out)
        raw = self.a_out.read_bytes()
        secrets = [s for s in self.info.all_secret_strings() + list(self.info.write_only_secrets.values()) if len(s) >= 6]
        self.assertTrue(secrets)
        leaks = [s for s in secrets if s in text or s.encode() in raw]
        self.assertEqual(leaks, [])
        work = env.work_db_text(self.a_work)
        self.assertEqual([s for s in secrets if s in work], [])
        # every marker has a redaction row, and resources show where values were redacted
        con = sqlite3.connect(self.a_out)
        rules = {r[0] for r in con.execute("SELECT DISTINCT rule_id FROM redaction")}
        self.assertIn("org.account_email", rules)
        self.assertIn("ec2.instance.user_data", rules)
        for uid in [r[0] for r in con.execute("SELECT uid FROM field_status WHERE kind='redacted' LIMIT 20")]:
            self.assertTrue(inv.redactions_for(uid))

    # ------------------------------------------------------------ 3
    def test_3_tfgen_and_terraform_validate(self):
        tf_out = OUT / "terraform"
        p = subprocess.run([env.PY, str(env.POC / "terraform" / "tfgen.py"), "--inventory", str(self.a_out), "-o", str(tf_out)],
                           capture_output=True, text=True, timeout=900, env=_env())
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])
        summary = json.loads(p.stdout[p.stdout.index("{"):])
        self.assertGreater(summary["resource_blocks"], 0)
        tfenv = str(env.SP / "build" / "terraform-repro" / "tfenv.sh")
        tf = str(env.SP / "bin" / "terraform")
        for args in (["init", "-backend=false", "-input=false", "-no-color"], ["validate", "-no-color"]):
            r = subprocess.run(["sh", tfenv, tf] + args, cwd=str(tf_out), capture_output=True, text=True, timeout=900)
            self.assertEqual(r.returncode, 0, f"terraform {args[0]}: {(r.stdout + r.stderr)[-3000:]}")

    # ------------------------------------------------------------ 4
    def test_4_view_model_and_map(self):
        bv = env.POC / "viewmodel" / "build_view.py"
        if not bv.exists():
            self.skipTest("viewmodel/build_view.py not present")
        view = OUT / "view.json"
        p = subprocess.run([env.PY, str(bv), "--inventory", str(self.a_out), "-o", str(view)], capture_output=True,
                           text=True, timeout=600, env=_env())
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])
        v = json.loads(view.read_text())
        self.assertEqual(v.get("schema"), "cmap-view/1")
        html = OUT / "map.html"
        p = subprocess.run([env.PY, str(env.POC / "generator" / "cloudmap_map.py"), "--from", str(view), "-o", str(html)],
                           capture_output=True, text=True, timeout=600, env=_env())
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])
        self.assertGreater(html.stat().st_size, 1000)

    # ------------------------------------------------------------ 5
    def test_5_write_raises_before_signing(self):
        from cloudmap.scan.engine.guard import Guard, ReadOnlyViolation
        from cloudmap.scan.engine.sessions import SessionFactory
        import boto3
        f = SessionFactory(Guard({("ec2", "DescribeVpcs")}), endpoint_url=self.ep)
        c = f.client(f.base_session(), "t", "ec2", "us-east-1")
        signed = []
        c.meta.events.register_first("before-sign.*.*", lambda **kw: signed.append(1))
        ref = boto3.client("ec2", region_name="us-east-1", endpoint_url=self.ep)
        before = len(ref.describe_vpcs()["Vpcs"])
        for call in (lambda: c.create_vpc(CidrBlock="10.99.0.0/16"),
                     lambda: c.delete_vpc(VpcId="vpc-0123456789abcdef0"),
                     lambda: c.modify_vpc_attribute(VpcId="vpc-0123456789abcdef0", EnableDnsSupport={"Value": False})):
            with self.assertRaises(ReadOnlyViolation):
                call()
        self.assertEqual(signed, [])
        self.assertEqual(len(ref.describe_vpcs()["Vpcs"]), before)

    # ------------------------------------------------------------ 6
    def test_6_tier_b_collects_uncurated_services(self):
        con = sqlite3.connect(self.a_out)
        rows = con.execute("SELECT resource_type, count(*) FROM resource WHERE discovered_by LIKE '%tier:modeldriven%' "
                           "GROUP BY 1").fetchall()
        types = {r[0] for r in rows}
        self.assertTrue(any("SQS" in t or "sqs" in t or "SNS" in t or "sns" in t or "DynamoDB" in t or "dynamodb" in t
                            for t in types), rows)
        refs = con.execute("SELECT count(*) FROM edge e JOIN resource r ON r.uid IN (e.src_uid, e.dst_uid) "
                           "WHERE r.discovered_by LIKE '%tier:modeldriven%'").fetchone()[0]
        self.assertGreater(refs, 0, "generic reference extractor linked no Tier B resource")

    # ------------------------------------------------------------ 7
    def test_7_relation_answers_are_kept(self):
        con = sqlite3.connect(self.a_out)
        keys = {k for (s,) in con.execute("SELECT supplementary FROM resource") for k in json.loads(s or "{}")}
        self.assertLessEqual({"s3:GetBucketAcl", "kms:ListGrants", "elbv2:DescribeRules",
                              "sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet",
                              "sso-admin:GetPermissionsBoundaryForPermissionSet"}, keys)
        self.assertEqual(con.execute("SELECT count(*) FROM edge WHERE rel = 'grants_access' "
                                     "AND json_extract(props, '$.via') = 'queue_policy'").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
