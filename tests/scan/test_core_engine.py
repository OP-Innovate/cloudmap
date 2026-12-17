"""Core engine unit tests: work queue / resume, read-only guard, offline switch, redaction, planner fallback.

    SP/motoenv/bin/python -m unittest discover -s POC/scanner/tests -p 'test_core_*.py' -v

All AWS traffic goes to moto's in-process mock_aws with fake credentials (see test_core__env.py)."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import base64
import io
import json
import os
import shutil
import sqlite3
import unittest
import zipfile

import boto3
from moto import mock_aws

from cloudmap.scan.collectors.base import Call, CallError, Emit, Res
from cloudmap.scan.engine import offline
from cloudmap.scan.engine.guard import Guard, ReadOnlyViolation
from cloudmap.scan.engine.queue import WorkQueue, canon_dumps, unit_key
from cloudmap.scan.engine.redact import Redactor
from cloudmap.scan.engine.scan import ScanOptions, run_scan
from cloudmap.scan.engine.sessions import SessionFactory
from cloudmap.scan.store.writer import fingerprint, verify

TEMPLATE = "arn:aws:iam::{account}:role/cloudmap-readonly"


class VpcProbe:
    type, service, scope, name, version = "AWS::EC2::VPC", "ec2", "regional", "probe", "1"
    ops = ("DescribeVpcs",)

    def enumerate(self, ctx):
        return [Call("ec2", "DescribeVpcs", {})]

    def on_result(self, ctx, call, r):
        if isinstance(r, CallError):
            return Emit()
        return Emit(resources=[(v["VpcId"], Res("AWS::EC2::VPC", v["VpcId"], v)) for v in r.get("Vpcs", [])])


class SecretProbe:
    """Reads the three places the estate plants secrets: Lambda env, EC2 user data, a VPN-ish string via tags."""
    type, service, scope, name, version = "AWS::Lambda::Function", "lambda", "regional", "secretprobe", "1"
    ops = ("ListFunctions", "GetFunctionConfiguration")

    def enumerate(self, ctx):
        return [Call("lambda", "ListFunctions", {})]

    def on_result(self, ctx, call, r):
        if isinstance(r, CallError):
            return Emit()
        if call.op == "ListFunctions":
            out = Emit()
            for f in r.get("Functions", []):
                out.resources.append((f["FunctionName"], Res(self.type, f["FunctionName"], f, arn=f["FunctionArn"])))
                out.calls.append(Call("lambda", "GetFunctionConfiguration", {"FunctionName": f["FunctionName"]},
                                      key=f["FunctionName"], optional=True))
            return out
        ctx.resource(call.key).supplementary["lambda:GetFunctionConfiguration"] = r
        return Emit()


class UserDataProbe:
    type, service, scope, name, version = "AWS::EC2::Instance", "ec2", "regional", "udprobe", "1"
    ops = ("DescribeInstances", "DescribeInstanceAttribute")

    def enumerate(self, ctx):
        return [Call("ec2", "DescribeInstances", {})]

    def on_result(self, ctx, call, r):
        if isinstance(r, CallError):
            return Emit()
        if call.op == "DescribeInstances":
            out = Emit()
            for res in r.get("Reservations", []):
                for i in res["Instances"]:
                    out.resources.append((i["InstanceId"], Res(self.type, i["InstanceId"], i)))
                    out.calls.append(Call("ec2", "DescribeInstanceAttribute", {"Attribute": "userData",
                                                                               "InstanceId": i["InstanceId"]},
                                          key=i["InstanceId"], optional=True, paginate=False))
            return out
        ctx.resource(call.key).supplementary["ec2:DescribeInstanceAttribute"] = r
        return Emit()


def _org(n_members=1):
    s = boto3.Session(region_name="us-east-1")
    o = s.client("organizations")
    o.create_organization(FeatureSet="ALL")
    accts = [o.create_account(Email=f"aws+dev{i}@example.com", AccountName=f"m{i}")["CreateAccountStatus"]["AccountId"]
             for i in range(n_members)]
    return s, accts


class TestQueue(unittest.TestCase):
    def test_commit_lookup_and_resume(self):
        d = env.scratch("q")
        p = d / "w.sqlite"
        q = WorkQueue(p)
        k = unit_key("111122223333", "us-east-1", "ec2", "DescribeVpcs", "{}")
        self.assertIsNone(q.lookup(k))
        q.commit_unit({"ukey": k, "account_id": "111122223333", "region": "us-east-1", "call_region": "us-east-1",
                       "service": "ec2", "operation": "DescribeVpcs", "params": "{}", "collector": "t", "state": "done",
                       "outcome": "ok", "body": {"Vpcs": [{"VpcId": "vpc-1"}]}, "attempts": [{"principal": "p"}], "pages": 1})
        q.commit_unit({"ukey": k, "account_id": "111122223333", "region": "us-east-1", "call_region": "us-east-1",
                       "service": "ec2", "operation": "DescribeVpcs", "params": "{}", "collector": "t", "state": "done",
                       "outcome": "ok", "body": {"Vpcs": [{"VpcId": "vpc-1"}]}, "attempts": [{"principal": "p"}], "pages": 1})
        self.assertEqual(q.count(), 1, "idempotent: same unit committed twice is one row")
        q.close()
        q2 = WorkQueue(p, resume=True)
        u = q2.lookup(k)
        self.assertEqual(u["body"], {"Vpcs": [{"VpcId": "vpc-1"}]})
        q2.close()
        q3 = WorkQueue(p, resume=False)
        self.assertEqual(q3.count(), 0, "a fresh (non-resume) run starts empty")
        q3.close()

    def test_resume_after_crash_is_identical(self):
        """A scan killed mid-collection (chaos kill, raise mode) and resumed equals an uninterrupted scan."""
        from fixtures import chaos
        d = env.scratch("resume")
        with mock_aws():
            s, accts = _org(2)
            for a in [None]:
                s.client("ec2", region_name="eu-west-1").create_vpc(CidrBlock="10.1.0.0/16")
            common = dict(role_template=TEMPLATE, regions=["us-east-1", "eu-west-1"], collectors=[],
                          extra_collectors=[VpcProbe()], workers=1)
            code, a = run_scan(ScanOptions(out=str(d / "clean.cmap.sqlite"), work=str(d / "clean.work"), **common))
            self.assertEqual(code, 0)
            total = a["scan"].engine.stats.executed
            os.environ["CMAP_CHAOS_KILL_AFTER"] = "1"
            try:
                chaos.install(chaos.Chaos(rules=[], kill_after=total // 2 + 6, kill_mode="raise"))
                with self.assertRaises(chaos.ChaosKill):
                    run_scan(ScanOptions(out=str(d / "crash.cmap.sqlite"), work=str(d / "crash.work"), **common))
            finally:
                chaos.install(None)
                chaos.reset()
                os.environ.pop("CMAP_CHAOS_KILL_AFTER", None)
            self.assertFalse((d / "crash.cmap.sqlite").exists(), "no inventory is sealed by a crashed run")
            code, b = run_scan(ScanOptions(out=str(d / "crash.cmap.sqlite"), work=str(d / "crash.work"), resume=True,
                                           **common))
            self.assertEqual(code, 0)
            self.assertGreater(b["scan"].engine.stats.cached, 0, "resume answered committed units from the queue")
            self.assertLess(b["scan"].engine.stats.executed, total)
        self.assertEqual(fingerprint(d / "clean.cmap.sqlite"), fingerprint(d / "crash.cmap.sqlite"))
        self.assertTrue(all(r[1] == "PASS" for r in verify(d / "crash.cmap.sqlite")))


class TestGuard(unittest.TestCase):
    def _client(self, allow, service="ec2"):
        g = Guard(allow)
        f = SessionFactory(g)
        sent = []
        c = f.client(f.base_session(), "t", service, "us-east-1")
        c.meta.events.register_first("before-send.*.*", lambda request, **kw: sent.append(request.url))
        c.meta.events.register("before-sign.*.*", lambda **kw: sent.append("signed"))
        return g, f, c, sent

    def test_write_raises_before_signing(self):
        with mock_aws():
            g, f, c, sent = self._client({("ec2", "DescribeVpcs")})
            n_vpcs = len(c.describe_vpcs()["Vpcs"])
            sent.clear()
            with self.assertRaises(ReadOnlyViolation):
                c.create_vpc(CidrBlock="10.9.0.0/16")
            self.assertEqual(sent, [], "nothing was signed or sent")
            self.assertEqual(len(c.describe_vpcs()["Vpcs"]), n_vpcs)

    def test_write_raises_even_if_declared(self):
        with mock_aws():
            g, f, c, sent = self._client({("ec2", "CreateVpc"), ("ec2", "DescribeVpcs")})
            with self.assertRaises(ReadOnlyViolation):
                c.create_vpc(CidrBlock="10.9.0.0/16")
            self.assertNotIn("signed", sent)

    def test_hard_deny_and_undeclared(self):
        with mock_aws():
            g, f, c, sent = self._client({("lambda", "GetFunction")}, "lambda")
            with self.assertRaises(ReadOnlyViolation):
                c.get_function(FunctionName="x")
            with self.assertRaises(ReadOnlyViolation):
                c.list_functions()      # not declared by any collector
            self.assertEqual(sent, [])

    def test_assume_role_only_into_planned_arns(self):
        with mock_aws():
            g, f, c, sent = self._client(set(), "sts")
            g.plan_assume(["arn:aws:iam::111122223333:role/ok"])
            with self.assertRaises(ReadOnlyViolation):
                c.assume_role(RoleArn="arn:aws:iam::999999999999:role/admin", RoleSessionName="xx")
            c.assume_role(RoleArn="arn:aws:iam::111122223333:role/ok", RoleSessionName="xx")

    def test_scan_engine_records_violation_not_abort(self):
        class Bad(VpcProbe):
            name = "bad"
            ops = ("DescribeVpcs",)

            def enumerate(self, ctx):
                return [Call("ec2", "DeleteVpc", {"VpcId": "vpc-0123"}), Call("ec2", "DescribeVpcs", {})]
        d = env.scratch("guardscan")
        with mock_aws():
            _org(0)
            code, res = run_scan(ScanOptions(out=str(d / "g.cmap.sqlite"), regions=["us-east-1"], collectors=[],
                                             extra_collectors=[Bad()]))
        self.assertEqual(code, 0)
        self.assertTrue(any(op == "DeleteVpc" for _, op, _ in res["scan"].guard.blocked))
        con = sqlite3.connect(d / "g.cmap.sqlite")
        self.assertEqual(con.execute("SELECT count(*) FROM api_call WHERE operation='DeleteVpc' AND outcome='ok'").fetchone()[0], 0)


class TestOffline(unittest.TestCase):
    def test_refuses_real_endpoint_without_mock(self):
        self.assertTrue(offline.offline_enabled())
        g = Guard({("ec2", "DescribeVpcs")})
        f = SessionFactory(g)
        c = f.client(f.base_session(), "t", "ec2", "us-east-1")
        sent = []
        c.meta.events.register_first("before-sign.*.*", lambda **kw: sent.append(1))
        with self.assertRaises(offline.OfflineViolation):
            c.describe_vpcs()
        self.assertEqual(sent, [])

    def test_allows_local_endpoint_and_mock(self):
        offline.check_url("http://127.0.0.1:5000/")
        with mock_aws():
            offline.check_url("https://ec2.us-east-1.amazonaws.com/")
        with self.assertRaises(offline.OfflineViolation):
            offline.check_url("https://ec2.us-east-1.amazonaws.com/")

    def test_endpoint_url_requires_offline(self):
        os.environ["CMAP_OFFLINE"] = "0"
        try:
            code, res = run_scan(ScanOptions(out=str(env.scratch("off") / "x.cmap.sqlite"),
                                             endpoint_url="http://127.0.0.1:1", collectors=[]))
            self.assertEqual(code, 2)
        finally:
            os.environ["CMAP_OFFLINE"] = "1"


class TestRedaction(unittest.TestCase):
    def test_marker_format(self):
        import reader
        r = Redactor(b"k")
        m = r.redact({"Accounts": [{"Email": "aws+prod-pay@example.com"}]}, "organizations", "ListAccounts")
        p = reader.parse_marker(m["Accounts"][0]["Email"])
        self.assertEqual((p["kind"], p["rule_id"], p["attrs"]["domain"], p["attrs"]["env"]),
                         ("pii", "org.account_email", "example.com", "prod"))
        self.assertIsNotNone(reader.parse_marker(r.redact({"X": "cmap:redacted:v1:fake"}, "s", "o")["X"]))

    def test_planted_secrets_never_on_disk(self):
        canary_env = "cm-canary-env-" + os.urandom(6).hex()
        canary_ud = "cm-canary-ud-" + os.urandom(6).hex()
        d = env.scratch("redact")
        with mock_aws():
            s, _ = _org(0)
            iam = s.client("iam")
            role = iam.create_role(RoleName="fn", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as z:
                z.writestr("app.py", "def handler(e, c): return 1")
            s.client("lambda").create_function(FunctionName="report", Runtime="python3.12", Role=role, Handler="app.handler",
                                               Code={"ZipFile": buf.getvalue()},
                                               Environment={"Variables": {"API_TOKEN": canary_env}})
            ec2 = s.client("ec2")
            ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]
            ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, UserData=f"#!/bin/sh\nexport DB_PASS={canary_ud}\n")
            code, res = run_scan(ScanOptions(out=str(d / "r.cmap.sqlite"), work=str(d / "r.work"), regions=["us-east-1"],
                                             collectors=[], extra_collectors=[SecretProbe(), UserDataProbe()]))
        self.assertEqual(code, 0)
        text = env.all_inventory_text(d / "r.cmap.sqlite")
        b64 = base64.b64encode(f"#!/bin/sh\nexport DB_PASS={canary_ud}\n".encode()).decode()
        for secret in (canary_env, canary_ud, b64, "aws+dev"):
            self.assertNotIn(secret, text)
            self.assertNotIn(secret.encode(), (d / "r.cmap.sqlite").read_bytes())
        work = env.work_db_text(d / "r.work")
        for secret in (canary_env, b64):
            self.assertNotIn(secret, work)
        con = sqlite3.connect(d / "r.cmap.sqlite")
        rules = {r[0] for r in con.execute("SELECT rule_id FROM redaction")}
        self.assertTrue({"lambda.environment_value", "ec2.instance.user_data", "org.account_email"} <= rules, rules)
        self.assertGreater(con.execute("SELECT count(*) FROM field_status WHERE kind='redacted'").fetchone()[0], 0)


class TestPlanner(unittest.TestCase):
    def test_fallback_on_access_denied_with_deny_cache(self):
        """Template role denied ec2:DescribeVpcs -> the engine retries the same unit with the next principal;
        the deny is cached so the second Region pays no second denial; provenance names the reader."""
        from botocore.awsrequest import AWSResponse
        d = env.scratch("planner")
        hook_path = d / "denyhook.py"
        hook_path.write_text(
            "from botocore.awsrequest import AWSResponse\n"
            "def install_client(client, account='', owner='', **kw):\n"
            "    if not owner.startswith('roleset:'):\n"
            "        return\n"
            "    def deny(model=None, **k):\n"
            "        if model.name == 'DescribeVpcs':\n"
            "            return (AWSResponse('https://x.invalid/', 403, {}, None),\n"
            "                    {'Error': {'Code': 'UnauthorizedOperation', 'Message': 'denied (test)'},\n"
            "                     'ResponseMetadata': {'HTTPStatusCode': 403}})\n"
            "    client.meta.events.register('before-call.*.*', deny, unique_id='test-deny')\n")
        os.environ["CMAP_TEST_HOOKS"] = f"{hook_path}:install_client"
        try:
            with mock_aws():
                s, accts = _org(1)
                member = accts[0]
                code, res = run_scan(ScanOptions(out=str(d / "p.cmap.sqlite"), role_template=TEMPLATE,
                                                 roles=[f"arn:aws:iam::{member}:role/fallback-reader"],
                                                 regions=["us-east-1", "eu-west-1"], collectors=[],
                                                 extra_collectors=[VpcProbe()], workers=1))
        finally:
            os.environ.pop("CMAP_TEST_HOOKS", None)
        self.assertEqual(code, 0)
        con = sqlite3.connect(d / "p.cmap.sqlite")
        rows = con.execute("SELECT region, outcome, error_code, parse_note FROM api_call WHERE account_id=? AND "
                           "operation='DescribeVpcs' ORDER BY call_id", (member,)).fetchall()
        denied = [r for r in rows if r[1] == "error"]
        ok = [r for r in rows if r[1] == "ok"]
        self.assertEqual(len(denied), 1, rows)              # deny cache: only the first Region paid the denial
        self.assertEqual({r[0] for r in ok}, {"us-east-1", "eu-west-1"})
        self.assertTrue(all("fallback-reader" in r[3] for r in ok))
        disc = [json.loads(r[0]) for r in con.execute("SELECT discovered_by FROM resource WHERE account_id=? AND "
                                                      "resource_type='AWS::EC2::VPC'", (member,))]
        self.assertTrue(disc and all(any("fallback-reader" in x for x in dd) for dd in disc))
        # the management account had no fallback principal: denied -> gap, scan still complete
        gaps = {r[0] for r in con.execute("SELECT kind FROM gap")}
        self.assertIn("blind_access_denied", gaps)
        rep = res["scan"].planner.report()
        self.assertTrue(any(x["action"] == "ec2:DescribeVpcs" for x in rep["denies"]))

    def test_unreachable_account_is_a_gap(self):
        from fixtures import chaos
        d = env.scratch("unreach")
        os.environ["CMAP_CHAOS_KILL_AFTER"] = ""
        with mock_aws():
            s, accts = _org(2)
            bad = accts[1]
            chaos.install(chaos.Chaos(rules=[{"account": bad, "service": "sts", "op": "AssumeRole", "error": "AccessDenied"}]))
            os.environ["CMAP_CHAOS"] = "installed"
            try:
                code, res = run_scan(ScanOptions(out=str(d / "u.cmap.sqlite"), role_template=TEMPLATE,
                                                 regions=["us-east-1"], collectors=[], extra_collectors=[VpcProbe()]))
            finally:
                chaos.install(None)
                chaos.reset()
                os.environ.pop("CMAP_CHAOS", None)
                os.environ.pop("CMAP_CHAOS_KILL_AFTER", None)
        self.assertEqual(code, 0)
        import reader
        inv = reader.open_inventory(d / "u.cmap.sqlite")
        acc = {a["account_id"]: a for a in inv.accounts()}
        self.assertEqual(acc[bad]["reachability"], "denied")
        self.assertIn(("unreachable_account", bad), {(g["kind"], g["subject"]) for g in inv.gaps()})
        self.assertEqual(inv.scan()["status"], "partial")


if __name__ == "__main__":
    unittest.main()
