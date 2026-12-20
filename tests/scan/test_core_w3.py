"""W3 core: CloudTrail log objects in S3 (D7), SSO downscoping, --encrypt-to / --export, --secret-scan. Offline."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import base64
import contextlib
import gzip
import io
import json
import sqlite3
import sys
import unittest
from unittest import mock

import boto3
import pyrage
from botocore.response import StreamingBody
from moto import mock_aws

from cloudmap.scan.access.planner import Planner
from cloudmap.scan.access.sso import SSOPrincipal
from cloudmap.scan.cli import main
from cloudmap.scan.collectors.base import CallError, Emit, Res, SweepRows, Call
from cloudmap.scan.collectors.curated.data import Trail
from cloudmap.scan.engine import secretscan, sessions
from cloudmap.scan.engine.call import classify_code
from cloudmap.scan.engine.guard import Guard, ReadOnlyViolation
from cloudmap.scan.engine.redact import Redactor
from cloudmap.scan.engine.sessions import SessionFactory
from cloudmap.scan.engine.trail import TRAIL_OPS, reduce_log, trail_scopes
from cloudmap.scan.store.writer import verify
from test_core_engine import VpcProbe
from test_core_review1 import ACCT, ROLE, answers, gaps, scan
from test_core_w1_scan import BucketProbe

BUCKET, PREFIX, ORG = "acme-trail", "logs", "o-abcdefghij"
ARN = f"arn:aws:cloudtrail:us-east-1:{ACCT}:trail/org"
KEY_ARN = f"arn:aws:kms:us-east-1:{ACCT}:key/11111111-2222-3333-4444-555555555555"
DAY = f"{PREFIX}/AWSLogs/{ORG}/{ACCT}/CloudTrail/us-east-1/2026/12/17/"
KEY = f"{DAY}{ACCT}_CloudTrail_us-east-1_20261217T0000Z_abcDEF123.json.gz"
EVENT = {"eventTime": "2026-12-17T00:00:00Z", "eventID": "e1", "eventSource": "iam.amazonaws.com", "eventName": "CreateUser",
         "awsRegion": "us-east-1", "recipientAccountId": ACCT, "readOnly": False, "sourceIPAddress": "192.0.2.9",
         "requestParameters": {"password": "RAW-LOG-CANARY"},
         "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT}:assumed-role/Ops/jane@example.com"},
         "resources": [{"ARN": "arn:aws:iam::1:user/x", "accountId": ACCT, "type": "AWS::IAM::User"}]}
LOG = gzip.compress(json.dumps({"Records": [EVENT]}).encode())


class U:
    service, operation, outcome = "cloudtrail", "DescribeTrails", "ok"

    def __init__(self, **kw):
        self.body = {"trailList": [{"TrailARN": ARN, "S3BucketName": BUCKET, "S3KeyPrefix": PREFIX, "KmsKeyId": KEY_ARN,
                                    "IsOrganizationTrail": True, **kw}]}


class LogReader:
    """What continuous/changefeed.py does with the interface."""
    name, scope, phase, version, service, ops = "orgtrail", "global", "cloudtrail", "1", "s3", TRAIL_OPS

    def __init__(self):
        self.got = []

    def plan(self, ctx):
        return [t.list_call(DAY) for t in ctx.trails if t.account == ctx.account]

    def on_result(self, ctx, call, r):
        if call.op == "ListObjectsV2" and not isinstance(r, CallError):
            return SweepRows(calls=[t.get_call(o["Key"]) for t in ctx.trails for o in r.get("Contents") or []])
        self.got.append(r)
        return SweepRows()


class TestTrailLogs(unittest.TestCase):
    def guard(self, **kw):
        g = Guard(set(TRAIL_OPS))
        g.trails = tuple(trail_scopes([U(**kw)], {}, set()))
        return g

    def test_only_the_stored_trails_log_objects_pass_the_guard(self):
        g = self.guard()
        self.assertIsNone(g.check("s3", "GetObject", {"Bucket": BUCKET, "Key": KEY}))
        self.assertIsNone(g.check("s3", "ListObjectsV2", {"Bucket": BUCKET, "Prefix": DAY}))
        bad_keys = {"prefix": KEY.replace("logs/", "other/", 1), "no prefix": KEY[5:], "suffix": KEY[:-3], "json": KEY + ".txt",
                    "newline": KEY + "\n", "digest": KEY.replace("/CloudTrail/", "/CloudTrail-Digest/"),
                    "other service": KEY.replace("/CloudTrail/", "/Config/"), "dots": KEY.replace("2026", "../2026"),
                    "leading slash": "/" + KEY, "double slash": KEY.replace("/12/", "//12/"),
                    "encoded": KEY.replace("/12/17/", "/12/17%2F..%2F"), "nested": KEY.replace("/17/", "/17/x/"),
                    "org": KEY.replace(ORG, "o-../x"), "unicode digit": KEY.replace("2026/", "\u0662026/"), "none": None}
        for why, k in bad_keys.items():
            with self.subTest(why), self.assertRaises(ReadOnlyViolation):
                g.check("s3", "GetObject", {"Bucket": BUCKET, "Key": k})
        for why, p in {"bucket": {"Bucket": BUCKET + "2", "Key": KEY}, "version": {"Bucket": BUCKET, "Key": KEY, "VersionId": "1"},
                       "access point": {"Bucket": f"arn:aws:s3:us-east-1:{ACCT}:accesspoint/{BUCKET}", "Key": KEY}}.items():
            with self.subTest(why), self.assertRaises(ReadOnlyViolation):
                g.check("s3", "GetObject", p)
        for p in ("", PREFIX, f"{PREFIX}/AWSLogs/", DAY.replace("CloudTrail", "Config"), DAY + "../"):
            with self.subTest(p), self.assertRaises(ReadOnlyViolation):
                g.check("s3", "ListObjectsV2", {"Bucket": BUCKET, "Prefix": p})
        g.trails = ()                                       # outside the CloudTrail phase
        with self.assertRaises(ReadOnlyViolation):
            g.check("s3", "GetObject", {"Bucket": BUCKET, "Key": KEY})

    def test_an_account_trail_reads_its_own_account_only_and_unsafe_prefixes_give_no_scope(self):
        g = self.guard(IsOrganizationTrail=False)
        own = KEY.replace(f"{ORG}/", "")
        self.assertIsNone(g.check("s3", "GetObject", {"Bucket": BUCKET, "Key": own}))
        for k in (KEY, own.replace(ACCT, "999988887777")):
            with self.assertRaises(ReadOnlyViolation):
                g.check("s3", "GetObject", {"Bucket": BUCKET, "Key": k})
        self.assertEqual(self.guard(S3KeyPrefix="a/../b").trails, ())

    def test_the_final_url_is_checked_before_signing(self):
        g, sent = self.guard(), []
        with mock_aws():
            f = SessionFactory(g)
            c = f.client(f.base_session(), "caller", "s3", "us-east-1", account=ACCT)
            c.meta.events.register("before-send.s3.*", lambda request, **kw: sent.append(request.url))

            def swap(params, **kw):                         # after the parameter check, before serialization
                params["Key"] = "customer/data.json.gz"
            with self.assertRaises(c.exceptions.ClientError):   # no such bucket here: it was sent, so the URL passed
                c.get_object(Bucket=BUCKET, Key=KEY)
            self.assertEqual(len(sent), 1)
            c.meta.events.register("before-parameter-build.s3.GetObject", swap)
            with self.assertRaises(ReadOnlyViolation):
                c.get_object(Bucket=BUCKET, Key=KEY)
            self.assertEqual(len(sent), 1)

    @contextlib.contextmanager
    def estate(self):
        with mock_aws():
            boto3.client("organizations", region_name="us-east-1").create_organization(FeatureSet="ALL")
            s3 = boto3.client("s3", region_name="us-east-1")
            s3.create_bucket(Bucket=BUCKET)
            s3.put_object(Bucket=BUCKET, Key=KEY, Body=LOG, ContentEncoding="gzip")
            s3.put_object(Bucket=BUCKET, Key=DAY + "notes.txt", Body=b"customer file")
            boto3.client("cloudtrail", region_name="us-east-1").create_trail(
                Name="org", S3BucketName=BUCKET, S3KeyPrefix=PREFIX, IsOrganizationTrail=True, KmsKeyId=KEY_ARN)
            yield

    def test_scan_reads_reduced_events_and_never_stores_the_raw_log(self):
        d, reader = env.scratch("w3-trail"), LogReader()
        with self.estate():
            code, s, _ = scan(d, "a", [BucketProbe(), Trail()], extra_sweeps=[reader])
        self.assertEqual(code, 0)
        ok = [r for r in reader.got if not isinstance(r, CallError)]
        self.assertEqual(len(ok), 1)
        self.assertEqual(ok[0]["ContentLength"], len(LOG))
        ev = ok[0]["Records"][0]
        self.assertEqual((ev["eventName"], ev["resources"][0]["ARN"]), ("CreateUser", "arn:aws:iam::1:user/x"))
        self.assertEqual([r.code for r in reader.got if isinstance(r, CallError)], ["ReadOnlyViolation"])     # notes.txt
        self.assertEqual(s.budgets.get("trail_logs", ACCT, "global").pages, 2)     # the listing and one object
        text = env.all_inventory_text(d / "a.cmap.sqlite") + env.work_db_text(d / "a.work")
        for leak in ("RAW-LOG-CANARY", "jane@example.com", "192.0.2.9", "customer file"):
            self.assertNotIn(leak, text)
        self.assertEqual(s.guard.trails, ())

    def test_denial_names_s3_kms_and_the_bucket_account(self):
        for code in ("AccessDenied", "KMS.AccessDenied", "KMS.AccessDeniedException"):
            self.assertEqual(classify_code(code, "", 403), "denied")
        with self.estate(), answers(lambda r, o, op, p, a: "AccessDenied" if op == "GetObject" else None):
            code, s, _ = scan(env.scratch("w3-denied"), "a", [BucketProbe(), Trail()], extra_sweeps=[LogReader()])
        self.assertEqual(code, 0)
        n = [x for x in s.notices if "s3:GetObject" in (x.get("action") or "")]
        self.assertEqual(len(n), 1)
        self.assertEqual((n[0]["action"], n[0]["account"]), ("s3:ListBucket, s3:GetObject, kms:Decrypt", ACCT))
        self.assertEqual(n[0]["resources"], [f"arn:aws:s3:::{BUCKET}", f"arn:aws:s3:::{BUCKET}/{PREFIX}/AWSLogs/*", KEY_ARN])
        self.assertIn(f"in account {ACCT}", n[0]["text"])
        self.assertTrue(gaps(s, "source_unavailable"))
        self.assertFalse([u for u in s.engine.ledger.values() if u.operation == "Decrypt"])

    def test_a_decompression_bomb_is_an_error(self):
        body = gzip.compress(b" " * 2048)
        with mock.patch("cloudmap.scan.engine.trail.MAX_RAW", 1024), self.assertRaises(ValueError):
            reduce_log({"Body": StreamingBody(io.BytesIO(body), len(body))}, Redactor(b"k"))

    def test_session_policy_leaves_room_for_the_s3_decrypt_only(self):
        seen = []
        with mock_aws():
            f = SessionFactory(Guard())
            f.client_hooks.append(lambda c, **kw: c.meta.events.register(
                "provide-client-params.sts.AssumeRole", lambda params, **k: seen.append(params)))
            f.assume(f.base_session(), "caller", ROLE, ACCT)
        st = json.loads(seen[0]["Policy"])["Statement"]
        self.assertEqual([x["Action"] for x in st], ["kms:Decrypt"])
        self.assertEqual(st[0]["Condition"], {"StringLike": {"kms:ViaService": sessions.VIA_S3},
                                              "Null": {sessions.TRAIL_CONTEXT: "false"}})


class TestSSODownscope(unittest.TestCase):
    def reach(self, denied):
        provider = mock.Mock(token="t", partition="aws", readonly_role="arn:{partition}:iam::{account}:role/cloudmap-readonly")
        provider.client.return_value.get_role_credentials.return_value = {
            "roleCredentials": {"accessKeyId": "ASIAEXAMPLEEXAMPLE00", "secretAccessKey": "s", "sessionToken": "t",
                                "expiration": 4102444800000}}
        p = SSOPrincipal(provider, ACCT, "AdministratorAccess")
        with mock_aws(), answers(lambda r, o, op, pa, a: "AccessDenied" if denied and op == "AssumeRole" else None) as hook:
            f = SessionFactory(Guard())
            f.client_hooks.append(hook)
            f.caller_account = ACCT
            pl = Planner(f)
            pl.add(p)
            self.assertEqual([x.id for x, _ in pl.reach(ACCT)], [p.id])
        return p, f, pl.paths[(ACCT, "sso:AdministratorAccess")]

    def test_chains_into_the_read_only_role_with_the_session_policy(self):
        p, f, row = self.reach(denied=False)
        self.assertFalse(p.client_side_only or row["client_side_only"])
        self.assertTrue(row["session_policy_sha256"])
        self.assertEqual([(s["role_arn"], bool(s["session_policy_sha256"])) for s in f.issued], [(ROLE, True)])

    def test_refused_chain_keeps_the_sso_session_client_side_only(self):
        p, f, row = self.reach(denied=True)
        self.assertTrue(p.client_side_only and row["client_side_only"])
        self.assertIsNone(row["session_policy_sha256"])
        self.assertEqual(f.issued, [])


class TestEncryptedOutputs(unittest.TestCase):
    def test_only_ciphertext_remains_and_it_decrypts_to_a_valid_inventory(self):
        d, key = env.scratch("w3-age"), pyrage.x25519.Identity.generate()
        with mock_aws():
            vpc = boto3.client("ec2", region_name="us-east-1").create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
            code, _, res = scan(d, "a", [VpcProbe()], encrypt_to=[str(key.to_public())], export=str(d / "rows.jsonl"))
        self.assertEqual(code, 0)
        self.assertEqual(sorted(p.name for p in d.iterdir()), ["a.cmap.age", "rows.jsonl.age"])      # no work DB either
        self.assertEqual(res["path"], str(d / "a.cmap.age"))
        for p in d.iterdir():
            self.assertNotIn(vpc.encode(), p.read_bytes())
        plain = env.scratch("w3-age-plain") / "a.cmap.sqlite"
        plain.write_bytes(pyrage.decrypt((d / "a.cmap.age").read_bytes(), [key]))
        self.assertEqual({r[1] for r in verify(plain)}, {"PASS"})
        self.assertIn(vpc, env.all_inventory_text(plain))
        self.assertIn(vpc.encode(), pyrage.decrypt((d / "rows.jsonl.age").read_bytes(), [key]))

    def test_export_holds_every_row(self):
        d = env.scratch("w3-export")
        with mock_aws():
            code, _, res = scan(d, "a", [VpcProbe()], export=str(d / "rows.jsonl"))
        self.assertEqual(code, 0)
        rows = [json.loads(x) for x in (d / "rows.jsonl").read_text(encoding="utf-8").split("\n") if x]
        con = sqlite3.connect(d / "a.cmap.sqlite")
        for t in ("resource", "api_call", "body", "gap", "scan"):
            self.assertEqual(sum(r["table"] == t for r in rows), con.execute(f"SELECT count(*) FROM {t}").fetchone()[0], t)
        con.close()
        self.assertTrue(all(json.loads(r["data"]) is not None for r in rows if r["table"] == "body"))
        self.assertTrue((d / "a.work").exists())

    def test_unusable_encryption_exits_2_before_anything_is_called_or_written(self):
        good = str(pyrage.x25519.Identity.generate().to_public())
        secret = str(pyrage.x25519.Identity.generate())
        for name, rcpt, ctx in (("missing", good, mock.patch.dict(sys.modules, {"pyrage": None})),
                                ("bad", secret, contextlib.nullcontext())):
            d, err = env.scratch("w3-" + name), io.StringIO()
            with self.subTest(name), ctx, contextlib.redirect_stderr(err), \
                    mock.patch("cloudmap.scan.engine.scan.SessionFactory", side_effect=AssertionError("scan started")):
                self.assertEqual(main(["scan", "--out", str(d / "a.cmap.sqlite"), "--work", str(d / "w"), "--encrypt-to", rcpt]), 2)
            self.assertIn("--encrypt-to", err.getvalue())
            self.assertNotIn(secret, err.getvalue())
            self.assertEqual(list(d.iterdir()), [])


class UserDataProbe:
    type, service, scope, name, version = "AWS::EC2::Instance", "ec2", "regional", "udprobe", "1"
    ops = ("DescribeInstanceAttribute", "DescribeInstances")

    def enumerate(self, ctx):
        return [Call("ec2", "DescribeInstances", {})]

    def on_result(self, ctx, call, r):
        ids = [i["InstanceId"] for x in r.get("Reservations", []) for i in x["Instances"]] if isinstance(r, dict) else []
        return Emit(resources=[(i, Res(self.type, i, {"InstanceId": i})) for i in ids],
                    calls=[Call("ec2", "DescribeInstanceAttribute", {"InstanceId": i, "Attribute": "userData"}) for i in ids])


class TestSecretScan(unittest.TestCase):
    CANARY = "hunter2-CANARY-w3"

    def test_rules_look_only_at_redacted_values(self):
        raw = {"Environment": {"Variables": {"DB_PASSWORD": "abcdef1", "DB_SECRET_ARN": "arn:aws:x", "MODE": "prod"}},
               "List": [{"name": "API_TOKEN", "value": "zzzzzzz"}], "Public": "password=visible1"}
        mark = "cmap:redacted:v1:secret:x"
        red = {"Environment": {"Variables": dict.fromkeys(raw["Environment"]["Variables"], mark)}, "List": mark,
               "Public": raw["Public"]}
        self.assertEqual(secretscan.scan(raw, red), [
            {"pointer": "/Environment/Variables/DB_PASSWORD", "rule": "secret_named_value"},
            {"pointer": "/List/0/value", "rule": "secret_named_value"}])
        ud = base64.b64encode(gzip.compress(b"export TOKEN=abcdefgh")).decode()
        self.assertEqual(secretscan.scan({"v": ud}, {"v": mark}), [{"pointer": "/v", "rule": "assigned_secret"}])

    def test_findings_are_location_and_rule_and_survive_resume(self):
        d = env.scratch("w3-secret")
        with mock_aws():
            ec2 = boto3.client("ec2", region_name="us-east-1")
            ami = ec2.describe_images()["Images"][0]["ImageId"]
            ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, UserData=f"#!/bin/sh\nDB_PASSWORD={self.CANARY}\n")
            runs = [scan(d, "a", [UserDataProbe()], secret_scan=on, resume=r)[1] for on, r in ((True, False), (True, True))]
            plain = scan(d, "b", [UserDataProbe()])[1]
            late = scan(d, "b", [UserDataProbe()], secret_scan=True, resume=True)[1]
        for s in runs:
            found = [n for n in s.notices if n["kind"] == "secret_finding"]
            self.assertEqual([n["findings"] for n in found], [[{"pointer": "/UserData/Value", "rule": "assigned_secret"}]])
            self.assertTrue(any(b.startswith("SECRET SCAN ON") and "1 finding(s)" in b for b in s.banners))
        self.assertFalse([b for b in plain.banners if "SECRET" in b])
        self.assertTrue(any("1 response(s) from the resumed work DB not checked" in b for b in late.banners))
        for text in (env.all_inventory_text(d / "a.cmap.sqlite"), env.work_db_text(d / "a.work"), "\n".join(runs[0].banners)):
            self.assertNotIn(self.CANARY, text)
            self.assertNotIn(base64.b64encode(self.CANARY.encode()).decode()[:12], text)


if __name__ == "__main__":
    unittest.main()
