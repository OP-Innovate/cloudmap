"""Regressions for the second review (W2/W3 diff), one test per finding (moto or stubs, offline).

    cd tests/scan && env <R5 env> python -m unittest test_core_review2
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import datetime as dt
import json
import os
import stat
import tempfile
import unittest
import zlib
from pathlib import Path
from types import SimpleNamespace as N
from unittest import mock

from moto import mock_aws

from cloudmap.scan.engine.scan import ScanOptions, run_scan

ACCT = "111111111111"
# planted in a CloudTrail event: none of them may reach the sealed file or the work DB
PLANT = {"request": "rp-canary-7f3q", "agent": "ua-canary-9q2w", "session": "sess-canary-4k8z", "ip": "203.0.113.177",
         "config": "cfg-canary-2m5x"}


def _event(mgmt):
    rec = {"eventID": "evt-review2-1", "eventName": "CreateBucket", "eventSource": "s3.amazonaws.com",
           "eventTime": "2026-01-02T00:00:00Z", "readOnly": False, "awsRegion": "us-east-1", "recipientAccountId": mgmt,
           "userAgent": f"aws-cli/2 {PLANT['agent']}", "sourceIPAddress": PLANT["ip"],
           "requestParameters": {"bucketName": "b1", "Password": PLANT["request"]},
           "userIdentity": {"type": "AssumedRole", "arn": f"arn:aws:sts::{mgmt}:assumed-role/Ops/{PLANT['session']}"}}
    return {"EventId": "evt-review2-1", "EventName": "CreateBucket", "EventSource": "s3.amazonaws.com",
            "Username": PLANT["session"], "Resources": [{"ResourceType": "AWS::S3::Bucket", "ResourceName": "b1"}],
            "CloudTrailEvent": json.dumps(rec)}


class Catalogs:
    """A catalog with hand-made snapshots (members, attempts, gaps)."""

    def catalog(self):
        from cloudmap.scan.store.snapshots import Catalog
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        return Catalog(self.tmp.name)

    def snap(self, cat, sid, members=(), attempts=(), gaps=()):
        from cloudmap.inventory import canon
        c = cat.con
        for uid, rtype, region, whole in members:
            sha = canon.sha256_hex(whole)
            c.execute("INSERT OR IGNORE INTO object VALUES (?,?)", (sha, zlib.compress(canon.dumps(whole).encode())))
            c.execute("INSERT INTO member VALUES (?,?,?,?,?,?,?,?)", (sid, uid, sha, sha, rtype, ACCT, region, "recorded"))
        c.executemany("INSERT INTO attempt VALUES (?,?,?,?,?)", [(sid, *a) for a in attempts])
        c.executemany("INSERT INTO gap VALUES (?,?,?,?,?,?)", [(sid, *g) for g in gaps])
        c.execute("INSERT INTO snapshot VALUES (?,?,?,?,?,?,?,?,?)", (sid, "o", f"2026-01-0{sid[-1]}", "complete", "", "k", "{}", "", ""))
        c.commit()


class Review2(Catalogs, unittest.TestCase):
    # 1. free-form request data of CloudTrail (and Config history) never reaches the work DB or the sealed file
    def test_01_cloudtrail_and_config_history_bodies_hold_no_planted_secret(self):
        from test_core_w1_scan import _estate
        from test_lnk_w3 import _opts, moto_answers
        from cloudmap.scan.sweeps.cloudtrail import CloudTrailSweep, ConfigHistorySweep
        d = env.scratch("review2-canary")
        with mock_aws():
            _, mgmt, _ = _estate(0)
            item = {"resourceType": "AWS::Lambda::Function", "resourceId": "fn1", "configurationItemStatus": "OK",
                    "accountId": mgmt, "configurationStateId": "1", "awsRegion": "us-east-1",
                    "configurationItemCaptureTime": 1767225600.0,
                    "configuration": json.dumps({"Environment": {"Variables": {"DB_PASSWORD": PLANT["config"]}}})}
            since = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
            with moto_answers([[_event(mgmt)]], history=[item]):
                code, res = run_scan(_opts(d, sweeps=[], extra_sweeps=[
                    CloudTrailSweep(), ConfigHistorySweep({(mgmt, "us-east-1"): [("AWS::Lambda::Function", "fn1")]}, since)]))
        self.assertEqual(code, 0)
        self.assertIn("evt-review2-1", res["scan"].cloudtrail_events)            # the event went through the scanner
        text = env.all_inventory_text(d / "o.cmap.sqlite") + env.work_db_text(d / "o.work")
        self.assertIn("evt-review2-1", text)
        self.assertEqual([k for k, v in PLANT.items() if v in text], [])

    # 2. only the resource an event creates gets its channel and creation time
    def test_02_creator_is_only_the_created_resource(self):
        from cloudmap.scan.edges.base import ResourceIndex
        from cloudmap.scan.edges.observed import compute
        rec = lambda uid, t, pid: N(uid=uid, type=t, account=ACCT, region="us-east-1", provider_id=pid, arn=None, configuration={})
        ix = ResourceIndex([rec("sg", "AWS::EC2::SecurityGroup", "sg-1"), rec("sub", "AWS::EC2::Subnet", "subnet-1"),
                            rec("i", "AWS::EC2::Instance", "i-1"), rec("vpc", "AWS::EC2::VPC", "vpc-1")])
        ev = lambda i, name, res: {"eventTime": f"2026-01-0{i}T00:00:00Z", "eventID": f"e{i}", "eventName": name, "readOnly": False,
                                   "awsRegion": "us-east-1", "recipientAccountId": ACCT, "userIdentity": {}, "channel": "console",
                                   "resources": [{"type": t, "name": n} for t, n in res]}
        _, creators = compute(ix, [ev(1, "RunInstances", [("AWS::EC2::Instance", "i-1"), ("AWS::EC2::SecurityGroup", "sg-1"),
                                                         ("AWS::EC2::Subnet", "subnet-1")]),
                                   ev(2, "CreateTags", [("AWS::EC2::VPC", "vpc-1")]), ev(3, "CreateVpc", [("AWS::EC2::VPC", "vpc-1")])],
                              {"sg", "sub", "i", "vpc"})
        self.assertEqual(sorted(creators), ["i", "vpc"])
        self.assertEqual(creators["vpc"][1], "e3")

    # 3. a detail read B was denied is unknown, never a removed value
    def test_03_diff_denied_read_is_unknown_not_removed(self):
        from cloudmap.scan.store.diff import diff
        cat = self.catalog()
        u = f"AWS::S3::Bucket|aws|{ACCT}|global|b1"
        a = {"configuration": {"Name": "b1"}, "supplementary": {"s3:GetBucketPolicy": {"status": "ok", "value": {"Policy": "p"}}}, "tags": None}
        b = {**a, "supplementary": {"s3:GetBucketPolicy": {"status": "denied", "error_code": "AccessDenied"}}}
        self.snap(cat, "s1", [(u, "AWS::S3::Bucket", "global", a)])
        self.snap(cat, "s2", [(u, "AWS::S3::Bucket", "global", b)])
        d = diff(cat, "s1", "s2")
        self.assertEqual([x["uid"] for x in d["unknown"]], [u])
        self.assertEqual([c for x in d["changed"] for c in x["changes"] if c["op"] == "remove"], [])

    # 4. a feed with no complete source says so, and marks everything stale
    def test_04_incomplete_feed_is_not_no_changes(self):
        from cloudmap.scan.continuous import changefeed as cf
        cat = self.catalog()
        self.snap(cat, "s1")
        out = cf.run_feed(cat, lookup=lambda: cf.Feed("lookup-events", complete=False, gaps=[{"kind": "source_unavailable"}]))
        self.assertIs(out["complete"], False)
        self.assertIn(("*", "*", "*"), out["stale"])
        self.assertEqual(cat.con.execute("SELECT account, region, rtype FROM stale").fetchall(), [("*", "*", "*")])

    # 5. an unread listing makes a reference not_enumerable, never dangling
    def test_05_unread_reference_is_not_enumerable(self):
        from cloudmap.scan.edges.base import ResourceIndex
        from cloudmap.scan.edges.unresolved import UnresolvedExtractor
        rec = lambda uid, t, pid, c: N(uid=uid, type=t, account=ACCT, region="us-east-1", provider_id=pid, arn=None, configuration=c)
        ix = ResourceIndex([rec("sg-a", "AWS::EC2::SecurityGroup", "sg-a",
                                {"IpPermissions": [{"UserIdGroupPairs": [{"GroupId": "sg-gone"}]}]})])   # no coverage: unread
        (e,) = UnresolvedExtractor().extract(ix)
        self.assertEqual(e.dst_class, "not_enumerable")

    # 6. B's sweeps saw an item of that service that its listing missed: unknown, not removed
    def test_06_diff_sweep_sighting_is_not_removed(self):
        from cloudmap.scan.store.diff import diff
        cat = self.catalog()
        u = f"AWS::S3::Bucket|aws|{ACCT}|eu-west-1|b1"
        self.snap(cat, "s1", [(u, "AWS::S3::Bucket", "eu-west-1", {"configuration": {}, "supplementary": {}, "tags": None})])
        self.snap(cat, "s2", attempts=[(ACCT, "eu-west-1", "AWS::S3::Bucket", "ok")],
                  gaps=[("missing_from_inventory", f"{ACCT}|global|s3:bucket", ACCT, "global", "sweep::s3::bucket")])
        d = diff(cat, "s1", "s2")
        self.assertEqual((d["removed"], [x["uid"] for x in d["unknown"]]), ([], [u]))

    # 7. a failed export, discovered-only pass or reconciliation never loses the sealed inventory
    def test_07_failures_after_collection_still_seal(self):
        from test_core_w1_scan import _estate
        from test_lnk_w3 import _opts
        d = env.scratch("review2-seal")
        (d / "export-is-a-dir").mkdir()
        with mock_aws(), mock.patch("cloudmap.scan.audit.reconcile.discover_only", side_effect=RuntimeError("boom1")), \
                mock.patch("cloudmap.scan.audit.reconcile.reconcile", side_effect=RuntimeError("boom2")):
            _estate(0)
            code, res = run_scan(_opts(d, export=str(d / "export-is-a-dir")))
        self.assertEqual(code, 0)
        self.assertTrue((d / "o.cmap.sqlite").is_file())
        s = res["scan"]
        self.assertTrue(any(b.startswith("EXPORT NOT WRITTEN") for b in s.banners), s.banners)
        subjects = {g["subject"] for g in s.coverage["gaps"]}
        self.assertLessEqual({"links:discovered_only", "audit:breadth"}, subjects)

    # 8. re-collect with --encrypt-to: clean scopes are clean, and the old .age file is replaced
    def test_08_recollect_with_encryption(self):
        from cloudmap.scan.continuous.scheduler import recollect_scan
        out_dir = Path(tempfile.mkdtemp())
        old = out_dir / f"{ACCT}-us-east-1.cmap.age"
        old.write_bytes(b"old")
        row = {"account_id": ACCT, "region": "us-east-1", "resource_type": "AWS::EC2::VPC", "status": "ok"}
        fake = mock.Mock(return_value=(0, {"scan": N(coverage={"collection_attempt": [row]})}))
        with mock.patch("cloudmap.scan.engine.scan.run_scan", fake), \
                mock.patch("cloudmap.scan.collectors.base.load_collectors", return_value=[]):
            stale = recollect_scan(ScanOptions(out="x", encrypt_to=["age1x"]), out_dir)([(ACCT, "us-east-1", "AWS::EC2::VPC")])
        self.assertEqual(stale, [])
        self.assertFalse(old.exists())

    # 9. the catalog (every resource body) is private like the inventory
    def test_09_catalog_is_private(self):
        from cloudmap.scan.store.snapshots import Catalog
        with tempfile.TemporaryDirectory() as t:
            old = os.umask(0o022)
            try:
                Catalog(Path(t) / "cat").close()
            finally:
                os.umask(old)
            for p in (Path(t) / "cat", Path(t) / "cat" / "catalog.sqlite"):
                self.assertEqual(stat.S_IMODE(p.stat().st_mode) & 0o077, 0, p)

    # 10. a source cut by its budget mid-listing is not complete
    def test_10_truncated_feed_source_is_incomplete(self):
        from cloudmap.scan.continuous import changefeed as cf
        s = N(cloudtrail_events={}, coverage={"gaps": []}, notices=[],
              engine=N(ledger={"k": N(attempts=[{"outcome": "ok", "truncated": "budget:bytes"}])}))
        with mock.patch("cloudmap.scan.engine.scan.run_scan", return_value=(0, {"scan": s})):
            f = cf._scan_feed(ScanOptions(out="x"), "org-trail", done=lambda: True)
        self.assertIs(f.complete, False)

    # 11. the unknown-channel reason claims nothing about trails it may not have read
    def test_11_unknown_channel_reason_claims_nothing(self):
        from cloudmap.scan.labels.attribution import attribute
        _, (label,) = attribute(N(type="AWS::EC2::VPC", configuration={}), [])
        self.assertNotIn("90 days", label[3]["reason"])
        self.assertNotIn("no trail", label[3]["reason"])

    # 12. Tier B services not probed this cycle are unknown rows in the services denominator
    def test_12_not_probed_services_are_unknown(self):
        from cloudmap.scan.audit.coverage import denominators
        scan = N(account_ids=set(), in_scope=set(), edges={}, rotation={"not_probed": ["braket"]})
        d = denominators(scan, {"gaps": [], "collection_attempt": []}, [])
        self.assertIn({"scope": "*|*|modeldriven:braket", "status": "unknown", "reason": "not probed this cycle (Tier B rotation)"},
                      d["services"])


if __name__ == "__main__":
    unittest.main()
