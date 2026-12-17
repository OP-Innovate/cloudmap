"""Links W3 (links.md §3-§4). Pure and offline: hand-made minimal inventories, stub fetch functions, no AWS."""
from __future__ import annotations

import datetime as dt
import gzip
import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import test_core__env as env  # noqa: F401  (safety prologue first; also fake creds + sys.path)
import test_cur__driver  # noqa: F401

from cloudmap.scan import cli  # noqa: E402
from cloudmap.scan.continuous import changefeed as cf  # noqa: E402
from cloudmap.scan.continuous import scheduler  # noqa: E402
from cloudmap.scan.edges import observed  # noqa: E402
from cloudmap.scan.edges.base import ResourceIndex  # noqa: E402
from cloudmap.scan.store.diff import diff  # noqa: E402
from test_lnk_w2 import Rec  # noqa: E402
from cloudmap.scan.store.snapshots import Catalog  # noqa: E402

A = "111111111111"
M1 = "cmap:redacted:v1:secret:hmac-sha256:k1:%s:len=8-15:rule=r"


def uid(t, i, acct=A, region="us-east-1"):
    return f"{t}|aws|{acct}|{region}|{i}"


def inv(path, scan_id, resources, attempts=(), gaps=(), kid="k1", volatile=None):
    """resources: [(uid, type, region, configuration, capture_status)]. A minimal file with the tables snapshots reads."""
    Path(path).unlink(missing_ok=True)
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE meta (key TEXT, value TEXT); CREATE TABLE scan (org_id, started_at, status);
    CREATE TABLE resource (uid, resource_type, account_id, region, capture_status, configuration, supplementary, tags, stable_sha256);
    CREATE TABLE type_map (resource_type, volatile_pointers);
    CREATE TABLE collection_attempt (account_id, region, resource_type, status);
    CREATE TABLE gap (kind, subject, account_id, region, resource_type, detail);""")
    c.executemany("INSERT INTO meta VALUES (?,?)", [("scan_id", scan_id), ("fp_key_id", kid), ("content_sha256", "x" * 64)])
    c.execute("INSERT INTO scan VALUES ('o-1', ?, 'complete')", (f"2026-01-0{scan_id[-1]}T00:00:00Z",))
    for u, t, reg, cfg, cs in resources:
        c.execute("INSERT INTO resource VALUES (?,?,?,?,?,?,'{}','{}',?)", (u, t, A, reg, cs, json.dumps(cfg),
                                                                           hashlib.sha256(json.dumps(cfg).encode()).hexdigest()))
    c.executemany("INSERT INTO type_map VALUES (?,?)", [(t, json.dumps(v)) for t, v in (volatile or {}).items()])
    c.executemany("INSERT INTO collection_attempt VALUES (?,?,?,?)", attempts)
    c.executemany("INSERT INTO gap VALUES (?,?,?,?,?,?)", gaps)
    c.commit()
    c.close()
    return path


class SnapshotDiff(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.cat = Catalog(self.d / "cat")
        self.addCleanup(lambda: self.cat.close())
        self.n = 0

    def two(self, ra, rb, **kw):
        ok = [(A, "us-east-1", t, "ok") for t in ("T::Q", "T::R")]
        a = inv(self.d / "a.sqlite", "00000000-0000-0000-0000-00000000000" + "1", ra, attempts=ok)
        b = inv(self.d / "b.sqlite", "00000000-0000-0000-0000-00000000000" + "2", rb, **{"attempts": ok, **kw})
        self.cat.close()
        self.cat = Catalog(self.d / f"cat{self.n}")   # same scan ids every call: a fresh catalog each time
        self.n += 1
        return diff(self.cat, self.cat.add(a), self.cat.add(b))

    def test_add_remove_change(self):
        q1, q2, q3 = (uid("T::Q", i) for i in "123")
        ra = [(q1, "T::Q", "us-east-1", {"x": 1, "y": [1, 2]}, "recorded"), (q2, "T::Q", "us-east-1", {"x": 1}, "recorded")]
        rb = [(q1, "T::Q", "us-east-1", {"x": 2, "y": [1, 3], "z": 0}, "recorded"), (q3, "T::Q", "us-east-1", {}, "recorded")]
        d = self.two(ra, rb)
        self.assertEqual((d["added"], d["removed"], d["unknown"]), ([q3], [q2], []))
        ch = {(c["pointer"], c["op"]) for c in d["changed"][0]["changes"]}
        self.assertEqual(ch, {("/configuration/x", "replace"), ("/configuration/y/1", "replace"), ("/configuration/z", "add")})

    def test_resource_in_a_gap_is_unknown_not_removed(self):
        q1, r1, r2 = uid("T::Q", "1"), uid("T::R", "1"), uid("T::R", "2")
        ra = [(q1, "T::Q", "us-east-1", {}, "recorded"), (r1, "T::R", "us-east-1", {}, "recorded"),
              (r2, "T::R", "us-east-1", {}, "recorded")]
        rb = [(r2, "T::R", "us-east-1", {}, "recorded")]
        d = self.two(ra, rb, attempts=[(A, "us-east-1", "T::Q", "access_denied"), (A, "us-east-1", "T::R", "ok")])
        self.assertEqual([x["uid"] for x in d["unknown"]], [q1])
        self.assertEqual(d["removed"], [r1])
        d = self.two(ra, rb, gaps=[("blind_access_denied", "x", A, "us-east-1", "T::R", None)])   # gap overrides a clean row
        self.assertEqual((d["removed"], [x["uid"] for x in d["unknown"]]), ([q1], [r1]))
        d = self.two(ra, rb, attempts=[])                                                        # never listed
        self.assertEqual(d["removed"], [])

    def test_volatile_pointer_is_not_a_change(self):
        q = uid("T::Q", "1")
        d = self.two([(q, "T::Q", "us-east-1", {"x": 1, "seen": "a"}, "recorded")],
                     [(q, "T::Q", "us-east-1", {"x": 1, "seen": "b"}, "recorded")], volatile={"T::Q": ["/configuration/seen"]})
        self.assertEqual(d["changed"], [])

    def test_markers_by_fingerprint_and_key_change_warning(self):
        q = uid("T::Q", "1")
        f = lambda h: M1 % (h * 32)
        same = self.two([(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")], [(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")])
        self.assertEqual((same["changed"], same["warnings"]), ([], []))
        rot = self.two([(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")], [(q, "T::Q", "us-east-1", {"k": f("b")}, "recorded")])
        self.assertEqual([c["pointer"] for c in rot["changed"][0]["changes"]], ["/configuration/k"])   # same key, other secret: changed
        b = M1.replace(":k1:", ":k2:") % ("c" * 32)
        d = self.two([(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")], [(q, "T::Q", "us-east-1", {"k": b}, "recorded")], kid="k2")
        self.assertEqual((d["changed"], d["unverifiable_markers"], len(d["warnings"])), ([], 1, 1))

    def test_catalog_dedup_marks_and_sealed_file_untouched(self):
        q = uid("T::Q", "1")
        ok = [(A, "us-east-1", "T::Q", "ok")]
        a = inv(self.d / "a.sqlite", "00000000-0000-0000-0000-000000000001", [(q, "T::Q", "us-east-1", {"x": 1}, "recorded")], ok)
        b = inv(self.d / "b.sqlite", "00000000-0000-0000-0000-000000000002", [(q, "T::Q", "us-east-1", {"x": 1}, "recorded")], ok)
        before = a.read_bytes()
        s1 = self.cat.add(a)
        self.assertEqual(self.cat.add(a), s1)                       # idempotent
        self.cat.add(b)
        self.assertEqual(self.cat.con.execute("SELECT count(*) FROM object").fetchone()[0], 1)   # unchanged body stored once
        self.cat.mark(s1, "good")
        self.assertEqual(self.cat.resolve("known-good"), s1)
        self.assertEqual(a.read_bytes(), before)                    # marks never touch the sealed file
        self.assertEqual([r["known_good"] for r in self.cat.list()], [1, 0])
        self.cat.unmark(s1)
        with self.assertRaises(KeyError):
            self.cat.resolve("known-good")

    def test_cli_diff(self):
        q = uid("T::Q", "1")
        ok = [(A, "us-east-1", "T::Q", "ok")]
        a = inv(self.d / "a.sqlite", "00000000-0000-0000-0000-000000000001", [(q, "T::Q", "us-east-1", {"x": 1}, "recorded")], ok)
        b = inv(self.d / "b.sqlite", "00000000-0000-0000-0000-000000000002", [(q, "T::Q", "us-east-1", {"x": 2}, "recorded")], ok)
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["diff", str(a), str(b), "--json", "--catalog", str(self.d / "c2")])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["changed"][0]["changes"][0]["pointer"], "/configuration/x")


# ------------------------------------------------------------------ CloudTrail (links.md §4)
ROLE_ARN = f"arn:aws:iam::{A}:role/deployer"
ALICE = f"arn:aws:iam::{A}:user/alice"


def rec(i, name, ua="aws-cli/2.1", arn=ALICE, ro=False, resources=(), utype="IAMUser", t="2026-01-01T00:00:0%dZ"):
    return {"eventTime": t % i, "eventID": f"e{i}", "eventSource": "x.amazonaws.com", "eventName": name, "awsRegion": "us-east-1",
            "recipientAccountId": A, "readOnly": ro, "userAgent": ua, "requestParameters": {"Password": "hunter2"},
            "resources": [{"type": ty, "ARN": nm} for ty, nm in resources], "userIdentity": {"type": utype, "arn": arn}}


def ix_iam():
    role = Rec("AWS::IAM::Role", A, "deployer", arn=ROLE_ARN, region="global")
    user = Rec("AWS::IAM::User", A, "alice", arn=ALICE, region="global")
    bkt = Rec("AWS::S3::Bucket", A, "b1", arn="arn:aws:s3:::b1", region="global")
    return ResourceIndex([role, user, bkt]), role, user, bkt


class Observed(unittest.TestCase):
    def test_keep_drops_everything_but_the_listed_fields(self):
        k = observed.keep(rec(1, "CreateBucket", resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]))
        self.assertEqual(sorted(k), ["awsRegion", "channel", "eventID", "eventName", "eventSource", "eventTime", "readOnly",
                                     "recipientAccountId", "resources", "userIdentity"])
        self.assertNotIn("hunter2", json.dumps(k))
        self.assertEqual(k["channel"], "cli")
        for ua, ident, ch in (("console.amazonaws.com", "IAMUser", "console"), ("Boto3/1 Botocore/1", "IAMUser", "sdk"),
                              ("APN/1.0 HashiCorp/1.0 Terraform/1.5", "IAMUser", "iac"), ("x", "Root", "root"),
                              ("x", "AWSService", "service"), ("curl/8", "IAMUser", None)):
            self.assertEqual(observed.keep(rec(1, "X", ua=ua, utype=ident))["channel"], ch)

    def test_assumed_and_called_edges_carry_event_ids_and_creator_channel(self):
        ix, role, user, bkt = ix_iam()
        ev = [observed.keep(r) for r in (
            rec(1, "AssumeRole", ro=True, resources=[("AWS::IAM::Role", ROLE_ARN)]),
            rec(2, "CreateBucket", ua="console.amazonaws.com", resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]),
            rec(3, "PutBucketTagging", resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]),
            rec(4, "ListBuckets", ro=True, resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]),     # read: no edge
            rec(5, "AssumeRole", ro=True, arn="arn:aws:iam::999999999999:user/x", resources=[("AWS::IAM::Role", ROLE_ARN)]))]
        edges, creators = observed.compute(ix, ev, {bkt.uid})
        got = {(e.src_uid, e.rel, e.dst_uid): e for e in edges}
        self.assertEqual(set(got), {(user.uid, "assumed", role.uid), (user.uid, "called", bkt.uid)})
        c = got[(user.uid, "called", bkt.uid)]
        self.assertEqual((c.basis, c.props["basis"], c.props["event_ids"], c.props["event_names"]),
                         ("observed", "observed", ["e2", "e3"], ["CreateBucket", "PutBucketTagging"]))
        self.assertEqual(creators, {bkt.uid: ("console", "e2")})

    def test_no_events_changes_nothing(self):
        ix, _, _, bkt = ix_iam()
        scan = type("S", (), {"index": ix, "edges": {}, "channels": {bkt.uid: "unknown"},
                              "labels": {bkt.uid: [("channel:unknown", "hint", "attr.no_signal", {})]}})()
        before = json.dumps([scan.edges, scan.channels, scan.labels], default=str)
        observed.apply(scan)
        self.assertEqual(json.dumps([scan.edges, scan.channels, scan.labels], default=str), before)
        scan.cloudtrail_events = {e["eventID"]: e for e in [observed.keep(
            rec(2, "CreateBucket", ua="console.amazonaws.com", resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]))]}
        observed.apply(scan)
        self.assertEqual(scan.channels[bkt.uid], "console")
        self.assertEqual([x[0] for x in scan.labels[bkt.uid]], ["channel:console"])


class Fetch:
    def __init__(self, objs, deny_list=None, deny_get=None):
        self.objs, self.deny_list, self.deny_get, self.gets, self.listed = objs, deny_list, deny_get, [], []

    def list_objects(self, bucket, prefix):
        self.listed.append(prefix)
        if self.deny_list:
            raise cf.Denied(self.deny_list)
        return [(k, len(v)) for k, v in sorted(self.objs.items()) if k.startswith(prefix)]

    def get_object(self, bucket, key):
        self.gets.append(key)
        if self.deny_get:
            raise cf.Denied(self.deny_get)
        v = self.objs[key]
        return (v[i:i + 7] for i in range(0, len(v), 7))       # tiny chunks: the parser must stream


NOW = dt.datetime(2026, 1, 2, 12, tzinfo=dt.timezone.utc)
TRAILS = [{"Name": "b-plain", "S3BucketName": "plain", "TrailARN": f"arn:aws:cloudtrail:us-east-1:{A}:trail/p"},
          {"Name": "z-org", "S3BucketName": "logs", "S3KeyPrefix": "pre", "IsOrganizationTrail": True, "KmsKeyId": "arn:aws:kms:us-east-1:5:key/k",
           "TrailARN": "arn:aws:cloudtrail:us-east-1:555555555555:trail/z-org"}]
KEY = "pre/AWSLogs/o-1/%s/CloudTrail/us-east-1/2026/01/02/f.json.gz" % A


def trail_read(fetch, max_bytes=10 ** 6):
    return cf.read_org_trail(TRAILS, "o-1", [A], ["us-east-1"], NOW - dt.timedelta(hours=24), NOW, fetch, max_bytes)


class OrgTrail(unittest.TestCase):
    def objs(self):
        recs = [rec(1, "CreateBucket", resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]), rec(2, "ListBuckets", ro=True),
                rec(3, "AssumeRole", ro=True, resources=[("AWS::IAM::Role", ROLE_ARN)])]
        return {KEY: gzip.compress(json.dumps({"Records": recs}, indent=1).encode())}

    def test_org_trail_preferred_streamed_and_reduced(self):
        f = Fetch(self.objs())
        feed = trail_read(f)
        self.assertEqual(f.listed[0], f"pre/AWSLogs/o-1/{A}/CloudTrail/us-east-1/2026/01/01/")    # window date prefixes
        self.assertTrue(feed.complete)
        self.assertEqual(sorted(feed.events), ["e1", "e3"])                 # read-only non-assume events dropped
        self.assertNotIn("hunter2", json.dumps(feed.events))

    def test_over_budget_downloads_nothing(self):
        f = Fetch(self.objs())
        feed = trail_read(f, max_bytes=10)
        self.assertEqual((f.gets, feed.complete, feed.gaps[0]["kind"]), ([], False, "source_over_budget"))
        self.assertTrue(feed.notices[0].startswith("TOO LARGE: org trail window 2026-01-01 12:00–2026-01-02 12:00 is "))
        self.assertIn("raise --trail-max-bytes", feed.notices[0])

    def test_denied_list_and_kms_name_the_grants(self):
        for kw, action in (({"deny_list": "s3:ListBucket"}, "s3:ListBucket"), ({"deny_get": "kms:Decrypt"}, "kms:Decrypt")):
            feed = trail_read(Fetch(self.objs(), **kw))
            n = feed.notices[0]
            self.assertEqual((feed.complete, feed.gaps[0]["kind"], feed.events), (False, "source_unavailable", {}))
            self.assertTrue(n.startswith("PERMISSION REQUIRED") and f"({action} denied)" in n, n)
            self.assertIn("s3:ListBucket on arn:aws:s3:::logs (prefix pre)", n)
            self.assertIn("s3:GetObject on arn:aws:s3:::logs/pre/AWSLogs/*", n)
            self.assertIn("kms:Decrypt on arn:aws:kms:us-east-1:5:key/k", n)
            self.assertIn("in account 555555555555", n)


class FeedReconcile(unittest.TestCase):
    def test_write_event_recollects_only_its_scope_and_a_missed_change_is_caught(self):
        d = Path(tempfile.mkdtemp())
        cat = Catalog(d / "cat")
        self.addCleanup(cat.close)
        b1, b2, v1 = uid("AWS::S3::Bucket", "b1", region="global"), uid("AWS::S3::Bucket", "b2", region="global"), uid("AWS::EC2::VPC", "v1")
        att = [(A, "global", "AWS::S3::Bucket", "ok"), (A, "us-east-1", "AWS::EC2::VPC", "ok")]
        mk = lambda n, x, y, z: inv(d / f"{n}.sqlite", f"00000000-0000-0000-0000-00000000000{n}", [
            (b1, "AWS::S3::Bucket", "global", {"v": x}, "recorded"), (b2, "AWS::S3::Bucket", "global", {"v": y}, "recorded"),
            (v1, "AWS::EC2::VPC", "us-east-1", {"v": z}, "recorded")], att)
        a = cat.add(mk(1, 1, 1, 1))
        ev = cf.Feed("lookup-events", {e["eventID"]: e for e in [observed.keep(
            rec(1, "PutBucketTagging", resources=[("AWS::S3::Bucket", "arn:aws:s3:::b1")]))]})
        calls = []
        out = cf.run_feed(cat, lookup=lambda: ev, recollect=calls.append)
        self.assertEqual(calls, [[(A, "us-east-1", "AWS::S3::Bucket")]])        # only the touched scope
        b = cat.add(mk(2, 2, 1, 2))                                            # b1 (announced) and v1 (missed) changed
        r = scheduler.reconcile(cat, a, b)
        self.assertEqual((r["changes"], r["announced"], [(g["kind"], g["subject"]) for g in r["gaps"]]),
                         (2, 1, [("missed_by_change_feed", v1)]))
        self.assertEqual(out["sources"], ["lookup-events"])


# ------------------------------------------------------------------ the sweep inside a real (moto) scan
def _iam_probe():
    from cloudmap.scan.collectors.base import Call as C, Emit, Res
    from test_core_w1_scan import BucketProbe

    class IamProbe:
        type, service, scope, name, version, ops = "AWS::IAM::Role", "iam", "global", "iamprobe", "1", ("ListRoles", "ListUsers")

        def enumerate(self, ctx):
            return [C("iam", "ListRoles", {}), C("iam", "ListUsers", {})]

        def on_result(self, ctx, call, r):
            if not isinstance(r, dict):
                return Emit()
            k, t, n = ("Roles", "AWS::IAM::Role", "RoleName") if call.op == "ListRoles" else ("Users", "AWS::IAM::User", "UserName")
            return Emit(resources=[(x[n], Res(t, x[n], x, arn=x["Arn"])) for x in r.get(k, [])])
    return [IamProbe(), BucketProbe()]


class SweepInScan(unittest.TestCase):
    TABLES = {"resource": "uid, capture_status, name, arn", "edge": "*", "label": "uid, label, strength, rule_id",
              "provenance": "uid, created_at_source, creator_channel", "attr": "*", "field_status": "uid, json_pointer, kind"}     # no org id, timestamps, moto-random ids

    def scan(self, name, sweeps, canned=None):
        import boto3
        from moto import mock_aws
        from cloudmap.scan.engine.scan import ScanOptions, run_scan
        from cloudmap.scan.sweeps.cloudtrail import CloudTrailSweep
        d = env.scratch(name)
        with mock_aws():
            from test_core_w1_scan import _estate
            _, mgmt, _ = _estate(0)
            iam = boto3.client("iam")
            iam.create_role(RoleName="deployer", AssumeRolePolicyDocument="{}")
            iam.create_user(UserName="alice")

            class Canned(CloudTrailSweep):             # moto has no LookupEvents: answer the sweep's calls with canned events
                name = "cloudtrail-canned"

                def on_result(self, ctx, call, result):
                    return super().on_result(ctx, call, canned(mgmt))

            code, res = run_scan(ScanOptions(out=str(d / "o.cmap.sqlite"), work=str(d / "o.work"), regions=["us-east-1"],
                                             collectors=[], extra_collectors=_iam_probe(),
                                             extra_sweeps=[Canned()] if canned else [], sweeps=sweeps))
        self.assertEqual(code, 0)
        con = sqlite3.connect(d / "o.cmap.sqlite")
        import re
        return con, mgmt, {t: re.sub(r"o-[a-z0-9]{10}", "o-ORG", repr(con.execute(f"SELECT {c} FROM {t} ORDER BY 1, 2, 3").fetchall()))
                           for t, c in self.TABLES.items()}

    def test_cloudtrail_events_become_observed_edges_and_off_changes_nothing(self):
        def events(mgmt):
            r = lambda i, n, ua, ro, res, arn: {"EventId": f"e{i}", "EventName": n, "EventSource": "s", "EventTime": f"2026-01-01T00:00:0{i}Z",
                "Resources": [{"ResourceType": t, "ResourceName": x} for t, x in res], "CloudTrailEvent": json.dumps(
                    {"userAgent": ua, "readOnly": ro, "awsRegion": "us-east-1", "recipientAccountId": mgmt,
                     "requestParameters": {"Password": "hunter2"}, "userIdentity": {"type": "IAMUser", "arn": arn}})}
            alice, role = f"arn:aws:iam::{mgmt}:user/alice", f"arn:aws:iam::{mgmt}:role/deployer"
            return {"Events": [r(1, "AssumeRole", "aws-cli/2", True, [("AWS::IAM::Role", role)], alice),
                               r(2, "CreateBucket", "console.amazonaws.com", False, [("AWS::S3::Bucket", "cmap-bucket-one")], alice)]}
        _, _, off = self.scan("lnk3-off", sweeps=[])
        con0, _, down = self.scan("lnk3-down", sweeps=["cloudtrail"])          # the real sweep: moto cannot LookupEvents
        self.assertEqual(off, down)                                            # CloudTrail unavailable: the rest is identical
        self.assertTrue(con0.execute("SELECT count(*) FROM gap WHERE detail LIKE '%source_unavailable%'").fetchone()[0])
        con, mgmt, on = self.scan("lnk3-on", sweeps=[], canned=events)
        edges = {(r[0].split("|")[-1], r[1], r[2].split("|")[-1]): r for r in con.execute("SELECT * FROM edge")}
        self.assertEqual(set(edges), {("alice", "assumed", "deployer"), ("alice", "called", "cmap-bucket-one")} | {k for k in edges if k[1] not in ("assumed", "called")})
        r = edges[("alice", "assumed", "deployer")]
        self.assertEqual(r[3], "inferred")                                     # schema 1.0 has no 'observed': props say it
        self.assertEqual(json.loads(r[8])["basis"], "observed")
        self.assertEqual(json.loads(r[8])["event_ids"], ["e1"])
        self.assertTrue(con.execute("SELECT count(*) FROM edge_evidence WHERE rel='assumed'").fetchone()[0])
        self.assertEqual(con.execute("SELECT creator_channel FROM provenance WHERE uid LIKE '%cmap-bucket-one'").fetchone()[0], "console")
        self.assertNotIn("hunter2", "".join(on.values()))


if __name__ == "__main__":
    unittest.main()
