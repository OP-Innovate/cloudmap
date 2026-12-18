"""EBS / RDS snapshots: count-only bulk, full rows for public or shared snapshots (collectors.md s4).
RDS runs in moto (it implements the attribute APIs); EBS answers are canned (moto ignores OwnerIds and
RestorableByUserIds, and preloads 1301 foreign snapshots)."""
from __future__ import annotations

from test_cur__driver import Ctx, Driver  # noqa: F401  (sets fake creds first)

import unittest
from types import SimpleNamespace
from unittest import mock

import boto3
from moto import mock_aws

from cloudmap.scan.collectors.base import CallError
from cloudmap.scan.collectors.curated import snapshots as S
from cloudmap.scan.edges._common import mkuid
from cloudmap.scan.edges.base import ResourceIndex
from cloudmap.scan.edges.policy import PolicyExtractor
from cloudmap.scan.engine.guard import Guard

ACCT, R, OUT = "123456789012", "us-east-1", "999900001111"


class Canned(Driver):
    def __init__(self, answers):
        super().__init__()
        self.answers = answers

    def call(self, collector, c):
        key = (c.op, c.params.get("SnapshotId") or c.params.get("RestorableByUserIds") and "public" or "list")
        self.log.append((c.service, c.op, "ok"))
        return self.answers[key]


def ebs(**kw):
    own = lambda i, **x: {"SnapshotId": f"snap-{i}", "OwnerId": ACCT, "StartTime": f"2026-12-0{i}", **x}  # noqa: E731
    items = [own(1), own(2), own(3), own(4), {"SnapshotId": "snap-foreign", "OwnerId": "111111111111"}]
    a = {("DescribeSnapshots", "public"): {"Snapshots": [items[0]]},
         ("DescribeSnapshots", "list"): {"Snapshots": items},
         ("DescribeSnapshotAttribute", "snap-1"): {"CreateVolumePermissions": [{"Group": "all"}]},
         ("DescribeSnapshotAttribute", "snap-2"): {"CreateVolumePermissions": [{"UserId": OUT}]},
         ("DescribeSnapshotAttribute", "snap-3"): {"CreateVolumePermissions": []},
         ("DescribeSnapshotAttribute", "snap-4"): CallError("denied", "UnauthorizedOperation", "x")}
    return a


class TestEbs(unittest.TestCase):
    def run_ebs(self, bound=None):
        col = S.EbsSnapshot()
        d = Canned(ebs())
        with mock.patch.object(S, "MAX_SHARE_CHECKS", bound):
            rows = d.run([col])
        return col, rows

    def test_public_shared_unknown_and_private(self):
        col, rows = self.run_ebs()
        by = {r.provider_id: r for r in rows.values()}
        self.assertEqual(set(by), {"snap-1", "snap-2", "snap-4"}, "snap-3 is private, snap-foreign is not ours")
        self.assertEqual(by["snap-1"].configuration["Sharing"], {"Public": True, "Accounts": [], "Known": True})
        self.assertIn(S.PUBLIC, by["snap-1"].labels)
        self.assertEqual(by["snap-2"].configuration["Sharing"]["Accounts"], [OUT])
        unknown = by["snap-4"]
        self.assertEqual(unknown.configuration["Sharing"]["Known"], False, "a denied read is unknown, never private")
        self.assertEqual(unknown.field_status, {"ec2:DescribeSnapshotAttribute": "denied"})
        self.assertEqual(col.summary(Ctx(ACCT, R))["count"], 4)

    def test_bound_keeps_every_public_snapshot_and_says_what_is_unread(self):
        col, rows = self.run_ebs(bound=1)
        got = {r.provider_id for r in rows.values()}
        self.assertIn("snap-1", got, "public snapshots are read whatever the bound")
        self.assertIn("snap-4", got)                       # newest non-public, the one within the bound
        self.assertNotIn("snap-2", got)
        self.assertIn("2 of 4 shareable snapshots read", col.summary(Ctx(ACCT, R))["note"])

    def test_public_list_denied_still_collects(self):
        a = ebs()
        a[("DescribeSnapshots", "public")] = CallError("denied", "UnauthorizedOperation", "x")
        col = S.EbsSnapshot()
        rows = Canned(a).run([col])
        self.assertEqual({r.provider_id for r in rows.values()}, {"snap-2", "snap-4"}.union({"snap-1"}))

    def test_edge_to_outside_account(self):
        _col, rows = self.run_ebs()
        recs = [SimpleNamespace(uid=mkuid(r.type, ACCT, R, r.provider_id), type=r.type, account=ACCT, region=R,
                                provider_id=r.provider_id, arn=r.arn, name=r.name, tags=r.tags,
                                configuration=r.configuration, supplementary=r.supplementary, res=r)
                for r in rows.values()]
        ix = ResourceIndex(recs)
        edges = [e for e in PolicyExtractor().extract(ix) if e.props.get("via") == "snapshot_sharing"]
        self.assertEqual(len(edges), 1)
        self.assertIn(OUT, edges[0].src_uid)
        self.assertIn("snap-2", edges[0].dst_uid)


class TestRds(unittest.TestCase):
    @mock_aws
    def test_moto_manual_snapshots(self):
        rds = boto3.client("rds", region_name=R)
        rds.create_db_instance(DBInstanceIdentifier="db", DBInstanceClass="db.t3.micro", Engine="postgres",
                               MasterUsername="u", MasterUserPassword="password123", AllocatedStorage=5)
        for n in ("pub", "shared", "private"):
            rds.create_db_snapshot(DBInstanceIdentifier="db", DBSnapshotIdentifier=n)
        rds.modify_db_snapshot_attribute(DBSnapshotIdentifier="pub", AttributeName="restore", ValuesToAdd=["all"])
        rds.modify_db_snapshot_attribute(DBSnapshotIdentifier="shared", AttributeName="restore", ValuesToAdd=[OUT])
        col = S.DbSnapshot()
        d = Driver()
        with mock.patch.object(S._Rds, "candidate", lambda self, i: True):    # moto types every snapshot "automated"
            rows = d.run([col])
        by = {r.provider_id: r for r in rows.values()}
        self.assertEqual(set(by), {"pub", "shared"})
        self.assertTrue(by["pub"].configuration["Sharing"]["Public"])
        self.assertEqual(by["shared"].configuration["Sharing"]["Accounts"], [OUT])
        self.assertIn(S.PUBLIC, by["pub"].labels)
        self.assertGreaterEqual(col.summary(Ctx(ACCT, R))["count"], 3)
        self.assertEqual(S.DbClusterSnapshot().ops, ("DescribeDBClusterSnapshots", "DescribeDBClusterSnapshotAttributes"))

    def test_cluster_canned_and_automated_never_read(self):
        a = {("DescribeDBClusterSnapshots", "list"): {"DBClusterSnapshots": [
                {"DBClusterSnapshotIdentifier": "m", "SnapshotType": "manual", "MasterUsername": "u"},
                {"DBClusterSnapshotIdentifier": "auto", "SnapshotType": "automated"}]}}
        d = Canned(a)
        d.answers[("DescribeDBClusterSnapshotAttributes", "list")] = {"DBClusterSnapshotAttributesResult": {
            "DBClusterSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": [OUT]}]}}
        rows = d.run([S.DbClusterSnapshot()])
        self.assertEqual([r.provider_id for r in rows.values()], ["m"])
        self.assertEqual([x[1] for x in d.log].count("DescribeDBClusterSnapshotAttributes"), 1)

    def test_attribute_ops_pass_the_read_only_guard(self):
        for c in S.COLLECTORS:
            for op in c.ops:
                self.assertTrue(Guard(allow=[(c.service, op)]).is_allowed(c.service, op), op)


if __name__ == "__main__":
    unittest.main()
