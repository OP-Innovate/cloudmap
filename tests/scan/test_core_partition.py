"""The partition follows the configured Region: China and GovCloud scans reach their own endpoints and write their own
partition in every row, uid and ARN; a partition the scanner does not support (ISO) exits 2 before anything is written."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import datetime as dt
import json
import os
import sqlite3
import unittest
from unittest import mock

import boto3
from moto import mock_aws

from cloudmap.scan.collectors.curated import data as cdata, iam as ciam, netfw_dns, s3 as cs3
from cloudmap.scan.collectors.modeldriven import collector as md, graph as G
from cloudmap.scan.continuous import changefeed as cf
from cloudmap.scan.edges._common import mkuid
from cloudmap.scan.edges.base import ResourceIndex
from cloudmap.scan.edges.outside import OutsideExtractor
from cloudmap.scan.edges.unresolved import UnresolvedExtractor
from cloudmap.scan.engine.scan import Scan, ScanOptions, run_scan
from cloudmap.scan.engine.sessions import configured_partition

A = "111111111111"


class TestPartition(unittest.TestCase):
    def test_configured_region_decides_the_partition(self):
        for region, part in (("us-east-1", "aws"), ("cn-north-1", "aws-cn"), ("us-gov-west-1", "aws-us-gov"),
                             ("us-iso-east-1", "aws-iso"), ("bogus-1", "aws")):
            with mock.patch.dict(os.environ, {"AWS_DEFAULT_REGION": region}):
                self.assertEqual(configured_partition(), part, region)
        cfg = env.scratch("part-sso") / "config"         # SSO profiles without a region line (sso-session and legacy keys)
        cfg.write_text("[profile s]\nsso_session = x\n[sso-session x]\nsso_start_url = https://x.example/start\n"
                       "sso_region = cn-north-1\n[profile l]\nsso_start_url = https://x.example/start\nsso_region = cn-north-1\n")
        with mock.patch.dict(os.environ, {"AWS_DEFAULT_REGION": "", "AWS_REGION": "", "AWS_CONFIG_FILE": str(cfg)}):
            self.assertEqual(configured_partition(None, "us-gov-east-1"), "aws-us-gov")   # --sso-region when no Region is set
            self.assertEqual([configured_partition(p) for p in ("s", "l")], ["aws-cn", "aws-cn"])   # else the profile's sso_region
            for keys, part in (("testing", "aws"), ("", "aws-cn")):     # env keys win over a profile botocore was not given by name
                with mock.patch.dict(os.environ, {"AWS_PROFILE": "s", "AWS_ACCESS_KEY_ID": keys}):
                    self.assertEqual(configured_partition(), part, keys)

    def test_unsupported_partition_is_refused_exit_2(self):
        d = env.scratch("part-iso")
        for envs, regions in (({"AWS_DEFAULT_REGION": "us-iso-east-1"}, None),
                              ({"AWS_DEFAULT_REGION": "", "AWS_REGION": ""}, ["us-iso-east-1"])):   # --regions, no Region set
            with mock.patch.dict(os.environ, envs):
                code, res = run_scan(ScanOptions(out=str(d / "x.cmap.sqlite"), work=str(d / "x.work"), collectors=[],
                                                 regions=regions))
            self.assertEqual(code, 2)
            self.assertIn("aws-iso", res["error"])
            self.assertFalse((d / "x.cmap.sqlite").exists())

    def test_tier_b_regions_follow_the_partition(self):
        sqs = {c.service: c for c in md.COLLECTORS("aws-cn")}["sqs"]
        self.assertTrue(sqs.offered_in("cn-north-1"))
        self.assertFalse({c.service: c for c in md.COLLECTORS()}["sqs"].offered_in("cn-north-1"))
        for part, region in (("aws-cn", "cn-north-1"), ("aws-us-gov", "us-gov-west-1")):   # not the s3 override's us-east-1
            self.assertEqual(G.build_graph("s3", partition=part).global_region, region)

    def test_scan_rebuilds_tier_b_for_its_partition(self):
        s = Scan(ScanOptions(out="unused", collectors=["modeldriven"]))
        s.partition = "aws-cn"
        self.assertTrue({c.service: c for c in s._load_collectors()}["sqs"].offered_in("cn-north-1"))
        with mock.patch.dict(os.environ, {"CMAP_TIERB_SLICE": "bad"}):      # a bad knob: not loaded, as in aws, never a crash
            self.assertEqual(s._load_collectors(), [])
        self.assertTrue(any(b.startswith("collector module failed to load: modeldriven.collector:") for b in s.banners))
        t = Scan(ScanOptions(out="unused", collectors=[]))
        t._load_collectors()
        self.assertEqual(t.banners, [], "a scan that loads no collectors has no load errors, whatever an earlier one had")

    def test_org_trail_notice_names_the_partition(self):
        trail = {"Name": "t", "S3BucketName": "logs", "TrailARN": f"arn:aws-cn:cloudtrail:cn-north-1:{A}:trail/t"}
        now = dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc)
        fetch = mock.Mock(**{"list_objects.side_effect": cf.Denied("s3:ListBucket")})
        n = cf.read_org_trail([trail], None, [A], ["cn-north-1"], now, now, fetch, 10).notices[0]
        self.assertIn("s3:ListBucket on arn:aws-cn:s3:::logs (prefix *)", n)
        self.assertNotIn("arn:aws:", n)

    def test_aws_cn_managed_policy_and_placeholders(self):
        role = type("Rec", (), {})()
        role.type, role.account, role.region, role.provider_id = "AWS::IAM::Role", A, "global", "r"
        role.uid = mkuid("AWS::IAM::Role", A, "global", "r", part="aws-cn")
        role.arn, role.name, role.tags, role.supplementary = f"arn:aws-cn:iam::{A}:role/r", "r", {}, {}
        role.configuration = {"AttachedManagedPolicies": [{"PolicyArn": "arn:aws-cn:iam::aws:policy/ReadOnlyAccess"}]}
        role.res = type("R", (), {"attrs": None, "availability_zone": None, "field_status": None})()
        role.src_ukey, role.src_ptr, role.failed = "u1", "/x", {}
        ix = ResourceIndex([role])
        ix.coverage, ix.partition = (lambda *a: True), "aws-cn"
        es = list(UnresolvedExtractor().extract(ix))
        self.assertEqual([(e.rel, e.dst_uid) for e in es],
                         [("has_managed_policy", "AWS::IAM::ManagedPolicy|aws-cn|aws|global|ReadOnlyAccess")])
        phs = OutsideExtractor(aws_ranges=[]).placeholders(ix, es)
        self.assertEqual({p["uid"].split("|")[1] for p in phs}, {"aws-cn"})

    def test_aws_cn_scan_writes_aws_cn_everywhere(self):
        d, R = env.scratch("part-cn"), "cn-north-1"
        with mock.patch.dict(os.environ, {"AWS_DEFAULT_REGION": R}), mock_aws():
            boto3.client("s3", region_name=R).create_bucket(Bucket="trail-bkt", CreateBucketConfiguration={"LocationConstraint": R})
            iam = boto3.client("iam", region_name=R)
            iam.create_role(RoleName="app", AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
                {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com", "AWS": "arn:aws-cn:iam::999988887777:root"},
                 "Action": "sts:AssumeRole"}]}))
            iam.attach_role_policy(RoleName="app", PolicyArn="arn:aws-cn:iam::aws:policy/ReadOnlyAccess")
            boto3.client("route53", region_name=R).create_hosted_zone(Name="example.com", CallerReference="x")
            boto3.client("cloudtrail", region_name=R).create_trail(Name="trail1", S3BucketName="trail-bkt")
            code, res = run_scan(ScanOptions(out=str(d / "cn.cmap.sqlite"), work=str(d / "cn.work"), regions=[R], collectors=[],
                                             extra_collectors=[cs3.Bucket(), netfw_dns.HostedZone(), ciam.Role(), cdata.Trail()]))
        self.assertEqual(code, 0)
        q = sqlite3.connect(d / "cn.cmap.sqlite").execute
        self.assertEqual(q("SELECT partition FROM scan").fetchall(), [("aws-cn",)])
        self.assertEqual({p for (p,) in q("SELECT partition FROM resource")}, {"aws-cn"})
        self.assertEqual({u.split("|")[1] for (u,) in q("SELECT uid FROM resource")}, {"aws-cn"})   # placeholders too
        self.assertEqual({a.split(":")[1] for (a,) in q("SELECT arn FROM resource WHERE arn IS NOT NULL")}, {"aws-cn"})
        self.assertLessEqual({"delivers_to", "has_managed_policy"}, {r for (r,) in q("SELECT rel FROM edge")})
        self.assertEqual(q("SELECT region FROM api_call WHERE operation = 'DescribeRegions'").fetchall(), [(R,)])
        self.assertTrue(all(r.startswith("cn-") for (r,) in q("SELECT region FROM region_status")))
        self.assertEqual({s for (s,) in q("SELECT sts_region FROM access_path")}, {R})


if __name__ == "__main__":
    unittest.main()
