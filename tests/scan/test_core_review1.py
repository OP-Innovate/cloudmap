"""Regressions for the W1 engine review, one test per finding (moto or stubs, offline).

    cd tests/scan && env <R5 env> python -m unittest test_core_review1
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import contextlib
import json
import unittest
from unittest import mock

import boto3
from moto import mock_aws

from cloudmap.scan.engine import scan as scan_mod
from cloudmap.scan.engine.scan import ScanOptions, run_scan
from cloudmap.scan.store.writer import fingerprint
from fixtures import chaos
from test_core_engine import VpcProbe
from test_core_w1_scan import BucketProbe

ACCT = "123456789012"
ROLE = f"arn:aws:iam::{ACCT}:role/cloudmap-readonly"
FALLBACK = f"arn:aws:iam::{ACCT}:role/fallback-reader"


@contextlib.contextmanager
def answers(fn):
    """fn(region, owner, op, params) -> None (moto answers), an error code, or a parsed response; it may raise."""
    def hook(client, account="", owner="", **kw):
        def before_call(model=None, params=None, **_):
            r = fn(client.meta.region_name, owner, model.name, params)
            if isinstance(r, str):
                return chaos.Chaos._response(r, 403, "review1")
            if r is not None:
                http, _parsed = chaos.Chaos._response("x", 200, "")
                return http, {**r, "ResponseMetadata": {"HTTPStatusCode": 200}}
        client.meta.events.register("before-call.*.*", before_call, unique_id="review1")
    with mock.patch.object(scan_mod.Scan, "_test_hooks", lambda self: self.factory.client_hooks.append(hook)):
        yield


def scan(d, name, collectors, **kw):
    opts = dict(out=str(d / f"{name}.cmap.sqlite"), work=str(d / f"{name}.work"), regions=["us-east-1"], collectors=[],
                sweeps=[], extra_collectors=collectors)
    code, res = run_scan(ScanOptions(**{**opts, **kw}))
    return code, res.get("scan"), res


def gaps(s, kind=None):
    return [g for g in s.coverage["gaps"] if kind in (None, g["kind"])]


class TestDenialIsPerRequest(unittest.TestCase):
    """Finding 2: a denial says nothing about another Region, bucket or parameter."""

    def test_one_denied_region_leaves_the_others_complete(self):
        regions = ["ap-south-1", "eu-west-1", "us-east-1"]
        for bad in regions:                          # first, middle and last in the canonical order
            with self.subTest(bad), mock_aws(), \
                    answers(lambda region, owner, op, p: "UnauthorizedOperation" if op == "DescribeVpcs" and region == bad else None):
                code, s, _ = scan(env.scratch("r1-region"), "a", [VpcProbe()], regions=regions)
                self.assertEqual(code, 0)
                self.assertEqual({r.region for r in s.records.values()}, set(regions) - {bad})
                self.assertEqual({g["region"] for g in gaps(s, "blind_access_denied") if "ec2:" in g["subject"]}, {bad})

    def _buckets(self, n=12):
        s3 = boto3.client("s3", region_name="us-east-1")
        names = [f"cmap-b{i:02d}" for i in range(n)]
        for b in names:
            s3.create_bucket(Bucket=b)
            s3.put_bucket_policy(Bucket=b, Policy=json.dumps({"Version": "2012-10-17", "Statement": []}))
        return names

    @staticmethod
    def _deny_all_but(last, owners=("role:",)):
        return lambda region, owner, op, p: "AccessDenied" if op == "GetBucketPolicy" and last not in json.dumps(p, default=str) \
            and owner.startswith(owners) else None

    def test_bucket_denials_stay_on_their_buckets_and_resume_is_identical(self):
        d = env.scratch("r1-buckets")
        with mock_aws():
            names = self._buckets()
            with answers(self._deny_all_but(names[-1])):
                code, s, _ = scan(d, "clean", [BucketProbe()], role=ROLE)
                self.assertEqual(code, 0)
                self.assertEqual({g["subject"].rsplit("|", 1)[1] for g in gaps(s, "partial_capture")}, set(names[:-1]))
                n = [x for x in s.notices if x.get("action") == "s3:GetBucketPolicy"]
                self.assertEqual([(x["items"], [p["principal"] for p in x["principals_tried"]]) for x in n], [(11, [f"role:{ROLE}"])])

                def stop(commits):                   # the work-DB writer dies part-way through the buckets
                    if commits >= 16:
                        raise scan_mod.sqlite3.OperationalError("review1")
                real = scan_mod.WorkQueue.start_writer

                def dying(q):
                    q.fault = stop
                    real(q)
                with mock.patch.object(scan_mod.WorkQueue, "start_writer", dying), mock.patch("sys.stderr"):
                    code, _, _ = scan(d, "cut", [BucketProbe()], role=ROLE)
                self.assertEqual(code, scan_mod.EXIT_STOPPED)
                code, s, _ = scan(d, "cut", [BucketProbe()], role=ROLE, resume=True)
                self.assertEqual(code, 0)
                self.assertTrue(any(u.from_cache and u.outcome == "denied" for u in s.engine.ledger.values()), "cut after a denial")
                self.assertGreater(s.engine.stats.executed, 0)
        self.assertEqual(fingerprint(d / "clean.cmap.sqlite"), fingerprint(d / "cut.cmap.sqlite"))

    def test_another_principal_reads_the_denied_buckets(self):
        with mock_aws():
            names = self._buckets()
            with answers(self._deny_all_but(names[-1], owners=(f"role:{ROLE}",))):
                _, s, _ = scan(env.scratch("r1-fallback"), "a", [BucketProbe()], role=ROLE, roles=[FALLBACK])
        self.assertEqual(gaps(s, "partial_capture"), [])
        self.assertEqual([x for x in s.notices if x.get("action") == "s3:GetBucketPolicy"], [])
        used = {u.params: u.attempts[-1]["principal"] for u in s.engine.ledger.values() if u.operation == "GetBucketPolicy"}
        self.assertEqual([used[p] for p in sorted(used)], [f"role:{FALLBACK}"] * 11 + [f"role:{ROLE}"])


if __name__ == "__main__":
    unittest.main()
