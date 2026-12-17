"""Permission matrix (spec core.md section 7), rows 1, 2, 3, 6, 7, 10, 11 and 13, table-driven in moto's mock_aws.
Every row seals (all verify checks PASS), exits 0 and names each missing permission in a gap (principal, action,
error code) and a PERMISSION REQUIRED notice; nothing denied reads as empty. The other rows are tested elsewhere.

    cd tests/scan && env <R5 env> python -m unittest test_core_perm_matrix
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import json
import os
import sqlite3
import unittest

import boto3
from moto import mock_aws

from cloudmap.scan.collectors.curated.data import KmsKey
from cloudmap.scan.engine.scan import ScanOptions, run_scan
from cloudmap.scan.store.writer import verify
from fixtures import chaos
from test_core_engine import TEMPLATE
from test_core_w1_scan import _chaos, _estate, _probes

NOTICE_ACTION = {"s3:ListBuckets": "s3:ListAllMyBuckets"}      # the IAM action behind the API operation
HOOK = {"deny": None}       # CMAP_TEST_HOOKS below: deny(account, owner, service, op, params) -> error code or None
VPC, SUBNET, BUCKET, KEY = "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::S3::Bucket", "AWS::KMS::Key"


def install_client(client, account="", owner="", **kw):
    """Principal-specific denial (chaos rules match the caller's account, not the role chosen within it)."""
    def deny(model=None, params=None, **_):
        code = HOOK["deny"] and HOOK["deny"](account, owner, model.service_model.service_name, model.name, params)
        if code:
            return chaos.Chaos._response(code, 403, "denied (perm matrix)")
    client.meta.events.register("before-call.*.*", deny, unique_id="perm-matrix-deny")


def _gap_matches(kind, subject, d, acct, action, code, who):
    ops = {d.get("operation"), *d.get("missing", {}), *(["sts:AssumeRole"] if d.get("access_paths") else [])}
    codes = {d.get("error_code"), *(p.get("error_code") for p in d.get("principals_tried", [])),
             *(p.get("error_code") for p in d.get("access_paths", [])), *(m.get("error_code") for m in d.get("missing", {}).values())}
    return acct in subject and action in ops and code in codes and who in json.dumps(d)


def _rows(m, a):
    """name -> row: rules (chaos), hook (principal-specific deny), opts (ScanOptions), denied (account, action, code,
    principal), absent (account, type) never read as empty, partial (type, action, partial rows, all rows), notice."""
    ro, fb = "cloudmap-readonly", "fallback-reader"
    deny = lambda svc, op, **k: {"service": svc, "op": op, "error": "AccessDenied", **k}   # noqa: E731
    return {
        "1 only GetCallerIdentity": dict(
            rules=[deny(s, "*") for s in ("ec2", "s3", "organizations", "iam")] + [deny("sts", "AssumeRole")],
            opts=dict(role_template=None),
            denied=[(m, f"{s}", "AccessDenied", "caller") for s in ("ec2:DescribeVpcs", "ec2:DescribeSubnets", "s3:ListBuckets",
                                                                      "organizations:DescribeOrganization")],
            absent=[(m, VPC), (m, SUBNET), (m, BUCKET)]),
        "2 ViewOnlyAccess-like": dict(
            rules=[deny("s3", "GetBucketPolicy")] + [deny("iam", op) for op in
                   ("GetPolicy", "GetPolicyVersion", "GetRolePolicy", "GetUserPolicy", "GetGroupPolicy")],
            denied=[(m, "s3:GetBucketPolicy", "AccessDenied", ro)], partial=(BUCKET, "s3:GetBucketPolicy", 2, 2)),
        "3 SecurityAudit-like deny list": dict(
            rules=[deny("ec2", "DescribeSubnets", code="UnauthorizedOperation"), deny("s3", "GetBucketPolicy")],
            denied=[(x, "ec2:DescribeSubnets", "UnauthorizedOperation", ro) for x in (m, *a)]
                   + [(m, "s3:GetBucketPolicy", "AccessDenied", ro)],
            absent=[(x, SUBNET) for x in (m, *a)], partial=(BUCKET, "s3:GetBucketPolicy", 2, 2)),
        "6 member role missing in 1 of 3": dict(
            rules=[deny("sts", "AssumeRole", account=a[1])], opts=dict(roles=[f"arn:aws:iam::{a[1]}:role/{fb}"]),
            denied=[(a[1], "sts:AssumeRole", "AccessDenied", ro), (a[1], "sts:AssumeRole", "AccessDenied", fb)],
            absent=[(a[1], VPC)]),
        "7 role denied S3, fallback principal allowed": dict(
            hook=lambda acct, owner, svc, op, p: "AccessDenied" if svc == "s3" and owner.startswith("roleset:") else None,
            opts=dict(roles=[f"arn:aws:iam::{m}:role/{fb}"]), denied=[], notice=False),
        "10 one bucket's detail denied": dict(
            hook=lambda acct, owner, svc, op, p: "AccessDenied" if op == "GetBucketPolicy" and "cmap-bucket-one" in json.dumps(p, default=str) else None,
            denied=[(m, "s3:GetBucketPolicy", "AccessDenied", ro)], partial=(BUCKET, "s3:GetBucketPolicy", 1, 2),
            xfail="the deny cache is per (principal, action, account), so one denied bucket policy marks every bucket partial"),
        "11 KMS DescribeKey denied": dict(
            rules=[deny("kms", "DescribeKey")], extra=[KmsKey()],
            denied=[(m, "kms:DescribeKey", "AccessDenied", ro)], partial=(KEY, "kms:DescribeKey", 1, 1)),
        "13 throttling storm + short budget": dict(
            rules=[{"service": "ec2", "error": "Throttling"}], opts=dict(time_budget=60, workers=1),
            clock=lambda: 1000.0 + 10 * len(chaos.get().fired),      # each throttle costs 10 s of the 60 s budget
            denied=[(m, "ec2:DescribeRegions", "Throttling", ""), (m, "ec2:DescribeVpcs", "BudgetExhausted", "")],
            absent=[(x, VPC) for x in (m, *a)], notice=False, budget=True),   # throttling and budget are not permissions: no notice
    }


class TestPermissionMatrix(unittest.TestCase):
    def test_rows(self):
        d = env.scratch("perm-matrix")
        for i, name in enumerate(_rows("m", ["a", "b"])):
            with self.subTest(name), mock_aws():
                _, mgmt, accts = _estate(2)
                boto3.client("kms", region_name="us-east-1").create_key(Description="perm-matrix")
                row = _rows(mgmt, accts)[name]          # account ids are per mock
                HOOK["deny"] = row.get("hook")
                os.environ["CMAP_TEST_HOOKS"] = "test_core_perm_matrix:install_client"
                try:
                    with _chaos(row.get("rules", [])):
                        opts = dict(out=str(d / f"{i}.cmap.sqlite"), work=str(d / f"{i}.work"), role_template=TEMPLATE,
                                    regions=["us-east-1"], collectors=[], management_account=mgmt,
                                    extra_collectors=_probes() + row.get("extra", []), clock=row.get("clock"))
                        code, res = run_scan(ScanOptions(**{**opts, **row.get("opts", {})}))
                finally:
                    HOOK["deny"] = None
                    os.environ.pop("CMAP_TEST_HOOKS", None)
                if row.get("xfail"):        # a known product gap: the row must keep failing until it is fixed
                    with self.assertRaises(AssertionError, msg=f"now passes, drop xfail: {row['xfail']}"):
                        self._check(d / f"{i}.cmap.sqlite", code, res["scan"], row)
                else:
                    self._check(d / f"{i}.cmap.sqlite", code, res["scan"], row)

    def _check(self, path, code, scan, row):
        self.assertEqual(code, 0)
        self.assertTrue(all(r[1] == "PASS" for r in verify(path)), "sealed")
        con = sqlite3.connect(path)
        self.assertEqual(con.execute("SELECT exit_code FROM scan").fetchone()[0], 0)
        gaps = [(k, s, json.loads(dd) if dd else {}) for k, s, dd in con.execute("SELECT kind, subject, detail FROM gap")]
        for acct, action, ecode, who in row["denied"]:
            self.assertTrue(any(_gap_matches(*g, acct, action, ecode, who) for g in gaps), (acct, action, ecode, who))
            if row.get("notice", True):
                n = [n for n in scan.notices if n["kind"] == "permission_required" and n["account"] == acct
                     and n["action"] == NOTICE_ACTION.get(action, action)]
                self.assertTrue(n and any(p["error_code"] == ecode for p in n[0]["principals_tried"]), (acct, action, scan.notices))
        if row.get("budget"):
            skipped = [u for u in scan.engine.ledger.values() if u.skip_reason == "budget_exhausted"]
            self.assertTrue(skipped and all(u.error_message == "not reached (time budget)" for u in skipped))
        for g in gaps:     # an unread source is "unknown", never an empty result
            if g[0] in ("blind_access_denied", "unreachable_account"):
                self.assertIn("unknown", g[2].get("meaning", ""), g[:2])
        for acct, rtype in row.get("absent", []):
            self.assertEqual(con.execute("SELECT count(*) FROM resource WHERE account_id=? AND resource_type=?", (acct, rtype)).fetchone()[0], 0, (acct, rtype))
        if "partial" in row:
            rtype, action, n_partial, n_all = row["partial"]
            self.assertEqual(con.execute("SELECT count(*) FROM resource WHERE resource_type=?", (rtype,)).fetchone()[0], n_all)
            self.assertEqual(len([g for g in gaps if g[0] == "partial_capture" and g[1].startswith(rtype) and action in g[2].get("missing", {})]), n_partial)
