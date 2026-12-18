"""Regressions for the W1 engine review, one test per finding (moto or stubs, offline).

    cd tests/scan && env <R5 env> python -m unittest test_core_review1
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import contextlib
import datetime as dt
import json
import os
import unittest
from unittest import mock

import boto3
from botocore.exceptions import EndpointConnectionError
from moto import mock_aws

from cloudmap.scan import cli
from cloudmap.scan.access.base import CallerPrincipal
from cloudmap.scan.access.planner import Planner
from cloudmap.scan.access.role import RolePrincipal
from cloudmap.scan.access.sso import SSOProvider
from cloudmap.scan.collectors.base import Call, CallError, Emit, Res
from cloudmap.scan.engine import guard, scan as scan_mod
from cloudmap.scan.engine.budget import BudgetSet, TimeBudget
from cloudmap.scan.engine.call import CallEngine
from cloudmap.scan.engine.queue import WorkQueue
from cloudmap.scan.engine.ratelimit import CircuitBreaker, RateLimiter
from cloudmap.scan.engine.redact import Redactor
from cloudmap.scan.engine.scan import ScanOptions, run_scan
from cloudmap.scan.engine.sessions import SessionFactory
from cloudmap.scan.store.writer import fingerprint
from fixtures import chaos
from test_core_engine import TEMPLATE, VpcProbe
from test_core_w1_scan import BucketProbe
from test_core_w1b import Clock, REGION_DENY, W, _org

ACCT = "123456789012"
ROLE = f"arn:aws:iam::{ACCT}:role/cloudmap-readonly"
FALLBACK = f"arn:aws:iam::{ACCT}:role/fallback-reader"


@contextlib.contextmanager
def answers(fn):
    """fn(region, owner, op, params, account) -> None (moto answers), an error code (403) or (code, status, message),
    or a parsed response; it may raise."""
    def hook(client, account="", owner="", **kw):
        def before_call(model=None, params=None, **_):
            r = fn(client.meta.region_name, owner, model.name, params, account)
            if isinstance(r, str):
                r = (r, 403, "review1")
            if isinstance(r, tuple):
                return chaos.Chaos._response(*r)
            if r is not None:
                http, _parsed = chaos.Chaos._response("x", 200, "")
                return http, {**r, "ResponseMetadata": {"HTTPStatusCode": 200}}
        client.meta.events.register("before-call.*.*", before_call, unique_id="review1")
    with mock.patch.object(scan_mod.Scan, "_test_hooks", lambda self: self.factory.client_hooks.append(hook)):
        yield hook


@contextlib.contextmanager
def engine(name, fn, ops, role=False, clock=None, **kw):
    """A bare call engine over moto, with the caller (and a role before it) and `answers(fn)` on every client."""
    d = env.scratch(name)
    asked = {op for _, op in ops} | {"AssumeRole"}         # not the engine's own GetCallerIdentity check
    with mock_aws(), answers(lambda r, o, op, p, a: fn(r, o, op, p, a) if op in asked else None) as hook:
        f = SessionFactory(guard.Guard(set(ops)), **({"time_fetcher": clock} if clock else {}))
        f.client_hooks.append(hook)
        src = f.base_session()
        f.caller_account = ACCT
        planner = Planner(f)
        if role:
            planner.add(RolePrincipal(src, ROLE, rank=10))
        planner.add(CallerPrincipal(src, ACCT, f"arn:aws:iam::{ACCT}:user/ci", rank=60))
        q = WorkQueue(d / "w.sqlite")
        q.start_writer()
        try:
            yield CallEngine(f, planner, q, Redactor(b"k"), RateLimiter(), CircuitBreaker(), backoff=0.0, **kw)
        finally:
            q.close()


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
                    answers(lambda region, owner, op, p, a: "UnauthorizedOperation" if op == "DescribeVpcs" and region == bad else None):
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
        return lambda region, owner, op, p, a: "AccessDenied" if op == "GetBucketPolicy" and last not in json.dumps(p, default=str) \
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
                _, s, _ = scan(env.scratch("r1-fallback"), "a", [BucketProbe()], role=ROLE, roles=[FALLBACK], robust=True)
                _, s2, _ = scan(env.scratch("r1-fallback-default"), "a", [BucketProbe()], role=ROLE, roles=[FALLBACK],
                                workers=1)
        for x in (s, s2):
            self.assertEqual(gaps(x, "partial_capture"), [])
            self.assertEqual([n for n in x.notices if n.get("action") == "s3:GetBucketPolicy"], [])
        used = {u.params: u.attempts[-1]["principal"] for u in s.engine.ledger.values() if u.operation == "GetBucketPolicy"}
        self.assertEqual([used[p] for p in sorted(used)], [f"role:{FALLBACK}"] * 11 + [f"role:{ROLE}"])  # --robust
        # default: once denied for GetBucketPolicy, ROLE is not asked again while FALLBACK is left; every bucket still read
        self.assertEqual({u.outcome for u in s2.engine.ledger.values() if u.operation == "GetBucketPolicy"}, {"ok"})
        self.assertGreater(s2.engine.stats.known_denied_skips, 0)


class UserKeys:
    """Users, then their access keys by a follow-up without a key (its failure belongs to no resource)."""
    type, service, scope, name, version = "AWS::IAM::User", "iam", "global", "userkeys", "1"
    ops = ("ListUsers", "ListAccessKeys")

    def enumerate(self, ctx):
        return [Call("iam", "ListUsers", {})]

    def on_result(self, ctx, call, r):
        if isinstance(r, CallError) or call.op != "ListUsers":
            return Emit()
        return Emit(resources=[(u["UserName"], Res(self.type, u["UserName"], u)) for u in r["Users"]],
                    calls=[Call("iam", "ListAccessKeys", {"UserName": u["UserName"]}) for u in r["Users"]])


class TestEngineReview(unittest.TestCase):
    def test_01_run_output_is_never_read(self):
        secret = {"AutomationExecution": {"Outputs": {"create.Password": ["hunter2pw"]}}}
        sent = []
        with engine("r1-f1", lambda r, o, op, p, a: sent.append(op) or secret, {("ssm", "GetAutomationExecution")}) as e:
            r = e.execute(W(ACCT), Call("ssm", "GetAutomationExecution", {"AutomationExecutionId": "x" * 36}))
        self.assertIsInstance(r, CallError)
        self.assertEqual(sent, [])
        for pair in (("ssm", "DescribeAutomationStepExecutions"), ("codepipeline", "ListActionExecutions"),
                     ("servicecatalog", "GetProvisionedProductOutputs"), ("lightsail", "GetContainerLog"),
                     ("wafv2", "GetDecryptedAPIKey"), ("support", "DescribeCommunications")):
            self.assertTrue(guard.hard_denied(*pair), pair)
        red = Redactor(b"k").redact({"projects": [{"environment": {"environmentVariables": [
            {"name": "A", "value": "hunter2pw"}]}, "webhook": {"secret": "hunter2pw"}}]}, "codebuild", "BatchGetProjects")
        self.assertNotIn("hunter2pw", json.dumps(red))

    def test_03_every_unread_call_is_a_gap(self):
        def fail_one(region, owner, op, p, a):
            return ("Weird", 400, "x") if op == "ListAccessKeys" and "u2" in json.dumps(p, default=str) else None

        def no_network(region, owner, op, p, a):
            if op == "DescribeVpcs":
                raise EndpointConnectionError(endpoint_url="https://ec2")
        with mock_aws():
            for u in ("u1", "u2", "u3"):
                boto3.client("iam").create_user(UserName=u)
            with answers(fail_one):
                code, s, _ = scan(env.scratch("r1-f3"), "a", [UserKeys()])
                self.assertEqual(code, 0)
                subj = {g["subject"].split("|", 2)[2] for g in gaps(s, "capture_gap")}
                self.assertIn("iam:ListAccessKeys", subj)
                self.assertIn("partial", {r["status"] for r in s.coverage["collection_attempt"] if r["collector"] == "userkeys"})
            with answers(no_network):
                code, s, _ = scan(env.scratch("r1-f3b"), "a", [VpcProbe()])
                self.assertEqual(code, 0)
                self.assertIn("AWS::EC2::VPC", {g["rtype"] for g in gaps(s, "capture_gap")})

    def test_04_next_token_without_a_paginator(self):
        pages = {None: ("a", "t1"), "t1": ("b", "t2"), "t2": ("c", None)}

        def bus(loop):
            def fn(region, owner, op, p, a):
                name, tok = pages[json.loads(p["body"]).get("NextToken")]
                return {"EventBuses": [{"Name": name}], **({"NextToken": "t1" if loop else tok} if tok else {})}
            return fn
        for loop, names in ((False, ["a", "b", "c"]), (True, ["a", "b"])):
            with self.subTest(loop=loop), engine("r1-f4", bus(loop), {("events", "ListEventBuses")}) as e:
                ctx = W(ACCT)
                r = e.execute(ctx, Call("events", "ListEventBuses", {}))
                self.assertEqual([b["Name"] for b in r["EventBuses"]], names)
                self.assertEqual("NextToken" in r, loop)
                self.assertEqual(e.ledger[ctx.current_ukey].attempts[-1].get("truncated"),
                                 "repeated page token" if loop else None)

    def test_04_truncated_answer_is_a_gap(self):
        class Buses(VpcProbe):
            type, service, name, ops = "AWS::Events::EventBus", "events", "buses", ("ListEventBuses",)

            def enumerate(self, ctx):
                return [Call("events", "ListEventBuses", {})]

            def on_result(self, ctx, call, r):
                return Emit(resources=[(b["Name"], Res(self.type, b["Name"], b)) for b in r["EventBuses"][:1]])
        with mock_aws(), answers(lambda r, o, op, p, a: {"EventBuses": [{"Name": "a"}], "NextToken": "same"}
                                 if op == "ListEventBuses" else None):
            code, s, _ = scan(env.scratch("r1-f4b"), "a", [Buses()])
        self.assertEqual(code, 0)
        self.assertEqual([g["detail"]["truncated"] for g in gaps(s, "capture_gap") if "ListEventBuses" in g["subject"]],
                         ["repeated page token"])
        self.assertEqual([(r["status"], r["truncated"]) for r in s.coverage["collection_attempt"] if r["collector"] == "buses"],
                         [("partial", 1)])

    def test_05_transient_renewal_failure_is_not_final(self):
        clock, down = Clock(), []

        def fn(region, owner, op, p, a):
            if op == "AssumeRole" and down:
                raise EndpointConnectionError(endpoint_url="https://sts")
        ops = [("ec2", o) for o in ("DescribeVpcs", "DescribeSubnets", "DescribeRouteTables")]
        with mock.patch("cloudmap.scan.engine.sessions.RENEWAL_RETRY_S", 0.0), \
                engine("r1-f5", fn, ops, role=True, clock=clock) as e:
            def used(op):
                ctx = W(ACCT)
                self.assertIsInstance(e.execute(ctx, Call("ec2", op, {})), dict)
                return [a["principal"] for a in e.ledger[ctx.current_ukey].attempts]
            self.assertEqual(used("DescribeVpcs"), [f"role:{ROLE}"])
            clock.t += dt.timedelta(minutes=57)               # mandatory refresh, STS unreachable
            down.append(1)
            self.assertEqual(used("DescribeSubnets"), [f"role:{ROLE}", "caller"])
            down.clear()
            self.assertEqual(used("DescribeRouteTables"), [f"role:{ROLE}"])

    def test_05_expired_token_moves_to_the_next_principal(self):
        def fn(region, owner, op, p, a):
            return ("ExpiredToken", 400, "expired") if op == "DescribeVpcs" and owner.startswith("role:") else None
        with engine("r1-f5b", fn, {("ec2", "DescribeVpcs")}, role=True) as e:
            self.assertIsInstance(e.execute(W(ACCT), Call("ec2", "DescribeVpcs", {})), dict)
            self.assertIn((ACCT, f"role:{ROLE}"), e.planner.dropped)

    def test_06_sso_failure_does_not_stop_the_scan(self):
        with mock_aws(), mock.patch.object(SSOProvider, "principals", side_effect=RuntimeError("sso down")):
            code, s, _ = scan(env.scratch("r1-f6"), "a", [VpcProbe()], sso_start_url="https://x.awsapps.com/start", role=ROLE)
        self.assertEqual(code, 0)
        self.assertTrue(s.records)
        self.assertIn("sso|*|principals", {g["subject"] for g in gaps(s)})
        self.assertTrue(any(b.startswith("SSO NOT READ") for b in s.banners))

    def test_07_plan_keeps_the_interrupted_work_db(self):
        d = env.scratch("r1-f7")
        out = str(d / "a.cmap.sqlite")
        with mock_aws(), mock.patch.dict(os.environ, {"CMAP_WORK_DIR": str(d)}), mock.patch("sys.stdout"):
            work = scan_mod.default_work_path(out)
            work.write_bytes(b"interrupted scan")
            self.assertEqual(cli.main(["scan", "--out", out, "--plan", "--regions", "us-east-1"]), 0)
            self.assertEqual(work.read_bytes(), b"interrupted scan")
            self.assertEqual(sorted(p.name for p in d.iterdir()), [work.name])

    def test_08_conditional_scp_is_probed_per_account(self):
        doc = json.loads(json.dumps(REGION_DENY))
        doc["Statement"][0]["Condition"]["ArnNotLike"] = {"aws:PrincipalArn": "arn:aws:iam::*:role/exempt"}
        with mock_aws():
            s0, accts = _org(2)
            accts = sorted(accts)
            o = s0.client("organizations")
            root = o.list_roots()["Roots"][0]["Id"]
            with contextlib.suppress(o.exceptions.ClientError):
                o.enable_policy_type(RootId=root, PolicyType="SERVICE_CONTROL_POLICY")
            pid = o.create_policy(Content=json.dumps(doc), Description="d", Name="n", Type="SERVICE_CONTROL_POLICY")
            o.attach_policy(PolicyId=pid["Policy"]["PolicySummary"]["Id"], TargetId=root)
            mgmt = s0.client("sts").get_caller_identity()["Account"]
            with answers(lambda r, owner, op, p, a: "UnauthorizedOperation" if r == "eu-west-1" and a == accts[0]
                         and op.startswith("Describe") else None):
                code, s, _ = scan(env.scratch("r1-f8"), "a", [VpcProbe()], role_template=TEMPLATE, management_account=mgmt,
                                  regions=["us-east-1", "eu-west-1"])
        self.assertEqual(code, 0)
        vpcs = {u.account_id: u.state for u in s.engine.ledger.values()
                if u.operation == "DescribeVpcs" and u.region == "eu-west-1" and u.account_id in accts}
        self.assertEqual(vpcs, {accts[0]: "skipped", accts[1]: "done"})

    def test_09_per_resource_errors_do_not_open_the_breaker(self):
        def fn(region, owner, op, p, a):
            if int(json.loads(p["body"])["KeyId"][-1]) < 6:
                return ("UnsupportedOperationException", 400, "asymmetric key")
            return {"KeyRotationEnabled": True}
        with engine("r1-f9", fn, {("kms", "GetKeyRotationStatus")}) as e:
            rs = [e.execute(W(ACCT), Call("kms", "GetKeyRotationStatus", {"KeyId": f"k{i}"}, key=f"k{i}")) for i in range(8)]
        self.assertEqual([isinstance(r, dict) for r in rs], [False] * 6 + [True] * 2)

    def test_10_error_message_is_redacted_in_the_attempt(self):
        msg = "cannot reach https://bob:hunter2pw@db.internal/x"
        with engine("r1-f10", lambda r, o, op, p, a: ("Weird", 400, msg), {("ec2", "DescribeVpcs")}) as e:
            ctx = W(ACCT)
            e.execute(ctx, Call("ec2", "DescribeVpcs", {}))
            self.assertNotIn("hunter2pw", json.dumps(e.ledger[ctx.current_ukey].attempts))
        self.assertNotIn("hunter2pw", env.work_db_text(env.scratch("r1-f10", clean=False) / "w.sqlite"))

    def test_source_budget_stops_between_pages(self):
        n = []

        def fn(region, owner, op, p, a):
            n.append(op)
            return {"Events": [{"EventId": str(len(n))}], "NextToken": f"t{len(n)}"}
        budgets = BudgetSet(TimeBudget(None), {"cloudtrail": {"max_pages": 3}})
        with engine("r1-budget", fn, {("cloudtrail", "LookupEvents")}, budgets=budgets) as e:
            ctx = W(ACCT)
            r = e.execute(ctx, Call("cloudtrail", "LookupEvents", {}, budget="cloudtrail"))
            self.assertEqual((len(n), len(r["Events"])), (3, 3))
            self.assertEqual(e.ledger[ctx.current_ukey].attempts[-1]["truncated"], "budget:pages")
            b = budgets.get("cloudtrail", ACCT, "us-east-1")
            self.assertEqual((b.pages, b.exhausted_by), (3, "pages"))


if __name__ == "__main__":
    unittest.main()
