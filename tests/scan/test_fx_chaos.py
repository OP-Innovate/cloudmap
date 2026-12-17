"""chaos.py: rules fire exactly as configured; env loading; kill switch. moto only, fake creds."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import tempfile
import unittest

ENV = {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
       "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true",
       "CMAP_OFFLINE": "1"}
os.environ.update(ENV)
os.environ.pop("AWS_PROFILE", None)
ROOT = Path(__file__).resolve().parent  # tests/scan (fixtures package)
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parents[1] / "src"))

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402
from moto import mock_aws  # noqa: E402

from fixtures import chaos  # noqa: E402

A, B = "222200000005", "222200000006"


def sess(acct="123456789012"):
    s = boto3.session.Session(aws_access_key_id="testing", aws_secret_access_key="testing",
                              aws_session_token="testing", region_name="us-east-1")
    if acct == "123456789012":
        return s
    c = s.client("sts").assume_role(RoleArn=f"arn:aws:iam::{acct}:role/x", RoleSessionName="cmap")["Credentials"]
    return boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                 aws_session_token=c["SessionToken"], region_name="us-east-1")


def code_of(fn):
    try:
        fn()
    except ClientError as e:
        return e.response["Error"]["Code"]
    return "ok"


CHAOS_VARS = ("CMAP_CHAOS", "CMAP_CHAOS_KILL_AFTER", "CMAP_CHAOS_KILL_MODE", "CMAP_CHAOS_LOG")


class TestChaos(unittest.TestCase):
    def setUp(self):
        self._saved = {k: os.environ.get(k) for k in CHAOS_VARS}
        for k in CHAOS_VARS:
            os.environ.pop(k, None)
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        chaos.reset()
        self.mock = mock_aws()
        self.mock.start()

    def tearDown(self):
        self.mock.stop()
        chaos.reset()
        for k, v in self._saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self._tmp.cleanup()

    def setenv(self, k, v):
        os.environ[k] = v

    def delenv(self, k):
        os.environ.pop(k, None)

    def test_times_fires_exactly_then_passes(self):
        c = chaos.Chaos([{"account": A, "service": "ec2", "op": "DescribeVpcs", "error": "Throttling", "times": 2}])
        s = sess(A)
        c.attach(s, A)
        ec2 = s.client("ec2")
        got = [code_of(ec2.describe_vpcs) for _ in range(4)]
        assert got == ["Throttling", "Throttling", "ok", "ok"]
        assert c.summary() == {"calls": 4, "faults": 2, "per_rule": [2]}
        assert all(f["op"] == "DescribeVpcs" and f["account"] == A for f in c.fired)

    def test_matching_by_account_region_service_op(self):
        c = chaos.Chaos([{"account": A, "region": "eu-west-1", "service": "ec2", "op": "*", "error": "OptInRequired"},
                         {"account": "*", "service": "s3", "op": "ListBuckets", "error": "AccessDenied", "times": 1},
                         {"account": B, "service": "*", "op": "GetCallerIdentity", "error": "SubscriptionRequired"}])
        sa, sb = sess(A), sess(B)
        c.attach(sa, A)
        c.attach(sb, B)
        assert code_of(sa.client("ec2", region_name="eu-west-1").describe_vpcs) == "OptInRequired"
        assert code_of(sa.client("ec2", region_name="eu-west-1").describe_subnets) == "OptInRequired"
        assert code_of(sa.client("ec2", region_name="us-east-1").describe_vpcs) == "ok"        # other region
        assert code_of(sb.client("ec2", region_name="eu-west-1").describe_vpcs) == "ok"        # other account
        assert code_of(sb.client("s3").list_buckets) == "AccessDenied"                         # any account, once
        assert code_of(sa.client("s3").list_buckets) == "ok"
        assert code_of(sb.client("sts").get_caller_identity) == "SubscriptionRequiredException"
        assert code_of(sa.client("sts").get_caller_identity) == "ok"
        assert [r.fired for r in c.rules] == [2, 1, 1]

    def test_assume_role_matches_target_account_and_http_status(self):
        c = chaos.Chaos([{"account": B, "service": "sts", "op": "AssumeRole", "error": "AccessDenied"}])
        mgmt = sess()
        c.attach(mgmt, "111100000000")
        sts = mgmt.client("sts")
        for _ in range(3):
            with self.assertRaises(ClientError) as e:
                sts.assume_role(RoleArn=f"arn:aws:iam::{B}:role/cloudmap-readonly", RoleSessionName="cmap")
            assert e.exception.response["ResponseMetadata"]["HTTPStatusCode"] == 403
        assert sts.assume_role(RoleArn=f"arn:aws:iam::{A}:role/cloudmap-readonly", RoleSessionName="cmap")["Credentials"]
        assert c.rules[0].fired == 3

    def test_unmodified_boto3_assume_role_into_account_is_denied(self):
        """Event hook alone: plain sts.assume_role from a session/client the injector was attached to. The
        body fallback is disabled to prove the before-parameter-build capture does the matching."""
        orig = chaos._role_arn
        chaos._role_arn = lambda *_a, **_k: ""
        try:
            c = chaos.Chaos([{"account": B, "service": "sts", "op": "AssumeRole", "error": "AccessDenied"}])
            s = sess()
            c.attach(s, "111100000000")
            sts = s.client("sts")
            with self.assertRaises(ClientError) as e:
                sts.assume_role(RoleArn=f"arn:aws:iam::{B}:role/cloudmap-readonly", RoleSessionName="cmap")
            self.assertEqual(e.exception.response["Error"]["Code"], "AccessDenied")
            self.assertTrue(sts.assume_role(RoleArn=f"arn:aws:iam::{A}:role/cloudmap-readonly", RoleSessionName="cmap"))
            other = sess().client("sts")      # client attached directly
            c.attach(other, "111100000000")
            with self.assertRaises(ClientError):
                other.assume_role(RoleArn=f"arn:aws:iam::{B}:role/cloudmap-readonly", RoleSessionName="cmap")
            self.assertEqual(c.rules[0].fired, 2)
            self.assertEqual({f["account"] for f in c.fired}, {B})
        finally:
            chaos._role_arn = orig

    def test_engine_style_handler_with_api_params_still_works(self):
        """Compatibility with the core engine's own before-call wrapper that passes body dicts as params."""
        c = chaos.Chaos([{"account": B, "service": "sts", "op": "AssumeRole", "error": "AccessDenied", "times": 1}])
        sts = sess().client("sts")

        def handler(model=None, params=None, **k):
            p = params.get("body") if isinstance(params, dict) and isinstance(params.get("body"), dict) else params
            return c._before_call("111100000000", model=model, params=p, **k)
        sts.meta.events.register("before-call.*.*", handler, unique_id="engine-style")
        self.assertEqual(code_of(lambda: sts.assume_role(RoleArn=f"arn:aws:iam::{B}:role/r", RoleSessionName="cmap")),
                         "AccessDenied")

    def test_attach_to_client_and_code_override(self):
        c = chaos.Chaos([{"service": "ec2", "op": "DescribeInstances", "error": "AccessDenied", "code": "UnauthorizedOperation",
                          "times": 1}])
        ec2 = sess(A).client("ec2")
        c.attach(ec2, A)
        assert code_of(ec2.describe_instances) == "UnauthorizedOperation"
        assert code_of(ec2.describe_instances) == "ok"

    def test_injected_calls_never_reach_moto(self):
        c = chaos.Chaos([{"service": "s3", "op": "CreateBucket", "error": "AccessDenied", "times": 1}])
        s = sess(A)
        c.attach(s, A)
        s3 = s.client("s3")
        assert code_of(lambda: s3.create_bucket(Bucket="cmap-chaos-probe")) == "AccessDenied"
        assert s3.list_buckets()["Buckets"] == []

    def test_bad_rules_rejected(self):
        with self.assertRaises(ValueError):
            chaos.Chaos([{"error": "Nope"}])
        with self.assertRaises(ValueError):
            chaos.Chaos([{"acount": A}])

    def test_env_rules_and_kill_after_raise(self):
        rules = self.tmp / "rules.json"
        rules.write_text(json.dumps({"rules": [{"account": A, "service": "ec2", "op": "DescribeVpcs", "error": "Throttling", "times": 1}]}))
        log = self.tmp / "chaos.jsonl"
        self.setenv("CMAP_CHAOS", str(rules))
        self.setenv("CMAP_CHAOS_KILL_AFTER", "3")
        self.setenv("CMAP_CHAOS_KILL_MODE", "raise")
        self.setenv("CMAP_CHAOS_LOG", str(log))
        chaos.reset()
        s1, s2 = sess(A), sess(B)
        c = chaos.maybe_attach(s1, A)
        assert chaos.maybe_attach(s2, B) is c                     # one process-wide injector, shared counter
        assert code_of(s1.client("ec2").describe_vpcs) == "Throttling"   # call 1
        assert code_of(s2.client("ec2").describe_vpcs) == "ok"           # call 2
        assert code_of(s1.client("ec2").describe_vpcs) == "ok"           # call 3
        with self.assertRaises(chaos.ChaosKill):
            s2.client("ec2").describe_vpcs()                              # call 4 -> killed
        events = [json.loads(x) for x in log.read_text().splitlines()]
        assert [e["event"] for e in events] == ["fault", "kill"]

    def test_no_env_means_no_injector(self):
        self.delenv("CMAP_CHAOS")
        self.delenv("CMAP_CHAOS_KILL_AFTER")
        chaos.reset()
        assert chaos.maybe_attach(sess(A), A) is None

    def test_kill_after_sigkills_process(self):
        script = self.tmp / "victim.py"
        script.write_text(textwrap.dedent(f"""
            import sys; sys.path.insert(0, {str(ROOT)!r})
            import boto3
            from moto import mock_aws
            from fixtures import chaos
            with mock_aws():
                s = boto3.session.Session(region_name="us-east-1")
                chaos.maybe_attach(s, "123456789012")
                ec2 = s.client("ec2")
                for i in range(10):
                    ec2.describe_vpcs()
                    print("call", i + 1, flush=True)
        """))
        env = dict(ENV, PATH=os.environ.get("PATH", ""), CMAP_CHAOS_KILL_AFTER="2")
        p = subprocess.run([sys.executable, "-I", str(script)], env=env, capture_output=True, text=True, timeout=120)
        assert p.returncode == -9, p.stderr[-500:]
        assert p.stdout.split() == ["call", "1", "call", "2"]


if __name__ == "__main__":
    unittest.main()
