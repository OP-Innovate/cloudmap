"""Choosing credentials: profile picker, IAM profile = its own account only, SSO profile = every account x role (minus
the operator's exclusions), and the known-denied skip between several roles of one account (off with --robust)."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import datetime as dt
import os
import unittest
from unittest import mock

from botocore.exceptions import ClientError
from moto import mock_aws

from cloudmap.scan import cli
from cloudmap.scan.access.base import RefusedCredentials
from cloudmap.scan.access.profile import sso_settings
from cloudmap.scan.access.sso import SSOPrincipal, SSOProvider
from cloudmap.scan.collectors.base import Call
from cloudmap.scan.engine.guard import Guard
from cloudmap.scan.engine.sessions import SessionFactory, SessionRenewalFailed
from test_core_engine import VpcProbe
from test_core_review1 import ACCT, ROLE, engine, scan
from test_core_w1b import Clock, W, _org

CFG = {"profiles": {"dev": {"aws_access_key_id": "testing"},
                    "org": {"sso_session": "corp", "sso_account_id": "111111111111", "sso_role_name": "ReadOnly"},
                    "old": {"sso_start_url": "https://old.awsapps.com/start", "sso_region": "eu-west-1"}},
       "sso_sessions": {"corp": {"sso_start_url": "https://corp.awsapps.com/start", "sso_region": "eu-central-1"}}}


def config_file(d):
    p = d / "config"
    p.write_text("[profile dev]\naws_access_key_id = testing\naws_secret_access_key = testing\nregion = us-east-1\n\n"
                 "[profile org]\nsso_session = corp\nsso_account_id = 111111111111\nsso_role_name = ReadOnly\n"
                 "aws_access_key_id = testing\naws_secret_access_key = testing\nregion = us-east-1\n\n"
                 "[sso-session corp]\nsso_start_url = https://corp.awsapps.com/start\nsso_region = eu-central-1\n")
    return str(p)


def denied_vpcs(owners):
    return lambda region, owner, op, p, a: "AccessDenied" if op == "DescribeVpcs" and owner.split(":")[0] in owners else None


class TestSettings(unittest.TestCase):
    def test_sso_session_legacy_and_iam(self):
        self.assertEqual(sso_settings(CFG, "org"), {"start_url": "https://corp.awsapps.com/start",
                                                    "region": "eu-central-1", "session_name": "corp"})
        self.assertEqual(sso_settings(CFG, "old")["start_url"], "https://old.awsapps.com/start")
        self.assertIsNone(sso_settings(CFG, "dev"))
        self.assertIsNone(sso_settings(CFG, "missing"))


class TestKnownDenied(unittest.TestCase):
    def attempts(self, e, params, region="us-east-1"):
        ctx = W(ACCT, region)
        e.execute(ctx, Call("ec2", "DescribeVpcs", params))
        u = e.ledger[ctx.current_ukey]
        return [a["principal"] for a in u.attempts], u

    def test_a_denied_role_is_not_asked_again_for_the_operation(self):
        with engine("prof-skip", denied_vpcs({"role"}), {("ec2", "DescribeVpcs")}, role=True) as e:
            self.assertEqual(self.attempts(e, {})[0], [f"role:{ROLE}", "caller"])
            self.assertEqual(self.attempts(e, {}, "eu-west-1")[0], ["caller"])
            self.assertEqual(e.stats.known_denied_skips, 1)

    def test_robust_asks_every_role(self):
        with engine("prof-robust", denied_vpcs({"role"}), {("ec2", "DescribeVpcs")}, role=True) as e:
            e.robust = True
            self.attempts(e, {})
            self.assertEqual(self.attempts(e, {}, "eu-west-1")[0], [f"role:{ROLE}", "caller"])
            self.assertEqual(e.stats.known_denied_skips, 0)

    def test_every_role_denied_still_asks_the_best_one_and_says_so(self):
        with engine("prof-all", denied_vpcs({"role", "caller"}), {("ec2", "DescribeVpcs")}, role=True) as e:
            self.attempts(e, {})
            who, u = self.attempts(e, {}, "eu-west-1")
            self.assertEqual(who, [f"role:{ROLE}"])
            self.assertEqual(u.outcome, "denied")
            self.assertIn("--robust", u.error_message)

    def test_one_principal_is_never_skipped(self):
        with engine("prof-one", denied_vpcs({"caller"}), {("ec2", "DescribeVpcs")}) as e:
            self.attempts(e, {})
            self.assertEqual(self.attempts(e, {}, "eu-west-1")[0], ["caller"])


class TestProfiles(unittest.TestCase):
    def test_iam_profile_scans_its_own_account_only(self):
        d = env.scratch("prof-iam")
        with mock_aws(), mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": config_file(d)}):
            _org(2)
            code, s, _ = scan(d, "a", [VpcProbe()], profile="dev")
        self.assertEqual(code, 0)
        self.assertEqual(s.in_scope, {s.caller["Account"]})
        self.assertTrue(any("single IAM principal" in b for b in s.banners))

    def test_sso_profile_uses_every_role_but_the_excluded(self):
        d = env.scratch("prof-sso")
        seen = {}

        def init(self, factory, base, start_url, region, cache_dir=None, session_name=None, **kw):
            seen.update(start_url=start_url, region=region, session_name=session_name)
            self.partition, self.readonly_role = "aws", "arn:{partition}:iam::{account}:role/cloudmap-readonly"

        def listing(self):
            return [SSOPrincipal(self, a, r) for a in ("111111111111", "222222222222") for r in ("Admin", "ReadOnly")]
        chosen = []
        with mock_aws(), mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": config_file(d)}), \
                mock.patch.object(SSOProvider, "__init__", init), mock.patch.object(SSOProvider, "principals", listing), \
                mock.patch.object(SSOPrincipal, "open", lambda self, acct, f: f.static_session("testing", "testing", "t")):
            code, s, _ = scan(d, "a", [VpcProbe()], profile="org", sso_exclude=["Admin"],
                              choose_roles=lambda pairs: chosen.extend(pairs) or {("222222222222", "ReadOnly")})
        self.assertEqual(code, 0)
        self.assertEqual(seen, {"start_url": "https://corp.awsapps.com/start", "region": "eu-central-1",
                                "session_name": "corp"})
        self.assertEqual(chosen, [("111111111111", "ReadOnly"), ("222222222222", "ReadOnly")])
        self.assertEqual(sorted(p.id for p in s.planner.principals if p.kind == "sso"), ["sso:111111111111:ReadOnly"])
        self.assertNotIn("profile:org", [p.id for p in s.planner.principals])   # no SSO token: the login resolved the caller
        self.assertTrue(any("left out by the operator" in b for b in s.banners))
        self.assertIn("111111111111", s.in_scope, "organization not readable: the SSO accounts are still scanned")

    def test_the_profiles_own_role_left_out_is_not_used_for_discovery(self):
        d = env.scratch("prof-own")

        def init(self, factory, *a, **kw):
            self.partition, self.readonly_role = "aws", "arn:{partition}:iam::{account}:role/cloudmap-readonly"
        with mock_aws(), mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": config_file(d)}), \
                mock.patch("cloudmap.scan.engine.scan.caller_identity", lambda f, s, owner="": {
                    "Account": "111111111111", "Arn": f"arn:aws:sts::111111111111:assumed-role/x/{owner}", "UserId": "u"}), \
                mock.patch.object(SSOProvider, "__init__", init), \
                mock.patch.object(SSOProvider, "principals", lambda self: [SSOPrincipal(self, "111111111111", r)
                                                                          for r in ("Audit", "ReadOnly")]), \
                mock.patch.object(SSOPrincipal, "open", lambda self, acct, f: f.static_session("testing", "testing", "t")):
            code, s, _ = scan(d, "a", [VpcProbe()], profile="org", sso_exclude=["ReadOnly"])
        self.assertEqual(code, 0)
        self.assertEqual([p.id for p in s.planner.principals], ["sso:111111111111:Audit"])
        self.assertTrue(s.caller["Arn"].endswith("sso:111111111111:Audit"))

    def test_sso_credentials_are_renewed_and_a_failed_renewal_is_not_a_denial(self):
        clock, n = Clock(), []

        def creds(**kw):
            if len(n) == 2:
                raise ClientError({"Error": {"Code": "UnauthorizedException", "Message": "token expired"}}, "GetRoleCredentials")
            n.append(1)
            return {"roleCredentials": {"accessKeyId": f"AKIA{len(n)}", "secretAccessKey": "s", "sessionToken": "t",
                                        "expiration": int((clock.t + dt.timedelta(hours=1)).timestamp() * 1000)}}
        provider = mock.Mock(token="t", partition="aws", readonly_role="arn:{partition}:iam::{account}:role/x")
        provider.client.return_value.get_role_credentials.side_effect = creds
        f = SessionFactory(Guard(), time_fetcher=clock)
        with mock.patch.object(f, "assume", side_effect=RuntimeError("no such role")):
            s = SSOPrincipal(provider, ACCT, "ReadOnly").open(ACCT, f)
        key = lambda: s.get_credentials().get_frozen_credentials().access_key  # noqa: E731
        self.assertEqual(key(), "AKIA1")
        clock.t += dt.timedelta(minutes=57)
        self.assertEqual(key(), "AKIA2")
        clock.t += dt.timedelta(minutes=57)
        with self.assertRaises(SessionRenewalFailed):
            key()


class TestToken(unittest.TestCase):
    def test_the_portal_token_is_the_renewed_one_else_the_one_held(self):
        base = mock.Mock()
        frozen = base.get_auth_token.return_value.get_frozen_token
        frozen.side_effect = [mock.Mock(token="t1"), mock.Mock(token="t2"), RuntimeError("expired")]
        p = SSOProvider(mock.Mock(partition="aws"), base, "https://x/start", "us-east-1", session_name="corp",
                        allow_device_flow=False)
        self.assertEqual([p.token, p.access_token(), p.access_token()], ["t1", "t2", "t1"])


class TestPrompts(unittest.TestCase):
    def test_no_progress_line_while_the_operator_is_asked(self):
        seen = []

        def build(run):
            seen.append(run.progress)
            raise RefusedCredentials("stop here")
        d = env.scratch("prof-progress")
        with mock_aws(), mock.patch("cloudmap.scan.engine.scan.Scan.build_principals", build), mock.patch("sys.stderr"):
            scan(d, "a", [], progress=True)
        self.assertEqual(seen, [None])

    def test_pick_profile(self):
        d = env.scratch("prof-pick")
        out = open(os.devnull, "w")
        with mock.patch.dict(os.environ, {"AWS_CONFIG_FILE": config_file(d)}):
            self.assertEqual(cli.pick_profile(ask=lambda _, it=iter(["9", "1"]): next(it), out=out), "dev")
            self.assertIsNone(cli.pick_profile(ask=lambda _: "", out=out))
        out.close()

    def test_choose_roles_defaults_to_all(self):
        pairs = [("1", "A"), ("1", "B"), ("2", "A")]
        with open(os.devnull, "w") as out:
            self.assertEqual(cli.choose_sso_roles(pairs, ask=lambda _: "", out=out), set())
            self.assertEqual(cli.choose_sso_roles(pairs, ask=lambda _, it=iter(["x", "1, 3"]): next(it), out=out), {("1", "A"), ("2", "A")})


if __name__ == "__main__":
    unittest.main()
