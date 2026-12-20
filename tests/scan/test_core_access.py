"""Access providers: SSO (stubbed portal, offline), token cache, hub chain and role-set on moto, root refusal."""
from __future__ import annotations

import test_core__env as env  # noqa: F401

import datetime as dt
import hashlib
import json
import unittest

from botocore.stub import Stubber
from moto import mock_aws

from cloudmap.scan.access.base import AccessFailure, RefusedCredentials, refuse_root
from cloudmap.scan.access.hubchain import HubChainPrincipal
from cloudmap.scan.access.planner import Planner
from cloudmap.scan.access.roleset import RoleSetPrincipal
from cloudmap.scan.access.sso import SSOProvider, cached_token, role_rank
from cloudmap.scan.engine.guard import Guard
from cloudmap.scan.engine.sessions import SessionFactory


class TestSSO(unittest.TestCase):
    def test_token_cache(self):
        d = env.scratch("ssocache")
        url = "https://example.awsapps.com/start"
        exp = (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (d / (hashlib.sha1(url.encode()).hexdigest() + ".json")).write_text(json.dumps({"accessToken": "tok", "expiresAt": exp}))
        self.assertEqual(cached_token(url, d), "tok")
        self.assertIsNone(cached_token("https://other/start", d))

    def test_list_accounts_roles_and_credentials(self):
        with mock_aws():   # the offline switch only lets requests out inside a mock (the Stubber answers first)
            self._sso()

    def _sso(self):
        f = SessionFactory(Guard())
        base = f.base_session()
        stubs = {}
        orig = f.client

        def client(session, owner, service, region, account=None):
            c = orig(session, owner, service, region, account)
            if service == "sso" and id(c) not in stubs:
                st = Stubber(c)
                st.add_response("list_accounts", {"accountList": [{"accountId": "111122223333"}]}, {"accessToken": "tok"})
                st.add_response("list_account_roles", {"roleList": [{"roleName": "ViewOnly", "accountId": "111122223333"},
                                                                    {"roleName": "AdministratorAccess", "accountId": "111122223333"}]},
                                {"accessToken": "tok", "accountId": "111122223333"})
                st.add_response("get_role_credentials", {"roleCredentials": {
                    "accessKeyId": "ASIAEXAMPLEEXAMPLE00", "secretAccessKey": "s", "sessionToken": "t", "expiration": 4102444800000}},
                    {"roleName": "AdministratorAccess", "accountId": "111122223333", "accessToken": "tok"})
                st.activate()
                stubs[id(c)] = st
            return c
        f.client = client
        prov = SSOProvider(f, base, "https://example.awsapps.com/start", "us-east-1", token="tok", allow_device_flow=False)
        ps = prov.principals()
        self.assertEqual([p.role_name for p in ps], ["AdministratorAccess", "ViewOnly"])   # broadest read first
        self.assertTrue(all(p.client_side_only for p in ps))
        s = ps[0].open("111122223333", f)
        self.assertEqual(ps[0]._sso_session.get_credentials().access_key, "ASIAEXAMPLEEXAMPLE00")
        self.assertNotEqual(s.get_credentials().access_key, "ASIAEXAMPLEEXAMPLE00")   # chained into cloudmap-readonly
        self.assertEqual([p.client_side_only for p in ps], [False, True])
        self.assertLess(role_rank("ReadOnlyAccess"), role_rank("Custom"))

    def test_no_token_no_device_flow(self):
        f = SessionFactory(Guard())
        with self.assertRaises(AccessFailure):
            SSOProvider(f, f.base_session(), "https://nope/start", "us-east-1", cache_dir=env.scratch("empty"),
                        allow_device_flow=False)


class TestRoles(unittest.TestCase):
    def test_hub_chain_and_roleset_reach(self):
        with mock_aws():
            g = Guard()
            f = SessionFactory(g)
            src = f.base_session()
            pl = Planner(f)
            pl.add(HubChainPrincipal(src, "arn:aws:iam::222200000002:role/cloudmap-hub", "cloudmap-readonly", rank=10))
            pl.add(RoleSetPrincipal(src, "arn:aws:iam::{account}:role/cloudmap-readonly", rank=20))
            got = pl.reach("222200000005")
            self.assertEqual([p.kind for p, _ in got], ["hub", "roleset"])
            kinds = {(s["account_id"], s["kind"]) for s in f.issued}
            self.assertIn(("222200000002", "hub"), kinds)
            self.assertIn(("222200000005", "acct"), kinds)
            self.assertTrue(all(s["session_policy_sha256"] for s in f.issued if s["kind"] == "acct"))
            self.assertIn("arn:aws:iam::222200000005:role/cloudmap-readonly", g.assume_arns)

    def test_root_refused(self):
        with self.assertRaises(RefusedCredentials):
            refuse_root("arn:aws:iam::111122223333:root")


if __name__ == "__main__":
    unittest.main()
