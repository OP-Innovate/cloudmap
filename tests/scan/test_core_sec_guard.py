"""Read-only guard: hard-deny list (W1 item 12), param checks, and the "Gated calls" table of core.md §3.

Every refusal happens in botocore's provide-client-params / before-call hooks, i.e. before signing: the clients here
point at 127.0.0.1:9 and a Stubber answers allowed calls, so nothing can reach the wire either way."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import unittest

import botocore.session
from botocore.config import Config
from botocore.stub import Stubber

from cloudmap.scan.engine import guard as G
from cloudmap.scan.engine.guard import Guard, ReadOnlyViolation, harden_client

ACCT, OTHER = "111122223333", "444455556666"

# 00-common.md R1, verbatim: never called, whatever a collector declares
R1 = [("s3", "GetObject"), ("dynamodb", "GetItem"), ("dynamodb", "Scan"), ("dynamodb", "Query"),
      ("secretsmanager", "GetSecretValue"), ("kms", "Decrypt"), ("logs", "GetLogEvents"), ("kinesis", "GetRecords"),
      ("sqs", "ReceiveMessage"), ("ecr", "GetAuthorizationToken"), ("sts", "GetSessionToken"),
      ("sts", "GetFederationToken"), ("rds", "GenerateDbAuthToken"), ("lambda", "GetFunction"),
      ("ec2", "GetPasswordData"), ("ec2", "GetConsoleOutput"), ("cloudformation", "GetTemplate")]


def client(service, guard, account=ACCT, region="us-east-1"):
    s = botocore.session.Session()
    s.set_credentials("testing", "testing", "testing")
    c = s.create_client(service, region_name=region, endpoint_url="http://127.0.0.1:9",
                        config=Config(retries={"max_attempts": 1}, connect_timeout=1, read_timeout=1))
    harden_client(c, guard, account=account)
    return c


class TestHardDeny(unittest.TestCase):
    def test_r1_list_is_hard_denied(self):
        for svc, op in R1:
            self.assertIsNotNone(G.hard_denied(svc, op), f"{svc}:{op}")
        for op in ("GetParameter", "GetParameters", "GetParametersByPath", "GetParameterHistory"):
            self.assertIsNotNone(G.hard_denied("ssm", op, {"Name": "x", "WithDecryption": True}))

    def test_hard_deny_beats_the_allowlist(self):
        g = Guard(set(R1))
        for svc, op in R1:
            self.assertFalse(g.is_allowed(svc, op), f"{svc}:{op}")
        self.assertTrue(all("hard-denied" in why for _, _, why in g.blocked))

    def test_with_decryption_param_refused_on_any_op(self):
        g = Guard({("ssm", "DescribeParameters")})
        g.check("ssm", "DescribeParameters", {"MaxResults": 5})
        for v in (True, "true", "TRUE"):
            with self.assertRaises(ReadOnlyViolation):
                g.check("ssm", "DescribeParameters", {"WithDecryption": v})
        g.check("ssm", "DescribeParameters", {"WithDecryption": False})

    def test_op_params_that_return_secrets(self):
        g = Guard({("ssm", "ListCommandInvocations"), ("apigateway", "GetApiKeys"), ("glue", "GetConnection"),
                   ("glue", "GetConnections")})
        g.check("ssm", "ListCommandInvocations", {"CommandId": "c"})
        with self.assertRaises(ReadOnlyViolation):
            g.check("ssm", "ListCommandInvocations", {"CommandId": "c", "Details": True})
        g.check("apigateway", "GetApiKeys", {})
        with self.assertRaises(ReadOnlyViolation):
            g.check("apigateway", "GetApiKeys", {"includeValues": True})
        for op, p in (("GetConnection", {"Name": "n"}), ("GetConnections", {})):
            with self.assertRaises(ReadOnlyViolation):
                g.check("glue", op, p)                                   # HidePassword missing
            with self.assertRaises(ReadOnlyViolation):
                g.check("glue", op, {**p, "HidePassword": False})
            g.check("glue", op, {**p, "HidePassword": True})

    def test_data_plane_services_refused(self):
        g = Guard({("rds-data", "ExecuteStatement"), ("bedrock-runtime", "InvokeModel"), ("ebs", "GetSnapshotBlock")})
        for svc, op in sorted(g.allow - set(G.ACCESS_OPS)):
            self.assertFalse(g.is_allowed(svc, op))
        self.assertTrue(set(G.HARD_DENY_SERVICES) <= set(botocore.session.Session().get_available_services()))

    def test_worker_poll_and_payload_reads_refused(self):
        for svc, op in (("stepfunctions", "GetActivityTask"), ("stepfunctions", "GetExecutionHistory"),
                        ("ssm", "GetCommandInvocation"), ("lambda", "GetLayerVersionByArn"),
                        ("gamelift", "GetComputeAccess"), ("appsync", "ListApiKeys")):
            self.assertIsNotNone(G.hard_denied(svc, op), f"{svc}:{op}")

    def test_refused_before_signing_through_a_client(self):
        g = Guard({("secretsmanager", "ListSecrets")})
        c = client("secretsmanager", g)
        with Stubber(c) as st:
            st.add_response("list_secrets", {"SecretList": []})
            self.assertEqual(c.list_secrets()["SecretList"], [])
            with self.assertRaises(ReadOnlyViolation):
                c.get_secret_value(SecretId="x")
            st.assert_no_pending_responses()


class TestGates(unittest.TestCase):
    def test_gates_default_off_and_unknown_gate_rejected(self):
        g = Guard()
        self.assertEqual(g.gates, {k: False for k in G.GATES})
        self.assertEqual(g.enabled_gates(), [])
        with self.assertRaises(ValueError):
            Guard(gates={"allow_everything": True})
        on = Guard(gates={"allow_reports": True, "deep_cloudcontrol": True, "cost_evidence": True})
        self.assertEqual(on.enabled_gates(), ["--allow-reports", "--deep cloudcontrol", "--cost-evidence"])

    def test_report_starters_need_allow_reports(self):
        for g in (Guard(), Guard(set(G.REPORT_OPS))):
            for svc, op in G.REPORT_OPS:
                self.assertFalse(g.is_allowed(svc, op), f"{svc}:{op}")
        for g in (Guard(gates={"allow_reports": True}), Guard(allow_reports=True)):
            for svc, op in G.REPORT_OPS:
                self.assertTrue(g.is_allowed(svc, op), f"{svc}:{op}")

    def test_cloudcontrol_get_resource_needs_deep_gate(self):
        allow = {("cloudcontrol", "GetResource"), ("cloudcontrol", "ListResources")}
        g = Guard(allow)
        self.assertFalse(g.is_allowed("cloudcontrol", "GetResource"))
        self.assertTrue(g.is_allowed("cloudcontrol", "ListResources"))
        self.assertTrue(Guard(allow, gates={"deep_cloudcontrol": True}).is_allowed("cloudcontrol", "GetResource"))

    def test_cost_explorer_gate_and_budget(self):
        allow = {("ce", "GetCostAndUsage")}
        self.assertFalse(Guard(allow).is_allowed("ce", "GetCostAndUsage"))
        g = Guard(allow, gates={"cost_evidence": True, "cost_budget": 2})
        c = client("ce", g)
        resp = {"ResultsByTime": [], "DimensionValueAttributes": []}
        params = {"TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"}, "Granularity": "MONTHLY",
                  "Metrics": ["UnblendedCost"]}
        with Stubber(c) as st:
            st.add_response("get_cost_and_usage", resp, params)
            st.add_response("get_cost_and_usage", resp, params)
            c.get_cost_and_usage(**params)
            c.get_cost_and_usage(**params)
            with self.assertRaises(ReadOnlyViolation) as cm:
                c.get_cost_and_usage(**params)
            self.assertIn("budget", str(cm.exception))
        self.assertEqual(g.cost_used, 2)
        self.assertTrue(g.is_allowed("ce", "GetCostAndUsage"), "is_allowed never spends the budget")
        self.assertEqual(Guard(allow, gates={"cost_evidence": True}).cost_budget, G.COST_BUDGET_DEFAULT)

    def test_resource_explorer_list_resources_needs_active_index(self):
        allow = {("resource-explorer-2", "ListResources"), ("resource-explorer-2", "ListIndexes"),
                 ("resource-explorer-2", "Search")}
        g = Guard(allow)
        mine, other, eu = client("resource-explorer-2", g), client("resource-explorer-2", g, OTHER), \
            client("resource-explorer-2", g, region="eu-west-1")
        with Stubber(mine) as st, Stubber(other), Stubber(eu):
            with self.assertRaises(ReadOnlyViolation):
                mine.list_resources()
            g.note_active_index(ACCT, "us-east-1")
            st.add_response("list_resources", {"Resources": []})
            self.assertEqual(mine.list_resources()["Resources"], [])
            for c in (other, eu):                    # another account, another Region: still refused
                with self.assertRaises(ReadOnlyViolation):
                    c.list_resources()
            with self.assertRaises(ReadOnlyViolation):  # Search: never
                mine.search(QueryString="*")
        self.assertTrue(g.is_allowed("resource-explorer-2", "ListResources", ACCT, "us-east-1"))
        self.assertFalse(g.is_allowed("resource-explorer-2", "ListResources", None, "us-east-1"))
        self.assertFalse(g.is_allowed("resource-explorer-2", "Search", ACCT, "us-east-1"))

    def test_unbound_client_never_passes_the_index_gate(self):
        g = Guard({("resource-explorer-2", "ListResources")})
        g.note_active_index(ACCT, "us-east-1")
        c = client("resource-explorer-2", g, account=None)
        with Stubber(c):
            with self.assertRaises(ReadOnlyViolation):
                c.list_resources()

    def test_s3_objects_refused_without_a_trail_scope(self):
        g = Guard({("s3", "ListObjectsV2"), ("s3", "GetObject")}, gates={k: True for k in G.GATES})
        self.assertFalse(g.is_allowed("s3", "ListObjectsV2"))
        self.assertFalse(g.is_allowed("s3", "GetObject"))

    def test_legacy_constructor_still_works(self):
        g = Guard({("ec2", "DescribeVpcs")}, True)
        self.assertTrue(g.allow_reports and g.gates["allow_reports"])
        self.assertTrue(g.is_allowed("ec2", "DescribeVpcs"))


if __name__ == "__main__":
    unittest.main()
