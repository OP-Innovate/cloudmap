"""Redaction rules added in W1 (core.md §6 item 15 and the secret-bearing reads found while completing the
hard-deny list): SNS email/SMS endpoints (keyed fingerprint), CloudFormation parameters, ECS environment values,
Elastic Beanstalk environment properties, Glue connection passwords, API Gateway key values, SNS device tokens,
URLs with embedded credentials. Unit level; the end-to-end grep is test_core_sec_canary."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import json
import threading
import unittest

import botocore.session

from cloudmap.scan.engine.redact import MARKER_PREFIX, Redactor

R = Redactor(b"cmap-test-fp-key")
EMAIL, PHONE, SECRET = "jane.doe+prod@corp.example.com", "+15550109876", "s3cr3t-value-0123456789"


def out_shape(service, op):
    return botocore.session.Session().get_service_model(service).operation_model(op).output_shape


def red(body, service, op):
    return R.redact(json.loads(json.dumps(body)), service, op, out_shape(service, op))


def marker_attrs(m: str) -> dict:
    import reader
    p = reader.parse_marker(m)
    assert p is not None, m
    return p


class TestSNS(unittest.TestCase):
    def test_email_and_sms_endpoints_are_fingerprinted_arns_kept(self):
        q = "arn:aws:sqs:us-east-1:111122223333:orders"
        subs = [{"Protocol": "email", "Endpoint": EMAIL, "TopicArn": "t"},
                {"Protocol": "sms", "Endpoint": PHONE, "TopicArn": "t"},
                {"Protocol": "email-json", "Endpoint": EMAIL, "TopicArn": "t"},
                {"Protocol": "sqs", "Endpoint": q, "TopicArn": "t"}]
        for op in ("ListSubscriptions", "ListSubscriptionsByTopic"):
            got = red({"Subscriptions": subs}, "sns", op)["Subscriptions"]
            self.assertEqual(got[3]["Endpoint"], q, "non-PII endpoints stay: edges need them")
            for s in got[:3]:
                self.assertTrue(s["Endpoint"].startswith(MARKER_PREFIX), s)
            p = marker_attrs(got[0]["Endpoint"])
            self.assertEqual((p["kind"], p["rule_id"], p["attrs"].get("pii")), ("pii", "sns.subscription_endpoint", "email"))
            self.assertNotIn("domain", p["attrs"], "keyed fingerprint only")
            self.assertEqual(marker_attrs(got[1]["Endpoint"])["attrs"].get("pii"), "phone")
            self.assertNotIn("corp.example.com", json.dumps(got))
        # same value -> same keyed fingerprint (joins stay possible without the value)
        a = red({"Subscriptions": subs[:1]}, "sns", "ListSubscriptions")["Subscriptions"][0]["Endpoint"]
        self.assertEqual(a, red({"Subscriptions": subs[:1]}, "sns", "ListSubscriptionsByTopic")["Subscriptions"][0]["Endpoint"])

    def test_subscription_attributes(self):
        got = red({"Attributes": {"Protocol": "sms", "Endpoint": PHONE, "Owner": "111122223333"}},
                  "sns", "GetSubscriptionAttributes")["Attributes"]
        self.assertTrue(got["Endpoint"].startswith(MARKER_PREFIX))
        self.assertEqual(got["Owner"], "111122223333")
        keep = red({"Attributes": {"Protocol": "lambda", "Endpoint": "arn:aws:lambda:us-east-1:1:function:f"}},
                   "sns", "GetSubscriptionAttributes")["Attributes"]
        self.assertEqual(keep["Endpoint"], "arn:aws:lambda:us-east-1:1:function:f")

    def test_device_tokens_and_platform_credentials(self):
        got = red({"Endpoints": [{"EndpointArn": "e", "Attributes": {"Token": SECRET, "Enabled": "true"}}]},
                  "sns", "ListEndpointsByPlatformApplication")
        self.assertNotIn(SECRET, json.dumps(got))
        self.assertEqual(got["Endpoints"][0]["Attributes"]["Enabled"], "true")
        self.assertNotIn(SECRET, json.dumps(red({"Attributes": {"PlatformCredential": SECRET}}, "sns",
                                                "GetPlatformApplicationAttributes")))


class TestCloudFormation(unittest.TestCase):
    def test_parameters_everywhere(self):
        cases = [("DescribeStacks", {"Stacks": [{"StackName": "s", "CreationTime": "2026-01-01T00:00:00Z",
                                                 "StackStatus": "CREATE_COMPLETE",
                                                 "Parameters": [{"ParameterKey": "K", "ParameterValue": SECRET}]}]}),
                 ("DescribeStackSet", {"StackSet": {"Parameters": [{"ParameterKey": "K", "ParameterValue": SECRET}]}}),
                 ("DescribeStackInstance", {"StackInstance": {"ParameterOverrides": [
                     {"ParameterKey": "K", "ParameterValue": SECRET}]}}),
                 ("DescribeChangeSet", {"Parameters": [{"ParameterKey": "K", "ParameterValue": SECRET}]}),
                 ("GetTemplateSummary", {"Parameters": [{"ParameterKey": "K", "DefaultValue": SECRET}]})]
        for op, body in cases:
            got = json.dumps(red(body, "cloudformation", op))
            self.assertNotIn(SECRET, got, op)
            self.assertIn('"K"', got, f"{op}: parameter names stay")


class TestEnvironmentValues(unittest.TestCase):
    def test_ecs_task_definition_and_task_overrides(self):
        td = {"taskDefinition": {"containerDefinitions": [{"name": "app", "environment": [
            {"name": "API_KEY", "value": SECRET}]}]}}
        got = red(td, "ecs", "DescribeTaskDefinition")   # botocore marks the list sensitive: names go too
        self.assertNotIn(SECRET, json.dumps(got))
        self.assertEqual(got["taskDefinition"]["containerDefinitions"][0]["name"], "app")
        self.assertNotIn(SECRET, json.dumps(R.redact(td, "ecs", "DescribeTaskDefinition")), "pattern rule, no shape")
        tasks = {"tasks": [{"overrides": {"containerOverrides": [{"name": "app", "environment": [
            {"name": "API_KEY", "value": SECRET}]}]}}]}
        self.assertNotIn(SECRET, json.dumps(red(tasks, "ecs", "DescribeTasks")))

    def test_environment_shaped_fields_of_any_service(self):
        for svc, op, body in (
                ("amplify", "GetApp", {"app": {"name": "a", "environmentVariables": {"KEY": SECRET}}}),
                ("sagemaker", "DescribeModel", {"ModelName": "a", "PrimaryContainer": {"Environment": {"KEY": SECRET}}}),
                ("codepipeline", "GetPipeline", {"pipeline": {"name": "a", "stages": [{"name": "s", "actions": [
                    {"name": "x", "environmentVariables": [{"name": "KEY", "value": SECRET}]}]}]}}),
                ("apigateway", "GetStages", {"item": [{"stageName": "a", "variables": {"KEY": SECRET}}]})):
            got = json.dumps(red(body, svc, op))
            self.assertNotIn(SECRET, got, svc)
            self.assertIn('"KEY"', got, svc)
        mwaa = {"Environment": {"Name": "prod", "Status": "AVAILABLE"}}     # a structure, not variables: kept
        self.assertEqual(red(mwaa, "mwaa", "GetEnvironment"), mwaa)

    def test_elastic_beanstalk_environment_properties_only(self):
        body = {"ConfigurationSettings": [{"OptionSettings": [
            {"Namespace": "aws:elasticbeanstalk:application:environment", "OptionName": "DB_PASSWORD", "Value": SECRET},
            {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "InstanceType", "Value": "t3.small"}]}]}
        got = red(body, "elasticbeanstalk", "DescribeConfigurationSettings")
        opts = got["ConfigurationSettings"][0]["OptionSettings"]
        self.assertNotIn(SECRET, json.dumps(got))
        self.assertEqual(opts[0]["OptionName"], "DB_PASSWORD")
        self.assertEqual(opts[1]["Value"], "t3.small")


class TestCredentialsInConfig(unittest.TestCase):
    def test_glue_connection_password(self):
        one = {"Connection": {"Name": "c", "ConnectionProperties": {"USERNAME": "u", "PASSWORD": SECRET,
                                                                    "JDBC_CONNECTION_URL": "jdbc:x"}}}
        got = red(one, "glue", "GetConnection")
        self.assertNotIn(SECRET, json.dumps(got))
        self.assertEqual(got["Connection"]["ConnectionProperties"]["JDBC_CONNECTION_URL"], "jdbc:x")
        many = {"ConnectionList": [one["Connection"]]}
        self.assertNotIn(SECRET, json.dumps(red(many, "glue", "GetConnections")))

    def test_api_gateway_key_values(self):
        self.assertNotIn(SECRET, json.dumps(red({"items": [{"id": "k1", "value": SECRET}]}, "apigateway", "GetApiKeys")))
        self.assertNotIn(SECRET, json.dumps(red({"id": "k1", "value": SECRET}, "apigateway", "GetApiKey")))

    def test_url_with_embedded_credentials_anywhere(self):
        url = f"https://deploy:{SECRET}@git.example.com/repo.git"
        got = R.redact({"Tags": [{"Key": "repo", "Value": url}], "Plain": "https://git.example.com/repo.git"}, "x", "y")
        self.assertNotIn(SECRET, json.dumps(got))
        self.assertEqual(marker_attrs(got["Tags"][0]["Value"])["rule_id"], "value.url_credentials")
        self.assertEqual(got["Plain"], "https://git.example.com/repo.git")
        self.assertNotIn(SECRET, R.redact_text(f"error fetching {url}: 403"))


class TestKMS(unittest.TestCase):
    def test_grant_encryption_context_values_fingerprinted_keys_kept(self):
        src = "arn:aws:rds:us-east-1:111122223333:db:orders"
        grant = {"GrantId": "g1", "GranteePrincipal": "arn:aws:iam::111122223333:role/app", "Operations": ["Decrypt"],
                 "Constraints": {"EncryptionContextSubset": {"tenant": SECRET}, "EncryptionContextEquals": {"aws:rds:db-id": SECRET},
                                 "SourceArn": src}}
        got = red({"Grants": [grant]}, "kms", "ListGrants")["Grants"][0]
        self.assertNotIn(SECRET, json.dumps(got))
        c = got["Constraints"]
        self.assertEqual(marker_attrs(c["EncryptionContextSubset"]["tenant"])["rule_id"], "kms.grant_encryption_context")
        self.assertEqual(list(c["EncryptionContextEquals"]), ["aws:rds:db-id"], "keys stay")
        self.assertEqual((c["SourceArn"], got["GranteePrincipal"]), (src, grant["GranteePrincipal"]), "the edges need these")
        self.assertNotIn(SECRET, json.dumps(red({"Grants": [grant]}, "kms", "ListRetirableGrants")), "the same grant entries")
        # a grant token comes back from CreateGrant only (a write the guard refuses), never from ListGrants
        self.assertNotIn("GrantToken", out_shape("kms", "ListGrants").members["Grants"].member.members)


class TestS3Acl(unittest.TestCase):
    def test_names_and_emails_redacted_ids_and_groups_kept(self):
        cid, other = "a" * 64, "b" * 64
        body = {"Owner": {"DisplayName": "jane.doe", "ID": cid},
                "Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": other, "DisplayName": "partner-root"}, "Permission": "READ"},
                           {"Grantee": {"Type": "AmazonCustomerByEmail", "EmailAddress": EMAIL}, "Permission": "WRITE"},
                           {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}
        got = red(body, "s3", "GetBucketAcl")
        for x in ("jane.doe", "partner-root", EMAIL, "corp.example.com"):
            self.assertNotIn(x, json.dumps(got))
        self.assertEqual((got["Owner"]["ID"], got["Grants"][0]["Grantee"]["ID"]), (cid, other))
        self.assertEqual(got["Grants"][2]["Grantee"]["URI"], "http://acs.amazonaws.com/groups/global/AllUsers")
        self.assertEqual(marker_attrs(got["Grants"][1]["Grantee"]["EmailAddress"])["kind"], "pii")
        lb = red({"Buckets": [], "Owner": {"DisplayName": "jane.doe", "ID": cid}}, "s3", "ListBuckets")
        self.assertEqual((lb["Owner"]["ID"], lb["Owner"]["DisplayName"].startswith(MARKER_PREFIX)), (cid, True))


class TestLoadBalancerRules(unittest.TestCase):
    def test_rule_conditions_and_actions(self):
        acts = [{"Type": "authenticate-oidc", "Order": 1, "AuthenticateOidcConfig": {
                    "Issuer": "https://idp.example.com", "ClientId": "app", "ClientSecret": SECRET}},
                {"Type": "jwt-validation", "JwtValidationConfig": {"Issuer": "https://idp.example.com", "AdditionalClaims": [
                    {"Format": "single-string", "Name": "email", "Values": [EMAIL]}]}},
                {"Type": "fixed-response", "FixedResponseConfig": {"StatusCode": "503", "MessageBody": f"call {PHONE}"}},
                {"Type": "redirect", "RedirectConfig": {"Protocol": "HTTPS", "Host": "#{host}", "Query": "#{query}"}}]
        conds = [{"Field": "http-header", "HttpHeaderConfig": {"HttpHeaderName": "X-Origin-Verify", "Values": [SECRET],
                                                               "RegexValues": [f"^{SECRET}$"]}},
                 {"Field": "http-header", "RegexValues": [f"^{SECRET}$"]},
                 {"Field": "query-string", "QueryStringConfig": {"Values": [{"Key": "token", "Value": SECRET}]}},
                 {"Field": "host-header", "Values": ["app.example.com"], "HostHeaderConfig": {"Values": ["app.example.com"]}},
                 {"Field": "source-ip", "SourceIpConfig": {"Values": ["203.0.113.0/24"]}}]
        rewrite = [{"Type": "url-rewrite", "UrlRewriteConfig": {"Rewrites": [{"Regex": "^/api/(.*)$", "Replace": f"/v1/$1?key={SECRET}"}]}}]
        got = json.dumps(red({"Rules": [{"RuleArn": "r", "Priority": "1", "Conditions": conds, "Actions": acts, "Transforms": rewrite}]},
                             "elbv2", "DescribeRules"))
        for v in (SECRET, EMAIL, PHONE):
            self.assertNotIn(v, got)
        for keep in ("X-Origin-Verify", "token", "app.example.com", "203.0.113.0/24", "https://idp.example.com", "#{query}", "^/api/(.*)$"):
            self.assertIn(keep, got)
        got = json.dumps(red({"Listeners": [{"ListenerArn": "l", "DefaultActions": acts}]}, "elbv2", "DescribeListeners"))
        for v in (SECRET, EMAIL, PHONE):
            self.assertNotIn(v, got)


class TestThreadSafety(unittest.TestCase):
    def test_no_per_call_state_on_the_redactor(self):
        """Workers share one Redactor (W1 item 1): a call's service must not leak into another's walk."""
        r = Redactor(b"k")
        org_shape = out_shape("organizations", "ListAccounts")
        errors = []

        def org():
            for _ in range(200):
                got = r.redact({"Accounts": [{"Name": "prod-account", "Email": EMAIL}]}, "organizations",
                               "ListAccounts", org_shape)
                if got["Accounts"][0]["Name"] != "prod-account":
                    errors.append("account name redacted")

        def other():
            for _ in range(200):
                r.redact({"X": "y"}, "sns", "ListTopics")

        ts = [threading.Thread(target=f) for f in (org, other, org, other)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(errors, [])
        self.assertFalse(hasattr(r, "_svc"))


if __name__ == "__main__":
    unittest.main()
