"""Fixture estate: builds in moto, deterministic, planted secrets really come back from moto read APIs.

Run (fake creds, moto only):
    cd POC/scanner && env AWS_ACCESS_KEY_ID=testing AWS_SECRET_ACCESS_KEY=testing AWS_SESSION_TOKEN=testing \
      AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true CMAP_OFFLINE=1 \
      SP/motoenv/bin/python -m unittest discover -s tests -p 'test_fx_*.py' -v
"""
from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import unittest

for k, v in (("AWS_ACCESS_KEY_ID", "testing"), ("AWS_SECRET_ACCESS_KEY", "testing"), ("AWS_SESSION_TOKEN", "testing"),
             ("AWS_CONFIG_FILE", "/dev/null"), ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null"),
             ("AWS_EC2_METADATA_DISABLED", "true"), ("CMAP_OFFLINE", "1")):
    os.environ[k] = v
os.environ.pop("AWS_PROFILE", None)
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/scan (fixtures)
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "src"))

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from fixtures import estate as E  # noqa: E402

HERE = Path(__file__).resolve().parent


def _client(acct, svc, region="us-east-1"):
    return E._B(None).c(acct, svc, region)


class TestEstate(unittest.TestCase):
    """Two in-process builds on fresh moto state (a build takes ~30 s): the first is kept for comparison
    (determinism), the second stays live for the read-back tests."""

    @classmethod
    def setUpClass(cls):
        with mock_aws():
            cls.first = E.build()
            cls.first_sig = E.signature(cls.first)
        cls.mock = mock_aws()
        cls.mock.start()
        cls.info = E.build()
        cls.sig = E.signature(cls.info)

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_org_matches_sample(self):
        info, sig = self.info, self.sig
        assert info.sample_ids
        assert info.org_id == E.ORG and info.root_id == E.ROOT
        assert info.accounts == {a: n for a, (n, _, _) in E.ACCOUNTS.items()}
        assert sig["org"]["accounts"] == sorted([a, n] for a, (n, _, _) in E.ACCOUNTS.items())
        assert sorted(info.ous) == ["Infrastructure", "Sandbox", "Security", "Workloads"]
        assert info.ous == {name: oid for name, oid in E.OU.values()}
        pol = dict((n, t) for n, t in sig["org"]["policies"])
        assert pol["region-deny"] == [E.ROOT]
        assert sorted(pol["deny-leave-org"]) == sorted([E.OU["sec"][1], E.OU["infra"][1]])
        assert info.policies["region-deny"] == E.POLICY_IDS["region-deny"]
        for acct, (_, ou, _) in E.ACCOUNTS.items():
            assert info.account_ou[acct] == (E.OU[ou][1] if ou else E.ROOT)

    def test_readonly_role_assumable_in_every_account(self):
        info, _ = self.info, self.sig
        mgmt = E.management_session(info)
        assert mgmt.client("sts").get_caller_identity()["Account"] == E.MGMT
        for acct, arn in info.role_arns.items():
            assert arn == f"arn:aws:iam::{acct}:role/cloudmap-readonly"
            c = mgmt.client("sts").assume_role(RoleArn=arn, RoleSessionName="cmap-test")["Credentials"]
            s = boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                      aws_session_token=c["SessionToken"], region_name="us-east-1")
            assert s.client("sts").get_caller_identity()["Account"] == acct
            role = s.client("iam").get_role(RoleName="cloudmap-readonly")["Role"]
            assert f"arn:aws:iam::{E.MGMT}:root" in json.dumps(role["AssumeRolePolicyDocument"])

    def test_runtime_gaps_are_exactly_the_documented_ones(self):
        info, _ = self.info, self.sig
        assert set(info.gaps) == set(E.KNOWN_RUNTIME_GAPS)
        doc = (HERE / "fixtures" / "MOTO_GAPS.md").read_text()
        for g in E.KNOWN_RUNTIME_GAPS:
            assert f"`{g}`" in doc, g

    def test_network_shape(self):
        info, sig = self.info, self.sig
        net = sig[E.NET]
        assert sorted(n for n, _ in net["vpcs"]) == ["egress-vpc", "inspection-vpc"]
        tgw = {d: (t, a) for d, t, a in net["tgw_routes"]}
        assert tgw["10.0.4.0/22"][1] == "att-inspection"
        assert tgw["0.0.0.0/0"][1] == "att-egress"
        assert tgw["10.50.0.0/16"][1] == "att-vpn"
        owners = {n: o for n, _, o in net["tgw_attachments"]}
        assert owners == {"att-shared": E.SHARED, "att-inspection": E.NET, "att-egress": E.NET, "att-prod": E.PROD,
                          "att-dev": E.DEV, "att-vpn": E.NET}
        prod_rt = next(r for r in sig[E.PROD]["rtbs"] if r[0] == "prod-rt")
        assert ["0.0.0.0/0", "GatewayId"] in prod_rt[3] and ["10.0.0.0/8", "TransitGatewayId"] in prod_rt[3]
        assert prod_rt[2] == 5
        mgmt_main = [r for r in sig[E.MGMT]["rtbs"] if r[1] == "default"]
        assert any(["0.0.0.0/0", "GatewayId"] in r[3] for r in mgmt_main)
        # default VPC only in management us-east-1, with one subnet; nothing in eu-west-1; no orphan NACLs
        for acct in E.ACCOUNTS:
            assert sig[acct]["eu_vpcs"] == 0
            vpc_names = {n for n, _ in sig[acct]["vpcs"]}
            assert ("default" in vpc_names) == (acct == E.MGMT)
            assert len(sig[acct]["nacls"]) == len(sig[acct]["vpcs"])
        assert [s for s in sig[E.MGMT]["subnets"]] == [["", "172.31.0.0/20", "us-east-1a", "default"]]
        sgs = {g[0] for g in sig[E.PROD]["sgs"]}
        assert {"web-alb-sg", "app-sg", "orders-db-sg"} <= sgs
        assert sig[E.PROD]["instances"] == ["app-1", "app-2"] and sig[E.MGMT]["instances"] == ["legacy-ad"]
        ec2 = _client(E.NET, "ec2")
        vgw = ec2.describe_vpn_gateways()["VpnGateways"][0]
        assert vgw["VpcAttachments"][0]["State"] == "detached"
        assert ec2.describe_nat_gateways()["NatGateways"][0]["NatGatewayAddresses"][0]["AllocationId"] == info.ids["eip"]

    def test_data_iam_dns_shape(self):
        info, sig = self.info, self.sig
        assert sig[E.SHARED]["buckets"] == ["artifacts", "datalake"] and sig[E.LOG]["buckets"] == ["org-trail-logs"]
        s3 = _client(E.SHARED, "s3")
        pol = json.loads(s3.get_bucket_policy(Bucket="artifacts")["Policy"])
        perim = next(st for st in pol["Statement"] if st["Sid"] == "NetworkPerimeter")
        assert perim["Effect"] == "Deny" and perim["Condition"]["StringNotEqualsIfExists"]["aws:SourceVpce"] == info.ids["vpce"]
        assert s3.get_public_access_block(Bucket="artifacts")["PublicAccessBlockConfiguration"]["RestrictPublicBuckets"]
        log = _client(E.LOG, "s3")
        assert log.get_object_lock_configuration(Bucket="org-trail-logs")["ObjectLockConfiguration"]["Rule"]["DefaultRetention"]["Mode"] == "COMPLIANCE"
        assert log.get_bucket_versioning(Bucket="org-trail-logs")["Status"] == "Enabled"
        enc = log.get_bucket_encryption(Bucket="org-trail-logs")["ServerSideEncryptionConfiguration"]["Rules"][0]
        assert enc["ApplyServerSideEncryptionByDefault"]["KMSMasterKeyID"] == info.ids["kms:trail"]
        trail = _client(E.MGMT, "cloudtrail").describe_trails()["trailList"][0]
        assert trail["IsOrganizationTrail"] and trail["S3BucketName"] == "org-trail-logs"
        assert {a: sig[a]["gd"] for a in E.ACCOUNTS} == {a: (0 if a == E.PROD else 1) for a in E.ACCOUNTS}
        ci = _client(E.PROD, "iam").get_role(RoleName="ci-deploy")["Role"]["AssumeRolePolicyDocument"]
        cond = json.dumps(ci)
        assert "token.actions.githubusercontent.com:aud" in cond and ":sub" not in cond
        assert ("OrganizationAccountAccessRole", "/") in [tuple(r) for r in sig[E.SBX]["roles"]]
        for acct in (E.LOG, E.AUDIT, E.NET, E.SHARED, E.PROD, E.DEV):
            assert "OrganizationAccountAccessRole" not in [r[0] for r in sig[acct]["roles"]]
        zones = {z[0]: z for z in sig[E.SHARED]["zones"]}
        assert ["app.example.com.", "A"] in zones["example.com."][2]
        assert zones["s3.us-east-1.amazonaws.com."][1] is True
        sso = _client(E.MGMT, "sso-admin")
        for acct in (E.PROD, E.DEV, E.SBX):
            assert sso.list_account_assignments(InstanceArn=info.ids["sso:instance"], AccountId=acct,
                                                PermissionSetArn=info.ids["sso:permission_set"])["AccountAssignments"]

    def test_tier_b_services_exist(self):
        info, _ = self.info, self.sig
        q = _client(E.PROD, "sqs").get_queue_attributes(QueueUrl=info.ids["sqs:url"], AttributeNames=["Policy"])
        assert info.roles["app"] in q["Attributes"]["Policy"]
        assert _client(E.PROD, "sns").get_topic_attributes(TopicArn=info.ids["sns:arn"])["Attributes"]["TopicArn"]
        assert _client(E.PROD, "dynamodb").describe_table(TableName="sessions")["Table"]["TableArn"] == info.ids["ddb:arn"]

    def test_every_planted_secret_is_returned_by_moto(self):
        """The redaction test greps the inventory for info.secrets / secret_wire_forms: each must be on the wire."""
        info, _ = self.info, self.sig
        seen = {}
        for k in ("app-1", "app-2", "dev-app"):
            acct = E.DEV if k == "dev-app" else E.PROD
            ud = _client(acct, "ec2").describe_instance_attribute(InstanceId=info.ids["i:" + k], Attribute="userData")["UserData"]["Value"]
            label = f"ec2.user_data:{k}"
            assert ud in info.secret_wire_forms[label]
            assert info.secrets[label] in base64.b64decode(ud).decode()
            seen[label] = True
        vpn = _client(E.NET, "ec2").describe_vpn_connections()["VpnConnections"][0]
        assert info.secrets["ec2.vpn.pre_shared_key:moto"] in vpn["CustomerGatewayConfiguration"]
        seen["ec2.vpn.pre_shared_key:moto"] = True
        db = _client(E.PROD, "rds").describe_db_instances(DBInstanceIdentifier="orders-db")["DBInstances"][0]
        assert db["MasterUsername"] == info.secrets["rds.master_username:orders-db"]
        assert info.write_only_secrets["rds.master_password:orders-db"] not in json.dumps(db, default=str)
        seen["rds.master_username:orders-db"] = True
        env = _client(E.PROD, "lambda").get_function_configuration(FunctionName="orders-fn")["Environment"]["Variables"]
        assert env["API_TOKEN"] == info.secrets["lambda.environment_value:orders-fn"]
        seen["lambda.environment_value:orders-fn"] = True
        lt = _client(E.PROD, "ec2").describe_launch_template_versions(LaunchTemplateName="app-lt")["LaunchTemplateVersions"][0]
        ud = lt["LaunchTemplateData"]["UserData"]
        assert ud in info.secret_wire_forms["ec2.launch_template.user_data:app-lt"]
        assert info.secrets["ec2.launch_template.user_data:app-lt"] in base64.b64decode(ud).decode()
        seen["ec2.launch_template.user_data:app-lt"] = True
        sec = _client(E.PROD, "secretsmanager").describe_secret(SecretId="orders/db")
        assert sec["Description"] == info.secrets["secretsmanager.description:orders/db"]
        seen["secretsmanager.description:orders/db"] = True
        org = _client(E.MGMT, "organizations")
        emails = {a["Name"]: a["Email"] for a in org.list_accounts()["Accounts"]}
        for acct, (name, _, _) in E.ACCOUNTS.items():
            assert emails[name] == info.secrets[f"org.account_email:{name}"]
            seen[f"org.account_email:{name}"] = True
        assert org.describe_organization()["Organization"]["MasterAccountEmail"] == info.secrets["org.account_email:management"]
        assert set(seen) == set(info.secrets), "every secret label must be verified here"
        assert all(len(s) >= 12 for s in info.all_secret_strings())

    def test_deterministic_in_process(self):
        self.assertEqual(self.first_sig, self.sig)
        self.assertEqual(self.first.ids, self.info.ids)
        self.assertEqual(self.first.secrets, self.info.secrets)
        self.assertEqual(self.first.role_arns, self.info.role_arns)
        self.assertEqual(self.first.roles, self.info.roles)


if __name__ == "__main__":
    unittest.main()
