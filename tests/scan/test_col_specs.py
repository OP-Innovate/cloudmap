"""Spec loader tests (collectors.md section 2): every spec under test_col_data/specs (test-only) and
collectors/curated/specs (production) is loaded, validated against the botocore model and scanned against a small
in-process moto estate; configuration shape, uid/ARN, supplementary statuses and declared edges are checked.
Also: the Python-vs-YAML parity proof (RAM share, RDS instance), the guard allowlist, and the loader behaviours
(optional/on_error, absent_codes, summarize, per-call region)."""
from __future__ import annotations

import base64
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from test_cur__driver import Ctx, Driver, paths  # noqa: F401  (sets fake creds first)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from cloudmap.scan.collectors.base import Call, CallError, load_collectors  # noqa: E402
from cloudmap.scan.collectors.curated import spec_loader as SL  # noqa: E402
from cloudmap.scan.collectors.curated.data import DBInstance  # noqa: E402
from cloudmap.scan.collectors.curated.ram import ResourceShare  # noqa: E402
from cloudmap.scan.edges.base import ResourceIndex  # noqa: E402
from cloudmap.scan.edges.declared import DeclaredEdgeExtractor, EXTRACTORS  # noqa: E402
from cloudmap.scan.edges._common import mkuid  # noqa: E402
from cloudmap.scan.engine.guard import Guard  # noqa: E402
from cloudmap.scan.engine.redact import Redactor  # noqa: E402
from cloudmap.scan.engine.scan import ScanOptions, run_scan, spec_redact_rules  # noqa: E402
from fixtures import estate as E  # noqa: E402
import test_core__env as env  # noqa: E402

ACCT, R = "123456789012", "us-east-1"
TEST_SPECS = Path(__file__).resolve().parent / "test_col_data" / "specs"
ROLE = "arn:aws:iam::222200000005:role/app-role"

# Per type: configuration paths that must be present, supplementary keys with their statuses, fields moto lacks
# (poc/scanner/fixtures/MOTO_GAPS.md style: listed, never a failure), and the declared edges expected.
EXPECT = {
    "AWS::SQS::Queue": {
        "config": {"/QueueUrl", "/Attributes", "/Attributes/QueueArn"},
        "supplementary": {"sqs:GetQueueAttributes": "ok", "sqs:ListQueueTags": "ok"},
        "expected_missing": {"/Attributes/KmsMasterKeyId"},
        "edges": {("dead_letter_to", "orders-events-dlq"), ("grants_access", "orders-events")},   # (rel, dst queue)
    },
    "AWS::RAM::ResourceShare": {"config": {"/resourceShareArn", "/name"},
                                # moto gap: ListResources/ListPrincipals answer 404 (recorded as status error, same as the Python collector)
                                "supplementary": {"ram:ListResources": "error", "ram:ListPrincipals": "error"},
                                "expected_missing": set(), "edges": set()},
    "AWS::RDS::DBInstance": {"config": {"/DBInstanceIdentifier", "/DBInstanceArn"}, "supplementary": {},
                             "expected_missing": {"/DbiResourceId"}, "edges": set()},
}


def pdoc(*s):
    return json.dumps({"Version": "2012-10-17", "Statement": list(s)})


def build_estate():
    ec2 = boto3.client("ec2", region_name=R)
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    sa = ec2.create_subnet(VpcId=vpc, CidrBlock="10.1.0.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
    sb = ec2.create_subnet(VpcId=vpc, CidrBlock="10.1.1.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
    rds = boto3.client("rds", region_name=R)
    rds.create_db_subnet_group(DBSubnetGroupName="orders-db-subnets", DBSubnetGroupDescription="orders", SubnetIds=[sa, sb])
    rds.create_db_instance(DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.medium", Engine="postgres",
                           AllocatedStorage=20, MasterUsername="cmapadmin", MasterUserPassword="not-a-real-pw-123",
                           DBSubnetGroupName="orders-db-subnets", Tags=[{"Key": "Name", "Value": "orders"}])
    sqs = boto3.client("sqs", region_name=R)
    dlq = sqs.create_queue(QueueName="orders-events-dlq")["QueueUrl"]
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    q = sqs.create_queue(QueueName="orders-events", tags={"env": "prod"})["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=q, Attributes={
        "RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 5}),
        "Policy": pdoc({"Sid": "app", "Effect": "Allow", "Principal": {"AWS": ROLE}, "Action": "sqs:SendMessage",
                        "Resource": qarn})})
    ram = boto3.client("ram", region_name=R)
    try:
        tgw = ec2.create_transit_gateway(Description="hub")["TransitGateway"]["TransitGatewayId"]
        ram.create_resource_share(name="tgw-share", resourceArns=[f"arn:aws:ec2:{R}:{ACCT}:transit-gateway/{tgw}"],
                                  principals=["222200000005"], tags=[{"key": "env", "value": "prod"}])
    except Exception:  # noqa: BLE001  (moto gap: scan finds nothing, the parity test then reports it)
        pass


def spec_collectors():
    # build_collectors refuses the proof twins (their types are live Python collectors), so compile them directly
    specs, errors, hooks = SL.load_specs([TEST_SPECS])
    return [SL.SpecCollector(s, hooks.get(s.type)) for s in specs], specs, errors


def row(r):
    return {"type": r.type, "pid": r.provider_id, "cfg": r.configuration, "arn": r.arn, "name": r.name,
            "tags": r.tags, "supp": r.supplementary, "uid_parts": r.uid_parts, "region": r.region,
            "field_status": r.field_status, "attrs": getattr(r, "attrs", None)}


class Replay(Driver):
    """Driver that answers an identical call with the identical response (moto stamps times at each call)."""
    CACHE: dict = {}

    def call(self, collector, c):
        k = (c.service, c.op, c.region, json.dumps(c.params, sort_keys=True))
        if k not in Replay.CACHE:
            Replay.CACHE[k] = super().call(collector, c)
        return Replay.CACHE[k]


class Specs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = mock_aws()
        cls.mock.start()
        build_estate()
        cls.cols, cls.specs, cls.errors = spec_collectors()
        cls.out = {}
        for c in cls.cols:
            if c.type.startswith("Test::"):
                continue
            d = Driver()
            cls.out[c.type] = (d, d.run([c]))

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_all_specs_load(self):
        self.assertEqual(self.errors, [], self.errors)
        self.assertEqual({s.type for s in self.specs}, {"AWS::SQS::Queue", "AWS::RAM::ResourceShare",
                                                        "AWS::RDS::DBInstance", "Test::S3::RoutedBucket"})

    def test_data_driven(self):
        for t, exp in EXPECT.items():
            with self.subTest(type=t):
                d, rows = self.out[t]
                self.assertTrue(rows, f"{t}: nothing collected (log {d.log})")
                for k, r in rows.items():
                    got = paths(r.configuration)
                    missing = {p for p in exp["config"] if p not in got} - exp["expected_missing"]
                    self.assertFalse(missing, f"{t} {r.provider_id}: configuration lacks {missing}")
                    for sk, st in exp["supplementary"].items():
                        self.assertEqual((r.supplementary.get(sk) or {}).get("status"), st, f"{t} {sk}")
                    self.assertTrue(r.arn and r.arn.startswith("arn:"), f"{t} {r.provider_id}: no ARN")
                    self.assertEqual(r.type, t)
                    self.assertTrue(k.startswith(t + "|"))

    def test_sqs_row(self):
        _d, rows = self.out["AWS::SQS::Queue"]
        by = {r.provider_id.rsplit("/", 1)[1]: r for r in rows.values()}
        self.assertEqual(set(by), {"orders-events", "orders-events-dlq"})
        q = by["orders-events"]
        self.assertEqual(q.tags, {"env": "prod"})
        self.assertEqual(q.configuration["QueueUrl"], q.provider_id)
        self.assertTrue(q.arn.endswith(":orders-events"))
        self.assertEqual(q.field_status, {})
        self.assertIn("RedrivePolicy", q.configuration["Attributes"])

    def test_declared_edges(self):
        _d, rows = self.out["AWS::SQS::Queue"]
        recs = [SimpleNamespace(uid=mkuid(r.type, ACCT, R, r.provider_id), type=r.type, account=ACCT, region=R,
                                provider_id=r.provider_id, arn=r.arn, name=r.name, tags=r.tags,
                                configuration=r.configuration, supplementary=r.supplementary, res=r)
                for r in rows.values()]
        ix = ResourceIndex(recs)
        edges = list(DeclaredEdgeExtractor(self.specs).extract(ix))
        got = set()
        for e in edges:
            self.assertTrue(e.evidence_pointer, e)
            dst = ix.by_uid.get(e.dst_uid)
            got.add((e.rel, dst.provider_id.rsplit("/", 1)[1] if dst else e.dst_uid.split("|")[-1]))
        want = EXPECT["AWS::SQS::Queue"]["edges"]
        for rel, who in want:
            self.assertIn((rel, who), got)
        ga = [e for e in edges if e.rel == "grants_access"][0]
        self.assertIn("222200000005", ga.src_uid)
        dl = [e for e in edges if e.rel == "dead_letter_to"]
        self.assertEqual(dl[0].evidence_pointer, "/Attributes/RedrivePolicy/deadLetterTargetArn")
        self.assertIn("grants_access", {e.rel for e in edges})
        self.assertEqual([x.name for x in EXTRACTORS], ["declared"])

    def test_parity_with_python(self):
        """The YAML twins reproduce the Python collectors' rows exactly (configuration, supplementary, uid, ARN...)."""
        for py in (ResourceShare(), DBInstance()):
            with self.subTest(type=py.type):
                py_rows = Replay().run([py])
                spec_rows = Replay().run([next(c for c in self.cols if c.type == py.type)])
                self.assertTrue(py_rows, f"{py.type}: moto estate has no rows (a moto gap, not a parity result)")
                self.assertEqual(sorted(spec_rows), sorted(py_rows))
                for k in py_rows:
                    self.assertEqual(row(spec_rows[k]), row(py_rows[k]), k)
                self.assertEqual(set(py.ops), set(next(c for c in self.cols if c.type == py.type).ops))

    def test_ops_in_guard_allowlist(self):
        cols = self.cols + [c for c in load_collectors(("curated",)) if isinstance(c, SL.SpecCollector)]
        allow = set()
        for c in cols:                                   # compiled exactly as engine/scan.py does
            for op in c.ops:
                allow.add((c.service, op) if isinstance(op, str) else tuple(op))
        g = Guard(allow)
        for c in cols:
            for op in c.ops:
                svc, o = (c.service, op) if isinstance(op, str) else op
                self.assertTrue(g.is_allowed(svc, o), f"{c.type}: {svc}:{o}")
        self.assertFalse(g.is_allowed("sqs", "DeleteQueue"))
        self.assertFalse(g.is_allowed("sqs", "ReceiveMessage"))


# ================================================================== W2: the production specs (collectors.md section 5)
PLANT = "cmapPLANT-w2-0123456789ab"       # must never survive redaction
PLANT_MASTER = "cmapplantcl"


class _Stub:
    """Lets estate.build_w2 run against the single-account moto estate above."""
    roles = {"app": "arn:aws:iam::123456789012:role/app-role"}

    def __init__(self, ids):
        self.ids = ids

    def c(self, acct, svc, region=R):
        return boto3.client(svc, region_name=region)


def build_w2_estate():
    ec2 = boto3.client("ec2", region_name=R)
    sub = next(x for x in ec2.describe_subnets()["Subnets"] if x["CidrBlock"] == "10.1.0.0/24")
    vpc2 = ec2.create_vpc(CidrBlock="10.9.0.0/16")["Vpc"]["VpcId"]
    ids = {"subnet:prod-app-a": sub["SubnetId"], "vpc:prod": sub["VpcId"], "vpc:dev": vpc2, "peer:owner": ACCT}
    E.build_w2(_Stub(ids))
    lt = ec2.describe_launch_templates()["LaunchTemplates"][0]["LaunchTemplateId"]
    boto3.client("autoscaling", region_name=R).create_auto_scaling_group(     # not in estate.py: moto makes ids non-deterministic
        AutoScalingGroupName="app-asg", MinSize=0, MaxSize=1, DesiredCapacity=0, VPCZoneIdentifier=sub["SubnetId"],
        LaunchTemplate={"LaunchTemplateId": lt, "Version": "$Latest"}, Tags=[{"Key": "tier", "Value": "app"}])
    boto3.client("autoscaling", region_name=R).put_lifecycle_hook(
        AutoScalingGroupName="app-asg", LifecycleHookName="drain", LifecycleTransition="autoscaling:EC2_INSTANCE_TERMINATING")
    boto3.client("rds", region_name=R).create_db_cluster(      # not in estate.py: moto stamps restorable times at each read
        DBClusterIdentifier="orders-aurora", Engine="aurora-postgresql", MasterUsername=PLANT_MASTER,
        MasterUserPassword="cmapPLANT-clpw-1234567", DBSubnetGroupName="orders-db-subnets")
    boto3.client("dynamodb", region_name=R).create_table(
        TableName="sessions", BillingMode="PAY_PER_REQUEST", AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}], Tags=[{"Key": "team", "Value": "orders"}])


# config: paths that must exist; supplementary: statuses; expected_missing: moto lacks them (MOTO_GAPS.md style, never a
# failure); arn: False for types AWS gives no ARN; tags: exact tags of the first row.
PROD_EXPECT = {
    "AWS::AutoScaling::AutoScalingGroup": {
        "config": {"/AutoScalingGroupARN", "/AutoScalingGroupName", "/Tags"},
        "supplementary": {"autoscaling:DescribeLifecycleHooks": "ok", "autoscaling:DescribePolicies": "ok",
                          "autoscaling:DescribeScheduledActions": "ok"}, "tags": {"tier": "app"}},
    "AWS::CloudWatch::Alarm": {"config": {"/AlarmArn", "/AlarmName", "/AlarmActions"},
                               "supplementary": {"sns:ListSubscriptionsByTopic": "ok"}},
    "AWS::Config::ConfigurationRecorder": {
        "config": {"/name"}, "supplementary": {"config:DescribeConfigurationRecorderStatus": "ok",
                                               "config:DescribeDeliveryChannels": "ok",
                                               "config:DescribeConfigurationAggregators": "ok"}},
    "AWS::DynamoDB::Table": {"config": {"/TableArn", "/TableName", "/KeySchema"},
                             "supplementary": {"dynamodb:DescribeContinuousBackups": "ok", "dynamodb:DescribeTimeToLive": "ok"},
                             "tags": {"team": "orders"}},
    "AWS::EC2::DHCPOptions": {"config": {"/DhcpOptionsId", "/DhcpConfigurations"}, "supplementary": {}},
    "AWS::EC2::FlowLog": {"config": {"/FlowLogId", "/ResourceId"}, "supplementary": {}},
    "AWS::EC2::LaunchTemplate": {"config": {"/LaunchTemplateId", "/LaunchTemplateName"},
                                 "supplementary": {"ec2:DescribeLaunchTemplateVersions": "ok"}},
    "AWS::EC2::NetworkInterface": {"config": {"/NetworkInterfaceId", "/SubnetId"},
                                   "supplementary": {"ec2:DescribeNetworkInterfaceAttribute": "ok"}},
    "AWS::EC2::VPCPeeringConnection": {"config": {"/VpcPeeringConnectionId", "/RequesterVpcInfo"}, "supplementary": {}},
    "AWS::IAM::AccountSettings": {"config": {"/SummaryMap", "/AccountAliases"}, "arn": False,
                                  # no password policy is "absent", not empty and not a failure
                                  "supplementary": {"iam:GetAccountPasswordPolicy": "absent", "iam:ListAccountAliases": "ok"}},
    "AWS::IAM::Group": {"config": {"/GroupName", "/Arn"}, "supplementary": {}},
    "AWS::IAM::ManagedPolicy": {"config": {"/Arn", "/PolicyName", "/PolicyVersionList"}, "supplementary": {},
                                "expected_missing": {"/PolicyName"}},          # moto omits PolicyName
    "AWS::IAM::ServiceLinkedRole": {"config": {"/RoleName", "/Path"}, "supplementary": {}},
    "AWS::IAM::User": {"config": {"/UserName", "/Arn"}, "tags": {"team": "platform"},
                       "supplementary": {"iam:ListAccessKeys": "ok", "iam:ListMFADevices": "ok", "iam:GetLoginProfile": "absent",
                                         "iam:ListSSHPublicKeys": "ok", "iam:ListSigningCertificates": "ok",
                                         "iam:GetAccessKeyLastUsed": "ok",
                                         "iam:ListServiceSpecificCredentials": "unavailable"}},   # moto: NotImplemented
    "AWS::Lambda::Function": {"config": {"/FunctionName", "/FunctionArn", "/Environment/Variables"},
                              "tags": {"team": "orders"},
                              "supplementary": {"lambda:GetFunctionConfiguration": "ok", "lambda:GetPolicy": "absent",
                                                "lambda:GetFunctionUrlConfig": "absent", "lambda:ListEventSourceMappings": "ok",
                                                "lambda:GetFunctionConcurrency": "ok", "lambda:ListTags": "ok"}},
    "AWS::Logs::MetricFilter": {"config": {"/filterName", "/logGroupName"}, "arn": False, "supplementary": {}},
    "AWS::RDS::DBCluster": {"config": {"/DBClusterIdentifier", "/DBClusterArn"},
                            "supplementary": {"rds:DescribeDBClusterParameters": "not_found"}},   # moto has no default cluster group
    "AWS::SecretsManager::Secret": {"config": {"/ARN", "/Name"},
                                    "supplementary": {"secretsmanager:DescribeSecret": "ok", "secretsmanager:GetResourcePolicy": "ok"}},
    # moto has no such API: the answers are canned (CANNED below)
    "AWS::Account::Region": {"config": {"/RegionName", "/RegionOptStatus"}, "arn": False,
                             "supplementary": {"account:GetRegionOptStatus": "ok"}},
    "AWS::EC2::IPAM": {"config": {"/IpamId", "/IpamArn"}, "supplementary": {}},
    "AWS::EC2::IPAMPool": {"config": {"/IpamPoolId", "/IpamPoolArn"},
                           "supplementary": {"ec2:GetIpamPoolCidrs": "ok", "ec2:GetIpamPoolAllocations": "ok"}},
    "AWS::SecurityHub::Hub": {"config": {"/HubArn"}, "supplementary": {"securityhub:GetEnabledStandards": "ok"}},
    "cloudmap::Inspector2::AccountStatus": {"config": {"/accountId", "/state"}, "arn": False, "supplementary": {}},
    "AWS::AccessAnalyzer::Analyzer": {"config": {"/arn", "/name", "/status"}, "supplementary": {}},
}
COUNT_ONLY = {"AWS::EC2::Snapshot", "AWS::RDS::DBSnapshot", "AWS::RDS::DBClusterSnapshot"}
CANNED = {
    ("account", "ListRegions"): {"Regions": [{"RegionName": "eu-west-1", "RegionOptStatus": "ENABLED_BY_DEFAULT"}]},
    ("account", "GetRegionOptStatus"): {"RegionName": "eu-west-1", "RegionOptStatus": "ENABLED_BY_DEFAULT"},
    ("ec2", "DescribeIpams"): {"Ipams": [{"IpamId": "ipam-1", "IpamArn": "arn:aws:ec2::123456789012:ipam/ipam-1"}]},
    ("ec2", "DescribeIpamPools"): {"IpamPools": [{"IpamPoolId": "ipam-pool-1",
                                                  "IpamPoolArn": "arn:aws:ec2::123456789012:ipam-pool/ipam-pool-1"}]},
    ("ec2", "GetIpamPoolCidrs"): {"IpamPoolCidrs": [{"Cidr": "10.0.0.0/8", "State": "provisioned"}]},
    ("ec2", "GetIpamPoolAllocations"): {"IpamPoolAllocations": []},
    ("securityhub", "DescribeHub"): {"HubArn": "arn:aws:securityhub:us-east-1:123456789012:hub/default", "AutoEnableControls": True},
    ("securityhub", "GetEnabledStandards"): {"StandardsSubscriptions": []},
    ("inspector2", "BatchGetAccountStatus"): {"accounts": [{"accountId": ACCT, "state": {"status": "ENABLED"}}],
                                              "failedAccounts": []},
    ("accessanalyzer", "ListAnalyzers"): {"analyzers": [{"arn": "arn:aws:access-analyzer:us-east-1:123456789012:analyzer/a1",
                                                         "name": "a1", "status": "ACTIVE", "type": "ACCOUNT"}]},
}


class Canned(Driver):
    """Answers from CANNED for the APIs moto does not have."""
    def call(self, collector, c):
        assert c.op in collector.ops or (c.service, c.op) in collector.ops, f"{c.op} not declared"
        body = CANNED.get((c.service, c.op))
        return body if body is not None else super().call(collector, c)


# (type, row document holding PLANT, [(service, op, captured response holding PLANT)]): every field a spec redacts
REDACTION = {
    "AWS::Lambda::Function": (
        {"configuration": {"Environment": {"Variables": {"API_TOKEN": PLANT}}},
         "supplementary": {"lambda:GetFunctionConfiguration": {"status": "ok", "value": {"Environment": {"Variables": {"K": PLANT}}}}}},
        [("lambda", "ListFunctions", {"Functions": [{"FunctionName": "f", "Environment": {"Variables": {"K": PLANT}}}]}),
         ("lambda", "GetFunctionConfiguration", {"Environment": {"Variables": {"K": PLANT}}})]),
    "AWS::EC2::LaunchTemplate": (
        {"supplementary": {"ec2:DescribeLaunchTemplateVersions": {"status": "ok", "value": {"LaunchTemplateVersions": [
            {"LaunchTemplateData": {"UserData": PLANT}}]}}}},
        [("ec2", "DescribeLaunchTemplateVersions", {"LaunchTemplateVersions": [{"LaunchTemplateData": {"UserData": PLANT}}]})]),
    "AWS::AutoScaling::AutoScalingGroup": (
        {"supplementary": {"autoscaling:DescribeLifecycleHooks": {"status": "ok", "value": {"LifecycleHooks": [
            {"LifecycleHookName": "h", "NotificationMetadata": PLANT}]}}}},
        [("autoscaling", "DescribeLifecycleHooks", {"LifecycleHooks": [{"NotificationMetadata": PLANT}]})]),
    "AWS::RDS::DBCluster": (
        {"configuration": {"MasterUsername": PLANT}},
        [("rds", "DescribeDBClusters", {"DBClusters": [{"DBClusterIdentifier": "c", "MasterUsername": PLANT}]})]),
    "AWS::RDS::DBSnapshot": (
        {"configuration": {"MasterUsername": PLANT}},
        [("rds", "DescribeDBSnapshots", {"DBSnapshots": [{"DBSnapshotIdentifier": "s", "MasterUsername": PLANT}]})]),
    "AWS::RDS::DBClusterSnapshot": (
        {"configuration": {"MasterUsername": PLANT}},
        [("rds", "DescribeDBClusterSnapshots", {"DBClusterSnapshots": [{"DBClusterSnapshotIdentifier": "s", "MasterUsername": PLANT}]})]),
    "AWS::SecretsManager::Secret": (
        {"configuration": {"Description": PLANT},
         "supplementary": {"secretsmanager:DescribeSecret": {"status": "ok", "value": {"Description": PLANT}}}},
        [("secretsmanager", "ListSecrets", {"SecretList": [{"Name": "s", "Description": PLANT}]}),
         ("secretsmanager", "DescribeSecret", {"Name": "s", "Description": PLANT})]),
    "AWS::CloudWatch::Alarm": (          # built-in conditional rule: e-mail/SMS subscription endpoints
        {}, [("sns", "ListSubscriptionsByTopic", {"Subscriptions": [{"Protocol": "email", "Endpoint": PLANT}]})]),
}


def _all_prod():
    cols, _specs, errors = SL.build_collectors()
    assert errors == [], errors
    return {c.type: c for c in cols}


class ProdSpecs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = mock_aws()
        cls.mock.start()
        build_estate()
        build_w2_estate()
        cls.cols = _all_prod()
        cls.out = {}
        for t, c in cls.cols.items():
            d = Canned()
            cls.out[t] = (d, d.run([c]), c)

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_every_w2_type_is_covered(self):
        self.assertEqual(set(PROD_EXPECT) | COUNT_ONLY, set(self.cols))

    def test_data_driven(self):
        for t, exp in PROD_EXPECT.items():
            with self.subTest(type=t):
                d, rows, _c = self.out[t]
                self.assertTrue(rows, f"{t}: nothing collected ({d.log})")
                for r in rows.values():
                    got = paths(r.configuration)
                    missing = {p for p in exp["config"] if p not in got} - exp.get("expected_missing", set())
                    self.assertFalse(missing, f"{t} {r.provider_id}: configuration lacks {missing}")
                    for sk, st in exp["supplementary"].items():
                        self.assertEqual((r.supplementary.get(sk) or {}).get("status"), st, f"{t} {sk}: {r.supplementary.get(sk)}")
                    if exp.get("arn", True):
                        self.assertTrue(r.arn and r.arn.startswith("arn:"), f"{t} {r.provider_id}: no ARN")
                    self.assertEqual(r.type, t)
                if "tags" in exp:
                    self.assertIn(exp["tags"], [r.tags for r in rows.values()], t)

    def test_count_only_types_keep_no_rows_but_a_count(self):
        for t in sorted(COUNT_ONLY):
            with self.subTest(type=t):
                d, rows, c = self.out[t]
                self.assertEqual(rows, {})
                self.assertTrue(c.summarize)
                self.assertGreaterEqual(c.summary(Ctx(ACCT, R))["count"], 1, d.log)
                self.assertEqual(c.summary(Ctx(ACCT, R))["gap"], "summarized")
                self.assertEqual([x for x in d.log if x[1].startswith("DescribeSnapshotAttribute")], [])

    def test_iam_types_share_one_pass(self):
        iam = [c for t, c in self.cols.items() if t.startswith("AWS::IAM::") and c.spec.op == "GetAccountAuthorizationDetails"]
        self.assertEqual(len(iam), 4)
        from cloudmap.scan.collectors.curated.iam import Role
        params = {json.dumps(c.enumerate(Ctx(ACCT, "global"))[0].params, sort_keys=True) for c in iam + [Role()]}
        self.assertEqual(len(params), 1, "identical params, or the engine's memo would run the pass more than once")

    def test_iam_user_access_key_last_used_is_per_key(self):
        _d, rows, _c = self.out["AWS::IAM::User"]
        u = next(iter(rows.values()))
        keys = [k["AccessKeyId"] for k in u.supplementary["iam:ListAccessKeys"]["value"]["AccessKeyMetadata"]]
        self.assertEqual(sorted(u.supplementary["iam:GetAccessKeyLastUsed"]["value"]), sorted(keys))
        self.assertNotIn("SecretAccessKey", json.dumps(u.supplementary))

    def test_service_linked_roles_only_by_path(self):
        _d, rows, _c = self.out["AWS::IAM::ServiceLinkedRole"]
        self.assertTrue(rows and all(r.configuration["Path"].startswith("/aws-service-role/") for r in rows.values()))

    def test_lambda_never_calls_get_function(self):
        d, rows, c = self.out["AWS::Lambda::Function"]
        self.assertNotIn("GetFunction", c.ops)
        self.assertNotIn("GetFunction", [o for _s, o, _x in d.log])
        self.assertFalse(Guard(allow=[(c.service, o) for o in c.ops]).is_allowed("lambda", "GetFunction"))
        self.assertEqual(c.spec.op, "ListFunctions")

    def test_declared_edges_for_resource_policies(self):
        for t in ("AWS::Lambda::Function", "AWS::DynamoDB::Table", "AWS::SecretsManager::Secret"):
            self.assertTrue(any("from_policy" in e for e in self.cols[t].edges), t)

    def test_redaction_rules(self):
        """Every field that can hold a secret or PII: the spec's `redact` rules (plus the built-ins) keep it out of the
        captured response and out of the resource row."""
        self.assertEqual(set(REDACTION) - set(self.cols), set())
        for t, (doc, captured) in REDACTION.items():
            with self.subTest(type=t):
                cap, res, _kept = spec_redact_rules(self.cols[t])
                red = Redactor(b"k" * 32)
                red.add_rules(cap)
                if doc:
                    out = red.redact_pointers(doc, res)
                    self.assertNotIn(PLANT, json.dumps(out), "row")
                    self.assertIn("cmap:redacted:v1:", json.dumps(out))
                for svc, op, body in captured:
                    out = red.redact(json.loads(json.dumps(body)), svc, op)
                    self.assertNotIn(PLANT, json.dumps(out), f"{svc}:{op} capture")
                    self.assertIn("cmap:redacted:v1:", json.dumps(out), f"{svc}:{op}")


class W2Engine(unittest.TestCase):
    """Behaviours that need the real engine: the memoised IAM pass, console-default labels, sealed-file redaction."""

    def _scan(self, name, cols, setup):
        d = env.scratch(name)
        with mock_aws():
            setup()
            code, res = run_scan(ScanOptions(out=str(d / "s.cmap.sqlite"), work=str(d / "s.work"), regions=["us-east-1"],
                                             collectors=[], extra_collectors=cols))
        self.assertEqual(code, 0)
        return d, res["scan"], sqlite3.connect(d / "s.cmap.sqlite")

    def test_iam_one_get_account_authorization_details_per_account(self):
        from cloudmap.scan.collectors.curated.iam import Role
        prod = _all_prod()
        cols = [Role()] + [prod[t] for t in ("AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::ManagedPolicy",
                                             "AWS::IAM::ServiceLinkedRole")]

        def setup():
            iam = boto3.client("iam", region_name=R)
            iam.create_user(UserName="u1")
            iam.create_group(GroupName="g1")
            iam.create_policy(PolicyName="p1", PolicyDocument=pdoc({"Effect": "Allow", "Action": "s3:List*", "Resource": "*"}))
            iam.create_service_linked_role(AWSServiceName="autoscaling.amazonaws.com")
        _d, scan, con = self._scan("w2-iam", cols, setup)
        units = [u for u in scan.engine.ledger.values() if u.operation == "GetAccountAuthorizationDetails"]
        self.assertEqual(len(units), 1, [(u.account_id, u.region) for u in units])
        got = dict(con.execute("SELECT resource_type, count(*) FROM resource GROUP BY 1"))
        for t in ("AWS::IAM::User", "AWS::IAM::Group", "AWS::IAM::ManagedPolicy", "AWS::IAM::ServiceLinkedRole"):
            self.assertGreaterEqual(got.get(t, 0), 1, (t, got))

    def test_console_defaults_are_flagged(self):
        from cloudmap.scan.collectors.curated import ec2
        cols = [ec2.Vpc(), ec2.Subnet(), ec2.SecurityGroup(), ec2.NetworkAcl(), ec2.RouteTable()]
        _d, _s, con = self._scan("w2-defaults", cols, lambda: None)
        flagged = dict(con.execute("SELECT r.resource_type, count(*) FROM label l JOIN resource r USING (uid) "
                                   "WHERE l.label='is_default' AND l.strength='definitive' GROUP BY 1"))
        for t in ("AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::SecurityGroup", "AWS::EC2::NetworkAcl", "AWS::EC2::RouteTable"):
            self.assertGreaterEqual(flagged.get(t, 0), 1, (t, flagged))
        total = con.execute("SELECT count(*) FROM resource WHERE resource_type='AWS::EC2::VPC'").fetchone()[0]
        self.assertEqual(total, flagged["AWS::EC2::VPC"], "only the default VPC exists")

    def test_secrets_never_reach_the_sealed_file(self):
        prod = _all_prod()
        cols = [prod[t] for t in ("AWS::Lambda::Function", "AWS::EC2::LaunchTemplate", "AWS::SecretsManager::Secret",
                                  "AWS::RDS::DBCluster", "AWS::RDS::DBSnapshot")]

        def setup():
            build_estate()
            build_w2_estate()
        d, _scan, con = self._scan("w2-redact", cols, setup)
        text = env.all_inventory_text(d / "s.cmap.sqlite") + env.work_db_text(d / "s.work")
        for label, plain in (("lambda env", E.W2_SECRET["lambda-env"]), ("launch template user data", E.W2_SECRET["lt-userdata"]),
                             ("secret description", E.W2_SECRET["secret-desc"]), ("cluster master user", PLANT_MASTER)):
            self.assertNotIn(plain, text, label)
        self.assertNotIn(base64.b64encode(f"#!/bin/bash\nexport TOKEN={E.W2_SECRET['lt-userdata']}\n".encode()).decode(), text)
        rules = {r for (r,) in con.execute("SELECT DISTINCT rule_id FROM redaction")}
        for r in ("lambda.environment_value", "ec2.launch_template.user_data", "secretsmanager.description", "rds.master_username"):
            self.assertTrue(any(x.endswith(r) or r in x for x in rules), (r, rules))
        self.assertEqual(con.execute("SELECT count(*) FROM resource WHERE resource_type='AWS::Lambda::Function'").fetchone()[0], 1)

    def test_s3_details_go_to_the_buckets_own_region(self):
        from cloudmap.scan.collectors.curated.s3 import BUCKET_DETAILS, Bucket
        col, ctx = Bucket(), Ctx(ACCT, "global")
        em = col.on_result(ctx, col.enumerate(ctx)[0], {"Buckets": [{"Name": "b-eu"}, {"Name": "b-us"}]})
        self.assertEqual([(c.op, c.region) for c in em.calls], [("GetBucketLocation", None)] * 2)
        for (k, r), c, loc, want in zip(em.resources, em.calls, ("eu-west-1", None), ("eu-west-1", "us-east-1")):
            ctx.register(k, r)
            routed = col.on_result(ctx, c, {"LocationConstraint": loc}).calls
            self.assertEqual({(x.op, x.region) for x in routed}, {(o, want) for o in BUCKET_DETAILS})
            self.assertEqual(r.region, want)
        # GetBucketLocation denied: keep the Region ListBuckets gave and still read the details there
        em = col.on_result(ctx, col.enumerate(ctx)[0], {"Buckets": [{"Name": "b-ap", "BucketRegion": "ap-south-1"}]})
        (k, r), c = em.resources[0], em.calls[0]
        ctx.register(k, r)
        routed = col.on_result(ctx, c, CallError("denied", "AccessDenied", "x")).calls
        self.assertEqual({x.region for x in routed}, {"ap-south-1"})
        self.assertEqual(r.field_status, {"s3:GetBucketLocation": "denied"})


    def test_sso_assignment_fallback_op_is_organizations_list_accounts(self):
        """sso.py once declared ListAccounts under sso-admin, which has no such operation (the call is organizations')."""
        from cloudmap.scan.collectors.curated.sso import Assignment
        col = Assignment()
        self.assertNotIn("ListAccounts", SL._model("sso-admin").operation_names)
        self.assertIn(("organizations", "ListAccounts"), col.ops)
        self.assertNotIn("ListAccounts", col.ops)
        for op in col.ops:
            svc, o = (col.service, op) if isinstance(op, str) else op
            self.assertIn(o, SL._model(svc).operation_names, (svc, o))


class LoaderBehaviour(unittest.TestCase):
    def _col(self, name="queue"):
        specs, errs, hooks = SL.load_specs([TEST_SPECS])
        self.assertEqual(errs, [])
        return SL.SpecCollector(next(s for s in specs if s.path.endswith(f"/{name}.yaml")))

    def _with_row(self, col, body):
        ctx = Ctx(ACCT, R)
        calls = col.enumerate(ctx)
        em = col.on_result(ctx, calls[0], body)
        for k, r in em.resources:
            ctx.register(k, r)
        return ctx, em

    def test_optional_error_marks_field_partial(self):
        col = self._col()
        ctx, em = self._with_row(col, {"QueueUrls": ["https://sqs/1/q"]})
        (k, res), (c1, c2) = em.resources[0], em.calls
        self.assertEqual((c1.op, c1.key, c1.optional, c2.optional), ("GetQueueAttributes", k, False, True))
        col.on_result(ctx, c1, {"Attributes": {"QueueArn": "arn:aws:sqs:us-east-1:1:q"}})
        col.on_result(ctx, c2, CallError("denied", "AccessDenied", "no"))
        self.assertEqual(res.field_status, {"sqs:ListQueueTags": "denied"})
        self.assertEqual(res.supplementary["sqs:ListQueueTags"], {"status": "denied", "error_code": "AccessDenied"})
        self.assertEqual(res.arn, "arn:aws:sqs:us-east-1:1:q")

    def test_absent_codes_and_ignore(self):
        s = SL.parse_spec({"type": "T::X", "service": "s3", "scope": "global",
                           "enumerate": {"op": "ListBuckets", "items": "Buckets[]", "id": "Name"},
                           "detail": [{"op": "GetBucketPolicy", "params": {"Bucket": "{id}"}},
                                      {"op": "GetBucketTagging", "params": {"Bucket": "{id}"},
                                       "on_error": {"AccessDenied": "ignore"}}],
                           "absent_codes": ["NoSuchBucketPolicy"]})
        col = SL.SpecCollector(s)
        self.assertEqual(col.absent_codes, ("NoSuchBucketPolicy",))
        ctx, em = self._with_row(col, {"Buckets": [{"Name": "b1"}]})
        res = em.resources[0][1]
        col.on_result(ctx, em.calls[0], CallError("not_found", "NoSuchBucketPolicy", "x"))
        col.on_result(ctx, em.calls[1], CallError("denied", "AccessDenied", "x"))
        self.assertEqual(res.supplementary["s3:GetBucketPolicy"], {"status": "absent", "error_code": "NoSuchBucketPolicy"})
        self.assertNotIn("s3:GetBucketPolicy", res.field_status)
        self.assertNotIn("s3:GetBucketTagging", res.field_status)

    def test_summarize_count_only(self):
        s = SL.parse_spec({"type": "T::Snap", "service": "ec2", "scope": "regional", "summarize": True,
                           "enumerate": {"op": "DescribeSnapshots", "params": {"OwnerIds": ["self"]},
                                         "items": "Snapshots[]", "id": "SnapshotId"},
                           "detail": [{"op": "DescribeSnapshotAttribute",
                                       "params": {"SnapshotId": "{id}", "Attribute": "createVolumePermission"}}]})
        self.assertEqual(SL.validate_spec(s), [])
        col = SL.SpecCollector(s)
        ctx, em = self._with_row(col, {"Snapshots": [{"SnapshotId": "snap-1"}, {"SnapshotId": "snap-2"}]})
        self.assertEqual((em.resources, em.calls), ([], []))
        self.assertEqual(col.summary(ctx), {"count": 2, "gap": "summarized"})
        self.assertTrue(col.summarize)

    def test_region_routing_staged(self):
        col = self._col("routed")
        ctx, em = self._with_row(col, {"Buckets": [{"Name": "b-eu"}]})
        self.assertEqual([(c.op, c.region) for c in em.calls], [("GetBucketLocation", None)])
        em2 = col.on_result(ctx, em.calls[0], {"LocationConstraint": "eu-west-1"})
        self.assertEqual([(c.op, c.region, c.params) for c in em2.calls],
                         [("GetBucketPolicy", "eu-west-1", {"Bucket": "b-eu"})])
        # an empty LocationConstraint means us-east-1
        col3 = self._col("routed")
        ctx3, em5 = self._with_row(col3, {"Buckets": [{"Name": "b-us"}]})
        self.assertEqual(col3.on_result(ctx3, em5.calls[0], {"LocationConstraint": None}).calls[0].region, "us-east-1")

    def test_bad_specs_are_reported_not_raised(self):
        bad = {
            "unknown_op": {"type": "T::A", "service": "sqs", "scope": "regional",
                           "enumerate": {"op": "ListNothing", "items": "X[]", "id": "@"}},
            "write_op": {"type": "T::B", "service": "sqs", "scope": "regional",
                         "enumerate": {"op": "ListQueues", "items": "QueueUrls[]", "id": "@"},
                         "detail": [{"op": "DeleteQueue", "params": {"QueueUrl": "{id}"}}]},
            "hard_deny": {"type": "T::C", "service": "sqs", "scope": "regional",
                          "enumerate": {"op": "ReceiveMessage", "params": {"QueueUrl": "x"}, "items": "Messages[]", "id": "@"}},
            "bad_param": {"type": "T::D", "service": "sqs", "scope": "regional",
                          "enumerate": {"op": "ListQueues", "params": {"Bogus": 1}, "items": "QueueUrls[]", "id": "@"}},
            "missing_required": {"type": "T::E", "service": "sqs", "scope": "regional",
                                 "enumerate": {"op": "ListQueues", "items": "QueueUrls[]", "id": "@"},
                                 "detail": [{"op": "GetQueueAttributes", "params": {}}]},
            "bad_path": {"type": "T::F", "service": "sqs", "scope": "regional",
                         "enumerate": {"op": "ListQueues", "items": "Nope[]", "id": "@"}},
            "bad_scope": {"type": "T::G", "service": "sqs", "scope": "galaxy", "enumerate": {"op": "ListQueues"}},
            "unknown_service": {"type": "T::H", "service": "nosuchsvc", "scope": "regional",
                                "enumerate": {"op": "ListX", "items": "X[]", "id": "@"}},
        }
        with tempfile.TemporaryDirectory() as td:
            for name, d in bad.items():
                p = Path(td) / "svc" / f"{name}.yaml"
                p.parent.mkdir(exist_ok=True)
                import yaml
                p.write_text(yaml.safe_dump(d))
            (Path(td) / "svc" / "garbage.yaml").write_text("{: not yaml [")
            cols, specs, errors = SL.build_collectors([td])
        self.assertEqual((cols, specs), ([], []))
        self.assertEqual(len(errors), len(bad) + 1, errors)
        msgs = " | ".join(m for _p, m in errors)
        for frag in ("not an operation", "not a read-type", "'Bogus'", "required param", "does not start at"):
            self.assertIn(frag, msgs)

    def test_python_type_not_duplicated(self):
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "ram").mkdir()
            (Path(td) / "ram" / "resourceshare.yaml").write_text((TEST_SPECS / "ram" / "resourceshare.yaml").read_text())
            cols, _s, errors = SL.build_collectors([td])
        self.assertEqual(cols, [])
        self.assertIn("already provided", errors[0][1])

    def test_autodiscovery_and_production_specs(self):
        cols = load_collectors(("curated",))
        self.assertFalse([e for e in load_collectors.errors if "spec_loader" in e[0]], load_collectors.errors)
        self.assertEqual(SL.LOAD_ERRORS, [])
        types = [getattr(c, "type", None) for c in cols]
        self.assertEqual(len(types), len(set(types)), "duplicate types among the live collectors")
        for c in cols:
            if isinstance(c, SL.SpecCollector):
                self.assertTrue(c.ops and c.type and c.scope in SL.SCOPES)


if __name__ == "__main__":
    unittest.main()
