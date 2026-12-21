"""Tier B collection against a small moto estate (in-process mock_aws, fake credentials): SQS + SNS + DynamoDB + ECR
come back as resources with their full attributes, through collectors built from botocore models only.
Also: precedence (exclude_types / exclude_services), selection (explicit / evidence / long-tail slice),
region availability, override-declared sensitive pointers, and the allowlist."""
from __future__ import annotations

import json
import unittest

import test_tb__env  # noqa: F401  (fake creds, offline, no ~/.aws)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from cloudmap.scan.collectors.base import Call, CallError, Collector  # noqa: E402
from cloudmap.scan.collectors.modeldriven import collector as C, graph as G  # noqa: E402
from cloudmap.scan.collectors.modeldriven.classify import is_refused  # noqa: E402

ACCT, R = "123456789012", "us-east-1"
POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "fromTopic", "Effect": "Allow", "Principal": {"Service": "sns.amazonaws.com"},
                                                  "Action": "sqs:SendMessage", "Resource": f"arn:aws:sqs:{R}:{ACCT}:orders",
                                                  "Condition": {"ArnEquals": {"aws:SourceArn": f"arn:aws:sns:{R}:{ACCT}:alerts"}}}]}
ECR_POLICY = {"Version": "2012-10-17", "Statement": [{"Sid": "pull", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::210987654321:root"},
                                                      "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]}]}


def build_estate():
    """Fixture clients only (never the scanner's)."""
    sqs = boto3.client("sqs", region_name=R)
    dlq = sqs.create_queue(QueueName="orders-dlq")["QueueUrl"]
    dlq_arn = sqs.get_queue_attributes(QueueUrl=dlq, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.create_queue(QueueName="orders", tags={"env": "prod", "team": "shop"},
                     Attributes={"Policy": json.dumps(POLICY), "VisibilityTimeout": "45",
                                 "RedrivePolicy": json.dumps({"deadLetterTargetArn": dlq_arn, "maxReceiveCount": "5"})})
    sns = boto3.client("sns", region_name=R)
    topic = sns.create_topic(Name="alerts", Tags=[{"Key": "team", "Value": "ops"}],
                             Attributes={"DisplayName": "Alerts"})["TopicArn"]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=f"arn:aws:sqs:{R}:{ACCT}:orders")
    ddb = boto3.client("dynamodb", region_name=R)
    ddb.create_table(TableName="users", KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                     AttributeDefinitions=[{"AttributeName": "id", "AttributeType": "S"}], BillingMode="PAY_PER_REQUEST",
                     Tags=[{"Key": "env", "Value": "prod"}])
    ddb.update_time_to_live(TableName="users", TimeToLiveSpecification={"Enabled": True, "AttributeName": "ttl"})
    ecr = boto3.client("ecr", region_name=R)
    ecr.create_repository(repositoryName="img")
    ecr.set_repository_policy(repositoryName="img", policyText=json.dumps(ECR_POLICY))
    return dict(topic=topic, dlq_arn=dlq_arn)


class Collect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = mock_aws()
        cls.mock.start()
        cls.estate = build_estate()
        cls.session = G.make_session()
        cls.cols = {c.service: c for c in C.build_collectors(["sqs", "sns", "dynamodb", "ecr"], session=cls.session)}
        cls.clients = {}
        cls.ctx = C.SimpleCtx(ACCT, R)
        cls.logs = {}
        for svc, c in cls.cols.items():
            cls.logs[svc] = C.drive(c, cls.ctx, cls.client_for)
        cls.by_type = {}
        for r in cls.ctx.store.values():
            cls.by_type.setdefault(r.type, []).append(r)

    @classmethod
    def client_for(cls, svc, region):
        # the scanner's engine owns real clients; this test driver uses plain moto-backed boto3 clients
        return cls.clients.setdefault((svc, region), boto3.client(svc, region_name=region))

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_contract_shape(self):
        for c in self.cols.values():
            self.assertIsInstance(c, Collector)
            self.assertEqual(c.scope, "regional")
            self.assertTrue(c.ops)
            for call in c.enumerate(self.ctx):
                self.assertIsInstance(call, Call)
                self.assertIn(call.op, c.ops)
        for svc, log in self.logs.items():
            for call, _ in log:
                self.assertIn(call.op, self.cols[svc].ops, (svc, call.op))   # never calls outside its allowlist

    def test_sqs_queue_full_attributes(self):
        qs = {r.name: r for r in self.by_type["AWS::SQS::Queue"]}
        self.assertEqual(set(qs), {"orders", "orders-dlq"})
        q = qs["orders"]
        arn = f"arn:aws:sqs:{R}:{ACCT}:orders"
        self.assertEqual((q.arn, q.provider_id, q.uid_parts), (arn, arn, (arn,)))
        attrs = q.configuration["GetQueueAttributes"]["Attributes"]
        self.assertEqual(attrs["QueueArn"], arn)
        self.assertEqual(json.loads(attrs["Policy"]), POLICY)          # policies are kept verbatim
        self.assertEqual(attrs["VisibilityTimeout"], "45")
        self.assertEqual(json.loads(attrs["RedrivePolicy"])["deadLetterTargetArn"], self.estate["dlq_arn"])
        self.assertEqual(q.configuration["QueueUrl"], f"https://sqs.{R}.amazonaws.com/{ACCT}/orders")
        self.assertEqual(q.tags, {"env": "prod", "team": "shop"})
        self.assertIn("ListQueueTags", q.configuration)
        self.assertEqual(q.supplementary["modeldriven"]["list_op"], "ListQueues")
        dlq = qs["orders-dlq"]
        self.assertEqual(dlq.configuration["ListDeadLetterSourceQueues"]["queueUrls"],
                         [f"https://sqs.{R}.amazonaws.com/{ACCT}/orders"])

    def test_sns(self):
        t = self.by_type["AWS::SNS::Topic"][0]
        self.assertEqual(t.provider_id, self.estate["topic"])
        a = t.configuration["GetTopicAttributes"]["Attributes"]
        self.assertEqual(a["DisplayName"], "Alerts")
        self.assertIn("Policy", a)
        self.assertEqual(t.tags, {"team": "ops"})
        self.assertEqual(len(t.configuration["ListSubscriptionsByTopic"]["Subscriptions"]), 1)
        sub = self.by_type["AWS::SNS::Subscription"][0]
        self.assertEqual(sub.configuration["Endpoint"], f"arn:aws:sqs:{R}:{ACCT}:orders")
        self.assertEqual(sub.configuration["GetSubscriptionAttributes"]["Attributes"]["Protocol"], "sqs")
        sms = self.by_type["botocore::sns::SMSAttributes"][0]
        self.assertIn("GetSMSAttributes", sms.configuration)

    def test_dynamodb(self):
        t = self.by_type["AWS::DynamoDB::Table"][0]
        arn = f"arn:aws:dynamodb:{R}:{ACCT}:table/users"
        self.assertEqual((t.provider_id, t.name), (arn, "users"))
        self.assertEqual(t.configuration["DescribeTable"]["Table"]["TableArn"], arn)
        self.assertEqual(t.configuration["DescribeTable"]["Table"]["KeySchema"], [{"AttributeName": "id", "KeyType": "HASH"}])
        self.assertEqual(t.configuration["DescribeTimeToLive"]["TimeToLiveDescription"]["AttributeName"], "ttl")
        self.assertIn("ContinuousBackupsDescription", t.configuration["DescribeContinuousBackups"])
        self.assertEqual(t.tags, {"env": "prod"})
        # calls moto does not implement are optional: the resource stays, marked partial
        for op, st in t.field_status.items():
            self.assertIn(st, ("error", "unavailable", "invalid", "not_found", "denied", "skipped", "not_applicable"), op)
        ops = {c.op for c, _ in self.logs["dynamodb"]}
        self.assertFalse(ops & {"Scan", "Query", "GetItem", "BatchGetItem"})

    def test_ecr_repository_policy(self):
        repo = self.by_type["AWS::ECR::Repository"][0]
        self.assertEqual(json.loads(repo.configuration["GetRepositoryPolicy"]["policyText"]), ECR_POLICY)  # where edges/policy.py reads it

    def test_failed_detail_is_partial_not_lost(self):
        c = self.cols["sqs"]
        ctx = C.SimpleCtx(ACCT, R)
        url = f"https://sqs.{R}.amazonaws.com/{ACCT}/x"
        emit = c.on_result(ctx, Call("sqs", "ListQueues", {}), {"QueueUrls": [url]})
        key, res = emit.resources[0]
        ctx.register(key, res)
        ga = next(cl for cl in emit.calls if cl.op == "GetQueueAttributes")
        self.assertTrue(ga.optional)
        c.on_result(ctx, ga, CallError("denied", "AccessDenied", "no"))
        self.assertEqual(res.field_status["GetQueueAttributes"], "denied")
        self.assertEqual(res.provider_id, f"arn:aws:sqs:{R}:{ACCT}:x")

    def test_root_error_emits_nothing(self):
        e = self.cols["sns"].on_result(self.ctx, Call("sns", "ListTopics", {}), CallError("denied", "AccessDenied", "x"))
        self.assertEqual((e.resources, e.calls), ([], []))

    def test_allowlist(self):
        allow = C.allowlist(self.cols.values())
        self.assertIn(("sqs", "GetQueueAttributes"), allow)
        self.assertIn(("dynamodb", "DescribeTable"), allow)
        for bad in (("sqs", "ReceiveMessage"), ("dynamodb", "Scan"), ("dynamodb", "Query"), ("dynamodb", "GetItem"),
                    ("sqs", "SendMessage"), ("sns", "Publish"), ("dynamodb", "PutItem")):
            self.assertNotIn(bad, allow)
        self.assertFalse(any(is_refused(s, o) for s, o in allow))


class Selection(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = G.make_session()
        cls.avail = cls.session.get_available_services()

    def test_slice_deterministic_and_partitions(self):
        n = 7
        parts = [C.longtail_slice(self.avail, i, n) for i in range(n)]
        self.assertEqual(parts, [C.longtail_slice(list(reversed(self.avail)), i, n) for i in range(n)])
        flat = [s for p in parts for s in p]
        self.assertEqual(sorted(flat), sorted(self.avail))           # disjoint and complete
        self.assertEqual(len(flat), len(set(flat)))
        # adding a service never moves the others
        self.assertEqual(C.longtail_slice(self.avail + ["zz-new"], 3, n),
                         sorted(set(C.longtail_slice(["zz-new"], 3, n)) | set(parts[3])))

    def test_select_union_and_exclusion(self):
        sel = C.select_services(self.avail, explicit=["sqs"], evidence=["sns", "not-a-service"], slice_index=0,
                                slice_count=40, exclude_services=["sns", "ec2"], force_services=["sns"])
        self.assertIn("sqs", sel)
        self.assertIn("sns", sel)                       # forced back in
        self.assertNotIn("ec2", sel)
        self.assertNotIn("not-a-service", sel)
        self.assertTrue(set(C.longtail_slice(sorted(set(self.avail) - {"sqs", "sns"}), 0, 40)) - {"ec2"} <= set(sel))

    def test_precedence_exclude_types(self):
        cols = C.build_collectors(["s3", "sqs"], session=self.session, exclude_types={"AWS::SQS::Queue", "AWS::S3::Bucket"},
                                  exclude_services=["dynamodb"])
        by = {c.service: c for c in cols}
        self.assertNotIn("sqs", by)                      # only kind excluded -> no ops -> no collector
        self.assertNotIn("s3", by)                       # Bucket (+ its child kinds) was all s3 had
        sns = C.build_collectors(["sns"], session=self.session, exclude_types={"AWS::SNS::Topic"})[0]
        self.assertNotIn("GetTopicAttributes", sns.ops)  # curated type's ops leave the allowlist
        self.assertNotIn("ListTopics", sns.ops)
        self.assertIn("GetSubscriptionAttributes", sns.ops)   # the rest of the service stays Tier B
        self.assertNotIn("AWS::SNS::Topic", sns.types)
        forced = C.build_collectors(["sqs"], session=self.session, exclude_types={"AWS::SQS::Queue"},
                                    force_types={"AWS::SQS::Queue"})
        self.assertIn("GetQueueAttributes", forced[0].ops)
        self.assertEqual(C.build_collectors(["dynamodb"], session=self.session, exclude_services=["dynamodb"]), [])

    def test_region_availability_and_global(self):
        cols = {c.service: c for c in C.build_collectors(["sqs", "iam", "s3"], session=self.session)}
        self.assertEqual(cols["sqs"].enumerate(C.SimpleCtx(ACCT, "xx-nowhere-1")), [])
        self.assertTrue(cols["sqs"].enumerate(C.SimpleCtx(ACCT, "eu-west-1")))
        iam = cols["iam"]
        self.assertEqual(iam.scope, "global")
        calls = iam.enumerate(C.SimpleCtx(ACCT, "eu-west-1"))
        self.assertTrue(calls)
        self.assertTrue(all(c.region == "us-east-1" for c in calls))
        self.assertEqual(cols["s3"].scope, "global")

    def test_override_sensitive_pointer(self):
        g = G.build_graph("sqs", self.session, override={"params": {"GetQueueAttributes": {"AttributeNames": ["All"]}},
                                                         "sensitive": {"GetQueueAttributes": ["/Attributes/Policy"]}})
        c = C.ModelDrivenCollector(g)
        ctx = C.SimpleCtx(ACCT, R)
        emit = c.on_result(ctx, Call("sqs", "ListQueues", {}), {"QueueUrls": [f"https://sqs.{R}.amazonaws.com/{ACCT}/q"]})
        key, res = emit.resources[0]
        ctx.register(key, res)
        ga = next(cl for cl in emit.calls if cl.op == "GetQueueAttributes")
        c.on_result(ctx, ga, {"Attributes": {"Policy": "{\"secret\": 1}", "QueueArn": "arn:aws:sqs:us-east-1:1:q"}})
        pol = res.configuration["GetQueueAttributes"]["Attributes"]["Policy"]
        self.assertTrue(pol.startswith("cmap:redacted:v1:secret:fp=none:"), pol)
        import importlib.util
        import os
        rd = os.path.join(test_tb__env.POC_INVENTORY, "reader.py")
        if os.path.exists(rd):
            spec = importlib.util.spec_from_file_location("cmap_reader_for_tb", rd)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertIsNotNone(mod.parse_marker(pol))    # valid inventory marker format

    def test_plugin_loader_entrypoint(self):
        import os
        old = dict(os.environ)
        try:
            os.environ["CMAP_TIERB_SERVICES"] = "sqs,sns"
            from cloudmap.scan.collectors.base import load_collectors
            cols = [c for c in load_collectors(("modeldriven",)) if getattr(c, "tier", "") == "modeldriven"]
            self.assertEqual(sorted(c.service for c in cols), ["sns", "sqs"])
            os.environ["CMAP_TIERB"] = "0"
            self.assertEqual(C.COLLECTORS(), [])
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
