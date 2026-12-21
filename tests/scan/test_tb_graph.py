"""Tier B operation graphs for sqs, sns, dynamodb, s3, lambda: sensible roots, details, hops, identity."""
from __future__ import annotations

import unittest

import test_tb__env  # noqa: F401

from cloudmap.scan.collectors.modeldriven import graph as G  # noqa: E402


def details(k):
    return {d.op: d for d in k.details}


class Graphs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = G.make_session()
        cls.g = {svc: G.build_graph(svc, cls.s) for svc in ("sqs", "sns", "dynamodb", "s3", "lambda")}

    def test_session_ignores_home_models(self):
        import os
        paths = self.s.get_component("data_loader").search_paths
        self.assertFalse(any(os.path.expanduser("~/.aws") in p for p in paths), paths)

    def test_sqs(self):
        g = self.g["sqs"]
        self.assertEqual(g.scope, "regional")
        self.assertIn("us-east-1", g.regions)
        q = g.kinds["Queue"]
        self.assertEqual(q.type, "AWS::SQS::Queue")
        self.assertEqual((q.list_ops, q.list_key, q.scalar_name), (["ListQueues"], ("QueueUrls",), "QueueUrl"))
        d = details(q)
        self.assertEqual(set(d) >= {"GetQueueAttributes", "ListQueueTags", "ListDeadLetterSourceQueues"}, True)
        self.assertEqual(d["GetQueueAttributes"].bind["QueueUrl"].kind, "item")      # singular: QueueUrls -> QueueUrl
        self.assertEqual(d["GetQueueAttributes"].params, {"AttributeNames": ["All"]})  # override
        self.assertEqual(d["ListMessageMoveTasks"].bind["SourceArn"].kind, "arn")    # override bind
        self.assertTrue(q.arn_template)
        self.assertIn("ListQueues", g.paginated)
        self.assertEqual(g.unreachable, ["GetQueueUrl"])                             # QueueName: nothing provides it

    def test_sns(self):
        g = self.g["sns"]
        t, sub = g.kinds["Topic"], g.kinds["Subscription"]
        self.assertEqual((t.type, sub.type), ("AWS::SNS::Topic", "AWS::SNS::Subscription"))
        self.assertEqual(t.arn.path, ("TopicArn",))
        dt = details(t)
        self.assertEqual(dt["GetTopicAttributes"].bind["TopicArn"].path, ("TopicArn",))
        self.assertIn("ListSubscriptionsByTopic", dt)          # same item shape as a root kind: a detail, not a child
        self.assertIsNone(dt["ListSubscriptionsByTopic"].child_kind)
        self.assertEqual(dt["ListTagsForResource"].bind["ResourceArn"].kind, "arn")
        self.assertIn("GetSubscriptionAttributes", details(sub))
        self.assertNotIn("ListTagsForResource", details(sub))  # pinned to Topic by override
        ep = g.kinds["Endpoint"]                               # child kind (hop 1) with its own hop-2 detail
        self.assertEqual((ep.parent, ep.hop), ("PlatformApplication", 1))
        self.assertEqual(details(ep)["GetEndpointAttributes"].hop, 2)
        self.assertIn("GetSMSAttributes", g.singletons)
        self.assertEqual(g.skipped["ListPhoneNumbersOptedOut"], "skip")

    def test_elbv2_rules_left_to_the_curated_listener(self):
        self.assertEqual(G.build_graph("elbv2", self.s).skipped["DescribeRules"], "skip")     # it needs a ListenerArn

    def test_dynamodb(self):
        g = self.g["dynamodb"]
        t = g.kinds["Table"]
        self.assertEqual((t.type, t.list_key), ("AWS::DynamoDB::Table", ("TableNames",)))
        d = details(t)
        for op in ("DescribeTable", "DescribeContinuousBackups", "DescribeTimeToLive", "ListTagsOfResource", "GetResourcePolicy"):
            self.assertIn(op, d)
        self.assertEqual(d["DescribeTable"].bind["TableName"].kind, "item")
        self.assertEqual(d["ListTagsOfResource"].bind["ResourceArn"].kind, "arn")
        gt = g.kinds["GlobalTable"]                      # ARN only in a detail output: discovered automatically
        self.assertEqual((gt.arn.kind, gt.arn.op), ("detail", "DescribeGlobalTable"))
        self.assertNotIn("Scan", g.ops)
        self.assertNotIn("Query", g.ops)
        self.assertNotIn("GetItem", g.ops)

    def test_s3(self):
        g = self.g["s3"]
        self.assertEqual((g.scope, g.global_region), ("global", "us-east-1"))
        b = g.kinds["Bucket"]
        self.assertEqual(b.type, "AWS::S3::Bucket")
        self.assertEqual(b.id.path, ("Name",))
        d = details(b)
        for op in ("GetBucketPolicy", "GetBucketEncryption", "GetBucketVersioning", "GetPublicAccessBlock",
                   "GetBucketTagging", "GetBucketLocation", "GetObjectLockConfiguration"):
            self.assertIn(op, d)
            self.assertEqual(d[op].bind["Bucket"].path, ("Name",))    # container-qualified: Buckets[].Name -> Bucket
        ac = g.kinds["AnalyticsConfiguration"]
        self.assertEqual(ac.parent, "Bucket")
        get = details(ac)["GetBucketAnalyticsConfiguration"]
        self.assertEqual((get.hop, get.bind["Bucket"].kind, get.bind["Id"].path), (2, "params", ("Id",)))
        for bad in ("GetObject", "ListObjectsV2", "ListObjects", "GetObjectAcl"):
            self.assertNotIn(bad, g.ops)

    def test_lambda(self):
        g = self.g["lambda"]
        f = g.kinds["FunctionConfiguration"]
        self.assertEqual((f.type, f.arn.path, f.name_src.path), ("AWS::Lambda::Function", ("FunctionArn",), ("FunctionName",)))
        d = details(f)
        for op in ("GetFunctionConfiguration", "GetPolicy", "GetFunctionUrlConfig", "GetFunctionConcurrency", "ListTags"):
            self.assertIn(op, d)
        self.assertEqual(d["ListTags"].bind["Resource"].kind, "arn")
        self.assertEqual(d["ListAliases"].child_kind, "AliasConfiguration")
        al = g.kinds["AliasConfiguration"]
        self.assertEqual(al.type, "AWS::Lambda::Alias")
        ga = details(al)["GetAlias"]
        self.assertEqual((ga.bind["FunctionName"].kind, ga.bind["Name"].path), ("params", ("Name",)))
        self.assertNotIn("GetFunction", g.ops)              # presigned code URL: denied
        self.assertIn("GetAccountSettings", g.singletons)
        self.assertNotIn("GetLayerVersionByArn", g.ops)     # presigned layer URL: the guard refuses it, so it is never planned

    def test_exclude_types_drops_ops(self):
        g = self.g["s3"]
        self.assertIn("GetBucketPolicy", g.ops)
        self.assertNotIn("GetBucketPolicy", g.ops_for({"AWS::S3::Bucket"}))
        self.assertNotIn("GetBucketAnalyticsConfiguration", g.ops_for({"AWS::S3::Bucket"}))   # children go too

    def test_known_types_from_inventory(self):
        import os
        inv = os.path.join(test_tb__env.POC_INVENTORY, "sample.cmap.sqlite")
        if not os.path.exists(inv):
            self.skipTest("sample inventory not built")
        known = G.load_inventory_types(inv)
        self.assertIn("AWS::EC2::VPC", known)
        m = self.s.get_service_model("cloudtrail")
        # TrailInfo (ListTrails item) is not in CFN_TYPES: the inventory's type_map supplies AWS::CloudTrail::Trail
        self.assertNotIn(("cloudtrail", "TrailInfo"), G.CFN_TYPES)
        self.assertEqual(G.type_for("cloudtrail", m, "TrailInfo", known), "AWS::CloudTrail::Trail")
        self.assertEqual(G.type_for("cloudtrail", m, "TrailInfo", frozenset()), "botocore::cloudtrail::TrailInfo")
        self.assertEqual(G.type_for("cloudtrail", m, "EventDataStore", known), "botocore::cloudtrail::EventDataStore")

    def test_every_service_builds(self):
        tot = G.runtime_totals(self.s)
        self.assertEqual(tot["errors"], 0)
        self.assertEqual(tot["services"], 440)
        self.assertGreater(tot["roots"] + tot["detail1"] + tot["detail2"], 5000)


if __name__ == "__main__":
    unittest.main(verbosity=2)
