"""Spec loader tests (collectors.md section 2): every spec under test_col_data/specs (test-only) and
collectors/curated/specs (production) is loaded, validated against the botocore model and scanned against a small
in-process moto estate; configuration shape, uid/ARN, supplementary statuses and declared edges are checked.
Also: the Python-vs-YAML parity proof (RAM share, RDS instance), the guard allowlist, and the loader behaviours
(optional/on_error, absent_codes, summarize, per-call region)."""
from __future__ import annotations

import json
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
