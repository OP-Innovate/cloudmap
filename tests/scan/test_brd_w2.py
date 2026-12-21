"""Breadth W2: evidence-first Tier B and rotation, the sweeps (tagging, Resource Explorer, Config, Cloud Control, Cost
Explorer), reconciliation verdicts, discovered-only rows, the six denominators, permission matrix #16, and the Tier B
guard rules (refused ops never planned, glue HidePassword, model loading through engine/sessions.py).

    cd tests/scan && env <R5 env> python -m unittest test_brd_w2
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import contextlib
import json
import sqlite3
import types
import unittest
from unittest import mock

from moto import mock_aws

from cloudmap.scan.collectors.modeldriven import collector as C
from cloudmap.scan.collectors.modeldriven import classify, graph as G
from cloudmap.scan.discovery import evidence
from cloudmap.scan.engine import guard as guard_mod
from cloudmap.scan.engine import scan as scan_mod
from cloudmap.scan.engine.scan import ScanOptions, run_scan
from cloudmap.scan.audit import coverage as cov_mod
from cloudmap.scan.sweeps import cost as cost_sweep
from fixtures import chaos
from test_core_engine import VpcProbe
from test_core_w1_scan import _estate

REGION = "us-east-1"


@contextlib.contextmanager
def fake(answers):
    """answers(service, op, params, region, account) -> None (moto answers) | dict (parsed response) | (code, status, msg).
    For services moto does not model (Resource Explorer, Cloud Control) and for denials."""
    def hook(client, account="", owner="", **kw):
        svc = client.meta.service_model.service_name

        def before_call(model=None, params=None, **_):
            body = params.get("body") if isinstance(params, dict) else None
            try:
                body = json.loads(body) if isinstance(body, (bytes, str)) and body else {}
            except ValueError:
                body = {}
            r = answers(svc, model.name, body, client.meta.region_name, account)
            if isinstance(r, tuple):
                return chaos.Chaos._response(*r)
            if r is not None:
                http, _ = chaos.Chaos._response("x", 200, "")
                return http, {**r, "ResponseMetadata": {"HTTPStatusCode": 200}}
        client.meta.events.register("before-call.*.*", before_call, unique_id="brd-fake")
    with mock.patch.object(scan_mod.Scan, "_test_hooks", lambda self: self.factory.client_hooks.append(hook)):
        yield


DENIED = ("AccessDeniedException", 403, "not authorized (brd)")


def rows(path, sql, *a):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        return con.execute(sql, a).fetchall()
    finally:
        con.close()


def gaps_of(path, kind):
    return [(s, json.loads(d)) for k, s, d in rows(path, "SELECT kind, subject, detail FROM gap") if json.loads(d or "{}").get("gap_kind", k) == kind]


class Estate:
    """A moto account with one VPC; the fake sources report it plus things nobody collected."""
    def __init__(self):
        self.s, self.mgmt, _ = _estate(0)
        self.vpc = [v["VpcId"] for v in self.s.client("ec2", region_name=REGION).describe_vpcs()["Vpcs"] if not v["IsDefault"]][0]
        self.cache = f"arn:aws:elasticache:{REGION}:{self.mgmt}:cluster:cache1"
        self.ghost = f"arn:aws:ec2:{REGION}:{self.mgmt}:instance/i-ghost"
        self.queue = f"https://sqs.{REGION}.amazonaws.com/{self.mgmt}/untagged-q"
        self.orders = f"arn:aws:sqs:{REGION}:{self.mgmt}:orders"
        self.index = f"arn:aws:resource-explorer-2:{REGION}:{self.mgmt}:index/i-1"

    def answers(self, svc, op, body, region, account, *, re_index=True, config="denied", tagging=True):
        if svc == "resourcegroupstaggingapi" and op == "GetResources":
            if not tagging:
                return DENIED
            return {"ResourceTagMappingList": [{"ResourceARN": a, "Tags": []} for a in (
                f"arn:aws:ec2:{region}:{self.mgmt}:vpc/{self.vpc}", self.cache, self.ghost)] if region == REGION else []}
        if svc == "resource-explorer-2":
            if op == "ListIndexes":
                return {"Indexes": [{"Arn": self.index, "Region": REGION, "Type": "LOCAL"}] if re_index else []}
            if op == "GetIndex":
                return {"State": "ACTIVE", "Arn": self.index}
            if op == "ListResources":
                return {"Resources": [{"Arn": self.orders, "Service": "sqs", "ResourceType": "sqs:queue"}]}
        if svc == "config" and config == "denied":
            return DENIED
        if svc == "cloudcontrol":
            if op == "ListResources" and body.get("TypeName") == "AWS::SQS::Queue":
                return {"TypeName": "AWS::SQS::Queue", "ResourceDescriptions": [{"Identifier": self.queue, "Properties": "{}"}]}
            if op == "ListResources":
                return ("UnsupportedActionException", 400, "no list handler")
            if op == "GetResource":
                return {"TypeName": body["TypeName"], "ResourceDescription": {
                    "Identifier": body["Identifier"], "Properties": json.dumps({"QueueName": "untagged-q", "KmsMasterKeyId": "k"})}}
        if svc == "ce":
            return {"ResultsByTime": [{"TimePeriod": {"Start": "2026-11-01", "End": "2026-12-01"}, "Groups": [
                {"Keys": [("Amazon ElastiCache" if body["GroupBy"][0]["Key"] == "SERVICE" else self.mgmt), "ap-south-1"],
                 "Metrics": {"UnblendedCost": {"Amount": "12.5", "Unit": "USD"}}}]}]}
        return None


def scan(d, est, name, answers=None, **kw):
    with fake(answers or est.answers):
        code, res = run_scan(ScanOptions(out=str(d / f"{name}.cmap.sqlite"), work=str(d / f"{name}.work"), regions=[REGION],
                                         collectors=[], extra_collectors=[VpcProbe()], **kw))
    assert code == 0, res
    return res["scan"], d / f"{name}.cmap.sqlite"


class TestSweepsAndReconciliation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = env.scratch("brd-w2")
        cls.mock = mock_aws()
        cls.mock.start()
        cls.est = Estate()
        cls.s1, cls.p1 = scan(cls.d, cls.est, "planted")

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_sweeps_loaded_and_ran_in_evidence_phase_first(self):
        s = self.s1
        self.assertEqual(sorted(w.name for w in s.sweeps), ["cloudcontrol", "cloudtrail", "config", "resourceexplorer", "tagging"])
        self.assertEqual(s.phases[:4], ["discovery", "collection:tier-a", "evidence", "collection:tier-b"])
        self.assertLess(s.phases.index("collection:tier-b"), s.phases.index("sweeps"))
        self.assertEqual(s.sweep_results["tagging"][(self.est.mgmt, REGION, "ec2:vpc")]["completeness"], "tagged-only")
        self.assertEqual(s.sweep_results["resourceexplorer"][(self.est.mgmt, REGION, "sqs:queue")]["completeness"], "indexed-only")
        self.assertEqual(s.sweep_results["cloudcontrol"][(self.est.mgmt, REGION, "AWS::SQS::Queue")]["ids"], {self.est.queue})

    def test_resource_explorer_lists_only_after_an_active_index_and_never_searches(self):
        ops = {(u.service, u.operation, u.region) for u in self.s1.engine.ledger.values() if u.service == "resource-explorer-2"}
        self.assertIn(("resource-explorer-2", "ListResources", REGION), ops)
        self.assertNotIn("Search", {o for _, o, _ in ops})
        self.assertIn(("resource-explorer-2", "Search"), guard_mod.HARD_DENY)

    def test_planted_unit_with_no_collector_is_flagged_and_listed(self):
        g = dict(gaps_of(self.p1, "seen_not_collected"))
        d = next(v for k, v in g.items() if k.endswith(f"{self.est.mgmt}|{REGION}|sqs:queue"))
        self.assertEqual(d["count"], 2)      # one tagged-free ARN from Resource Explorer, one only Cloud Control lists
        self.assertIn(self.est.queue, d["arns"])
        self.assertEqual(sorted(d["sources"]), ["cloudcontrol", "resourceexplorer"])
        cache = next(v for k, v in g.items() if k.endswith("|elasticache:cluster"))
        self.assertEqual(cache["arns"], [self.est.cache])

    def test_collected_service_missing_type_is_unmodelled_and_discovered_only(self):
        miss = dict(gaps_of(self.p1, "missing_from_inventory"))
        self.assertTrue(any(self.est.ghost in v["arns"] and v["type"] == "ec2:instance" for v in miss.values()), miss)
        r = rows(self.p1, "SELECT capture_status, configuration, discovered_by, arn FROM resource WHERE resource_type LIKE 'sweep::%'")
        self.assertEqual({x[0] for x in r}, {"discovered_only"})
        self.assertTrue(all(x[1] in (None, "{}") for x in r))
        self.assertIn(self.est.cache, {x[3] for x in r})
        self.assertTrue(all("tier:sweep" in x[2] for x in r))

    def test_verdicts_are_never_match_with_partial_or_unavailable_sources(self):
        v = rows(self.p1, "SELECT resource_type, verdict, detail FROM reconciliation")
        self.assertTrue(v)
        self.assertNotIn("match", {x[1] for x in v})
        by = {x[0]: (x[1], json.loads(x[2])) for x in v}
        self.assertEqual(by["sweep::ec2::instance"][1]["verdict"], "unmodelled_type")
        self.assertEqual(by["sweep::ec2::instance"][0], "unmodeled_type")        # schema 1.0 spelling
        self.assertEqual(by["sweep::elasticache::cluster"][1]["verdict"], "activity_without_collector")
        vpc, detail = by["AWS::EC2::VPC"]
        self.assertEqual((vpc, detail["verdict"]), ("second_source_partial", "unknown"))   # tagged-only + Config denied
        self.assertEqual(detail["sources"]["config"], "access_denied")

    def test_denied_config_is_source_unavailable_and_capability_says_so(self):          # permission matrix #16
        su = [d for _, d in gaps_of(self.p1, "source_unavailable") if d.get("source") == "config"]
        self.assertTrue(su and all(d["verdict"] == "unknown" and d["principals_tried"] for d in su), su)
        cap = {r[0]: (r[1], r[2]) for r in rows(self.p1, "SELECT source, state, quality FROM source_capability")}
        self.assertEqual(cap["config"][0], "access_denied")
        self.assertEqual(cap["tagging_api"], ("available", "partial"))
        self.assertEqual(cap["resource_explorer"], ("available", "partial"))
        self.assertEqual(cap["cloud_control"], ("available", "complete"))

    def test_observations_and_denominators_are_sealed(self):
        n = rows(self.p1, "SELECT count(*) FROM source_observation WHERE uid IS NOT NULL")[0][0]
        self.assertEqual(n, 5)       # Tagging 3, Resource Explorer 1, Cloud Control 1
        meta = dict(rows(self.p1, "SELECT key, value FROM meta"))
        doc = json.loads(meta["coverage"])
        self.assertEqual(sorted(doc["denominators"]), ["accounts", "attributes", "references", "regions", "resources", "services"])
        self.assertTrue(any(r["status"] == "unknown" and "no collector" in r["reason"] for r in doc["denominators"]["services"]))
        self.assertNotIn("longtail_rotation", meta)       # Tier B off in this scan

    def test_settings_coverage_attrs(self):
        a = dict((k, v) for k, v in rows(self.p1, "SELECT key, value FROM attr WHERE key LIKE 'settings_%'"))
        self.assertIn("settings_fields", a)

    def test_deep_cloudcontrol_and_cost_evidence(self):
        s, p = scan(self.d, self.est, "deep", deep=["cloudcontrol"], cost_evidence=True)
        self.assertIn("cloudcontrol_deep", [w.name for w in s.sweeps])
        cfg = rows(p, "SELECT configuration FROM resource WHERE arn IS NULL AND resource_type='sweep::sqs::queue'")
        got = json.loads(cfg[0][0])        # Cloud Control marks Properties sensitive: the engine stores a marker, never the value
        self.assertEqual(got["Identifier"], self.est.queue)
        self.assertTrue(str(got["Properties"]).startswith("cmap:redacted:"), got)
        cs = rows(p, "SELECT account_id, region, service, period, unblended_usd FROM cost_signal ORDER BY 1,3")
        self.assertEqual(sorted(cs), [("*", "ap-south-1", "Amazon ElastiCache", "2026-11", 12.5), (self.est.mgmt, "ap-south-1", "*", "2026-11", 12.5)])
        self.assertEqual(s.guard.cost_used, 2)
        self.assertIn(("ap-south-1", "elasticache"), {(r, svc) for (a, r), v in evidence.services_in_use(
            s, {"elasticache"}).items() for svc in v})

    def test_resource_explorer_without_an_index_never_lists_and_no_source_matches(self):
        s, p = scan(self.d, self.est, "noindex", answers=lambda *a, **k: self.est.answers(*a, re_index=False, tagging=False, **k))
        ledger = {(u.service, u.operation) for u in s.engine.ledger.values()}
        self.assertIn(("resource-explorer-2", "ListIndexes"), ledger)
        self.assertNotIn(("resource-explorer-2", "ListResources"), ledger)
        self.assertEqual(s.guard.blocked, [])
        self.assertEqual(s.sweep_status[("resourceexplorer", self.est.mgmt, "global")][0], "not_enabled")
        cap = {r[0]: r[1] for r in rows(p, "SELECT source, state FROM source_capability")}
        self.assertEqual((cap["resource_explorer"], cap["tagging_api"], cap["config"]), ("not_enabled", "access_denied", "access_denied"))
        self.assertNotIn("match", {r[0] for r in rows(p, "SELECT verdict FROM reconciliation")})
        self.assertTrue({d["source"] for _, d in gaps_of(p, "source_unavailable") if "source" in d} >= {"tagging", "config"})


    def test_denied_resource_explorer_is_source_unavailable(self):          # permission matrix #16
        est = self.est
        s, p = scan(self.d, est, "redenied", answers=lambda svc, op, *a, **k: DENIED if svc == "resource-explorer-2" else est.answers(svc, op, *a, **k))
        self.assertNotIn(("resource-explorer-2", "ListResources"), {(u.service, u.operation) for u in s.engine.ledger.values()})
        su = [d for _, d in gaps_of(p, "source_unavailable") if d.get("source") == "resourceexplorer"]
        self.assertTrue(su and su[0]["verdict"] == "unknown" and su[0]["principals_tried"], su)
        self.assertEqual({r[0]: r[1] for r in rows(p, "SELECT source, state FROM source_capability")}["resource_explorer"], "access_denied")
        self.assertNotIn("match", {r[0] for r in rows(p, "SELECT verdict FROM reconciliation")})


class TestListenerRuleSightings(unittest.TestCase):
    def test_a_rule_read_with_its_listener_is_not_missing(self):
        from cloudmap.scan.audit import reconcile
        acct, listener = "111111111111", f"arn:aws:elasticloadbalancing:{REGION}:111111111111:listener/app/lb/1a/2b"
        rule = listener.replace(":listener/", ":listener-rule/") + "/3c"
        for status, read in (("ok", True), ("denied", False)):
            rules = {"elbv2:DescribeRules": {"status": status, "value": {"Rules": [{"RuleArn": rule}]}}}
            ln = types.SimpleNamespace(tier="curated", account=acct, region=REGION, type="AWS::ElasticLoadBalancingV2::Listener", arn=listener,
                                       provider_id=listener, supplementary=rules)
            st = types.SimpleNamespace(records={"ln": ln}, collectors=[], attempts={}, sweep_results={"resourceexplorer": {
                (acct, REGION, "elasticloadbalancing:listener-rule/app"): {"ids": {rule}, "completeness": "indexed-only"}}})
            (s,) = reconcile.match(st)["sightings"]
            self.assertIs(s["rec"], ln if read else None, status)


class TestDenominators(unittest.TestCase):
    def _scan(self):
        e = types.SimpleNamespace(src_uid="AWS::EC2::SecurityGroup|aws|111111111111|us-east-1|sg-1", dst_class="dangling")
        return types.SimpleNamespace(
            account_ids={"111111111111", "222222222222", "333333333333"}, in_scope={"111111111111", "222222222222"},
            account_state=lambda a: "SUSPENDED" if a == "333333333333" else None,
            region_info={"111111111111": {"regions": {"us-east-1": "ENABLED", "af-south-1": "DISABLED"}},
                         "222222222222": {"regions": {"us-east-1": "ENABLED"}}},
            regions_for={"111111111111": ["us-east-1"], "222222222222": ["us-east-1"]},
            edges={("a", "r", "b"): {"edge": e}})

    def test_six_denominators_name_what_was_not_read(self):
        cov = {"gaps": [{"kind": "unreachable_account", "subject": "222222222222", "account": "222222222222"},
                        {"kind": "partial_capture", "subject": "uid1", "account": "1", "detail": {"missing": {"s3:GetBucketPolicy": 1}}}],
               "collection_attempt": [], "operation_coverage": [
                   {"account_id": "1", "region": "r", "service": "ec2", "status": "ok"},
                   {"account_id": "1", "region": "r", "service": "ec2", "status": "access_denied"}]}
        d = cov_mod.denominators(self._scan(), cov, [("1", "aws", "o", "r", "T", 1, None, None, None, None, None, None, "second_source_partial",
                                                      json.dumps({"verdict": "unknown"}))])
        st = {r["scope"]: r["status"] for r in d["accounts"]}
        self.assertEqual(st, {"111111111111": "ok", "222222222222": "denied", "333333333333": "unknown"})
        self.assertEqual({r["scope"]: r["status"] for r in d["regions"]}["111111111111|af-south-1"], "not_enabled")
        self.assertEqual(d["resources"][0]["status"], "unknown")
        self.assertEqual({r["scope"]: r["status"] for r in d["references"]}["111111111111"], "partial")
        self.assertEqual(d["attributes"][0]["status"], "partial")
        self.assertEqual(cov_mod.score(cov), [{"account": "1", "region": "r", "service": "ec2", "ok_ops": 1, "ops": 2, "score": 0.5}])


class TestEvidenceAndRotation(unittest.TestCase):
    def test_sighting_and_type_keys(self):
        self.assertEqual(evidence.arn_sighting("arn:aws:ec2:us-east-1:1:vpc/vpc-1"), ("us-east-1", "1", "ec2:vpc"))
        self.assertEqual(evidence.arn_sighting("arn:aws:s3:::b"), ("global", "", "s3:bucket"))
        self.assertEqual(evidence.type_key("AWS::EC2::Instance"), evidence.arn_sighting("arn:aws:ec2:r:1:instance/i-1")[2])
        self.assertEqual(evidence.botocore_services("elasticloadbalancing", {"elbv2"}), ("elbv2", "elb"))

    def test_rotation_probes_every_service_once_per_cycle_and_prints_the_position(self):
        d = env.scratch("brd-rot")
        n, prev, probed, lines = 3, None, [], []
        for i in range(n):
            st = types.SimpleNamespace(
                sweeps=[], sweep_results={}, in_scope=set(), collectors=[], partition="aws", pending=[], banners=[],
                guard=guard_mod.Guard(), rotation=None, _not_loaded=lambda *a: None,
                opts=types.SimpleNamespace(collectors=["modeldriven"], longtail_cycle=n, previous=prev))
            with mock.patch.dict("os.environ", {"CMAP_TIERB": "1"}, clear=False):
                evidence.plan_tier_b(st, [])
            probed.append(set(st.rotation["services"]))
            evidence.finish(st)
            lines.append(st.banners[-1])
            prev = str(d / f"inv{i}.sqlite")
            con = sqlite3.connect(prev)
            con.execute("CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT)")
            con.execute("INSERT INTO meta VALUES (?, ?)", (evidence.STATE_KEY, json.dumps({k: st.rotation[k] for k in ("cycle", "next", "promoted")})))
            con.commit()
            con.close()
        self.assertEqual([x.split(":")[0] for x in lines], ["long-tail probe 1 of 3", "long-tail probe 2 of 3", "long-tail probe 3 of 3"])
        self.assertTrue(lines[2].endswith("0 services not yet probed this cycle"), lines[2])
        self.assertEqual(len(set().union(*probed)), sum(map(len, probed)), "no service probed twice in a cycle")
        universe = set(G.make_session().get_available_services()) - classify.DENY_SERVICES - guard_mod.HARD_DENY_SERVICES
        self.assertEqual(set().union(*probed), universe, "every service probed once in N scans")
        self.assertEqual(int(lines[0].split(": ")[1].split()[0]), sum(map(len, probed[1:])))


class TestTierBGuardRules(unittest.TestCase):
    def test_refused_ops_are_never_planned(self):
        for svc, op in (("lambda", "GetLayerVersionByArn"), ("resource-explorer-2", "ListResources"), ("resource-explorer-2", "Search"),
                        ("cloudcontrol", "GetResource"), ("glue", "GetSystemLogsForSession"), ("ce", "GetCostAndUsage")):
            self.assertTrue(classify.is_refused(svc, op), (svc, op))
        cs = C.build_collectors(["lambda", "resource-explorer-2", "cloudcontrol", "glue"])
        for c in cs:
            for op in c.ops:
                self.assertFalse(guard_mod.hard_denied(c.service, op) or guard_mod.gate_of(c.service, op), (c.service, op))
        C.allowlist(cs)

    def test_glue_connection_reads_hide_the_password(self):
        g = next(c for c in C.build_collectors(["glue"]) if c.service == "glue")
        ctx = C.SimpleCtx("1", REGION)
        roots = [c for c in g.enumerate(ctx) if c.op == "GetConnections"]
        self.assertTrue(roots and all(c.params.get("HidePassword") is True for c in roots))
        details = [d.params for (_, op), d in g.detail.items() if op == "GetConnection"]
        self.assertTrue(details and all(p.get("HidePassword") is True for p in details))
        self.assertIsNone(guard_mod.hard_denied("glue", "GetConnection", {"HidePassword": True}))
        self.assertIsNotNone(guard_mod.hard_denied("glue", "GetConnection", {}))

    def test_tier_b_rows_carry_the_detail_layer_flag_and_scopes_filter_enumerate(self):
        g = next(c for c in C.build_collectors(["sqs"]) if c.service == "sqs")
        ctx = C.SimpleCtx("1", REGION)
        out = g.on_result(ctx, g.enumerate(ctx)[0], {"QueueUrls": ["https://sqs.us-east-1.amazonaws.com/1/q"]})
        self.assertEqual(out.resources[0][1].attrs, {"layer": "detail"})
        g.scopes = {("2", REGION)}
        self.assertEqual(g.enumerate(ctx), [])
        self.assertTrue(g.offered_in(REGION))


class TestCostWindow(unittest.TestCase):
    def test_last_full_month(self):
        self.assertEqual(cost_sweep.month_window("2026-12-17T10:00:00Z"), ("2026-11-01", "2026-12-01"))
        self.assertEqual(cost_sweep.month_window("2026-01-02T00:00:00Z"), ("2025-12-01", "2026-01-01"))


if __name__ == "__main__":
    unittest.main()
