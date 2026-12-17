"""W1 core batch 2, in moto's mock_aws (in process): --plan (item 6), SourceIdentity (7), the SCP Region probe (8),
partial Organizations access (9), session renewal with an injected clock (10), and the batch-2 interface requests:
spec load errors (a), summary() -> summarized gaps (b), spec redact pointers (c), harden_client(account=) (d) and the
enabled gates in the banner / scan table (e).

    cd tests/scan && env <R5 env> python -m unittest test_core_w1b
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import contextlib
import datetime as dt
import io
import json
import os
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

import boto3
from botocore.exceptions import ClientError
from moto import mock_aws

from cloudmap.scan import cli
from cloudmap.scan.access.base import CallerPrincipal
from cloudmap.scan.access.hubchain import HubChainPrincipal
from cloudmap.scan.access.planner import Planner
from cloudmap.scan.access.role import RolePrincipal
from cloudmap.scan.collectors.base import Call, CallError, Emit, Res
from cloudmap.scan.collectors.curated import spec_loader
from cloudmap.scan.discovery import regions as regions_mod
from cloudmap.scan.engine import scan as scan_mod
from cloudmap.scan.engine.call import CallEngine
from cloudmap.scan.engine.guard import Guard, ReadOnlyViolation
from cloudmap.scan.engine.queue import WorkQueue
from cloudmap.scan.engine.ratelimit import CircuitBreaker, RateLimiter
from cloudmap.scan.engine.redact import Redactor, ptr_match
from cloudmap.scan.engine.scan import ScanOptions, jmespath_glob, run_scan, spec_redact_rules
from cloudmap.scan.engine.sessions import SessionFactory, source_identity
from cloudmap.scan.store.writer import fingerprint, verify
from fixtures import chaos
from test_core_engine import TEMPLATE, VpcProbe, _org
from test_core_w1_scan import BucketProbe, _chaos

REGIONS = ["eu-west-1", "us-east-1"]
UTC = dt.timezone.utc
REGION_DENY = {"Version": "2012-10-17", "Statement": [
    {"Sid": "DenyOutsideUsEast1", "Effect": "Deny",
     "NotAction": ["iam:*", "sts:*", "organizations:*", "route53:*", "cloudfront:*", "support:*"],
     "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["us-east-1"]}}}]}
ASSUMES: list = []          # AssumeRole API params seen by test_assume_capture (CMAP_TEST_HOOKS)


def capture_assume(client, account="", **kw):
    """CMAP_TEST_HOOKS hook: record the API params of every sts:AssumeRole the scanner sends."""
    def hook(params=None, **_):
        ASSUMES.append(dict(params or {}))
    if client.meta.service_model.service_name == "sts":
        client.meta.events.register("before-parameter-build.sts.AssumeRole", hook, unique_id="cmap-test-assume-capture")


def _scp_org(n_members=2, attach=True):
    """An organization with `n_members` members and a Region-deny SCP on the root (only us-east-1 allowed)."""
    s, accts = _org(n_members)
    o = s.client("organizations")
    root = o.list_roots()["Roots"][0]["Id"]
    with contextlib.suppress(ClientError):
        o.enable_policy_type(RootId=root, PolicyType="SERVICE_CONTROL_POLICY")
    pol = o.create_policy(Content=json.dumps(REGION_DENY), Description="Region deny", Name="region-deny",
                          Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]
    if attach:
        o.attach_policy(PolicyId=pol["Id"], TargetId=root)
    mgmt = s.client("sts").get_caller_identity()["Account"]
    return s, mgmt, sorted(accts), pol


def _banners(path) -> list:
    return json.loads(sqlite3.connect(path).execute("SELECT banners FROM scan").fetchone()[0])


def _gaps(path) -> dict:
    con = sqlite3.connect(path)
    return {(k, s): json.loads(d) if d else {} for k, s, d in con.execute("SELECT kind, subject, detail FROM gap")}


class W:
    """A minimal ScopeCtx for engine-level tests."""
    def __init__(self, account, region="us-east-1"):
        self.account, self.region, self.include_bootstrap, self.current_ukey = account, region, False, None


class Clock:
    """Injected wall clock (aware datetime) for botocore's credential refresh."""
    def __init__(self):
        self.t = dt.datetime.now(UTC)

    def __call__(self):
        return self.t


# ================================================================== interface requests a, b, c, e
class SummaryVpc:
    """A count-only collector (as a `summarize: true` spec): no rows, summary(ctx) per (account, Region)."""
    type, service, scope, name, version = "AWS::EC2::VPC", "ec2", "regional", "vpccount", "1"
    ops = ("DescribeVpcs",)

    def __init__(self):
        self.counts = {}

    def enumerate(self, ctx):
        return [Call("ec2", "DescribeVpcs", {})]

    def on_result(self, ctx, call, r):
        if not isinstance(r, CallError):
            self.counts[(ctx.account, ctx.region)] = len(r.get("Vpcs", []))
        return Emit()

    def summary(self, ctx):
        n = self.counts.get((ctx.account, ctx.region))
        return None if n is None else {"count": n, "gap": "summarized"}


def _vpc_spec(redact):
    return spec_loader.SpecCollector(spec_loader.parse_spec({
        "type": "AWS::EC2::VPC", "service": "ec2", "scope": "regional",
        "enumerate": {"op": "DescribeVpcs", "items": "Vpcs[]", "id": "VpcId"},
        "redact": redact}))


class TestInterfaceRequests(unittest.TestCase):
    def test_a_spec_load_errors_become_banner_gap_and_notice(self):
        d = env.scratch("w1b-a")
        bad = str(Path(spec_loader.SPEC_DIR) / "sqs" / "broken.yaml")

        def fake_load(groups):
            spec_loader.LOAD_ERRORS[:] = [(bad, "missing key 'enumerate'")]
            return []
        with mock_aws(), mock.patch.object(scan_mod, "load_collectors", fake_load):
            code, res = run_scan(ScanOptions(out=str(d / "a.cmap.sqlite"), regions=["us-east-1"], collectors=["curated"],
                                             extra_collectors=[VpcProbe()]))
        spec_loader.LOAD_ERRORS[:] = []
        self.assertEqual(code, 0)
        s = res["scan"]
        self.assertIn("collector spec failed to load: sqs/broken.yaml: missing key 'enumerate'", s.banners)
        g = _gaps(d / "a.cmap.sqlite")[("capture_gap", "collectors|spec:sqs/broken.yaml")]
        self.assertIn("unknown, not empty", g["meaning"])
        self.assertTrue(any(n["kind"] == "collector_not_loaded" and "sqs/broken.yaml" in n["text"] for n in s.notices))
        self.assertTrue(any(b.startswith("COLLECTOR NOT LOADED: spec:sqs/broken.yaml") for b in _banners(d / "a.cmap.sqlite")))

    def test_b_summary_gives_summarized_gaps(self):
        d = env.scratch("w1b-b")
        with mock_aws():
            boto3.client("ec2", region_name="us-east-1").create_vpc(CidrBlock="10.9.0.0/16")
            code, res = run_scan(ScanOptions(out=str(d / "b.cmap.sqlite"), regions=REGIONS, collectors=[],
                                             extra_collectors=[SummaryVpc()]))
        self.assertEqual(code, 0)
        acct = res["scan"].caller["Account"]
        gaps = _gaps(d / "b.cmap.sqlite")
        g = gaps[("summarized", f"{acct}|us-east-1|AWS::EC2::VPC")]
        self.assertEqual(g["count"], 2, "the default VPC and the one created")
        self.assertIn(("summarized", f"{acct}|eu-west-1|AWS::EC2::VPC"), gaps)
        con = sqlite3.connect(d / "b.cmap.sqlite")
        self.assertEqual(con.execute("SELECT count(*) FROM resource WHERE resource_type='AWS::EC2::VPC'").fetchone()[0], 0)
        self.assertEqual(con.execute("SELECT severity FROM gap WHERE kind='summarized' LIMIT 1").fetchone()[0], "info")

    def test_b_summarize_spec(self):
        """The real SpecCollector in count-only mode (summarize: true)."""
        d = env.scratch("w1b-b2")
        col = spec_loader.SpecCollector(spec_loader.parse_spec({
            "type": "AWS::EC2::VPC", "service": "ec2", "scope": "regional", "summarize": True,
            "enumerate": {"op": "DescribeVpcs", "items": "Vpcs[]"}}))
        with mock_aws():
            code, res = run_scan(ScanOptions(out=str(d / "s.cmap.sqlite"), regions=["us-east-1"], collectors=[],
                                             extra_collectors=[col]))
        self.assertEqual(code, 0)
        acct = res["scan"].caller["Account"]
        self.assertEqual(_gaps(d / "s.cmap.sqlite")[("summarized", f"{acct}|us-east-1|AWS::EC2::VPC")]["count"], 1)

    def test_c_spec_redact_pointers_at_capture_and_on_the_row(self):
        d = env.scratch("w1b-c")
        planted = "cmapPLANT-spec-redact-0f3c9a"
        col = _vpc_spec([{"pointer": "/configuration/Tags/*/Value"}, {"pointer": "/configuration/CidrBlock", "keep": True}])
        with mock_aws():
            boto3.client("ec2", region_name="us-east-1").create_vpc(
                CidrBlock="10.7.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "token", "Value": planted}]}])
            code, res = run_scan(ScanOptions(out=str(d / "c.cmap.sqlite"), work=str(d / "c.work"), regions=["us-east-1"],
                                             collectors=[], extra_collectors=[col]))
        self.assertEqual(code, 0)
        self.assertNotIn(planted, env.all_inventory_text(d / "c.cmap.sqlite"))
        self.assertNotIn(planted, env.work_db_text(d / "c.work"))
        con = sqlite3.connect(d / "c.cmap.sqlite")
        rules = {r for (r,) in con.execute("SELECT DISTINCT rule_id FROM redaction")}
        self.assertIn("spec.aws.ec2.vpc.configuration.tags.value", rules)
        tags = [json.loads(t) for (t,) in con.execute("SELECT tags FROM resource WHERE resource_type='AWS::EC2::VPC'")]
        self.assertTrue(any(str(v).startswith("cmap:redacted:v1:secret:") for t in tags for v in t.values()))
        self.assertIn("10.7.0.0/16", env.all_inventory_text(d / "c.cmap.sqlite"), "keep: true is kept verbatim")

    def test_c_pointer_mapping(self):
        self.assertEqual(jmespath_glob("Reservations[].Instances[]"), ("/Reservations/*/Instances/*", True))
        self.assertEqual(jmespath_glob("QueueUrls[]"), ("/QueueUrls/*", True))
        self.assertEqual(jmespath_glob("Attributes"), ("/Attributes", False))
        self.assertIsNone(jmespath_glob("Items[?State=='on']"))
        sqs = spec_loader.SpecCollector(spec_loader.parse_spec({
            "type": "AWS::SQS::Queue", "service": "sqs", "scope": "regional",
            "enumerate": {"op": "ListQueues", "items": "QueueUrls[]", "id": "@", "as": "QueueUrl"},
            "detail": [{"op": "GetQueueAttributes", "params": {"QueueUrl": "{id}", "AttributeNames": ["All"]},
                        "into": "configuration.Attributes", "select": "Attributes"},
                       {"op": "ListQueueTags", "params": {"QueueUrl": "{id}"}, "into": "supplementary.qtags",
                        "select": "Tags"}],
            "redact": [{"pointer": "/configuration/Attributes/Policy", "kind": "secret"},
                       {"pointer": "/supplementary/qtags/value/owner", "kind": "pii"}]}))
        cap, res, kept = spec_redact_rules(sqs)
        globs = {(op, g) for _, op, g, _, _ in cap}
        self.assertIn(("GetQueueAttributes", "/Attributes/Policy"), globs)
        self.assertIn(("ListQueueTags", "/Tags/owner"), globs)
        self.assertIn(("/configuration/Attributes/Policy", "secret", "spec.aws.sqs.queue.configuration.attributes.policy"), res)
        self.assertTrue(ptr_match("/A/b/Policy", "**/b/Policy") and not ptr_match("/A/c/Policy", "**/b/Policy"))
        with self.assertRaises(ValueError):
            spec_redact_rules(_vpc_spec([{"pointer": "/configuration/X", "kind": "plaintext"}]))

    def test_c_unusable_redact_entry_disables_the_collector(self):
        d = env.scratch("w1b-c2")
        with mock_aws():
            code, res = run_scan(ScanOptions(out=str(d / "u.cmap.sqlite"), regions=["us-east-1"], collectors=[],
                                             extra_collectors=[_vpc_spec([{"pointer": "nope"}]), VpcProbe()]))
        self.assertEqual(code, 0)
        s = res["scan"]
        self.assertEqual([c.name for c in s.collectors if hasattr(c, "name")], ["probe"])
        self.assertTrue(any(k == "capture_gap" and sub.startswith("collectors|redact:ec2") for k, sub in _gaps(d / "u.cmap.sqlite")))

    def test_d_clients_are_bound_to_their_account(self):
        """sessions.py passes account= to harden_client: the Resource Explorer ListResources gate sees the account."""
        with mock_aws():
            guard = Guard({("resource-explorer-2", "ListResources")})
            f = SessionFactory(guard)
            src = f.base_session()
            f.caller_account = "123456789012"
            guard.note_active_index("123456789012", "us-east-1")
            mine = f.client(src, "o1", "resource-explorer-2", "us-east-1", account="123456789012")
            other = f.client(src, "o2", "resource-explorer-2", "us-east-1", account="210987654321")
            default = f.client(src, "o3", "resource-explorer-2", "us-east-1")
            with self.assertRaises(ReadOnlyViolation):
                other.list_resources()
            for c in (mine, default):        # passes the guard (moto may not implement it: any other error is fine)
                try:
                    c.list_resources()
                except ReadOnlyViolation:
                    self.fail("ListResources refused although the index is noted for this account")
                except Exception:  # noqa: BLE001
                    pass

    def test_e_enabled_gates_in_banner_scan_table_and_json(self):
        d = env.scratch("w1b-e")
        with mock_aws():
            code, res = run_scan(ScanOptions(out=str(d / "e.cmap.sqlite"), regions=["us-east-1"], collectors=[],
                                             extra_collectors=[VpcProbe()], allow_reports=True, cost_evidence=True))
            self.assertEqual(code, 0)
            self.assertIn("gates enabled: --allow-reports, --cost-evidence", _banners(d / "e.cmap.sqlite"))
            out = io.StringIO()
            with contextlib.redirect_stdout(out), mock.patch.object(scan_mod.Scan, "_load_collectors", lambda s: [VpcProbe()]):
                self.assertEqual(cli.main(["scan", "--out", str(d / "j.cmap.sqlite"), "--regions", "us-east-1",
                                           "--collectors", "", "--json", "--no-progress"]), 0)
            summary = json.loads(out.getvalue().strip().splitlines()[-1])
            self.assertEqual(summary["gates"], [])
            self.assertIn("gates enabled: none", summary["banner"])


# ================================================================== item 6: --plan
class CountCalls:
    """Every request that reached before-call (i.e. would have been signed and sent), per client."""
    seen: list = []

    @classmethod
    def hook(cls, client, account="", **kw):
        def on(model=None, **_):
            cls.seen.append((model.service_model.service_name, model.name))
        client.meta.events.register("before-call.*.*", on, unique_id="cmap-test-count")


class DeepProbe:
    """Declares a gated op (Cloud Control GetResource needs --deep cloudcontrol)."""
    type, service, scope, name, version = "AWS::CloudControl::Thing", "cloudcontrol", "regional", "deepprobe", "1"
    ops = ("GetResource", "ListResources")

    def enumerate(self, ctx):
        return []

    def on_result(self, ctx, call, r):
        return Emit()


class TestPlan(unittest.TestCase):
    def test_plan_reads_the_org_only_and_lists_the_rest(self):
        d = env.scratch("w1b-plan")
        CountCalls.seen = []
        with mock_aws():
            _, mgmt, accts, pol = _scp_org(2)
            with mock.patch.object(scan_mod.Scan, "_test_hooks", lambda s: s.factory.client_hooks.append(CountCalls.hook)):
                code, res = run_scan(ScanOptions(out=None, plan=True, role_template=TEMPLATE, regions=REGIONS, collectors=[],
                                                 management_account=mgmt,
                                                 extra_collectors=[VpcProbe(), BucketProbe(), DeepProbe()]))
        self.assertEqual(code, 0)
        plan, s = res["plan"], res["scan"]
        # guard ledger: only access and Organizations calls were made; nothing refused; nothing sealed
        self.assertTrue(CountCalls.seen)
        self.assertLessEqual({svc for svc, _ in CountCalls.seen}, {"sts", "organizations"}, CountCalls.seen)
        self.assertLessEqual({(u.service) for u in s.engine.ledger.values()}, {"organizations"})
        self.assertEqual(s.guard.blocked, [])
        self.assertFalse(Path(s.work_path).exists(), "the throw-away work DB is removed")
        self.assertIn("organizations:DescribeOrganization", plan["calls_made"])
        rows = {(r["account"], r["region"], r["operation"]): r for r in plan["rows"]}
        self.assertEqual(plan["accounts"], sorted([mgmt] + accts))
        for a in [mgmt] + accts:
            self.assertEqual(rows[(a, "us-east-1", "ec2:DescribeVpcs")]["iam_action"], "ec2:DescribeVpcs")
            self.assertIn((a, "global", "s3:GetBucketPolicy"), rows)
            self.assertIn((a, "global", "account:ListRegions"), rows)
            self.assertIn("refused: needs --deep cloudcontrol", rows[(a, "eu-west-1", "cloudcontrol:GetResource")]["note"])
            self.assertEqual(rows[(a, "eu-west-1", "cloudcontrol:GetResource")]["gate"], "deep_cloudcontrol")
        self.assertEqual(rows[(accts[0], "global", "sts:AssumeRole")]["note"],
                         f"into arn:aws:iam::{accts[0]}:role/cloudmap-readonly")
        # SCP prediction from the stored policies: eu-west-1 is predicted denied for members, the probe is planned
        self.assertEqual(plan["scp"][accts[0]]["eu-west-1"], "PARTIAL")
        self.assertEqual(plan["scp"][mgmt]["eu-west-1"], "EXEMPT")
        self.assertEqual(rows[(accts[0], "eu-west-1", "ec2:DescribeRegions")]["phase"], "scp-probe")
        self.assertIn("SCP predicts partial", rows[(accts[0], "eu-west-1", "ec2:DescribeVpcs")]["note"])
        self.assertEqual(rows[(mgmt, "eu-west-1", "ec2:DescribeVpcs")]["note"], "")
        self.assertEqual([(r["account"], r["region"], r["operation"]) for r in plan["rows"]], sorted(rows))

    def test_cli_plan_text_and_json(self):
        with mock_aws():
            _, mgmt, accts, _ = _scp_org(1)
            with mock.patch.object(scan_mod.Scan, "_load_collectors", lambda s: [VpcProbe()]):
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(cli.main(["scan", "--plan", "--regions", "us-east-1", "--role-template", TEMPLATE,
                                               "--management-account", mgmt, "--collectors", ""]), 0)
                lines = out.getvalue().splitlines()
                self.assertTrue(lines[0].startswith("cloudmap plan: organization o-"))
                self.assertIn(f"{accts[0]}\tus-east-1\tec2:DescribeVpcs\tec2:DescribeVpcs\t-\tcollection:tier-a\t", lines)
                self.assertTrue(lines[-1].endswith("nothing else was called"))
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    self.assertEqual(cli.main(["scan", "--plan", "--regions", "us-east-1", "--json", "--collectors", ""]), 0)
                plan = json.loads(out.getvalue())["plan"]
                self.assertTrue(any(r["operation"] == "ec2:DescribeVpcs" for r in plan["rows"]))
        self.assertEqual(cli.main(["scan", "--regions", "us-east-1"]), 2, "--out is required without --plan")


# ================================================================== item 7: SourceIdentity
class TestSourceIdentity(unittest.TestCase):
    def test_value(self):
        self.assertEqual(source_identity("jane.doe", "0193f2a4"), "cloudmap-jane.doe-0193f2a4")
        self.assertEqual(source_identity("DOMAIN\\x y", "abc"), "cloudmap-DOMAIN-x-y-abc")
        self.assertLessEqual(len(source_identity("x" * 200, "0193f2a4")), 64)

    def test_trust_without_set_source_identity_is_retried_and_recorded(self):
        d = env.scratch("w1b-si")
        ASSUMES.clear()
        with mock_aws():
            _, mgmt, accts = (lambda s, a: (s, s.client("sts").get_caller_identity()["Account"], sorted(a)))(*_org(2))
            rules = [{"account": accts[0], "service": "sts", "op": "AssumeRole", "param": "SourceIdentity",
                      "error": "AccessDenied"}]
            with _chaos(rules), mock.patch.dict(os.environ, {"CMAP_TEST_HOOKS": "test_core_w1b:capture_assume"}):
                code, res = run_scan(ScanOptions(out=str(d / "si.cmap.sqlite"), role_template=TEMPLATE, regions=["us-east-1"],
                                                 collectors=[], management_account=mgmt, operator="jane",
                                                 extra_collectors=[VpcProbe()]))
        self.assertEqual(code, 0)
        s = res["scan"]
        run = s.scan_id[:8]
        sis = {p.get("SourceIdentity") for p in ASSUMES}
        self.assertIn(f"cloudmap-jane-{run}", sis, "SourceIdentity on every AssumeRole")
        self.assertIn(None, sis, "the refused one was retried without it")
        self.assertEqual(s.planner.reachability(accts[0]), "ok", "a missing tag never costs an account")
        con = sqlite3.connect(d / "si.cmap.sqlite")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=?", (accts[0],)).fetchone()[0], 0)
        tags = dict(con.execute("SELECT account_id, session_tags FROM access_path WHERE role_arn != ''").fetchall())
        self.assertEqual(json.loads(tags[accts[0]]), {"SourceIdentity": "dropped", "error_code": "AccessDenied"})
        self.assertEqual(json.loads(tags[accts[1]]), {"SourceIdentity": "set"})
        self.assertTrue(con.execute("SELECT source_identity_fp FROM scan").fetchone()[0].startswith("hmac-sha256:"))
        self.assertNotIn(f"cloudmap-jane-{run}", env.all_inventory_text(d / "si.cmap.sqlite"), "never stored in clear")
        n = [x for x in s.notices if x["kind"] == "source_identity_dropped"]
        self.assertEqual(len(n), 1)
        self.assertIn(f"allow sts:SetSourceIdentity in the trust policy of arn:aws:iam::{accts[0]}:role/cloudmap-readonly",
                      n[0]["text"])
        self.assertIn(n[0]["text"], _banners(d / "si.cmap.sqlite"))

    def test_hub_chain_falls_back_to_a_plain_hub_session(self):
        """The hub session carries SourceIdentity into the chain: a spoke trust without sts:SetSourceIdentity refuses
        even the retry without the parameter. The spoke is assumed again through a hub session without it."""
        hub_arn = "arn:aws:iam::111111111111:role/hub"

        class F:
            source_identity = "cloudmap-op-run"

            def __init__(self):
                self.si_status, self.calls, self.events = {}, [], []

            def assume(self, src, owner, arn, account, kind="acct", external_id=None, session_policy=True,
                       with_source_identity=True):
                self.calls.append((src, arn, with_source_identity))
                if arn == hub_arn:
                    if with_source_identity:
                        self.si_status[("111111111111", hub_arn)] = {"SourceIdentity": "set"}
                    return "hub-si" if with_source_identity else "hub-plain"
                if src == "hub-si":
                    raise ClientError({"Error": {"Code": "AccessDenied", "Message": "SetSourceIdentity"}}, "AssumeRole")
                return f"spoke:{account}"

            def note_source_identity_dropped(self, account, arn, kind, code, via=""):
                self.events.append((account, arn, code, via))

        f = F()
        p = HubChainPrincipal("src", hub_arn, "cloudmap-readonly")
        self.assertEqual(p.open("222222222222", f), "spoke:222222222222")
        self.assertEqual([c[1:] for c in f.calls], [(hub_arn, True), ("arn:aws:iam::222222222222:role/cloudmap-readonly", True),
                                                    (hub_arn, False), ("arn:aws:iam::222222222222:role/cloudmap-readonly", False)])
        self.assertEqual(f.events[0][:3], ("222222222222", "arn:aws:iam::222222222222:role/cloudmap-readonly", "AccessDenied"))


# ================================================================== item 8: SCP Region probe
class TestScpRegionProbe(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = d = env.scratch("w1b-scp")
        cls.mock = mock_aws()
        cls.mock.start()
        _, cls.mgmt, cls.accts, cls.pol = _scp_org(2)
        cls.common = dict(role_template=TEMPLATE, regions=REGIONS, collectors=[], management_account=cls.mgmt)
        cls.rules = [{"region": "eu-west-1", "service": "ec2", "op": "DescribeRegions", "error": "AccessDenied",
                      "code": "UnauthorizedOperation"}]
        with _chaos(cls.rules):
            cls.code, cls.res = run_scan(ScanOptions(out=str(d / "p.cmap.sqlite"), work=str(d / "p.work"),
                                                     extra_collectors=[VpcProbe(), BucketProbe()], **cls.common))

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_one_probe_per_chain_then_skipped_with_gap(self):
        self.assertEqual(self.code, 0)
        s = self.res["scan"]
        probes = [u for u in s.engine.ledger.values() if u.collector == "scp-probe"]
        self.assertEqual(sorted((u.account_id, u.region) for u in probes),
                         [(self.accts[0], "eu-west-1"), (self.accts[0], "us-east-1")], "one probe + its control")
        gaps = _gaps(self.d / "p.cmap.sqlite")
        for a in self.accts:
            g = gaps[("region_unscannable", f"scp_denied_region:{a}|eu-west-1|*")]     # schema 1.0 storage
            self.assertEqual(g["gap_kind"], "scp_denied_region")
            self.assertEqual(g["policy_arns"], [self.pol["Arn"]])
            self.assertEqual(g["statements"], ["DenyOutsideUsEast1"])
            self.assertEqual(g["probe"]["status"], "scp_denied")
            self.assertTrue(g["principals_tried"] and g["principals_tried"][0]["error_code"] == "UnauthorizedOperation")
            skipped = [u for u in s.engine.ledger.values() if u.account_id == a and u.region == "eu-west-1"
                       and u.operation == "DescribeVpcs"]
            self.assertEqual([(u.state, u.skip_reason) for u in skipped], [("skipped", "scp_denied_region")])
        con = sqlite3.connect(self.d / "p.cmap.sqlite")
        self.assertEqual(con.execute("SELECT count(*) FROM api_call WHERE region='eu-west-1' AND operation='DescribeVpcs' "
                                     "AND account_id != ?", (self.mgmt,)).fetchone()[0], 0, "no call into a denied Region")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=? AND region='eu-west-1'",
                                       (self.mgmt,)).fetchone()[0], 0, "SCPs never apply to the management account")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=? AND region='us-east-1'",
                                       (self.accts[1],)).fetchone()[0], 0)
        self.assertTrue(all(r[1] == "PASS" for r in verify(self.d / "p.cmap.sqlite")))

    def test_region_status_and_notice(self):
        con = sqlite3.connect(self.d / "p.cmap.sqlite")
        rs = {(a, r): row for a, r, *row in con.execute(
            "SELECT account_id, region, scp_prediction, probe_status, scan_mode, scannable, scp_denied, deny_policy_arn, "
            "probe_action, scp_denied_actions FROM region_status")}
        self.assertEqual(rs[(self.accts[0], "eu-west-1")][:7],
                         ["PARTIAL", "scp_denied", "partial_scp", 1, 1, self.pol["Arn"], "ec2:DescribeRegions"])
        self.assertEqual(rs[(self.accts[1], "eu-west-1")][1], "inherited_from_chain")
        self.assertGreater(rs[(self.accts[1], "eu-west-1")][7], 0)
        self.assertEqual(rs[(self.accts[0], "us-east-1")][:3], ["ALLOW", "not_probed", "full"])
        self.assertEqual(rs[(self.mgmt, "eu-west-1")][:3], ["EXEMPT", "not_probed", "full"])
        n = [x for x in self.res["scan"].notices if x["kind"] == "scp_denied_region"]
        self.assertEqual(len(n), 1)
        self.assertEqual(n[0]["accounts"], self.accts)
        self.assertIn(f"SCP {self.pol['Arn']} (statement DenyOutsideUsEast1) denies Region(s) eu-west-1", n[0]["text"])
        self.assertIn(n[0]["text"], _banners(self.d / "p.cmap.sqlite"))
        self.assertFalse(any(x.get("action") == "ec2:DescribeRegions" for x in self.res["scan"].notices),
                         "the probe's own denial is not an IAM grant to ask for")

    def test_resume_and_rerun_seal_identically(self):
        d = self.d
        with _chaos(self.rules):
            code, _ = run_scan(ScanOptions(out=str(d / "r.cmap.sqlite"), work=str(d / "p.work"), resume=True,
                                           extra_collectors=[VpcProbe(), BucketProbe()], **self.common))
        self.assertEqual(code, 0)
        self.assertEqual(fingerprint(d / "p.cmap.sqlite"), fingerprint(d / "r.cmap.sqlite"))

    def test_probe_engine_failure_is_a_gap_and_a_notice(self):
        d = self.d
        with mock.patch.object(scan_mod.Scan, "scp_regions", side_effect=RuntimeError("boom")):
            code, res = run_scan(ScanOptions(out=str(d / "x.cmap.sqlite"), extra_collectors=[VpcProbe()], **self.common))
        self.assertEqual(code, 0)
        self.assertIn(("capture_gap", "scp|*|probe#engine"), _gaps(d / "x.cmap.sqlite"))
        self.assertTrue(any(n["kind"] == "scp_probe_failed" for n in res["scan"].notices))
        con = sqlite3.connect(d / "x.cmap.sqlite")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=? AND region='eu-west-1'",
                                       (self.accts[0],)).fetchone()[0], 0, "every Region is still scanned")

    def test_probe_allowed_or_inconclusive_changes_nothing(self):
        d = self.d
        code, res = run_scan(ScanOptions(out=str(d / "ok.cmap.sqlite"), extra_collectors=[VpcProbe()], **self.common))
        self.assertEqual(code, 0)
        st = res["scan"].scp_status
        self.assertEqual(st[(self.accts[0], "eu-west-1")]["probe_status"], "ok")
        self.assertIsNone(res["scan"].engine.scp)
        self.assertFalse(any(k == "region_unscannable" and "scp_denied_region" in s for k, s in _gaps(d / "ok.cmap.sqlite")))
        everywhere = [{"service": "ec2", "op": "DescribeRegions", "error": "AccessDenied", "code": "UnauthorizedOperation"}]
        with _chaos(everywhere):
            code, res = run_scan(ScanOptions(out=str(d / "inc.cmap.sqlite"), extra_collectors=[VpcProbe()], **self.common))
        self.assertEqual(code, 0)
        self.assertEqual(res["scan"].scp_status[(self.accts[0], "eu-west-1")]["probe_status"], "denied_other",
                         "denied in the allowed Region too: a missing IAM permission, not the SCP")
        con = sqlite3.connect(d / "inc.cmap.sqlite")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=? AND region='eu-west-1'",
                                       (self.accts[0],)).fetchone()[0], 0)


# ================================================================== item 9: partial Organizations access
class TestPartialOrganizations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = env.scratch("w1b-org")
        cls.mock = mock_aws()
        cls.mock.start()
        _, cls.mgmt, cls.accts, cls.pol = _scp_org(2)
        cls.common = dict(role_template=TEMPLATE, regions=REGIONS, collectors=[], management_account=cls.mgmt,
                          extra_collectors=[VpcProbe()])

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def _scan(self, name, rules):
        with _chaos(rules):
            code, res = run_scan(ScanOptions(out=str(self.d / f"{name}.cmap.sqlite"), **self.common))
        self.assertEqual(code, 0)
        self.assertTrue(all(r[1] == "PASS" for r in verify(self.d / f"{name}.cmap.sqlite")))
        return res["scan"], _gaps(self.d / f"{name}.cmap.sqlite"), sqlite3.connect(self.d / f"{name}.cmap.sqlite")

    def test_list_policies_denied_is_a_guardrail_gap(self):
        s, gaps, con = self._scan("lp", [{"service": "organizations", "op": "ListPolicies", "error": "AccessDenied"}])
        g = gaps[("blind_access_denied", f"{self.mgmt}|global|organizations:ListPolicies#SERVICE_CONTROL_POLICY")]
        self.assertEqual(g["scp_effects"], "not evaluated")
        self.assertTrue(g["principals_tried"])
        self.assertEqual({p for (p,) in con.execute("SELECT DISTINCT scp_prediction FROM region_status WHERE account_id != ?",
                                                     (self.mgmt,))}, {"UNKNOWN"})
        self.assertEqual(con.execute("SELECT count(*) FROM account").fetchone()[0], 3, "the tree was still read")
        n = [x for x in s.notices if x.get("action") == "organizations:ListPolicies"]
        self.assertTrue(n and "SCP guardrails not read" in n[0]["text"])

    def test_describe_policy_denied_keeps_unread_policy_rows(self):
        s, gaps, con = self._scan("dp", [{"service": "organizations", "op": "DescribePolicy", "error": "AccessDenied"}])
        self.assertIn(("blind_access_denied", f"{self.mgmt}|global|organizations:DescribePolicy#guardrails"), gaps)
        rows = dict(con.execute("SELECT policy_id, read_status FROM org_policy").fetchall())
        self.assertEqual(rows[self.pol["Id"]], "denied")
        self.assertIn(self.pol["Id"], {p for (p,) in con.execute("SELECT policy_id FROM org_policy_target")},
                      "targets are still listed")
        self.assertEqual(con.execute("SELECT scp_prediction FROM region_status WHERE account_id=? AND region='eu-west-1'",
                                     (self.accts[0],)).fetchone()[0], "UNKNOWN")

    def test_describe_organization_denied_is_an_organization_of_one(self):
        s, gaps, con = self._scan("do", [{"service": "organizations", "op": "DescribeOrganization", "error": "AccessDenied"}])
        self.assertEqual(s.mode, "standalone")
        self.assertIn(("blind_access_denied", f"{self.mgmt}|global|organizations:DescribeOrganization#org_of_one"), gaps)
        self.assertEqual(con.execute("SELECT mode FROM scan").fetchone()[0], "standalone")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=?", (self.mgmt,)).fetchone()[0], 0)
        n = [x for x in s.notices if x.get("action") == "organizations:DescribeOrganization"]
        self.assertTrue(n and "scanned as an organization of one" in n[0]["text"])

    def test_list_accounts_denied_uses_the_ou_walk(self):
        s, gaps, con = self._scan("la", [{"service": "organizations", "op": "ListAccounts", "error": "AccessDenied"}])
        self.assertEqual(sorted(s.account_ids), sorted([self.mgmt] + self.accts))
        self.assertIn(("blind_access_denied", f"{self.mgmt}|global|organizations:ListAccounts#org_tree"), gaps)
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE account_id=?", (self.accts[1],)).fetchone()[0], 0)


# ================================================================== item 10: session renewal (injected clock)
class TestSessionRenewal(unittest.TestCase):
    ACCT = "123456789012"
    ROLE = "arn:aws:iam::123456789012:role/cloudmap-readonly"

    def _engine(self, d, clock, with_caller):
        guard = Guard({("ec2", "DescribeVpcs"), ("ec2", "DescribeSubnets"), ("ec2", "DescribeSecurityGroups"),
                       ("ec2", "DescribeRouteTables")})
        f = SessionFactory(guard, time_fetcher=clock, source_identity="cloudmap-test-run")
        src = f.base_session()
        f.caller_account = self.ACCT
        planner = Planner(f)
        planner.add(RolePrincipal(src, self.ROLE, rank=10))
        if with_caller:
            planner.add(CallerPrincipal(src, self.ACCT, f"arn:aws:iam::{self.ACCT}:user/ci", rank=60))
        q = WorkQueue(d / "w.sqlite")
        q.start_writer()
        e = CallEngine(f, planner, q, Redactor(b"k"), RateLimiter(), CircuitBreaker())
        return f, planner, q, e

    @staticmethod
    def _deny_assume(f, account):
        c = chaos.Chaos(rules=[{"account": account, "service": "sts", "op": "AssumeRole", "error": "AccessDenied"}])
        for (owner, _sid, svc, _r), client in list(f.clients.items()):
            if svc == "sts" and owner == "source":
                c.attach(client, account)
        return c

    def test_renewal_at_45_minutes_then_failure_falls_back_to_the_next_principal(self):
        d = env.scratch("w1b-renew")
        clock = Clock()
        with mock_aws():
            f, planner, q, e = self._engine(d, clock, with_caller=True)
            ctx = W(self.ACCT)
            self.assertIsInstance(e.execute(ctx, Call("ec2", "DescribeVpcs", {})), dict)
            self.assertEqual([(i["seq"], i["renewal"]) for i in f.issued], [(0, 0)])
            exp0 = dt.datetime.fromisoformat(f.issued[0]["expires_at"].replace("Z", "+00:00"))
            clock.t = exp0 - dt.timedelta(minutes=14)          # ~46 minutes into a one-hour session: advisory refresh
            self.assertIsInstance(e.execute(ctx, Call("ec2", "DescribeSubnets", {})), dict)
            self.assertEqual([(i["seq"], i["renewal"]) for i in f.issued], [(0, 0), (1, 1)], "renewed at ~45 minutes")
            self.assertEqual(e.ledger[ctx.current_ukey].attempts[-1]["principal"], f"role:{self.ROLE}")
            exp1 = dt.datetime.fromisoformat(f.issued[1]["expires_at"].replace("Z", "+00:00"))
            inj = self._deny_assume(f, self.ACCT)
            clock.t = exp1 - dt.timedelta(minutes=5)           # mandatory window: the renewal must succeed or fail now
            r = e.execute(ctx, Call("ec2", "DescribeSecurityGroups", {}))
            self.assertIsInstance(r, dict, "fell back to the next principal")
            u = e.ledger[ctx.current_ukey]
            self.assertEqual([(a["principal"], a.get("error_code")) for a in u.attempts],
                             [(f"role:{self.ROLE}", "SessionRenewalFailed"), ("caller", None)])
            self.assertEqual(f.renewal_failures[0]["error_code"], "AccessDenied")
            self.assertIn((self.ACCT, f"role:{self.ROLE}"), planner.dropped)
            self.assertEqual(planner.deny, {}, "a failed renewal is not a denial of the operation")
            fired = len(inj.fired)
            self.assertIsInstance(e.execute(ctx, Call("ec2", "DescribeRouteTables", {})), dict)
            self.assertEqual(e.ledger[ctx.current_ukey].attempts[0]["principal"], "caller")
            self.assertEqual(len(inj.fired), fired, "no AssumeRole storm after the failure")
            q.close()

    def test_failed_renewal_without_another_principal_becomes_gaps(self):
        d = env.scratch("w1b-renew-gap")
        clock = Clock()

        class Jump(VpcProbe):
            """After its first Region, moves the clock into the mandatory refresh window and makes AssumeRole fail."""
            name = "jump"

            def on_result(self, ctx, call, r):
                if ctx.region == "eu-west-1":
                    issued = ctx.run.factory.issued
                    exp = dt.datetime.fromisoformat(issued[-1]["expires_at"].replace("Z", "+00:00"))
                    clock.t = exp - dt.timedelta(minutes=5)
                    chaos.get().rules.append(chaos.Rule.from_dict({"service": "sts", "op": "AssumeRole",
                                                                   "error": "AccessDenied"}))
                return super().on_result(ctx, call, r)
        with mock_aws():
            acct = boto3.client("sts", region_name="us-east-1").get_caller_identity()["Account"]
            with _chaos([]):
                code, res = run_scan(ScanOptions(out=str(d / "g.cmap.sqlite"), role=f"arn:aws:iam::{acct}:role/cmap-ro",
                                                 regions=REGIONS, collectors=[], workers=1, wall_clock=clock,
                                                 extra_collectors=[Jump(), BucketProbe()]))
        self.assertEqual(code, 0)
        s = res["scan"]
        gaps = _gaps(d / "g.cmap.sqlite")
        g = gaps[("capture_gap", f"{acct}|*|session:arn:aws:iam::{acct}:role/cmap-ro")]
        self.assertEqual((g["error_code"], g["fallback"]), ("AccessDenied", []))
        self.assertGreaterEqual(g["calls_not_read"], 1)
        con = sqlite3.connect(d / "g.cmap.sqlite")
        # the first call after the jump fails the renewal (one api_call row, no STS storm); later calls are not sent
        self.assertEqual(con.execute("SELECT count(*) FROM api_call WHERE error_code='SessionRenewalFailed' "
                                     "AND error_kind='expired_token'").fetchone()[0], 1)
        self.assertEqual(con.execute("SELECT status, error_code FROM collection_attempt WHERE collector='jump' "
                                     "AND region='us-east-1'").fetchone(), ("error", "SessionRenewalFailed"))
        self.assertEqual(con.execute("SELECT status FROM collection_attempt WHERE collector='jump' "
                                     "AND region='eu-west-1'").fetchone(), ("ok",))
        self.assertEqual({(u.outcome, u.error_code) for u in s.engine.ledger.values()
                          if u.region == "us-east-1" and u.operation == "DescribeVpcs"}, {("error", "SessionRenewalFailed")})
        self.assertEqual(s.planner.reachability(acct), "ok")
        n = [x for x in s.notices if x["kind"] == "session_renewal_failed"]
        self.assertEqual(len(n), 1)
        self.assertIn(f"grant sts:AssumeRole on arn:aws:iam::{acct}:role/cmap-ro in account {acct} (the session could not "
                      f"be renewed: AccessDenied)", n[0]["text"])
        self.assertTrue(all(r[1] == "PASS" for r in verify(d / "g.cmap.sqlite")))


if __name__ == "__main__":
    unittest.main()
