"""W1 core, end to end in moto's mock_aws (in process): parallel workers seal like a serial scan, scan phases and
sweeps, CloudTrail page budget and time budget (R8), the supervised writer (stop + resume), exit codes, banner and
PERMISSION REQUIRED / TOO LARGE notices (R9), file modes.

    cd tests/scan && env <R5 env> python -m unittest test_core_w1_scan
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import contextlib
import io
import json
import os
import sqlite3
import unittest
from pathlib import Path
from unittest import mock

import boto3
from moto import mock_aws

from cloudmap.scan import cli
from cloudmap.scan.collectors.base import Call, CallError, Emit, Res, SweepRows
from cloudmap.scan.engine import queue as queue_mod
from cloudmap.scan.engine import scan as scan_mod
from cloudmap.scan.engine.scan import ScanOptions, run_scan
from cloudmap.scan.store.writer import fingerprint, verify
from fixtures import chaos
from test_core_engine import TEMPLATE, VpcProbe, _org

REGIONS = ["us-east-1", "eu-west-1"]


class SubnetProbe:
    type, service, scope, name, version = "AWS::EC2::Subnet", "ec2", "regional", "subnetprobe", "1"
    ops = ("DescribeSubnets",)

    def enumerate(self, ctx):
        return [Call("ec2", "DescribeSubnets", {})]

    def on_result(self, ctx, call, r):
        if isinstance(r, CallError):
            return Emit()
        return Emit(resources=[(s["SubnetId"], Res(self.type, s["SubnetId"], s)) for s in r.get("Subnets", [])])


class BucketProbe:
    """Global: ListBuckets, then GetBucketPolicy per bucket (optional detail call keyed on the bucket)."""
    type, service, scope, name, version = "AWS::S3::Bucket", "s3", "global", "bucketprobe", "1"
    ops = ("ListBuckets", "GetBucketPolicy")
    absent_codes = ("NoSuchBucketPolicy",)

    def enumerate(self, ctx):
        return [Call("s3", "ListBuckets", {}, paginate=False)]

    def on_result(self, ctx, call, r):
        if call.op == "ListBuckets":
            if isinstance(r, CallError):
                return Emit()
            out = Emit()
            for b in r.get("Buckets", []):
                out.resources.append((b["Name"], Res(self.type, b["Name"], b, arn=f"arn:aws:s3:::{b['Name']}")))
                out.calls.append(Call("s3", "GetBucketPolicy", {"Bucket": b["Name"]}, paginate=False, key=b["Name"],
                                      optional=True))
            return out
        if not isinstance(r, CallError):
            ctx.resource(call.key).supplementary["s3:GetBucketPolicy"] = r
        return Emit()


class TagSweep:
    name, scope, version = "tagsweep", "regional", "1"
    service = "resourcegroupstaggingapi"
    ops = ("GetResources",)

    def plan(self, ctx):
        return [Call("resourcegroupstaggingapi", "GetResources", {})]

    def on_result(self, ctx, call, r):
        rows = SweepRows(completeness="tagged-only")
        if not isinstance(r, CallError):
            for m in r.get("ResourceTagMappingList", []):
                arn = m["ResourceARN"]
                rows.add(ctx.account, ctx.region, "AWS::EC2::VPC" if ":vpc/" in arn else "other", arn)
        return rows


class RecorderSweep:
    name, scope, version = "configsweep", "regional", "1"
    service = "config"
    ops = ("DescribeConfigurationRecorders",)

    def plan(self, ctx):
        return [Call("config", "DescribeConfigurationRecorders", {}, paginate=False)]

    def on_result(self, ctx, call, r):
        return SweepRows()


class DeepSweep:
    name, scope, gate = "deepcc", "regional", "deep_cloudcontrol"
    service = "cloudcontrol"
    ops = ("ListResources",)

    def plan(self, ctx):
        return []

    def on_result(self, ctx, call, r):
        return SweepRows()


class CostSweep:
    """Declares Cost Explorer ops but forgets its gate: still gated by --cost-evidence (R1 defence in depth)."""
    name, scope = "costs", "global"
    service = "ce"
    ops = ("GetCostAndUsage",)

    def plan(self, ctx):
        return []

    def on_result(self, ctx, call, r):
        return SweepRows()


class TrailSweep:
    """Stands in for the W3 CloudTrail readers: three calls charged to the 'cloudtrail' budget."""
    name, scope, phase, version = "trailprobe", "regional", "cloudtrail", "1"
    service = "cloudtrail"
    ops = ("DescribeTrails",)

    def plan(self, ctx):
        if ctx.region != "us-east-1":
            return []
        return [Call("cloudtrail", "DescribeTrails", {"trailNameList": [n]}, paginate=False, budget="cloudtrail")
                for n in ("a", "b", "c")]

    def on_result(self, ctx, call, r):
        return SweepRows()


def _estate(n_members=2):
    s, accts = _org(n_members)
    for region in REGIONS:
        ec2 = s.client("ec2", region_name=region)
        v = ec2.create_vpc(CidrBlock="10.1.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "k", "Value": "v"}]}])
        ec2.create_subnet(VpcId=v["Vpc"]["VpcId"], CidrBlock="10.1.1.0/24")
    s3 = s.client("s3")
    for b in ("cmap-bucket-one", "cmap-bucket-two"):
        s3.create_bucket(Bucket=b)
    mgmt = s.client("sts").get_caller_identity()["Account"]
    return s, mgmt, accts


@contextlib.contextmanager
def _chaos(rules):
    chaos.install(chaos.Chaos(rules=rules))
    os.environ["CMAP_CHAOS"] = "installed"
    try:
        yield
    finally:
        chaos.install(None)
        chaos.reset()
        os.environ.pop("CMAP_CHAOS", None)


def _probes():
    return [VpcProbe(), SubnetProbe(), BucketProbe()]


class TestParallelDeterminism(unittest.TestCase):
    def test_parallel_scan_seals_like_a_serial_scan(self):
        """32 workers, 4 per (account, Region), seal the same inventory as one worker: records ordered by
        (scope, Region, collector order, local order), the account-wide deny cache sees the canonical order."""
        d = env.scratch("w1-par")
        with mock_aws():
            _, mgmt, accts = _estate(2)
            rules = [{"caller_account": accts[0], "service": "ec2", "op": "DescribeSubnets", "error": "AccessDenied",
                      "code": "UnauthorizedOperation"}]
            common = dict(role_template=TEMPLATE, regions=REGIONS, collectors=[], management_account=mgmt)
            with _chaos(rules):
                c1, a = run_scan(ScanOptions(out=str(d / "serial.cmap.sqlite"), work=str(d / "s.work"), workers=1,
                                             per_scope=1, extra_collectors=_probes(), **common))
            with _chaos(rules):
                c2, b = run_scan(ScanOptions(out=str(d / "par.cmap.sqlite"), work=str(d / "p.work"), workers=32,
                                             per_scope=4, extra_collectors=_probes(), **common))
        self.assertEqual((c1, c2), (0, 0))
        self.assertEqual(fingerprint(d / "serial.cmap.sqlite"), fingerprint(d / "par.cmap.sqlite"))
        self.assertTrue(all(r[1] == "PASS" for r in verify(d / "par.cmap.sqlite")))
        con = sqlite3.connect(d / "par.cmap.sqlite")
        denied = con.execute("SELECT count(*) FROM api_call WHERE account_id=? AND operation='DescribeSubnets' AND "
                             "error_kind='access_denied'", (accts[0],)).fetchone()[0]
        self.assertEqual(denied, 1, "account-wide deny cache: the second Region pays no second denial")
        self.assertGreater(con.execute("SELECT count(*) FROM resource WHERE resource_type='AWS::EC2::Subnet'").fetchone()[0], 0)
        seqs = sorted(r.seq for r in b["scan"].pending if r.collector == "subnetprobe")
        self.assertTrue(all(len(s) == 4 and s[0] == scan_mod.SCOPE_RANK["regional"] for s in seqs), seqs[:3])


class TestPhasesSweepsBudgets(unittest.TestCase):
    def test_phase_order_sweeps_gates_and_trail_page_budget(self):
        d = env.scratch("w1-phases")
        with mock_aws():
            _, mgmt, accts = _estate(1)
            rules = [{"service": "config", "op": "DescribeConfigurationRecorders", "error": "AccessDenied"}]
            with _chaos(rules):
                code, res = run_scan(ScanOptions(
                    out=str(d / "ph.cmap.sqlite"), work=str(d / "ph.work"), role_template=TEMPLATE, regions=REGIONS,
                    collectors=[], management_account=mgmt, extra_collectors=[VpcProbe()],
                    extra_sweeps=[TagSweep(), RecorderSweep(), DeepSweep(), CostSweep(), TrailSweep()], trail_max_pages=2))
        self.assertEqual(code, 0)
        s = res["scan"]
        self.assertEqual(s.phases, ["discovery", "collection:tier-a", "collection:tier-b", "sweeps", "cloudtrail",
                                    "edges", "audit", "seal"])
        stages = [r[0] for r in sqlite3.connect(d / "ph.work").execute("SELECT name FROM stage ORDER BY rowid")]
        self.assertEqual(stages, ["discovery", "collection:tier-a", "collection:tier-b", "sweeps", "cloudtrail", "edges",
                                  "audit", "sealed"])
        # sweeps: rows kept per (account, region, type); gated sweep off -> not run, its ops not allowlisted
        tags = s.sweep_results["tagsweep"]
        self.assertTrue(any(k[2] == "AWS::EC2::VPC" and v["completeness"] == "tagged-only" for k, v in tags.items()))
        self.assertNotIn("deepcc", [sw.name for sw in s.sweeps])
        self.assertNotIn(("cloudcontrol", "ListResources"), s.guard.allow)
        self.assertNotIn("costs", [sw.name for sw in s.sweeps], "a ce:* sweep needs --cost-evidence even without `gate`")
        self.assertFalse(any(svc == "ce" for svc, _ in s.guard.allow))
        con = sqlite3.connect(d / "ph.cmap.sqlite")
        gaps = [(k, sub, json.loads(det)) for k, sub, det in con.execute("SELECT kind, subject, detail FROM gap")]
        # denied source -> source_unavailable (stored as a schema-1.0 kind, real kind in detail)
        su = [g for g in gaps if g[2].get("gap_kind") == "source_unavailable"]
        self.assertTrue(su and all(g[2]["verdict"] == "unknown" and g[2]["principals_tried"] for g in su), su[:1])
        # CloudTrail phase: 2 pages allowed, the third call is not made, the source stops, the scan still seals
        trail = con.execute("SELECT count(*) FROM api_call WHERE service='cloudtrail' AND operation='DescribeTrails'"
                            " AND account_id=?", (mgmt,)).fetchone()[0]
        self.assertEqual(trail, 2)
        ob = [g for g in gaps if g[2].get("gap_kind") == "source_over_budget"]
        self.assertTrue(any(g[2]["budget"] == "pages" and g[2]["calls_not_made"] == 1 for g in ob), ob)
        banners = json.loads(con.execute("SELECT banners FROM scan").fetchone()[0])
        self.assertTrue(any(b.startswith(f"TOO LARGE: cloudtrail in account {mgmt} Region us-east-1 stopped at its pages "
                                         "budget") and "pages 2" in b and "covered 2 page(s)" in b for b in banners), banners)
        self.assertTrue(any(b.startswith("PERMISSION REQUIRED: grant config:DescribeConfigurationRecorders") and
                            "source configsweep unavailable" in b for b in banners), banners)
        budget = json.loads(con.execute("SELECT budget FROM scan").fetchone()[0])
        self.assertEqual(budget["cloudtrail.max_pages"], 2)
        self.assertTrue(all(r[1] == "PASS" for r in verify(d / "ph.cmap.sqlite")))

    def test_deep_gate_enables_its_sweep(self):
        d = env.scratch("w1-gate")
        with mock_aws():
            _, mgmt, _ = _estate(0)
            code, res = run_scan(ScanOptions(out=str(d / "g.cmap.sqlite"), regions=["us-east-1"], collectors=[],
                                             extra_sweeps=[DeepSweep()], deep=["cloudcontrol"]))
        self.assertEqual(code, 0)
        s = res["scan"]
        self.assertIn("deepcc", [sw.name for sw in s.sweeps])
        self.assertIn(("cloudcontrol", "ListResources"), s.guard.allow)
        self.assertIn("gates enabled: --deep cloudcontrol", s.banners)   # guard.enabled_gates(): command-line names
        self.assertIn("client-side read-only only (no session policy): caller", s.banners)

    def test_time_budget_skips_remaining_units_drops_cloudtrail_and_seals(self):
        d = env.scratch("w1-time")
        t = [1000.0]

        class SlowVpc(VpcProbe):
            name = "slowvpc"

            def on_result(self, ctx, call, r):
                t[0] += 120.0                     # the first answer takes the whole budget
                return super().on_result(ctx, call, r)
        stream = io.StringIO()
        with mock_aws():
            _, mgmt, _ = _estate(0)
            code, res = run_scan(ScanOptions(out=str(d / "t.cmap.sqlite"), work=str(d / "t.work"), regions=REGIONS,
                                             collectors=[], extra_collectors=[SlowVpc(), SubnetProbe()], workers=1,
                                             extra_sweeps=[TrailSweep()], time_budget=60, clock=lambda: t[0],
                                             progress=True, progress_stream=stream, progress_interval=60))
        self.assertEqual(code, 0)
        s = res["scan"]
        skipped = [u for u in s.engine.ledger.values() if u.skip_reason == "budget_exhausted"]
        self.assertTrue(skipped and all(u.error_message == "not reached (time budget)" for u in skipped))
        self.assertEqual(s.phases[-4:], ["cloudtrail", "edges", "audit", "seal"])
        self.assertFalse(any(u.service == "cloudtrail" for u in s.engine.ledger.values()), "CloudTrail dropped first")
        con = sqlite3.connect(d / "t.cmap.sqlite")
        gaps = [json.loads(x[0]) for x in con.execute("SELECT detail FROM gap")]
        self.assertTrue(any(g.get("gap_kind") == "source_over_budget" and g.get("budget") == "time" for g in gaps))
        self.assertTrue(any(g.get("skip_reason") == "budget_exhausted" for g in gaps))
        self.assertTrue(any(n.startswith("NOT REACHED (time budget): trailprobe") for n in s.banners), s.banners)
        self.assertIn("time budget spent", stream.getvalue())
        self.assertIn("cloudmap [seal]", stream.getvalue())
        self.assertEqual(sqlite3.connect(d / "t.work").execute("SELECT status FROM stage WHERE name='cloudtrail'").fetchone()[0],
                         "skipped")


class TestWriterSupervision(unittest.TestCase):
    def test_writer_death_stops_scan_resumable_and_resume_is_identical(self):
        d = env.scratch("w1-writer")

        class DyingQueue(queue_mod.WorkQueue):
            def __init__(self, *a, **kw):
                super().__init__(*a, **kw)

                def fault(n):
                    if n >= 6:
                        raise queue_mod.sqlite3.OperationalError("disk I/O error (test)")
                self.fault = fault
        with mock_aws():
            _, mgmt, accts = _estate(1)
            common = dict(role_template=TEMPLATE, regions=REGIONS, collectors=[], management_account=mgmt, workers=4)
            code, a = run_scan(ScanOptions(out=str(d / "clean.cmap.sqlite"), work=str(d / "clean.work"),
                                           extra_collectors=_probes(), **common))
            self.assertEqual(code, 0)
            with mock.patch.object(scan_mod, "WorkQueue", DyingQueue), mock.patch("sys.stderr", io.StringIO()) as err:
                code, b = run_scan(ScanOptions(out=str(d / "crash.cmap.sqlite"), work=str(d / "crash.work"),
                                               extra_collectors=_probes(), **common))
            self.assertEqual(code, scan_mod.EXIT_STOPPED)
            self.assertIn("--resume", err.getvalue())
            self.assertFalse((d / "crash.cmap.sqlite").exists(), "nothing sealed when the writer dies")
            kept = sqlite3.connect(d / "crash.work").execute("SELECT count(*) FROM unit").fetchone()[0]
            self.assertGreater(kept, 0)
            code, c = run_scan(ScanOptions(out=str(d / "crash.cmap.sqlite"), work=str(d / "crash.work"), resume=True,
                                           extra_collectors=_probes(), **common))
            self.assertEqual(code, 0)
            self.assertGreater(c["scan"].engine.stats.cached, 0)
        self.assertEqual(fingerprint(d / "clean.cmap.sqlite"), fingerprint(d / "crash.cmap.sqlite"))


class TestExitCodesBannerNotices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = d = env.scratch("w1-notices")
        cls.mock = mock_aws()
        cls.mock.start()
        _, cls.mgmt, cls.accts = _estate(2)
        cls.rules = [{"account": cls.accts[1], "service": "sts", "op": "AssumeRole", "error": "AccessDenied"},
                     {"caller_account": cls.accts[0], "service": "ec2", "op": "DescribeVpcs", "error": "AccessDenied",
                      "code": "UnauthorizedOperation"},
                     {"caller_account": cls.mgmt, "service": "s3", "op": "GetBucketPolicy", "error": "AccessDenied"}]
        cls.common = dict(role_template=TEMPLATE, regions=REGIONS, collectors=[], management_account=cls.mgmt)
        with _chaos(cls.rules):
            cls.code, cls.res = run_scan(ScanOptions(out=str(d / "n.cmap.sqlite"), work=str(d / "n.work"), strict=True,
                                                     extra_collectors=_probes(), **cls.common))

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()

    def test_strict_exit_3_recorded_in_scan_table(self):
        self.assertEqual(self.code, 3)
        con = sqlite3.connect(self.d / "n.cmap.sqlite")
        ec, banners = con.execute("SELECT exit_code, banners FROM scan").fetchone()
        self.assertEqual(ec, 3)
        banners = json.loads(banners)
        self.assertTrue(any(b.startswith("strict: ") and b.endswith("-> exit 3") for b in banners))
        self.assertTrue(any(b.startswith("gaps: ") and "unreachable_account 1" in b for b in banners))
        self.assertFalse(any(b.startswith("client-side read-only only") for b in banners),
                         "role mode: every call went through the role (session policy), none through the caller")

    def test_accepted_gaps_exit_0(self):
        with _chaos(self.rules):
            code, _ = run_scan(ScanOptions(out=str(self.d / "acc.cmap.sqlite"), work=str(self.d / "acc.work"), strict=True,
                                           accept_gaps=["*"], extra_collectors=_probes(), **self.common))
        self.assertEqual(code, 0)

    def test_permission_required_notices(self):
        notices = self.res["scan"].notices
        by = {(n["account"], n["action"]): n for n in notices}
        vpcs = by[(self.accts[0], "ec2:DescribeVpcs")]
        self.assertEqual(vpcs["resource"], "*")
        self.assertEqual(vpcs["regions"], sorted(REGIONS))
        self.assertEqual(vpcs["types"], ["AWS::EC2::VPC"])
        self.assertTrue(vpcs["principals_tried"] and vpcs["principals_tried"][0]["error_code"] == "UnauthorizedOperation")
        self.assertIn("cost: AWS::EC2::VPC not collected in 2 Region(s)", vpcs["text"])
        pol = by[(self.mgmt, "s3:GetBucketPolicy")]
        self.assertEqual(pol["items"], 2)
        self.assertEqual(pol["resource"], "arn:aws:s3:::*")
        self.assertIn("2 resource(s) left partial (AWS::S3::Bucket)", pol["text"])
        ar = by[(self.accts[1], "sts:AssumeRole")]
        self.assertEqual(ar["resource"], f"arn:aws:iam::{self.accts[1]}:role/cloudmap-readonly")
        self.assertIn("whole account was not scanned", ar["text"])
        texts = [n["text"] for n in notices]
        self.assertEqual(len(texts), len(set(texts)), "deduplicated")
        self.assertEqual([(n["account"], n["action"]) for n in notices if n["kind"] == "permission_required"],
                         sorted((n["account"], n["action"]) for n in notices if n["kind"] == "permission_required"))
        banners = json.loads(sqlite3.connect(self.d / "n.cmap.sqlite").execute("SELECT banners FROM scan").fetchone()[0])
        self.assertLessEqual(set(texts), set(banners), "every notice is in the scan table")

    def test_cli_json_and_text_banner(self):
        args = ["scan", "--out", str(self.d / "cli.cmap.sqlite"), "--work", str(self.d / "cli.work"), "--role-template",
                TEMPLATE, "--regions", ",".join(REGIONS), "--collectors", "", "--management-account", self.mgmt,
                "--no-progress"]
        with _chaos(self.rules), mock.patch.object(scan_mod.Scan, "_load_collectors", lambda s: _probes()):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(args + ["--json"])
            self.assertEqual(code, 0)
            summary = json.loads(out.getvalue().strip().splitlines()[-1])
            self.assertEqual(len(out.getvalue().strip().splitlines()), 1, "--json: stdout is one JSON document")
            self.assertEqual(summary["exit_code"], 0)
            self.assertTrue(any(n["action"] == "ec2:DescribeVpcs" for n in summary["notices"]))
            self.assertTrue(any(b.startswith("PERMISSION REQUIRED: grant sts:AssumeRole") for b in summary["banner"]))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = cli.main(args + ["--strict"])
            self.assertEqual(code, 3)
            lines = out.getvalue().splitlines()
            self.assertTrue(lines[-1].startswith("cloudmap: sealed "))
            self.assertTrue(any(ln.startswith("cloudmap: PERMISSION REQUIRED: grant s3:GetBucketPolicy") for ln in lines))

    def test_files_private(self):
        d = env.scratch("w1-modes")
        wd = d / "work-default"
        with _chaos(self.rules), mock.patch.dict(os.environ, {"CMAP_WORK_DIR": str(wd)}):
            code, res = run_scan(ScanOptions(out=str(d / "out" / "m.cmap.sqlite"), regions=["us-east-1"], collectors=[],
                                             extra_collectors=[VpcProbe()], management_account=self.mgmt))
        self.assertEqual(code, 0)
        work = res["scan"].work_path
        self.assertEqual(work.parent, wd)
        self.assertEqual(oct(wd.stat().st_mode & 0o777), "0o700")
        self.assertEqual(oct(Path(work).stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct((d / "out" / "m.cmap.sqlite").stat().st_mode & 0o777), "0o600")
        self.assertEqual(oct((d / "out").stat().st_mode & 0o777), "0o700")


if __name__ == "__main__":
    unittest.main()
