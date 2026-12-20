"""W1 core units without AWS: gap-kind enum and Sweep protocol, lanes and the scheduler, budgets, rate caps,
progress line, startup checks, CLI flags, schema-1.0 storage of new gap kinds, the work-DB writer thread.

    cd tests/scan && env <R5 env> python -m unittest test_core_w1_units
"""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import io
import os
import sqlite3
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from cloudmap.scan import cli
from cloudmap.scan.collectors.base import (GAP_KINDS, Call, GapKind, Sweep, SweepRows, load_sweeps, make_gap,
                                           services_of)
from cloudmap.scan.engine import budget as budget_mod
from cloudmap.scan.engine import scan as scan_mod
from cloudmap.scan.engine.budget import BudgetSet, SourceBudget, TimeBudget, parse_size
from cloudmap.scan.engine.queue import WorkQueue, WriterDied, unit_key
from cloudmap.scan.engine.ratelimit import ASSUME_LIMIT, RateLimiter
from cloudmap.scan.engine.scan import Progress, ScanOptions, Scheduler, lanes_of, startup_checks
from cloudmap.scan.store import writer


class W:
    def __init__(self, name, service, ops=(), scope="regional"):
        self.name, self.service, self.ops, self.scope, self.type = name, service, ops, scope, f"T::{name}"


class TestInterfaces(unittest.TestCase):
    def test_gap_kinds_cover_schema_and_new_kinds(self):
        new = {"seen_not_collected", "missing_from_inventory", "dangling_reference", "scp_denied_region", "summarized",
               "source_unavailable", "source_over_budget", "missed_by_change_feed"}
        existing = {"unreachable_account", "region_unscannable", "blind_access_denied", "capture_gap", "partial_capture"}
        self.assertLessEqual(new | existing, set(GAP_KINDS))
        self.assertLessEqual(writer.SCHEMA_GAP_KINDS, set(GAP_KINDS), "every schema kind is in the enum")
        self.assertEqual(GapKind("scp_denied_region"), GapKind.SCP_DENIED_REGION)

    def test_make_gap_validates_and_records_principals(self):
        g = make_gap(GapKind.SOURCE_UNAVAILABLE, "1|r|sweep:x", account="1", principals_tried=[("p2", "B"), {"principal": "p1", "error_code": "A"}])
        self.assertEqual(g["kind"], "source_unavailable")
        self.assertEqual(g["detail"]["principals_tried"], [{"principal": "p1", "error_code": "A"},
                                                           {"principal": "p2", "error_code": "B"}])
        with self.assertRaises(ValueError):
            make_gap("not_a_kind", "x")
        with self.assertRaises(ValueError):
            make_gap("capture_gap", "x", severity="huge")

    def test_new_kinds_stored_in_schema_1_0(self):
        for k in GAP_KINDS:
            kind, subject, detail = writer.storage_gap(k, "s", {"a": 1})
            self.assertIn(kind, writer.SCHEMA_GAP_KINDS, k)
            if k not in writer.SCHEMA_GAP_KINDS:
                self.assertEqual(detail["gap_kind"], k)
                self.assertTrue(subject.startswith(k + ":"))
            else:
                self.assertEqual((kind, subject), (k, "s"))

    def test_sweep_protocol_and_rows(self):
        class S:
            name, ops, scope = "tags", (("resourcegroupstaggingapi", "GetResources"),), "regional"

            def plan(self, ctx):
                return [Call("resourcegroupstaggingapi", "GetResources", {})]

            def on_result(self, ctx, call, result):
                r = SweepRows(completeness="tagged-only")
                r.add("1", "us-east-1", "AWS::EC2::VPC", "arn:b")
                r.add("1", "us-east-1", "AWS::EC2::VPC", "arn:a")
                return r
        self.assertIsInstance(S(), Sweep)
        rows = S().on_result(None, None, {})
        self.assertEqual(rows.items(), [(("1", "us-east-1", "AWS::EC2::VPC"), ["arn:a", "arn:b"])])
        self.assertEqual(services_of(S()), ("resourcegroupstaggingapi",))
        self.assertTrue(all(isinstance(w, Sweep) for w in load_sweeps()))      # every shipped sweep loads, no error
        self.assertEqual(load_sweeps.errors, [])

    def test_gated_ops(self):
        self.assertEqual(scan_mod.gate_of("ce", "GetCostAndUsage"), "cost_evidence")
        self.assertEqual(scan_mod.gate_of("cloudcontrol", "GetResource"), "deep_cloudcontrol")
        self.assertIsNone(scan_mod.gate_of("cloudcontrol", "ListResources"))
        self.assertIsNone(scan_mod.gate_of("ec2", "DescribeVpcs"))

    def test_call_budget_field_not_in_unit_identity(self):
        a, b = Call("cloudtrail", "LookupEvents", {"x": 1}), Call("cloudtrail", "LookupEvents", {"x": 1}, budget="cloudtrail")
        self.assertEqual(a.params, b.params)
        self.assertIsNone(a.budget)


class TestLanesAndScheduler(unittest.TestCase):
    def test_lanes_group_by_shared_service_and_keep_order(self):
        ws = [(0, W("vpc", "ec2")), (1, W("bucket", "s3", ("ListBuckets", ("s3control", "GetPublicAccessBlock")))),
              (2, W("role", "iam")), (3, W("subnet", "ec2")), (4, W("pab", "s3control"))]
        lanes = lanes_of(ws)
        names = [[w.name for _, w in lane] for lane in lanes]
        self.assertEqual(names, [["vpc", "subnet"], ["bucket", "pab"], ["role"]])

    def test_per_scope_cap_and_total_workers(self):
        sch = Scheduler(workers=8, per_scope=2)
        lock = threading.Lock()
        live: dict = {}
        peak: dict = {}

        def task(scope):
            def run():
                with lock:
                    live[scope] = live.get(scope, 0) + 1
                    peak[scope] = max(peak.get(scope, 0), live[scope])
                time.sleep(0.02)
                with lock:
                    live[scope] -= 1
            return run
        for i in range(12):
            for s in ("a", "b", "c"):
                sch.submit(s, task(s))
        sch.run()
        self.assertEqual(sch.done, 36)
        self.assertEqual(max(peak.values()), 2)

    def test_tasks_submit_tasks_and_fatal_propagates(self):
        class Boom(BaseException):
            pass
        sch = Scheduler(workers=3, per_scope=1)
        order = []

        def chain(k):
            def run():
                order.append(k)
                if k < 4:
                    sch.submit("s", chain(k + 1))
            return run
        sch.submit("s", chain(0))
        sch.run()
        self.assertEqual(order, [0, 1, 2, 3, 4])
        sch2 = Scheduler(workers=2, per_scope=2)

        def bad():
            raise Boom("stop")
        sch2.submit("x", bad)
        for _ in range(5):
            sch2.submit("y", lambda: time.sleep(0.01))
        t0 = time.monotonic()
        with self.assertRaises(Boom):
            sch2.run()
        self.assertLess(time.monotonic() - t0, 5)


class TestRatesAndBudgets(unittest.TestCase):
    def test_organizations_is_one_bucket_at_half_rate_and_assume_cap(self):
        rl = RateLimiter()
        a, b = rl.bucket("111111111111", "global", "organizations"), rl.bucket("222222222222", "us-east-1", "organizations")
        self.assertIs(a, b)
        self.assertEqual(a.rate, 2.0)
        self.assertIsNot(rl.bucket("1", "r", "ec2"), rl.bucket("2", "r", "ec2"))
        self.assertEqual(rl.bucket("1", "r", "ec2").rate, 20.0)
        self.assertEqual(ASSUME_LIMIT.base_rate, 50.0)

    def test_source_budget_pages_bytes_requests(self):
        b = SourceBudget("cloudtrail", "1", "r", max_pages=3)
        self.assertTrue(b.allows())
        self.assertTrue(b.charge(pages=2))
        self.assertFalse(b.charge(pages=1))
        self.assertFalse(b.allows())
        self.assertEqual(b.exhausted_by, "pages")
        g = b.gap()
        self.assertEqual(g["kind"], "source_over_budget")
        self.assertEqual(g["detail"]["budget"], "pages")
        self.assertEqual(g["detail"]["calls_not_made"], 1)
        bs = BudgetSet(TimeBudget(None), {"cloudtrail": {"max_bytes": 10}})
        self.assertEqual(bs.source_for(Call("ce", "GetCostAndUsage")), "cost_explorer")
        self.assertEqual(bs.get("cost_explorer").max_requests, 10)
        x = bs.get("cloudtrail", "1", "r")
        self.assertEqual((x.max_pages, x.max_bytes), (100, 10))
        self.assertIs(x, bs.get("cloudtrail", "1", "r"))
        self.assertIsNot(x, bs.get("cloudtrail", "1", "r2"))

    def test_parse_size_and_time_budget(self):
        self.assertEqual(parse_size("512MiB"), 512 * 1024 * 1024)
        self.assertEqual(parse_size("1GiB"), 1024 ** 3)
        self.assertEqual(parse_size("500MB"), 500 * 10 ** 6)
        self.assertEqual(parse_size("123"), 123)
        with self.assertRaises(ValueError):
            parse_size("lots")
        t = [100.0]
        tb = TimeBudget(10, clock=lambda: t[0])
        self.assertFalse(tb.expired())
        t[0] = 111.0
        self.assertTrue(tb.expired())
        self.assertEqual(tb.remaining(), 0.0)
        self.assertEqual(budget_mod.TRAIL_MAX_PAGES, 100)


class TestProgress(unittest.TestCase):
    def test_line_has_phase_steps_rate_longest_call_and_budget(self):
        t = [0.0]

        class Stats:
            executed, cached, skipped = 50, 5, 0

        class FakeScan:
            engine = type("E", (), {"stats": Stats(), "inflight": {
                1: (time.monotonic() - 5, "ec2", "DescribeVpcs", []),
                2: (time.monotonic() - 840, "ssm", "ListDocuments", [{}] * 31)}})()
            budgets = BudgetSet(TimeBudget(600, clock=lambda: t[0]))
        p = Progress(FakeScan(), stream=io.StringIO(), interval=99, clock=lambda: t[0])
        sch = Scheduler(1, 1)
        sch.submitted, sch.done = 10, 4
        p.set_phase("collection:tier-a", sch)
        t[0] = 40.0
        ln = p.line()
        self.assertIn("[collection:tier-a]", ln)
        self.assertIn("4/10 steps", ln)
        self.assertIn("50 calls", ln)
        self.assertNotIn("ETA", ln)
        self.assertIn("waiting 14m00s, 31 pages read: ssm:ListDocuments", ln)
        p.scan.engine.inflight.pop(2)
        self.assertNotIn("waiting", p.line())     # short calls are not worth a word
        self.assertIn("budget left 9m20s", ln)
        t[0] = 700.0
        self.assertIn("time budget spent", p.line())
        p.emit()
        self.assertTrue(p.stream.getvalue().endswith("\n"))


class TestFindPointer(unittest.TestCase):
    def test_copied_items_are_found_without_a_search_per_item(self):
        body = {"Items": [{"Id": i, "a/b": {"n": [i]}} for i in range(20000)]}
        cache = {}
        t0 = time.process_time()
        got = [scan_mod.find_pointer(body, dict(it), cache) for it in body["Items"]]
        self.assertLess(time.process_time() - t0, 30)       # about 1 s; a search per item takes many minutes
        self.assertEqual(got, [f"/Items/{i}" for i in range(20000)])
        self.assertEqual(scan_mod.find_pointer(body, {"n": [7]}, cache), "/Items/7/a~1b")
        self.assertEqual(scan_mod.find_pointer(body, {"n": [-1]}, cache), "")


class TestStartupAndCli(unittest.TestCase):
    def test_old_python_or_sqlite_is_unusable_input(self):
        d = env.scratch("startup")
        opts = ScanOptions(out=str(d / "x.cmap.sqlite"), work=str(d / "w.sqlite"))
        with mock.patch.object(scan_mod, "runtime_versions", return_value=((3, 11, 9), (3, 45, 0))):
            with self.assertRaises(scan_mod.UnusableInput):
                startup_checks(opts)
            code, res = scan_mod.run_scan(opts)
            self.assertEqual(code, 2)
            self.assertIn("Python 3.11.9", res["error"])
        with mock.patch.object(scan_mod, "runtime_versions", return_value=((3, 12, 0), (3, 36, 9))):
            code, res = scan_mod.run_scan(opts)
            self.assertEqual(code, 2)
            self.assertIn("SQLite 3.36.9", res["error"])

    def test_default_work_dir_is_private_and_drvfs_warns(self):
        d = env.scratch("workdir")
        wd = d / "cache" / "work"
        with mock.patch.dict(os.environ, {"CMAP_WORK_DIR": str(wd)}):
            work, warns = startup_checks(ScanOptions(out=str(d / "o" / "x.cmap.sqlite")))
            self.assertEqual(work.parent, wd)
            self.assertTrue(work.name.startswith("x.cmap.sqlite-") and work.name.endswith(".work.sqlite"))
            self.assertEqual(oct(wd.stat().st_mode & 0o777), "0o700")
            self.assertEqual(warns, [])
            self.assertEqual(work, scan_mod.default_work_path(str(d / "o" / "x.cmap.sqlite")), "stable for --resume")
        self.assertTrue(scan_mod.on_drvfs("/mnt/c/Users/x/scan.cmap.sqlite"))
        self.assertFalse(scan_mod.on_drvfs("/home/x/scan.cmap.sqlite"))
        with mock.patch.object(scan_mod, "on_drvfs", lambda p: str(p).endswith("x.cmap.sqlite")):
            _, warns = startup_checks(ScanOptions(out=str(d / "x.cmap.sqlite"), work=str(d / "w.sqlite")))
        self.assertEqual(warns, ["WARNING: output is on a Windows drive (drvfs): 0600 cannot be enforced here"])

    def test_cli_flags_reach_scan_options(self):
        seen = {}

        def fake_run(opts):
            seen["opts"] = opts
            return 2, {"error": "stop here"}
        with mock.patch.object(scan_mod, "run_scan", fake_run):
            code = cli.main(["scan", "--out", "/tmp/x.cmap.sqlite", "--trail-max-pages", "7", "--trail-max-bytes", "1GiB",
                             "--strict", "--accept-gap", "capture_gap", "--deep", "cloudcontrol", "--cost-evidence",
                             "--allow-reports", "--no-progress"])
        self.assertEqual(code, 2)
        o = seen["opts"]
        self.assertEqual((o.trail_max_pages, o.trail_max_bytes, o.strict, o.deep, o.cost_evidence, o.progress),
                         (7, 1024 ** 3, True, ["cloudcontrol"], True, False))
        self.assertEqual(o.accept_gaps, ["capture_gap"])
        self.assertEqual(o.gates, frozenset({"allow_reports", "deep_cloudcontrol", "cost_evidence"}))
        with mock.patch.object(scan_mod, "run_scan", fake_run):
            cli.main(["scan", "--out", "/tmp/x.cmap.sqlite"])
        o = seen["opts"]
        self.assertEqual((o.trail_max_pages, o.trail_max_bytes, o.strict, o.workers, o.progress, o.gates),
                         (100, 512 * 1024 * 1024, False, 32, True, frozenset()))
        with mock.patch("sys.stderr", io.StringIO()):
            self.assertEqual(cli.main(["scan", "--out", "x", "--trail-max-bytes", "huge"]), 2)
            self.assertEqual(cli.main(["scan", "--out", "x", "--deep", "everything"]), 2)
            self.assertEqual(cli.main(["scan", "--out", "x", "--workers", "0"]), 2)


class TestWriterThread(unittest.TestCase):
    def _unit(self, i):
        k = unit_key("111122223333", "us-east-1", "ec2", "DescribeVpcs", f'{{"i":{i}}}')
        return {"ukey": k, "account_id": "111122223333", "region": "us-east-1", "call_region": "us-east-1",
                "service": "ec2", "operation": "DescribeVpcs", "params": f'{{"i":{i}}}', "collector": "t",
                "state": "done", "outcome": "ok", "body": {"i": i}, "attempts": [{"principal": "p"}], "pages": 1}

    def test_group_commit_from_many_threads_and_file_mode(self):
        d = env.scratch("writer")
        q = WorkQueue(d / "w.sqlite")
        q.start_writer()
        ths = [threading.Thread(target=lambda j=j: [q.commit_unit(self._unit(j * 100 + i)) for i in range(50)]) for j in range(6)]
        for t in ths:
            t.start()
        for t in ths:
            t.join()
        self.assertEqual(q.count(), 300)
        self.assertLess(q.commits, 300, "commits are grouped")
        q.set_meta("k", "v")
        self.assertEqual(q.get_meta("k"), "v")
        q.close()
        self.assertEqual(oct(Path(d / "w.sqlite").stat().st_mode & 0o777), "0o600")
        q2 = WorkQueue(d / "w.sqlite", resume=True)
        self.assertEqual(q2.count(), 300)
        q2.close()

    def test_writer_death_fails_waiters_fast_and_keeps_committed_units(self):
        d = env.scratch("writer-death")
        q = WorkQueue(d / "w.sqlite")
        q.start_writer()
        for i in range(5):
            q.commit_unit(self._unit(i))

        def fault(n):
            raise sqlite3.OperationalError("disk I/O error (test)")
        q.fault = fault
        t0 = time.monotonic()
        with self.assertRaises(WriterDied):
            q.commit_unit(self._unit(99))
        with self.assertRaises(WriterDied):
            q.commit_unit(self._unit(100))
        self.assertLess(time.monotonic() - t0, 3)
        q.close()
        q2 = WorkQueue(d / "w.sqlite", resume=True)
        self.assertEqual(q2.count(), 5, "every unit committed before the death survives (resumable)")
        q2.close()

    def test_stalled_writer_never_hangs(self):
        d = env.scratch("writer-stall")
        q = WorkQueue(d / "w.sqlite", stall_s=0.3)
        q.start_writer()
        gate = threading.Event()
        q.fault = lambda n: gate.wait(5)
        t0 = time.monotonic()
        with self.assertRaises(WriterDied):
            q.commit_unit(self._unit(1))
        self.assertLess(time.monotonic() - t0, 3)
        gate.set()
        q.close()

    def test_bad_job_fails_alone(self):
        d = env.scratch("writer-badjob")
        q = WorkQueue(d / "w.sqlite")
        q.start_writer()
        u = self._unit(1)
        u["state"] = "bogus"             # CHECK constraint: only this job fails, the writer lives on
        with self.assertRaises(sqlite3.IntegrityError):
            q.commit_unit(u)
        q.commit_unit(self._unit(2))
        self.assertEqual(q.count(), 1)
        self.assertIsNone(q.failed)
        q.close()


if __name__ == "__main__":
    unittest.main()
