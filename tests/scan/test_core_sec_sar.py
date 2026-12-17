"""SAR CI check (core.md §6 W1 item 11), fully offline against the vendored src/cloudmap/data/sar.json.

Every (service, op) the scanner can ever allowlist (curated + the full Tier B universe + discovery + access, report
and gated ops) maps to an IAM action whose access level is List or Read and which is not data plane, unless the guard
refuses it outright or it is one of the documented exceptions (guard.SAR_EXCEPTIONS, guard.DATA_PLANE_METADATA).
A new op that is not in the vendored file fails here: refresh it with
    python -I tools/fetch_sar.py fetch && python -I tools/fetch_sar.py build
(the fetch talks to https://servicereference.us-east-1.amazonaws.com/ only; build is offline)."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import ast
import importlib.util
import re
import sys
import unittest

import botocore.session

from cloudmap.scan.collectors.modeldriven.classify import DENY as TIERB_DENY
from cloudmap.scan.collectors.modeldriven.classify import READ
from cloudmap.scan.engine import actions as A
from cloudmap.scan.engine import guard as G

TOOLS = env.REPO / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import cmap_allowlist  # noqa: E402

# Tier B default-set ops the hardened guard now refuses (reported to the lead; Tier B should stop declaring them)
REPORTED_DEFAULT_REFUSALS = {("lambda", "GetLayerVersionByArn"), ("stepfunctions", "GetActivityTask"),
                             ("stepfunctions", "DescribeExecution"), ("stepfunctions", "GetExecutionHistory"),
                             ("ssm", "GetCommandInvocation"), ("ssm", "GetDocument"), ("ssm", "GetDeployablePatchSnapshotForInstance"),
                             ("ssm", "GetAutomationExecution"), ("ssm", "DescribeAutomationExecutions"),
                             ("ssm", "DescribeAutomationStepExecutions"), ("logs", "GetLookupTable"), ("logs", "ListAnomalies")}


def _load_fetch_sar():
    spec = importlib.util.spec_from_file_location("cmap_fetch_sar", TOOLS / "fetch_sar.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class TestVendoredSAR(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.universe = cmap_allowlist.universe()
        cls.data = A._data()

    def test_vendored_file_present_with_levels(self):
        self.assertEqual(self.data.get("format"), 1, "src/cloudmap/data/sar.json missing or unreadable")
        src = A.sar_info()
        self.assertEqual(src["host"], "servicereference.us-east-1.amazonaws.com")
        codes = {e.rpartition(" ")[2][:1] for ops in self.data["ops"].values() for e in ops.values()}
        self.assertTrue({"L", "R", "W"} <= codes, "access levels (SAR annotations) must be present")
        self.assertLess((env.SRC / "cloudmap" / "data" / "sar.json").stat().st_size, 400_000, "keep the subset compact")

    def test_every_allowlisted_op_is_vendored(self):
        missing = sorted(f"{s}:{o}" for s, o in self.universe if not A.known(s, o))
        self.assertEqual(missing, [], "run tools/fetch_sar.py build (see module docstring)")

    def test_access_level_is_list_or_read(self):
        bad, unknown = [], []
        for svc, op in sorted(self.universe):
            if G.hard_denied(svc, op) or (svc, op) in G.SAR_EXCEPTIONS:
                continue
            level = A.access_level(svc, op)
            if level is None:
                unknown.append((svc, op))
            elif level not in A.READ_LEVELS:
                bad.append(f"{svc}:{op} -> {A.iam_action(svc, op)} is {level}")
        self.assertEqual(bad, [], "hard-deny these in guard.py or document them in guard.SAR_EXCEPTIONS")
        # documented exception class: SAR gives no level (retired services, ops it has not documented yet). They are
        # accepted only when read-named and not a write verb; the policy generator never grants them.
        odd = [f"{s}:{o}" for s, o in unknown if not READ.match(o) or G.WRITE_VERB.match(o)]
        self.assertEqual(odd, [])
        self.assertLess(len(unknown), 100, "too many ops without a SAR access level: refresh the vendored file")

    def test_no_data_plane_reads(self):
        bad = [f"{s}:{o} -> {A.iam_action(s, o)}" for s, o in sorted(self.universe)
               if A.is_data_plane(s, o) and not G.hard_denied(s, o)
               and (s, o) not in G.DATA_PLANE_METADATA and (s, o) not in G.SAR_EXCEPTIONS]
        self.assertEqual(bad, [], "data-plane reads must be hard-denied (or documented in DATA_PLANE_METADATA)")

    def test_exceptions_are_still_needed(self):
        for k in list(G.DATA_PLANE_METADATA):
            self.assertTrue(A.is_data_plane(*k), f"{k} is no longer data plane in SAR: drop the exception")
        self.assertTrue(set(G.SAR_EXCEPTIONS) <= set(G.ACCESS_OPS) | set(G.REPORT_OPS) | set(G.GATED_OPS))

    def test_census_deny_is_refused_by_the_guard(self):
        loose = sorted(f"{s}:{o}" for s, o in TIERB_DENY
                       if not G.hard_denied(s, o) and not G.gate_of(s, o) and (s, o) not in G.ACCESS_OPS)
        self.assertEqual(loose, [])

    def test_hard_deny_names_real_operations(self):
        s = botocore.session.Session()
        avail = set(s.get_available_services())
        bogus = sorted(f"{svc}:{op}" for svc, op in G.HARD_DENY
                       if svc not in avail or op not in s.get_service_model(svc).operation_names)
        self.assertEqual(bogus, ["rds:GenerateDbAuthToken"], "only the client-side presigner may be listed")

    def test_default_scan_ops_refused_are_reported(self):
        refused = {p for p in cmap_allowlist.default() if G.hard_denied(*p) or G.gate_of(*p)}
        self.assertLessEqual(refused, REPORTED_DEFAULT_REFUSALS, sorted(refused - REPORTED_DEFAULT_REFUSALS))


class TestIamAction(unittest.TestCase):
    def test_prefix_renames_and_named_actions(self):
        cases = {("elbv2", "DescribeLoadBalancers"): "elasticloadbalancing:DescribeLoadBalancers",
                 ("elb", "DescribeLoadBalancers"): "elasticloadbalancing:DescribeLoadBalancers",
                 ("sso-admin", "ListPermissionSets"): "sso:ListPermissionSets",
                 ("cloudcontrol", "GetResource"): "cloudformation:GetResource",
                 ("stepfunctions", "ListStateMachines"): "states:ListStateMachines",
                 ("s3", "ListBuckets"): "s3:ListAllMyBuckets",
                 ("s3", "ListObjectsV2"): "s3:ListBucket",
                 ("efs", "DescribeFileSystems"): "elasticfilesystem:DescribeFileSystems",
                 ("rds", "GenerateDbAuthToken"): "rds-db:connect",
                 ("ec2", "DescribeVpcs"): "ec2:DescribeVpcs"}
        for (svc, op), want in cases.items():
            self.assertEqual(A.iam_action(svc, op), want, f"{svc}:{op}")
        self.assertEqual(A.access_level("s3", "ListBuckets"), "List")
        self.assertEqual(A.access_level("ec2", "DescribeVpcs"), "List")
        self.assertEqual(A.access_level("stepfunctions", "GetActivityTask"), "Write")
        self.assertEqual(A.action_level("s3:ListAllMyBuckets"), "List")
        self.assertIsNone(A.access_level("nosuchservice", "ListThings"))
        self.assertEqual(A.iam_action("nosuchservice", "ListThings"), "nosuchservice:ListThings")

    def test_fallback_renames_agree_with_vendored_prefixes(self):
        vend = self.vendored = A._data().get("prefixes") or {}
        wrong = {k: (v, vend[k]) for k, v in A.PREFIX_RENAMES.items() if k in vend and vend[k] != v}
        self.assertEqual(wrong, {})

    def test_actions_module_is_pure(self):
        tree = ast.parse((env.SRC / "cloudmap" / "scan" / "engine" / "actions.py").read_text())
        mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        mods |= {(n.module or "").split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertFalse(mods & {"botocore", "boto3", "urllib", "http", "socket", "requests"}, mods)


class TestFetchToolStaysOnOneHost(unittest.TestCase):
    def test_url_check(self):
        m = _load_fetch_sar()
        ok = "https://servicereference.us-east-1.amazonaws.com/v1/s3/s3.json"
        self.assertEqual(m._check_url(ok), ok)
        for bad in ("http://servicereference.us-east-1.amazonaws.com/", "https://evil.example.com/",
                    "https://servicereference.us-east-1.amazonaws.com.evil.example/",
                    "https://user:pw@servicereference.us-east-1.amazonaws.com/",
                    "https://servicereference.us-east-1.amazonaws.com:8443/", "https://iam.amazonaws.com/"):
            with self.assertRaises(RuntimeError, msg=bad):
                m._check_url(bad)
        with self.assertRaises(RuntimeError):
            m._safe_name("../../etc")

    def test_no_credentials_and_no_other_host_in_source(self):
        text = (TOOLS / "fetch_sar.py").read_text()
        tree = ast.parse(text)
        hosts = {h for c in ast.walk(tree) if isinstance(c, ast.Constant) and isinstance(c.value, str)
                 for h in re.findall(r"[A-Za-z0-9.-]+\.(?:amazonaws\.com|api\.aws|amazonaws\.com\.cn)", c.value)}
        self.assertEqual(hosts, {"servicereference.us-east-1.amazonaws.com"})
        imports = {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
        imports |= {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        self.assertFalse([m for m in imports if m.startswith(("boto3", "botocore.credentials", "botocore.auth",
                                                               "requests", "http.client", "socket"))], imports)
        attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        self.assertFalse(attrs & {"create_client", "get_credentials", "set_credentials", "add_auth"}, attrs)
        consts = {c.value.lower() for c in ast.walk(tree) if isinstance(c, ast.Constant) and isinstance(c.value, str)}
        self.assertFalse(consts & {"authorization", "x-amz-security-token", "x-amz-date"})


if __name__ == "__main__":
    unittest.main()
