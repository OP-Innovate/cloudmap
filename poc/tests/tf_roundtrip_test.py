#!/usr/bin/env python3
"""Round-trip fidelity test: generated Terraform -> apply into empty moto -> read back -> diff vs the inventory.

    python3 POC/tests/tf_roundtrip_test.py                 # runs POC/roundtrip/roundtrip.py (several minutes)
    CLOUDMAP_RT_REUSE=1 python3 POC/tests/tf_roundtrip_test.py   # only re-check the last report.json

The harness runs under SP/motoenv (boto3 + moto); this test itself is stdlib only. Assertions:
  * the harness ran, compared a meaningful number of fields and left no moto server behind
  * the generated output in POC/out/terraform was not modified by the harness
  * unsupported-by-moto resources are never counted as passing (0 compared fields, never "identical")
  * the report is deterministic in shape (all lists sorted)
  * 0 generator-bug findings for the types moto supports; on failure the message lists every bug
    (type, resource, TF address, field, expected vs actual)
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
SP = os.path.dirname(POC)
RT = os.path.join(POC, "roundtrip")
PY = os.path.join(SP, "motoenv", "bin", "python")
OUT = os.path.join(POC, "out", "terraform")
REPORT = os.path.join(RT, "report.json")


def tree_hash(root: str) -> str:
    h = hashlib.sha256()
    if not os.path.isdir(root):
        return "absent"
    for d, dirs, files in os.walk(root):
        dirs[:] = sorted(x for x in dirs if x != ".terraform")
        for f in sorted(files):
            if f.startswith(".terraform") or f.endswith(".tfstate") or f.endswith(".tfstate.backup"):
                continue
            p = os.path.join(d, f)
            h.update(os.path.relpath(p, root).encode())
            with open(p, "rb") as fh:
                h.update(hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def moto_running() -> list[str]:
    """moto servers started by the harness (marked with CLOUDMAP_ROUNDTRIP_MOTO in their environment)."""
    out = []
    for pid in os.listdir("/proc"):
        if not pid.isdigit():
            continue
        try:
            with open(f"/proc/{pid}/environ", "rb") as fh:
                env = fh.read()
            with open(f"/proc/{pid}/cmdline", "rb") as fh:
                cmd = fh.read()
        except OSError:
            continue
        if b"CLOUDMAP_ROUNDTRIP_MOTO=1" in env and b"moto_server" in cmd:
            out.append(pid)
    return out


class RoundTrip(unittest.TestCase):
    report: dict = {}
    out_hash_before = out_hash_after = None
    run_rc = 0
    run_log = ""

    @classmethod
    def setUpClass(cls):
        cls.out_hash_before = tree_hash(OUT)
        if os.environ.get("CLOUDMAP_RT_REUSE") != "1" or not os.path.exists(REPORT):
            env = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
            env.update({"AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
                        "AWS_EC2_METADATA_DISABLED": "true", "AWS_ACCESS_KEY_ID": "testing",
                        "AWS_SECRET_ACCESS_KEY": "testing"})
            p = subprocess.run([PY, "-W", "ignore", os.path.join(RT, "roundtrip.py")], capture_output=True,
                               text=True, timeout=3600, env=env)
            cls.run_rc, cls.run_log = p.returncode, (p.stdout + p.stderr)[-4000:]
        cls.out_hash_after = tree_hash(OUT)
        if os.path.exists(REPORT):
            with open(REPORT) as fh:
                cls.report = json.load(fh)

    def test_01_harness_ran(self):
        self.assertEqual(self.run_rc, 0, self.run_log)
        self.assertTrue(self.report, "no report.json")
        t = self.report["totals"]
        self.assertGreater(t["resources"], 50)
        self.assertGreater(t["compared_fields"], 300)
        self.assertEqual(self.report["environment"]["apply_rc"] in (0, 1), True)

    def test_01b_no_egress_attempt(self):
        # every request must hit moto; a request that reached tfenv's dead proxy means a missing endpoint
        self.assertEqual(self.report["environment"].get("egress_attempts_blocked"), [])

    def test_02_account_isolation(self):
        iso = self.report["environment"]["account_isolation"]
        self.assertTrue(iso)
        for want, got in iso.items():
            self.assertEqual(want, got, "an account module did not land in its own moto account")

    def test_03_no_moto_left(self):
        self.assertEqual(moto_running(), [], "moto server still running after the harness")

    def test_04_generated_output_untouched(self):
        self.assertEqual(self.out_hash_before, self.out_hash_after, "POC/out/terraform changed during the run")

    def test_05_unsupported_never_passes(self):
        for r in self.report["resources"]:
            if r["status"] == "unsupported_by_moto":
                self.assertEqual(r["compared"], 0, r["uid"])
                self.assertEqual(r["identical"], 0, r["uid"])
            if r["status"] == "identical":
                self.assertFalse([f for f in r["fields"] if f["result"] == "differs"], r["uid"])
        t = self.report["totals"]
        self.assertLessEqual(t["identical_fields"], t["compared_fields"])

    def test_06_report_sorted(self):
        res = self.report["resources"]
        keys = [(r["type"], r["account"], r["name"], r["uid"]) for r in res]
        self.assertEqual(keys, sorted(keys))
        for r in res:
            names = [f["field"] for f in r["fields"]]
            self.assertEqual(names, sorted(names), r["uid"])
        for k in ("generator_bugs", "moto_limitations"):
            ks = [(b["type"], b["account"], b["name"], b["field"]) for b in self.report[k]]
            self.assertEqual(ks, sorted(ks), k)

    def test_07_no_generator_bugs(self):
        bugs = self.report["generator_bugs"]
        lines = [f"- {b['type']} {b['account']} {b['name']} [{', '.join(b['tf'])}] {b['field']}: "
                 f"expected {json.dumps(b['expected'], default=str)[:160]} actual "
                 f"{json.dumps(b['actual'], default=str)[:160]} ({b['reason'][:200]})" for b in bugs]
        self.assertEqual(len(bugs), 0, f"{len(bugs)} generator bug(s):\n" + "\n".join(lines))


if __name__ == "__main__":
    unittest.main(verbosity=2)
