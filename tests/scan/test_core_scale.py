"""W4 scale, scaled down: 6 moto accounts seal, two scans of the same estate fingerprint identically, and a scan killed
half way resumes to the same fingerprint. The full 200-account run is a tool, not a test: tools/scale_run.py."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import sys
import unittest

sys.path.insert(0, str(env.REPO / "tools"))
import scale_run  # noqa: E402


class TestScale(unittest.TestCase):
    def test_6_accounts_seal_determinism_and_resume(self):
        out = scale_run.measure(scale_run.args(["--accounts", "6", "--regions", "1", "--twice", "--resume-check"]))
        self.assertEqual(out["exit"], 0)
        self.assertTrue(out["sealed"], "every verify() check passes")
        self.assertTrue(out["deterministic"], "same estate, same semantic fingerprint")
        self.assertTrue(out["killed"] and out["resume_cached"] > 0, "the kill landed and resume reused committed units")
        self.assertTrue(out["resume_same"], "kill and resume gives the same fingerprint")
        self.assertGreater(out["calls"], 6 * 4, "every account was reached")


if __name__ == "__main__":
    unittest.main()
