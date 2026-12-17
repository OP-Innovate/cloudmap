"""Generated IAM policy (core.md §6 W1 item 14): deploy/iam/*.json is current, under the managed-policy size limit,
grants only List/Read non-data-plane actions, and carries the explicit Deny of the hard-deny list. Offline."""
from __future__ import annotations

import test_core__env as env  # noqa: F401  (safety prologue first)

import fnmatch
import importlib.util
import json
import re
import sys
import unittest

from cloudmap.scan.engine import actions as A
from cloudmap.scan.engine import guard as G

TOOLS = env.REPO / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
DEPLOY = env.REPO / "deploy" / "iam"


def _gen():
    spec = importlib.util.spec_from_file_location("cmap_gen_policy", TOOLS / "gen_policy.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _acts(st):
    a = st.get("Action")
    return a if isinstance(a, list) else [a]


class TestGeneratedPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gen = _gen()
        cls.plan = cls.gen.plan()
        cls.files = cls.gen.render(cls.plan)
        cls.manifest = json.loads(cls.files["manifest.json"])
        cls.policies = {n: json.loads(c) for n, c in cls.files.items() if n != "manifest.json"}

    def test_files_are_current(self):
        stale = sorted(n for n, c in self.files.items()
                       if not (DEPLOY / n).exists() or (DEPLOY / n).read_text(encoding="utf-8") != c)
        extra = sorted(p.name for p in DEPLOY.glob("*.json") if p.name not in self.files)
        self.assertEqual(stale + extra, [], "run: python -I tools/gen_policy.py")

    def test_size_limit_and_attachments(self):
        for n, doc in self.policies.items():
            self.assertLessEqual(len(re.sub(r"\s", "", json.dumps(doc))), 6144, n)
        self.assertEqual(self.manifest["attach"][0], "arn:aws:iam::aws:policy/SecurityAudit")
        self.assertEqual(sorted(self.manifest["attach"][1:]), sorted(n[:-5] for n in self.policies))
        self.assertLessEqual(len(self.manifest["attach"]), 8, "default quota: 10 managed policies per role, 2 spare")

    def test_explicit_deny_covers_the_hard_deny_list(self):
        self.assertEqual(self.policies["cloudmap-readonly.json"]["Statement"][0]["Effect"], "Deny")
        deny = [s for d in self.policies.values() for s in d["Statement"] if s["Effect"] == "Deny"]
        denied = {a for s in deny for a in _acts(s)}
        shared = {"apigateway:GET", "resource-explorer-2:Search"}      # also authorise reads the scanner needs: the
        self.assertFalse(shared & denied)                              # guard alone refuses the rest
        for svc, op in G.HARD_DENY:
            if A.iam_action(svc, op) not in shared:
                self.assertIn(A.iam_action(svc, op), denied, f"{svc}:{op}")
        get = next(s for s in deny if _acts(s) == ["s3:GetObject"])
        self.assertNotIn("Resource", get)
        self.assertEqual(get["NotResource"], "arn:*:s3:::*/AWSLogs/*/CloudTrail/*.json.gz")
        lst = next(s for s in deny if _acts(s) == ["s3:ListBucket"])
        self.assertEqual(lst["Resource"], "*")
        self.assertIn("StringNotLike", lst["Condition"])
        for s in deny:
            if _acts(s) not in (["s3:GetObject"], ["s3:ListBucket"], ["kms:Decrypt"]):
                self.assertEqual(s.get("Resource"), "*")
                self.assertNotIn("Condition", s)
        self.assertEqual([s["Condition"] for s in deny if _acts(s) == ["kms:Decrypt"]],     # either one denies
                         [{"StringNotLike": {"kms:ViaService": ["s3.*.amazonaws.com", "s3.*.amazonaws.com.cn"]}},
                          {"Null": {"kms:EncryptionContext:aws:cloudtrail:arn": "true"}}])

    def test_allows_are_reads_only(self):
        allows = [a for d in self.policies.values() for s in d["Statement"] if s["Effect"] == "Allow" for a in _acts(s)]
        self.assertTrue(allows)
        self.assertEqual(len(allows), len(set(allows)))
        denied = [a for d in self.policies.values() for s in d["Statement"] if s["Effect"] == "Deny"
                  for a in _acts(s)]
        conditional = {"s3:GetObject", "s3:ListBucket", "kms:Decrypt"}      # a wildcard would grant these
        safe = A._data()["wildcard_safe"]
        verb = re.compile(r"^[a-z0-9-]+:(BatchGet|Describe|Get|List|Lookup|Search)")
        for a in allows:
            self.assertRegex(a, verb)
            if "*" in a:
                pfx, _, v = a[:-1].partition(":")
                self.assertTrue(a.endswith("*") and a.count("*") == 1, a)
                self.assertIn(v, safe.get(pfx, ()), a)
                self.assertFalse([d for d in conditional if fnmatch.fnmatchcase(d.lower(), a.lower())], a)
            else:
                self.assertIn(A.action_level(a), A.READ_LEVELS, a)
                self.assertNotIn(a, denied)
        for st in (s for d in self.policies.values() for s in d["Statement"] if s["Effect"] == "Allow"):
            self.assertEqual(st["Resource"], "*")

    def test_gated_and_access_calls_not_granted(self):
        allows = {a for d in self.policies.values() for s in d["Statement"] if s["Effect"] == "Allow" for a in _acts(s)}
        for svc, op in list(G.GATED_OPS) + list(G.ACCESS_OPS):
            action = A.iam_action(svc, op)
            self.assertNotIn(action, allows, f"{svc}:{op}")
        self.assertFalse([a for a in allows if a.startswith(("ce:", "sts:", "sso:"))])

    def test_every_granted_read_is_covered(self):
        sa = json.loads((TOOLS / "data" / "securityaudit.json").read_text())["allow_actions"]
        allows = [a for d in self.policies.values() for s in d["Statement"] if s["Effect"] == "Allow" for a in _acts(s)]
        rx = re.compile("|".join(fnmatch.translate(p) for p in sa + allows), re.I)
        self.assertEqual([a for a in self.plan["granted"] if not rx.fullmatch(a)], [])


if __name__ == "__main__":
    unittest.main()
