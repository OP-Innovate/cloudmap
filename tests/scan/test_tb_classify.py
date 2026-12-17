"""Tier B classification on the full bundled botocore: counts match the census (tierb_census.py, design §5/§6.2)
under its documented rules, and refused ops never reach the runtime set or any allowlist."""
from __future__ import annotations

import unittest

import test_tb__env  # noqa: F401

import botocore  # noqa: E402

from cloudmap.scan.collectors.modeldriven import classify as K, graph as G, collector as C  # noqa: E402

# docs/working/scanner/tierb_census.py on botocore 1.44.6 (design: 440 services, 8,424 read ops,
# 52 refused, 221 flagged, 6,239 of 8,372 usable reachable = 2,616 roots + 2,932 + 691 details, 2,133 need override)
CENSUS = dict(services=440, read=8424, deny=52, flag=221, usable=8372,
              roots=2616, detail1=2932, detail2=691, unreach=2133)


class Classify(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = G.make_session()
        cls.all = K.classify_all(cls.session)

    def test_botocore_version(self):
        self.assertEqual(botocore.__version__, "1.44.6", "census numbers are pinned to botocore 1.44.6")

    def test_counts_match_census(self):
        c = K.census_counts(self.session)
        for k in ("services", "read", "deny", "flag", "usable"):
            self.assertEqual(c[k], CENSUS[k], k)
        self.assertLess(c["runtime"], c["usable"])   # runtime is stricter: flagged/streaming/extra-deny removed

    def test_graph_census_matches(self):
        g = G.census(self.session)
        for k in ("roots", "detail1", "detail2", "unreach"):
            self.assertEqual(g[k], CENSUS[k], k)
        self.assertEqual(g["roots"] + g["detail1"] + g["detail2"], 6239)

    def test_deny_never_runtime(self):
        for svc, so in self.all.items():
            rt = set(so.runtime)
            self.assertFalse(rt & set(so.deny), svc)
            self.assertFalse(rt & set(so.flagged), svc)       # review list needs an explicit override allow
            self.assertFalse(rt & set(so.streaming), svc)
            for o in rt:
                self.assertFalse(K.is_refused(svc, o), (svc, o))
                self.assertRegex(o, K.READ)

    def test_known_dangerous_reads_refused(self):
        for pair in [("s3", "GetObject"), ("dynamodb", "Scan"), ("dynamodb", "GetItem"), ("secretsmanager", "GetSecretValue"),
                     ("ssm", "GetParameters"), ("sqs", "ReceiveMessage"), ("lambda", "GetFunction"), ("kms", "GetParametersForImport"),
                     ("ecr", "GetAuthorizationToken"), ("sts", "GetSessionToken"), ("logs", "GetLogEvents"), ("ce", "GetCostAndUsage")]:
            self.assertTrue(K.is_refused(*pair), pair)
        self.assertNotIn("GetObject", self.all["s3"].runtime)
        self.assertIn("GetObjectLockConfiguration", self.all["s3"].runtime)   # bucket config, not object data

    def test_override_cannot_reenable_deny(self):
        m = self.session.get_service_model("secretsmanager")
        so = K.classify_service("secretsmanager", m, {"allow": ["GetSecretValue", "DescribeSecret"]})
        self.assertNotIn("GetSecretValue", so.runtime)
        self.assertIn("DescribeSecret", so.runtime)
        so2 = K.classify_service("secretsmanager", m, {})
        self.assertNotIn("DescribeSecret", so2.runtime)                      # flagged by default
        so3 = K.classify_service("sqs", self.session.get_service_model("sqs"), {"skip": ["ListQueueTags"]})
        self.assertNotIn("ListQueueTags", so3.runtime)

    def test_full_allowlist_has_no_refused_op(self):
        """Every service botocore ships, built as Tier B collectors: no refused op in the compiled allowlist,
        and every allowlisted op is a read-named op of its service."""
        cols = C.build_collectors(sorted(self.session.get_available_services()), session=self.session)
        allow = C.allowlist(cols)
        self.assertGreater(len(allow), 4000)
        runtime = {c.service: set(c.graph.classification.runtime) for c in cols}   # overrides applied
        for svc, op in allow:
            self.assertFalse(K.is_refused(svc, op), (svc, op))
            self.assertIn(op, runtime[svc], (svc, op))
            self.assertRegex(op, K.READ)
        for svc, op in K.DENY:
            self.assertNotIn((svc, op), allow)


if __name__ == "__main__":
    unittest.main(verbosity=2)
