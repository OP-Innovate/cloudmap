"""Edge extractor tests on the sample inventory (no AWS, no moto needed): load every recorded resource of
POC/inventory/sample.cmap.sqlite through reader.py into a ResourceIndex, run the curated extractors, and compare
(src, rel, dst) with the sample's edges per rel. Placeholder rows (referenced_only) are NOT indexed: the extractors
must derive their uids themselves (outside.placeholders()).

    SP/motoenv/bin/python -m unittest discover -s POC/scanner/tests -p 'test_cur_edges.py' -v
"""
from __future__ import annotations

import unittest

import test_cur__driver  # noqa: F401  (fake creds + sys.path)
from test_cur__driver import POC

from reader import open_inventory  # noqa: E402

from cloudmap_scan.edges.base import ResourceIndex, NEW_EDGE_KINDS, load_extractors  # noqa: E402
from cloudmap_scan.edges._common import RecordView  # noqa: E402
from cloudmap_scan.edges.generic_ref import GenericRefExtractor  # noqa: E402
from cloudmap_scan.edges.network import NetworkExtractor  # noqa: E402
from cloudmap_scan.edges.outside import OutsideExtractor  # noqa: E402
from cloudmap_scan.edges.policy import PolicyExtractor  # noqa: E402
from cloudmap_scan.edges.sso import SsoExtractor  # noqa: E402
from cloudmap_scan.edges.stitch import StitchExtractor  # noqa: E402

# stand-in for AWS ip-ranges.json (the extractor reads the real file via CMAP_AWS_IP_RANGES)
RANGES = [("3.120.0.0/14", "us-east-1"), ("44.192.0.0/11", "us-east-1"), ("52.0.0.0/11", "us-east-1")]
# sample edges that encode narrative, not something derivable from API data (documented, excluded from the floor)
NARRATIVE = {
    ("can_assume", "AWS::IAM::Role|aws|222200000006|global|msp-support", "OrganizationAccountAccessRole"),   # "via dev account root trust"
    ("can_assume", "AWS::IAM::Role|aws|222200000002|global|cloudmap-scanner", "OrganizationAccountAccessRole"),  # scanner fallback path
}


def load():
    inv = open_inventory(POC / "inventory" / "sample.cmap.sqlite")
    recs = [RecordView(r, inv.attrs(r["uid"])) for r in inv.resources() if r["capture_status"] == "recorded"]
    sample = {(e["src_uid"], e["rel"], e["dst_uid"]): e for e in inv.edges()}
    kinds = set(inv.edge_kinds())
    phs = {r["uid"]: r for r in inv.resources() if r["capture_status"] != "recorded"}
    inv.close()
    return ResourceIndex(recs), sample, kinds, phs


def narrative(k):
    return any(k[1] == rel and k[0] == src and k[2].endswith(dst) for rel, src, dst in NARRATIVE)


class CuratedEdges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ix, cls.sample, cls.kinds, cls.phs = load()
        cls.exts = [GenericRefExtractor(), NetworkExtractor(), PolicyExtractor(), SsoExtractor(), StitchExtractor(),
                    OutsideExtractor(aws_ranges=RANGES)]
        cls.edges = [e for x in cls.exts for e in x.extract(cls.ix)]
        cls.ours = {}
        for e in cls.edges:
            cls.ours.setdefault((e.src_uid, e.rel, e.dst_uid), e)

    def test_rels_known(self):
        new = {k[0] for k in NEW_EDGE_KINDS}
        load_extractors()   # merges module NEW_EDGE_KINDS
        new |= {k[0] for k in NEW_EDGE_KINDS}
        bad = {e.rel for e in self.edges} - self.kinds - new
        self.assertFalse(bad, f"rels not in edge_kind nor NEW_EDGE_KINDS: {bad}")

    def test_match_per_rel(self):
        rels = sorted({k[1] for k in self.sample} | {k[1] for k in self.ours})
        lines, tot_s, tot_hit = [], 0, 0
        for rel in rels:
            s = {k for k in self.sample if k[1] == rel and not narrative(k)}
            o = {k for k in self.ours if k[1] == rel}
            hit = len(s & o)
            tot_s += len(s)
            tot_hit += hit
            lines.append(f"{rel:18} sample={len(s):3} ours={len(o):3} matched={hit:3} "
                         f"recall={(hit / len(s) if s else 1):.0%} extra={len(o - s)}")
            for k in sorted(s - o):
                lines.append(f"    MISSING {k}")
            for k in sorted(o - s):
                lines.append(f"    EXTRA   {k}")
        lines.append(f"TOTAL recall {tot_hit}/{tot_s} = {tot_hit / tot_s:.1%}; narrative edges excluded: "
                     f"{sum(1 for k in self.sample if narrative(k))}")
        print("\n" + "\n".join(lines))
        self.assertEqual(tot_hit, tot_s, "every derivable sample edge must be reproduced")
        sample_rels = {k[1] for k in self.sample}
        extra = {k for k in self.ours if k[1] in sample_rels and k not in self.sample}
        self.assertFalse(extra, f"extra edges under sample rels: {sorted(extra)}")

    def test_placeholders_match_sample(self):
        phs = OutsideExtractor(aws_ranges=RANGES).placeholders(self.ix, self.edges)
        got = {p["uid"]: p for p in phs}
        self.assertEqual(set(got), set(self.phs), "placeholder uids differ from the sample's referenced_only rows")
        for uid, p in got.items():
            want = self.phs[uid]["placeholder_reason"]
            if want:
                self.assertEqual(p["reason"], want, uid)

    def test_props_core(self):
        """Spot-check the props the analysis relies on."""
        def props(src_end, rel, dst_end):
            k = next(k for k in self.ours if k[1] == rel and k[0].endswith(src_end) and k[2].endswith(dst_end))
            return self.ours[k].props
        p = props("token.actions.githubusercontent.com", "can_assume", "ci-deploy")
        self.assertTrue(p["audience_only"])
        self.assertEqual(p["missing_conditions"], ["token.actions.githubusercontent.com:sub"])
        p = props("999988887777", "grants_access", "artifacts")
        self.assertEqual(p["constrained_by"], ["NetworkPerimeter"])
        self.assertEqual(p["sid"], "PartnerDeploy")
        self.assertIn("SourceVpce vpce-0a1b2c3d4e5f60718", p["satisfiable"])
        k = next(k for k in self.ours if k[1] == "data_access" and "snowflake-int" in k[0])
        self.assertEqual(self.ours[k].props["actions"], ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"])
        k = next(k for k in self.ours if k[1] == "routes_to" and k[0].endswith("tgw-rtb-0" + k[0].split("tgw-rtb-0")[-1])
                 and self.ours[k].props["destinations"] == ["10.0.0.0/22", "0.0.0.0/0"])
        self.assertTrue(k)

    def test_generic_ref_tier_b(self):
        """A model-driven row (no typed extractor) referencing a KMS key ARN and a subnet id gets references edges."""
        key = self.ix.by_type("AWS::KMS::Key")[0]
        sub = self.ix.by_type("AWS::EC2::Subnet")[0]

        class Rec:
            uid = "botocore::sqs::Queue|aws|222200000004|us-east-1|orders-q"
            type = "botocore::sqs::Queue"
            account, region, provider_id, arn, name, tags = "222200000004", "us-east-1", "orders-q", None, "orders-q", {}
            configuration = {"Attributes": {"KmsMasterKeyId": key.arn, "Notes": "x"}, "Placement": [{"SubnetId": sub.provider_id}]}
            supplementary = {}
            res = None
        ix = ResourceIndex(list(self.ix.all()) + [Rec()])
        es = GenericRefExtractor().extract(ix)
        got = {(e.dst_uid, e.evidence_pointer) for e in es}
        self.assertEqual(got, {(key.uid, "/Attributes/KmsMasterKeyId"), (sub.uid, "/Placement/0/SubnetId")})


if __name__ == "__main__":
    unittest.main(verbosity=2)
