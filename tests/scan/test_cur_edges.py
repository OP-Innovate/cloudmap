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

from cloudmap.scan.edges.base import ResourceIndex, NEW_EDGE_KINDS, load_extractors  # noqa: E402
from cloudmap.scan.edges._common import RecordView  # noqa: E402
from cloudmap.scan.edges.generic_ref import GenericRefExtractor  # noqa: E402
from cloudmap.scan.edges.network import NetworkExtractor  # noqa: E402
from cloudmap.scan.edges.outside import OutsideExtractor  # noqa: E402
from cloudmap.scan.edges.policy import PolicyExtractor  # noqa: E402
from cloudmap.scan.edges.sso import SsoExtractor  # noqa: E402
from cloudmap.scan.edges.stitch import StitchExtractor  # noqa: E402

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

    def test_listener_rules_and_address_targets(self):
        """Rules forward too (each target group once, weighted forwards included). An address target is the instance whose
        interface holds the address in the target group's VPC, else that interface; an address nobody holds gives nothing."""
        A, RG, V = "222200000005", "us-east-1", "vpc-0a1b2c3d4e5f60718"

        def rec(t, pid, cfg, arn=None, supp=None):
            return type("Rec", (), dict(uid=f"{t}|aws|{A}|{RG}|{pid}", type=t, account=A, region=RG, provider_id=pid, arn=arn,
                                        name=pid, tags={}, configuration=cfg, supplementary=supp or {}, res=None))()
        tg = {n: f"arn:aws:elasticloadbalancing:{RG}:{A}:targetgroup/{n}/0a1b" for n in ("a", "b", "c")}
        health = {"a": ["10.0.0.5"], "b": ["10.0.0.6"], "c": ["10.9.9.9"]}
        rules = {"Rules": [
            {"Priority": "1", "Actions": [{"Type": "forward", "ForwardConfig": {"TargetGroups": [
                {"TargetGroupArn": tg["a"], "Weight": 80}, {"TargetGroupArn": tg["b"], "Weight": 20}]}}]},
            {"Priority": "2", "Actions": [{"Type": "authenticate-oidc", "Order": 1}, {"Type": "forward", "Order": 2, "TargetGroupArn": tg["c"]}]},
            {"Priority": "3", "Actions": [{"Type": "forward", "TargetGroupArn": tg["a"]}]},
            {"Priority": "default", "IsDefault": True, "Actions": [{"Type": "fixed-response"}]}]}
        recs = [rec("AWS::ElasticLoadBalancingV2::Listener", "ln", {"DefaultActions": [{"Type": "fixed-response"}]}, "ln",
                    {"elbv2:DescribeRules": {"status": "ok", "value": rules}}),
                rec("AWS::EC2::Instance", "i-0a1b2c3d4e5f60718", {"InstanceId": "i-0a1b2c3d4e5f60718"}),
                rec("AWS::EC2::NetworkInterface", "eni-1", {"VpcId": V, "Attachment": {"InstanceId": "i-0a1b2c3d4e5f60718"},
                                                            "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.4"}, {"PrivateIpAddress": "10.0.0.5"}]}),
                rec("AWS::EC2::NetworkInterface", "eni-2", {"VpcId": V, "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.6"}]})]
        recs += [rec("AWS::ElasticLoadBalancingV2::TargetGroup", n, {"VpcId": V, "TargetType": "ip"}, a, {"elbv2:DescribeTargetHealth": {
            "status": "ok", "value": {"TargetHealthDescriptions": [{"Target": {"Id": ip, "Port": 8080}} for ip in health[n]]}}})
                 for n, a in tg.items()]
        got = {(e.src_uid.split("|")[-1], e.rel, e.dst_uid.split("|")[-1]): e for e in NetworkExtractor()._lb(ResourceIndex(recs))}
        self.assertEqual(set(got), {("ln", "forwards_to", "a"), ("ln", "forwards_to", "b"), ("ln", "forwards_to", "c"),
                                    ("a", "targets", "i-0a1b2c3d4e5f60718"), ("b", "targets", "eni-2")})
        self.assertEqual(got[("ln", "forwards_to", "c")].evidence_pointer[0][2],
                         "/supplementary/elbv2:DescribeRules/value/Rules/1/Actions/1/TargetGroupArn")
        e = got[("a", "targets", "i-0a1b2c3d4e5f60718")]
        self.assertEqual((e.basis, e.rule_id, e.evidence_pointer[1][0], e.evidence_pointer[1][2]),
                         ("inferred", "elbv2.ip_target_address", "third", "/configuration/PrivateIpAddresses/1/PrivateIpAddress"))


class KmsGrants(unittest.TestCase):
    def test_grantee_principals_get_grants_access(self):
        a, out = "222200000004", "999988887777"
        def rec(rtype, pid, arn=None, supp=None):
            return RecordView({"uid": f"{rtype}|aws|{a}|us-east-1|{pid}", "resource_type": rtype, "account_id": a, "region": "us-east-1",
                               "primary_id": pid, "arn": arn, "configuration": {}, "supplementary": supp or {}})
        role = rec("AWS::IAM::Role", "app", f"arn:aws:iam::{a}:role/app")
        c = {"EncryptionContextSubset": {"tenant": "cmap:redacted:v1:secret:hmac-sha256:k1:" + "0" * 32 + ":len=8-15:rule=kms.grant_encryption_context"}}
        grants = [{"GrantId": "g0", "GranteePrincipal": f"arn:aws:iam::{out}:role/etl", "Operations": ["Decrypt", "GenerateDataKey"], "Constraints": c},
                  {"GrantId": "g1", "GranteePrincipal": role.arn, "Operations": ["Decrypt"]},
                  {"GrantId": "g2", "GranteePrincipal": "rds.us-east-1.amazonaws.com", "Operations": ["Encrypt"]},      # a service: no relation
                  {"GrantId": "g3", "GranteeServicePrincipal": "dynamodb.amazonaws.com", "Operations": ["Decrypt"]},
                  {"GrantId": "g4", "GranteePrincipal": f"arn:aws:iam::{a}:root", "Operations": ["Decrypt"]}]           # own account root
        key = rec("AWS::KMS::Key", "k1", f"arn:aws:kms:us-east-1:{a}:key/k1", {"kms:ListGrants": {"status": "ok", "value": {"Grants": grants}}})
        got = {e.src_uid: e for e in PolicyExtractor().extract(ResourceIndex([role, key])) if e.rel == "grants_access"}
        self.assertEqual(sorted(got), sorted([f"AWS::Account|aws|{out}|global|{out}", role.uid]))
        e = got[f"AWS::Account|aws|{out}|global|{out}"]
        self.assertEqual((e.dst_uid, e.certainty, e.props), (key.uid, "conditional", {"via": "kms_grant", "grant_id": "g0",
                         "actions": ["kms:Decrypt", "kms:GenerateDataKey"], "constraints": c}))
        self.assertEqual(e.evidence_pointer, [("dst", key.uid, "/supplementary/kms:ListGrants/value/Grants/0")])
        self.assertEqual((got[role.uid].certainty, got[role.uid].props["actions"]), ("definite", ["kms:Decrypt"]))

    def test_a_key_policy_deny_holds_a_grant_back(self):
        a, out = "222200000004", "999988887777"
        deny = {"Sid": "OnlyOrg", "Effect": "Deny", "Principal": "*", "Action": "kms:*", "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": "o-1"}}}
        grant = {"GrantId": "g0", "GranteePrincipal": f"arn:aws:iam::{out}:role/etl", "Operations": ["Decrypt"]}
        key = RecordView({"uid": f"AWS::KMS::Key|aws|{a}|us-east-1|k1", "resource_type": "AWS::KMS::Key", "account_id": a, "region": "us-east-1",
                          "primary_id": "k1", "supplementary": {"kms:GetKeyPolicy": {"status": "ok", "value": {"Policy": {"Statement": [deny]}}},
                                                                "kms:ListGrants": {"status": "ok", "value": {"Grants": [grant]}}}})
        (e,) = [e for e in PolicyExtractor().extract(ResourceIndex([key])) if e.rel == "grants_access"]
        self.assertEqual((e.props["constrained_by"], e.props["satisfiable"], e.certainty), (["OnlyOrg"], "constrained", "conditional"))


class SsoReservedRole(unittest.TestCase):
    def test_a_longer_set_name_is_another_role(self):
        """AWSReservedSSO_<set>_<suffix>: the set Admin provisions AWSReservedSSO_Admin_<suffix>, not the role of Admin_ReadOnly."""
        def row(rtype, acct, pid, c, region="global"):
            return RecordView({"uid": f"{rtype}|aws|{acct}|{region}|{pid}", "resource_type": rtype, "account_id": acct,
                               "region": region, "primary_id": pid, "configuration": c})
        rows = []
        for name, n in (("Admin", "1"), ("Admin_ReadOnly", "2")):
            ps, role = f"arn:aws:sso:::permissionSet/ssoins-1/ps-{n}", f"AWSReservedSSO_{name}_{n * 16}"
            rows += [row("AWS::SSO::PermissionSet", "111100000000", ps, {"Name": name, "PermissionSetArn": ps}, "us-east-1"),
                     row("AWS::SSO::Assignment", "111100000000", n, {"AccountId": "222200000005", "PermissionSetArn": ps}, "us-east-1"),
                     row("AWS::IAM::Role", "222200000005", role, {"RoleName": role, "Path": "/aws-reserved/sso.amazonaws.com/"})]
        got = sorted((e.src_uid[-1], e.dst_uid.rsplit("|", 1)[1]) for e in SsoExtractor().extract(ResourceIndex(rows))
                     if e.rel == "provisions")
        self.assertEqual(got, [("1", "AWSReservedSSO_Admin_" + "1" * 16), ("2", "AWSReservedSSO_Admin_ReadOnly_" + "2" * 16)])


if __name__ == "__main__":
    unittest.main(verbosity=2)
