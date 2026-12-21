"""Links W2 (links.md §2 items 2-5): AZ ID join, owner precedence, placeholder classes, labels. Pure and offline:
hand-made records over a ResourceIndex, no AWS."""
from __future__ import annotations

import json
import unittest

import test_cur__driver  # noqa: F401  (fake creds + sys.path)

from cloudmap.scan.edges import xaccount  # noqa: E402
from cloudmap.scan.edges._common import mkuid  # noqa: E402
from cloudmap.scan.edges.base import ResourceIndex, merge_edge  # noqa: E402
from cloudmap.scan.edges.generic_ref import GenericRefExtractor  # noqa: E402
from cloudmap.scan.edges.outside import OutsideExtractor  # noqa: E402
from cloudmap.scan.edges.policy import PolicyExtractor  # noqa: E402
from cloudmap.scan.edges.unresolved import UnresolvedExtractor  # noqa: E402
from cloudmap import scan as _scan  # noqa: E402,F401
from cloudmap.scan import labels as L  # noqa: E402

A, B, C, ORG_ONLY, OUT = "111111111111", "222222222222", "333333333333", "444444444444", "999999999999"


class Rec:
    def __init__(self, rtype, acct, pid, cfg=None, region="us-east-1", arn=None, tags=None, supp=None, name=None):
        self.type, self.account, self.region, self.provider_id = rtype, acct, region, pid
        self.uid = mkuid(rtype, acct, region, pid)
        self.arn, self.name, self.tags = arn, name, tags or {}
        self.configuration, self.supplementary = cfg or {}, supp or {}
        self.res = type("R", (), {"attrs": None, "availability_zone": None, "field_status": None})()
        self.src_ukey, self.src_ptr, self.failed = "u1", "/x", {}


def ix_of(*recs, read=lambda a, r, svc, op: True):
    """read: which listings completed (default: all). read=None -> nothing known (a bare index)."""
    ix = ResourceIndex(list(recs))
    ix.coverage = read
    return ix


def acct_rec(a, name=None):
    return Rec("AWS::Organizations::Account", A, a, {"Id": a}, region="global", name=name)   # held by the management account


class AzIdJoin(unittest.TestCase):
    def test_join_by_id_never_by_name(self):
        # both accounts call a different physical zone "us-east-1a"
        sa = Rec("AWS::EC2::Subnet", A, "subnet-a", {"AvailabilityZone": "us-east-1a", "AvailabilityZoneId": "use1-az1"})
        sb = Rec("AWS::EC2::Subnet", B, "subnet-b", {"AvailabilityZone": "us-east-1a", "AvailabilityZoneId": "use1-az2"})
        ia = Rec("AWS::EC2::Instance", A, "i-a", {"Placement": {"AvailabilityZone": "us-east-1a"}})
        ib = Rec("AWS::EC2::Instance", B, "i-b", {"Placement": {"AvailabilityZone": "us-east-1a"}})
        ic = Rec("AWS::EC2::Instance", C, "i-c", {"Placement": {"AvailabilityZone": "us-east-1a"}})   # no map: no guess
        j = xaccount.az_join(ix_of(sa, sb, ia, ib, ic))
        self.assertEqual(j, {"use1-az1": sorted([sa.uid, ia.uid]), "use1-az2": sorted([sb.uid, ib.uid])})


class OwnerPrecedence(unittest.TestCase):
    def test_one_canonical_row_with_conflicts_and_provenance(self):
        arn = f"arn:aws:ec2:us-east-1:{A}:subnet/subnet-1"
        own = Rec("AWS::EC2::Subnet", A, "subnet-1", {"OwnerId": A, "State": "available", "CidrBlock": "10.0.0.0/24"}, arn=arn)
        view = Rec("AWS::EC2::Subnet", B, "subnet-1", {"OwnerId": A, "State": "pending", "CidrBlock": "10.0.0.0/24"}, arn=arn)
        other = Rec("AWS::EC2::Subnet", B, "subnet-2", {"OwnerId": B}, arn=None)
        kept, obs = xaccount.split({r.uid: r for r in (own, view, other)})
        self.assertEqual(sorted(kept), sorted([own.uid, other.uid]))
        self.assertEqual(len(obs), 1)
        o = obs[0]
        self.assertEqual((o["uid"], o["observer_account"], o["observer_uid"]), (own.uid, B, view.uid))
        self.assertEqual(o["conflicts"], {"State": {"owner": "available", "observer": "pending"}})
        self.assertEqual((o["call"], o["pointer"]), ("u1", "/x"))

    def test_no_owner_row_keeps_every_view(self):
        arn = f"arn:aws:ec2:us-east-1:{C}:subnet/subnet-9"      # owner C was not scanned
        a = Rec("AWS::EC2::Subnet", A, "subnet-9", {}, arn=arn)
        b = Rec("AWS::EC2::Subnet", B, "subnet-9", {}, arn=arn)
        kept, obs = xaccount.split({a.uid: a, b.uid: b})
        self.assertEqual((len(kept), obs), (2, []))


def placeholders(ix):
    es = list(UnresolvedExtractor().extract(ix))
    return es, {p["uid"]: p for p in OutsideExtractor(aws_ranges=[]).placeholders(ix, es)}


class PlaceholderClasses(unittest.TestCase):
    """One fixture per class: edge dst_class, placeholder reason, and the takeover flag where it applies."""

    def one(self, ix, rel):
        es, phs = placeholders(ix)
        e = next(e for e in es if e.rel == rel)
        return e, phs[e.src_uid if e.rel == "can_assume" else e.dst_uid]

    def sg(self, acct):
        return Rec("AWS::EC2::SecurityGroup", A, "sg-1", {"IpPermissions": [{"UserIdGroupPairs": [{"GroupId": "sg-gone", "UserId": acct}]}]})

    def test_dangling_sg_is_takeover_candidate(self):
        e, ph = self.one(ix_of(acct_rec(A), self.sg(A)), "sg_ingress_from")
        self.assertEqual((e.dst_class, ph["reason"], e.props["takeover_candidate"]), ("dangling", "dangling", True))

    def test_dangling_bucket(self):
        t = Rec("AWS::CloudTrail::Trail", A, "t", {"S3BucketName": "gone-bucket"})
        e, ph = self.one(ix_of(acct_rec(A), t, Rec("AWS::S3::Bucket", A, "other")), "delivers_to")
        self.assertEqual((e.dst_class, ph["reason"], e.props["takeover_candidate"]), ("dangling", "dangling", True))

    def test_bucket_not_flagged_when_s3_was_not_read(self):
        t = Rec("AWS::CloudTrail::Trail", A, "t", {"S3BucketName": "x"})
        self.assertEqual(list(UnresolvedExtractor().extract(ix_of(acct_rec(A), t))), [])

    def test_sg_listing_denied_claims_nothing(self):
        for read in (None, lambda a, r, svc, op: op != "DescribeSecurityGroups"):
            e, ph = self.one(ix_of(acct_rec(A), self.sg(A), read=read), "sg_ingress_from")
            self.assertEqual((ph["reason"], e.props["resolution"]), ("not_enumerable", "unknown: not read"))
            self.assertNotIn("takeover_candidate", e.props)
        # complete in another Region only: still unknown for this one
        e, _ = self.one(ix_of(acct_rec(A), self.sg(A), read=lambda a, r, svc, op: r != "us-east-1"), "sg_ingress_from")
        self.assertNotIn("takeover_candidate", e.props)

    def test_bucket_needs_every_org_listing(self):
        t = Rec("AWS::CloudTrail::Trail", A, "t", {"S3BucketName": "gone-bucket"})
        base = (acct_rec(A), acct_rec(B), t, Rec("AWS::S3::Bucket", A, "other"))
        for read in (None, lambda a, r, svc, op: not (op == "ListBuckets" and a == B)):
            e, ph = self.one(ix_of(*base, read=read), "delivers_to")
            self.assertEqual((ph["reason"], e.props["resolution"]), ("not_enumerable", "unknown: not read"))
            self.assertNotIn("takeover_candidate", e.props)
        e, _ = self.one(ix_of(*base), "delivers_to")
        self.assertEqual(e.props["claim"], "not owned by any organization account")

    def test_principal_needs_every_role_listing_and_never_aidas(self):
        def role(val):
            trust = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": val}, "Action": "sts:AssumeRole"}]}
            return Rec("AWS::IAM::Role", A, "r", {"RoleId": "AROALIVE12345678901", "AssumeRolePolicyDocument": trust})
        gone = role("AROAEXAMPLE1234567890")
        for read in (None, lambda a, r, svc, op: not (svc == "iam" and a == B)):
            e, ph = self.one(ix_of(acct_rec(A), acct_rec(B), gone, read=read), "can_assume")
            self.assertEqual((ph["reason"], e.props["resolution"]), ("not_enumerable", "unknown: not read"))
        e, ph = self.one(ix_of(acct_rec(A), acct_rec(B), role("AIDAEXAMPLE1234567890")), "can_assume")
        self.assertEqual(ph["reason"], "not_enumerable")

    def test_ledger_coverage(self):
        from cloudmap.scan.edges.base import ledger_coverage
        U = lambda **k: type("U", (), {**dict(account_id=A, region="us-east-1", service="ec2", operation="DescribeSecurityGroups",
                                              state="done", outcome="ok", absent=False, attempts=[]), **k})()
        cov = ledger_coverage({"1": U(), "2": U(outcome="denied")})
        self.assertFalse(cov(A, "us-east-1", "ec2", "DescribeSecurityGroups"))
        self.assertTrue(ledger_coverage({"1": U()})(A, "us-east-1", "ec2", "DescribeSecurityGroups"))
        self.assertFalse(ledger_coverage({"1": U()})(A, "eu-west-1", "ec2", "DescribeSecurityGroups"))   # never asked
        self.assertFalse(ledger_coverage({"1": U(attempts=[{"truncated": "page_cap"}])})(A, None, "ec2", "DescribeSecurityGroups"))
        self.assertFalse(ledger_coverage({"1": U(state="skipped")})(A, None, "ec2", "DescribeSecurityGroups"))

    def test_other_account(self):
        e, ph = self.one(ix_of(acct_rec(A), acct_rec(ORG_ONLY), self.sg(ORG_ONLY)), "sg_ingress_from")
        self.assertEqual((e.dst_class, ph["reason"], ph["dst_class"]), ("other_account", "other_account_unscanned", "other_account"))

    def test_outside_party(self):
        e, ph = self.one(ix_of(acct_rec(A), self.sg(OUT)), "sg_ingress_from")
        self.assertEqual((e.dst_class, ph["reason"]), ("outside_org", "outside_org"))
        self.assertNotIn("takeover_candidate", e.props)

    def test_deleted_principal(self):
        trust = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "AROAEXAMPLE1234567890"}, "Action": "sts:AssumeRole"}]}
        role = Rec("AWS::IAM::Role", A, "r", {"RoleId": "AROALIVE12345678901", "AssumeRolePolicyDocument": trust})
        e, ph = self.one(ix_of(acct_rec(A), role), "can_assume")
        self.assertEqual((e.dst_class, ph["reason"]), ("deleted_principal_id", "deleted_principal_id"))
        live = Rec("AWS::IAM::Role", A, "r2", {"RoleId": "AROAEXAMPLE1234567890", "AssumeRolePolicyDocument": {}})
        self.assertEqual(list(UnresolvedExtractor().extract(ix_of(acct_rec(A), role, live))), [])   # id resolves: no placeholder

    def test_aws_managed(self):
        role = Rec("AWS::IAM::Role", A, "r", {"AttachedManagedPolicies": [
            {"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}, {"PolicyArn": f"arn:aws:iam::{A}:policy/mine"}]})
        es, phs = placeholders(ix_of(acct_rec(A), role))
        self.assertEqual([(e.rel, e.dst_class) for e in es], [("has_managed_policy", "aws_managed")])
        self.assertEqual(phs[es[0].dst_uid]["reason"], "aws_managed")

    def test_service_principal_stays_with_policy_extractor(self):
        from cloudmap.scan.edges.policy import PolicyExtractor
        trust = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
        ix = ix_of(acct_rec(A), Rec("AWS::IAM::Role", A, "r", {"AssumeRolePolicyDocument": trust}, arn=f"arn:aws:iam::{A}:role/r"))
        es = list(PolicyExtractor().extract(ix))
        phs = {p["uid"]: p for p in OutsideExtractor(aws_ranges=[]).placeholders(ix, es)}
        self.assertEqual({p["reason"] for p in phs.values()}, {"service_principal"})


class RepeatedRelations(unittest.TestCase):
    """Two statements naming one party are one edge row: the weakest statement wins (engine/scan.py build_edges)."""

    @staticmethod
    def edges(*recs):
        out = {}
        for e in PolicyExtractor().extract(ix_of(acct_rec(A), *recs)):
            k = (e.src_uid.split("|")[-1], e.rel, e.dst_uid.split("|")[-1])
            out[k] = merge_edge(out[k], e) if k in out else e
        return out

    def test_trust_external_id_survives_only_when_every_statement_asks_it(self):
        who, ext = {"AWS": f"arn:aws:iam::{OUT}:root"}, {"StringEquals": {"sts:ExternalId": "x"}}
        trust = {"Statement": [{"Effect": "Allow", "Principal": who, "Action": "sts:AssumeRole", "Condition": ext},
                               {"Effect": "Allow", "Principal": who, "Action": "sts:AssumeRole"}]}
        role = Rec("AWS::IAM::Role", A, "r", {"AssumeRolePolicyDocument": trust}, arn=f"arn:aws:iam::{A}:role/r")
        e = self.edges(role)[(OUT, "can_assume", "r")]
        self.assertEqual((e.props["external_id"], e.props["conditions"], e.certainty), (False, {}, "definite"))
        self.assertEqual(trust["Statement"][0]["Condition"], ext, "the scanned policy is not changed")
        trust["Statement"][1]["Condition"] = {**ext, "Bool": {"aws:MultiFactorAuthPresent": "true"}}
        e = self.edges(role)[(OUT, "can_assume", "r")]
        self.assertEqual((e.props["external_id"], e.props["conditions"], e.certainty), (True, ext, "conditional"))

    def test_oidc_weakness_of_any_statement_stays(self):
        h, arn = "token.actions.githubusercontent.com", f"arn:aws:iam::{A}:oidc-provider/token.actions.githubusercontent.com"
        idp = Rec("AWS::IAM::OIDCProvider", A, arn, {}, region="global", arn=arn)
        st = lambda c: {"Effect": "Allow", "Principal": {"Federated": arn}, "Action": "sts:AssumeRoleWithWebIdentity",
                        "Condition": {"StringEquals": c}}
        trust = {"Statement": [st({f"{h}:aud": "sts.amazonaws.com", f"{h}:sub": "repo:o/r:*"}), st({f"{h}:aud": "sts.amazonaws.com"})]}
        role = Rec("AWS::IAM::Role", A, "ci", {"AssumeRolePolicyDocument": trust}, arn=f"arn:aws:iam::{A}:role/ci")
        p = next(e for k, e in self.edges(idp, role).items() if k[1:] == ("can_assume", "ci")).props
        self.assertEqual((p.get("audience_only"), p.get("missing_conditions")), (True, [f"{h}:sub"]))

    def test_bucket_grant_is_the_union_of_its_statements(self):
        who = {"AWS": f"arn:aws:iam::{OUT}:root"}
        pol = {"Statement": [{"Sid": "List", "Effect": "Allow", "Principal": who, "Action": "s3:ListBucket"},
                             {"Sid": "Write", "Effect": "Allow", "Principal": who, "Action": ["s3:PutObject", "s3:DeleteObject"]}]}
        b = Rec("AWS::S3::Bucket", A, "b", {"Name": "b"}, arn="arn:aws:s3:::b", supp={"s3:GetBucketPolicy": {"status": "ok", "value": {"Policy": pol}}})
        p = self.edges(b)[(OUT, "grants_access", "b")].props
        self.assertEqual((p["actions"], p["sid"]), (["s3:ListBucket", "s3:PutObject", "s3:DeleteObject"], ["List", "Write"]))

    def test_key_policy_and_kms_grants_are_one_row(self):
        c = {"EncryptionContextSubset": {"tenant": "t1"}, "SourceArn": f"arn:aws:rds:us-east-1:{A}:db:orders"}
        grants = [{"GrantId": f"g{i}", "GranteePrincipal": f"arn:aws:iam::{OUT}:role/etl", "Operations": ["Decrypt", "GenerateDataKey"],
                   "Constraints": c} for i in range(3)]
        pol = {"Statement": [{"Sid": "Partner", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUT}:root"}, "Action": "kms:Decrypt"}]}

        def key(**supp):
            return Rec("AWS::KMS::Key", A, "k", {}, supp={"kms:ListGrants": {"status": "ok", "value": {"Grants": grants}}, **supp})
        e = self.edges(key())[(OUT, "grants_access", "k")]
        self.assertEqual((e.props["grant_id"], e.props["constraints"], e.certainty), ("g0", c, "conditional"), "the first id; equal constraints stay")
        e = self.edges(key(**{"kms:GetKeyPolicy": {"status": "ok", "value": {"Policy": pol}}}))[(OUT, "grants_access", "k")]
        self.assertEqual((e.props["actions"], e.props["grant_id"], e.certainty), (["kms:Decrypt", "kms:GenerateDataKey"], "g0", "definite"))
        self.assertNotIn("constraints", e.props, "the key policy names the party with no constraint")
        grants[:] = [dict(grants[0], GrantId=g, Constraints={"EncryptionContextEquals": eq}) for g, eq in
                     (("g0", {"tenant": "t1", "env": "prod"}), ("g1", {"tenant": "t1"}))]
        self.assertFalse(self.edges(key())[(OUT, "grants_access", "k")].props.get("constraints"), "an exact context has no weaker part")

    def test_a_not_action_list_keeps_what_no_other_statement_allows(self):
        who = {"AWS": f"arn:aws:iam::{OUT}:root"}
        sts = [{"Sid": "Get", "Effect": "Allow", "Principal": who, "Action": "s3:GetObject"},
               {"Sid": "AllButDelete", "Effect": "Allow", "Principal": who, "NotAction": "s3:Delete*"}]

        def props():
            pol = {"s3:GetBucketPolicy": {"status": "ok", "value": {"Policy": {"Statement": sts}}}}
            return self.edges(Rec("AWS::S3::Bucket", A, "b", {}, arn="arn:aws:s3:::b", supp=pol))[(OUT, "grants_access", "b")].props
        self.assertEqual((props()["actions"], props()["not_actions"]), (["s3:GetObject", "*"], ["s3:Delete*"]))
        sts.append({"Sid": "Del", "Effect": "Allow", "Principal": who, "Action": "s3:DeleteObject"})
        self.assertNotIn("not_actions", props(), "another statement allows a deletion")
        sts[-1]["Action"] = "s3:Get*"
        self.assertEqual(props()["not_actions"], ["s3:Delete*"], "s3:Get* names no deletion")
        sts[-1]["Action"] = "s3:*Object"
        self.assertNotIn("not_actions", props(), "s3:*Object takes in s3:DeleteObject")

    def test_every_statement_held_back_keeps_every_deny(self):
        who = {"AWS": f"arn:aws:iam::{OUT}:root"}

        def deny(sid, action, vpce):
            return {"Sid": sid, "Effect": "Deny", "Principal": "*", "Action": action, "Condition": {"StringNotEquals": {"aws:SourceVpce": vpce}}}
        pol = {"Statement": [{"Sid": "R", "Effect": "Allow", "Principal": who, "Action": "s3:GetObject"}, deny("DR", "s3:GetObject", "vpce-a"),
                             {"Sid": "W", "Effect": "Allow", "Principal": who, "Action": "s3:PutObject"}, deny("DW", "s3:PutObject", "vpce-b")]}
        b = Rec("AWS::S3::Bucket", A, "b", {}, arn="arn:aws:s3:::b", supp={"s3:GetBucketPolicy": {"status": "ok", "value": {"Policy": pol}}})
        e = self.edges(b)[(OUT, "grants_access", "b")]
        self.assertEqual((e.props["constrained_by"], e.props["satisfiable"], e.certainty), (["DR", "DW"], "constrained", "conditional"))


class NotActionStatements(unittest.TestCase):
    """A NotAction statement allows everything but its list: actions ['*'] plus not_actions, never an empty list."""
    BKT = "arn:aws:s3:::data-bkt"

    @staticmethod
    def edges(*recs):
        from cloudmap.scan.edges.policy import PolicyExtractor
        return {(e.rel, e.src_uid.split("|")[-1], e.dst_uid.split("|")[-1]): e for e in PolicyExtractor().extract(ix_of(acct_rec(A), *recs))}

    def role(self, name, inline=(), trust=None):
        trust = trust or [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]
        return Rec("AWS::IAM::Role", A, name, {"AssumeRolePolicyDocument": {"Statement": trust},
                                               "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": {"Statement": list(inline)}}]},
                   region="global", arn=f"arn:aws:iam::{A}:role/{name}")

    def bucket(self, *sts):
        return Rec("AWS::S3::Bucket", A, "data-bkt", {}, arn=self.BKT, supp={"s3:GetBucketPolicy": {
            "status": "ok", "value": {"Policy": json.dumps({"Statement": list(sts)})}}})

    def test_resource_policy(self):
        partner = {"AWS": f"arn:aws:iam::{OUT}:root"}
        allow = {"Sid": "G", "Effect": "Allow", "Principal": partner, "NotAction": "s3:Delete*", "Resource": self.BKT + "/*"}

        def deny(**k):
            return {"Sid": "P", "Effect": "Deny", "Principal": "*", "Resource": self.BKT + "/*", **k,
                    "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-0123456789abcdef0"}}}
        e = self.edges(self.bucket(allow))[("grants_access", OUT, "data-bkt")]
        self.assertEqual((e.props["actions"], e.props["not_actions"], e.certainty), (["*"], ["s3:Delete*"], "definite"))
        for nothing in ("*", "s3:*", ["s3:*", "kms:*"]):        # leaves out every action a bucket has: it allows nothing
            self.assertNotIn(("grants_access", OUT, "data-bkt"), self.edges(self.bucket(dict(allow, NotAction=nothing))))
        e = self.edges(self.bucket(allow, deny(Action="s3:*")))[("grants_access", OUT, "data-bkt")]
        self.assertEqual((e.props["constrained_by"], e.certainty), (["P"], "conditional"))
        e = self.edges(self.bucket(allow, deny(Action="s3:DeleteObject")))[("grants_access", OUT, "data-bkt")]
        self.assertNotIn("constrained_by", e.props, "the Deny only covers what the Allow leaves out")
        get = dict(allow, Action="s3:GetObject")
        del get["NotAction"]
        e = self.edges(self.bucket(get, deny(NotAction="s3:GetObject")))[("grants_access", OUT, "data-bkt")]
        self.assertNotIn("constrained_by", e.props, "the Deny spares what the Allow gives")
        e = self.edges(self.bucket(allow, deny(NotAction="s3:GetObject")))[("grants_access", OUT, "data-bkt")]
        self.assertEqual((e.props["constrained_by"], e.certainty), (["P"], "conditional"), "the Deny spares less than the Allow gives")

    def test_trust(self):
        trust = [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUT}:root"}, "NotAction": "sts:TagSession"}]
        e = self.edges(self.role("t", trust=trust))[("can_assume", OUT, "t")]
        self.assertEqual((e.props["action"], e.props["not_actions"]), ("*", ["sts:TagSession"]))
        for left_out in ("sts:*", "sts:AssumeRole"):        # an account assumes a role with AssumeRole only
            trust[0]["NotAction"] = left_out
            self.assertNotIn(("can_assume", OUT, "t"), self.edges(self.role("t", trust=trust)))
        saml = f"arn:aws:iam::{A}:saml-provider/idp"
        idp = Rec("AWS::IAM::SAMLProvider", A, saml, {}, region="global", arn=saml)
        for left_out, drawn in (("sts:AssumeRoleWithSAML", False), ("sts:AssumeRoleWithWebIdentity", True)):
            fed = [{"Effect": "Allow", "Principal": {"Federated": saml}, "NotAction": left_out}]
            self.assertEqual(("can_assume", saml, "t") in self.edges(idp, self.role("t", trust=fed)), drawn, left_out)

    def test_identity(self):
        b = Rec("AWS::S3::Bucket", A, "data-bkt", {}, arn=self.BKT)
        es = self.edges(b, self.role("svc"), self.role("admin"),
                        self.role("power", [{"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"}]),
                        self.role("nos3", [{"Effect": "Allow", "NotAction": "s3:*", "Resource": ["*", self.BKT]}]),
                        self.role("data", [{"Effect": "Allow", "NotAction": "iam:*", "Resource": self.BKT + "/*"}]),
                        self.role("pass", [{"Effect": "Allow", "Action": "iam:PassRole", "NotResource": f"arn:aws:iam::{A}:role/admin"}]))
        passes = sorted(k[1:] for k in es if k[0] == "can_pass_role")
        self.assertIn(("nos3", "svc"), passes)
        self.assertNotIn("power", [s for s, _ in passes], "NotAction iam:* leaves iam:PassRole out")
        self.assertEqual([d for s, d in passes if s == "pass"], ["data", "nos3", "power", "svc"], "NotResource spares admin")
        self.assertEqual(es[("data_access", "data", "data-bkt")].props, {"actions": ["*"], "not_actions": ["iam:*"]})
        self.assertNotIn(("data_access", "nos3", "data-bkt"), es, "NotAction s3:* gives nothing on a bucket")

    def test_identity_statements_merge_as_a_bucket_policy_does(self):
        b = Rec("AWS::S3::Bucket", A, "data-bkt", {}, arn=self.BKT)
        nd = {"Effect": "Allow", "NotAction": "s3:Delete*", "Resource": self.BKT + "/*"}
        es = self.edges(b, *(self.role(a, [nd, {"Effect": "Allow", "Action": f"s3:{a}", "Resource": self.BKT + "/*"}])
                             for a in ("GetObject", "DeleteObject")))
        self.assertEqual(es[("data_access", "GetObject", "data-bkt")].props, {"actions": ["*", "s3:GetObject"], "not_actions": ["s3:Delete*"]})
        self.assertEqual(es[("data_access", "DeleteObject", "data-bkt")].props, {"actions": ["*", "s3:DeleteObject"]})

    def test_wildcards_inside_actions_and_arns(self):
        mine = [{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:root"}, "Action": "sts:AssumeRole"}]     # no service: not passable
        es = self.edges(self.role("svc-a"), self.role("admin"),
                        self.role("p1", [{"Effect": "Allow", "Action": "iam:Pass*", "Resource": "arn:aws:iam::*:role/svc-*"}], trust=mine),
                        self.role("p2", [{"Effect": "Allow", "Action": "iam:*Role", "NotResource": "arn:aws:iam::*:role/admin"}], trust=mine),
                        self.role("t", trust=[{"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUT}:root"}, "Action": "sts:Assume*"}]))
        self.assertEqual(sorted(k[1:] for k in es if k[0] == "can_pass_role"), [("p1", "svc-a"), ("p2", "svc-a")])
        self.assertIn(("can_assume", OUT, "t"), es)


class TierBResourcePolicies(unittest.TestCase):
    """SQS, SNS and ECR policies on Tier B rows give the grants_access a bucket policy gives; everyone ("*") gives none."""

    def test_queue_topic_repository(self):
        from cloudmap.scan.edges.policy import PolicyExtractor

        def doc(*sts):
            return json.dumps({"Version": "2012-10-17", "Statement": list(sts)})
        role = Rec("AWS::IAM::Role", A, "app", {}, region="global", arn=f"arn:aws:iam::{A}:role/app")
        q = Rec("AWS::SQS::Queue", A, "q", {"GetQueueAttributes": {"Attributes": {"Policy": doc(
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUT}:root"}, "Action": "sqs:SendMessage"},
            {"Effect": "Allow", "Principal": {"AWS": role.arn}, "Action": "sqs:ReceiveMessage"},
            {"Effect": "Allow", "Principal": "*", "Action": "sqs:GetQueueUrl"})}}})
        t = Rec("AWS::SNS::Topic", A, "t", {"GetTopicAttributes": {"Attributes": {"Policy": doc(     # AWS's default topic policy names no one
            {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "SNS:Publish", "Condition": {"StringEquals": {"AWS:SourceOwner": A}}},
            {"Effect": "Allow", "Principal": {"AWS": OUT}, "Action": "sns:Subscribe"})}}})
        r = Rec("AWS::ECR::Repository", A, "r", {"GetRepositoryPolicy": {"policyText": doc(
            {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUT}:role/ci"}, "Action": "ecr:BatchGetImage"})}})
        ix = ix_of(acct_rec(A), role, q, t, r)
        es = [e for e in PolicyExtractor().extract(ix) if e.rel == "grants_access"]
        out = mkuid("AWS::Account", OUT, "global", OUT)
        self.assertEqual({(e.src_uid, e.dst_uid, e.props["via"]) for e in es},
                         {(out, q.uid, "queue_policy"), (role.uid, q.uid, "queue_policy"), (out, t.uid, "topic_policy"),
                          (out, r.uid, "repository_policy")})
        self.assertEqual(next(e for e in es if e.dst_uid == r.uid).evidence_pointer,
                         [("dst", r.uid, "/configuration/GetRepositoryPolicy/policyText")])
        self.assertEqual({p["reason"] for p in OutsideExtractor(aws_ranges=[]).placeholders(ix, es)}, {"outside_org"})

    def test_an_odd_statement_costs_its_own_document_only(self):
        ok = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUT}:root"}, "Action": "sqs:SendMessage"}
        odd = dict(ok, Principal={"AWS": 999999999999})        # a number: AWS refuses it, moto keeps it

        def q(name, *sts):
            return Rec("AWS::SQS::Queue", A, name, {"GetQueueAttributes": {"Attributes": {"Policy": json.dumps({"Statement": list(sts)})}}})
        es = PolicyExtractor().extract(ix_of(acct_rec(A), q("odd", ok, odd), q("good", ok)))
        self.assertEqual([e.dst_uid.split("|")[-1] for e in es if e.rel == "grants_access"], ["good"])


class BucketAcl(unittest.TestCase):
    """Bucket ACL grants: a canonical id names an account only through that account's own bucket ACL owner."""
    CA, CB, CX = "a" * 64, "b" * 64, "c" * 64

    def bucket(self, acct, name, owner, grants, own="ObjectWriter", status="ok"):
        supp = {"s3:GetBucketAcl": {"status": status, **({"value": {"Owner": {"ID": owner}, "Grants": grants}} if status == "ok" else {})},
                "s3:GetBucketOwnershipControls": {"status": "ok", "value": {"OwnershipControls": {"Rules": [{"ObjectOwnership": own}]}}}}
        return Rec("AWS::S3::Bucket", acct, name, {"Name": name}, region="global", arn=f"arn:aws:s3:::{name}", supp=supp)

    def edges(self, *recs):
        from cloudmap.scan.edges.policy import PolicyExtractor
        return [e for e in PolicyExtractor().extract(ix_of(*recs)) if e.rel == "grants_access"]

    def test_grant_to_another_scanned_account_only(self):
        g = lambda gid, perm, **k: {"Grantee": {"Type": "CanonicalUser", "ID": gid, **k}, "Permission": perm}   # noqa: E731
        grants = [g(self.CA, "FULL_CONTROL"), g(self.CB, "READ"), g(self.CB, "WRITE"), g(self.CX, "READ"),
                  {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"},
                  {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/s3/LogDelivery"}, "Permission": "WRITE"}]
        a, b = self.bucket(A, "shared", self.CA, grants), self.bucket(B, "theirs", self.CB, [g(self.CB, "FULL_CONTROL")])
        (e,) = self.edges(acct_rec(A), acct_rec(B), a, b)
        self.assertEqual((e.src_uid, e.dst_uid), (acct_rec(B).uid, a.uid))
        self.assertEqual(e.props, {"via": "bucket_acl", "permissions": ["READ", "WRITE"], "actions": ["s3:ListBucket", "s3:PutObject"]})
        self.assertEqual([p for _, _, p in e.evidence_pointer], ["/supplementary/s3:GetBucketAcl/value/Grants/1",
                                                                "/supplementary/s3:GetBucketAcl/value/Grants/2"])

    def test_a_bucket_policy_deny_holds_an_acl_grant_back(self):
        a = self.bucket(A, "shared", self.CA, [{"Grantee": {"Type": "CanonicalUser", "ID": self.CB}, "Permission": "WRITE"}])
        a.supplementary["s3:GetBucketPolicy"] = {"status": "ok", "value": {"Policy": json.dumps({"Statement": [
            {"Sid": "Perimeter", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-1"}}}]})}}
        (e,) = self.edges(acct_rec(A), acct_rec(B), a, self.bucket(B, "theirs", self.CB, []))
        self.assertEqual((e.props["constrained_by"], e.props["satisfiable"], e.certainty),
                         (["Perimeter"], "dormant: perimeter requires SourceVpce vpce-1", "conditional"))

    def test_acls_off_or_unread_give_nothing(self):
        grant = [{"Grantee": {"Type": "CanonicalUser", "ID": self.CB}, "Permission": "READ"}]
        theirs = self.bucket(B, "theirs", self.CB, [])
        self.assertEqual(self.edges(acct_rec(A), acct_rec(B), theirs, self.bucket(A, "x", self.CA, grant, own="BucketOwnerEnforced")), [])
        self.assertEqual(self.edges(acct_rec(A), acct_rec(B), theirs, self.bucket(A, "x", self.CA, grant, status="denied")), [])
        own = [{"Grantee": {"Type": "CanonicalUser", "ID": self.CA}, "Permission": "FULL_CONTROL"}]     # moto: one owner id in every account
        self.assertEqual(self.edges(acct_rec(A), acct_rec(B), self.bucket(A, "x", self.CA, own), self.bucket(B, "y", self.CA, own)), [])


class GenericRefTyped(unittest.TestCase):
    def test_spec_types_with_declared_edges_are_typed(self):
        class Spec:
            type, edges = "AWS::SQS::Queue", [{"ref": "/x", "rel": "r"}]

        class Quiet:
            type, edges = "AWS::SNS::Topic", []
        g = GenericRefExtractor()
        g._spec_typed = {s.type for s in (Spec, Quiet) if s.edges}
        self.assertIn("AWS::SQS::Queue", g._typed())
        self.assertNotIn("AWS::SNS::Topic", g._typed())
        sub = Rec("AWS::EC2::Subnet", A, "subnet-0123456789abcdef0")
        q = Rec("AWS::SQS::Queue", A, "q", {"S": sub.provider_id})
        self.assertEqual(g.extract(ix_of(sub, q)), [])
        g._spec_typed = set()
        self.assertEqual(len(g.extract(ix_of(sub, q))), 1)


def labels(*recs, org=None):
    return L.compute(ix_of(*recs), org).labels


def named(ls, label):
    return [x for x in ls if x[0] == label]


class ConsoleFingerprints(unittest.TestCase):
    def sg(self, name, desc="x", acct=A, vpc="vpc-1"):
        return Rec("AWS::EC2::SecurityGroup", acct, "sg-" + name, {"GroupName": name, "Description": desc, "VpcId": vpc})

    def test_launch_wizard(self):
        full = self.sg("launch-wizard-2", "launch-wizard-2 created 2024-05-01T10:00:00.000Z")
        bare = self.sg("launch-wizard-3")
        neg = self.sg("web-launch-wizard")
        ls = labels(full, bare, neg)
        self.assertEqual(named(ls[full.uid], "clickops:launch_wizard")[0][1], "definitive")
        h = named(ls[bare.uid], "clickops:launch_wizard")[0]
        self.assertEqual(h[1], "hint")                         # a name pattern alone is only a hint
        self.assertEqual(h[3]["pointer"], "/configuration/GroupName")
        self.assertEqual(named(ls[neg.uid], "clickops:launch_wizard"), [])

    def test_rds_ec2_pair(self):
        r = self.sg("rds-ec2-1", "Security group attached to instance db to allow EC2 instances to connect")
        e = self.sg("ec2-rds-1", "Security group attached to instance i-1 to allow the instance to connect to db")
        lone = self.sg("rds-ec2-7", "mine", vpc="vpc-2")
        other_vpc = self.sg("ec2-rds-7", "Security group attached to x", vpc="vpc-3")
        neg = self.sg("rds-ec2-prod")
        ls = labels(r, e, lone, other_vpc, neg)
        self.assertEqual(named(ls[r.uid], "clickops:rds_ec2_pair")[0][1], "definitive")
        self.assertEqual(named(ls[e.uid], "clickops:rds_ec2_pair")[0][1], "definitive")
        self.assertEqual(named(ls[lone.uid], "clickops:rds_ec2_pair")[0][1], "hint")
        self.assertEqual(named(ls[neg.uid], "clickops:rds_ec2_pair"), [])

    def test_lambda_role(self):
        role = Rec("AWS::IAM::Role", A, "fn1-role-ab12cd34", {"RoleName": "fn1-role-ab12cd34", "Path": "/service-role/"},
                   arn=f"arn:aws:iam::{A}:role/service-role/fn1-role-ab12cd34")
        fn = Rec("AWS::Lambda::Function", A, "fn1", {"FunctionName": "fn1", "Role": role.arn})
        stray = Rec("AWS::IAM::Role", A, "x-role-ab12cd34", {"RoleName": "x-role-ab12cd34"}, arn=f"arn:aws:iam::{A}:role/x-role-ab12cd34")
        neg = Rec("AWS::IAM::Role", A, "deployer", {"RoleName": "deployer"}, arn=f"arn:aws:iam::{A}:role/deployer")
        ls = labels(role, fn, stray, neg)
        self.assertEqual(named(ls[role.uid], "clickops:lambda_console_role")[0][1], "definitive")
        self.assertEqual(named(ls[stray.uid], "clickops:lambda_console_role")[0][1], "hint")
        self.assertEqual(named(ls[neg.uid], "clickops:lambda_console_role"), [])

    def test_kms_console_policy(self):
        def key(pid, sids):
            doc = {"Statement": [{"Sid": s, "Effect": "Allow"} for s in sids]}
            return Rec("AWS::KMS::Key", A, pid, {}, supp={"kms:GetKeyPolicy": {"status": "ok", "value": {"Policy": json.dumps(doc)}}})
        pos = key("k1", ["Enable IAM User Permissions", "Allow access for Key Administrators", "Allow use of the key",
                         "Allow attachment of persistent resources"])
        neg = key("k2", ["Enable IAM User Permissions"])
        ls = labels(pos, neg)
        self.assertEqual(named(ls[pos.uid], "clickops:kms_console_policy")[0][1], "definitive")
        self.assertEqual(named(ls.get(neg.uid, []), "clickops:kms_console_policy"), [])


class ManagedBy(unittest.TestCase):
    def test_engines_and_suppression_of_console_label(self):
        sg = Rec("AWS::EC2::SecurityGroup", A, "sg-1", {"GroupName": "launch-wizard-1", "Description": "launch-wizard-1 created 2024-01-01T00:00:00Z"},
                 tags={"aws:cloudformation:stack-id": "arn:...", "aws:cloudformation:stack-name": "StackSet-AWSControlTowerBP-x"})
        asg = Rec("AWS::EC2::Instance", A, "i-1", {}, tags={"aws:autoscaling:groupName": "g"})
        hint = Rec("AWS::EC2::Instance", A, "i-2", {}, tags={"elasticbeanstalk:environment-name": "e"})
        neg = Rec("AWS::EC2::Instance", A, "i-3", {}, tags={"Name": "plain"})
        out = L.compute(ix_of(sg, asg, hint, neg))
        ls = out.labels
        self.assertEqual({x[0]: x[1] for x in ls[sg.uid] if x[0].startswith(("managed_by", "clickops"))},
                         {"managed_by:cloudformation": "definitive", "managed_by:control_tower": "definitive"})
        self.assertEqual(named(ls[asg.uid], "managed_by:autoscaling")[0][1], "definitive")
        self.assertEqual(named(ls[hint.uid], "managed_by:elasticbeanstalk")[0][1], "hint")
        self.assertEqual([x for x in ls[neg.uid] if x[0].startswith("managed_by")], [])
        self.assertEqual((out.channels[sg.uid], out.channels[asg.uid], out.channels[hint.uid]), ("iac", "service", "unknown"))

    def test_channel_unknown_names_its_reason_and_hint_never_becomes_console(self):
        bare = Rec("AWS::EC2::SecurityGroup", A, "sg-1", {"GroupName": "launch-wizard-9", "Description": "d"})
        out = L.compute(ix_of(bare))
        self.assertEqual(out.channels[bare.uid], "unknown")
        self.assertIn("unknown: no creation field or creation event in what this scan read", named(out.labels[bare.uid], "channel:unknown")[0][3]["reason"])


class EffectiveValues(unittest.TestCase):
    def bucket(self, enc, pab_absent):
        supp = {"s3:GetBucketEncryption": {"status": "ok", "value": {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": enc}]}}}}
        if pab_absent:
            supp["s3:GetPublicAccessBlock"] = {"status": "absent", "error_code": "NoSuchPublicAccessBlockConfiguration"}
        return Rec("AWS::S3::Bucket", A, "b", {}, supp=supp, arn="arn:aws:s3:::b")

    def test_default_encryption_is_a_hint_and_kms_is_not_marked(self):
        d = labels(self.bucket({"SSEAlgorithm": "AES256"}, False))
        k = labels(self.bucket({"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": "k"}, False))
        self.assertEqual(named(list(d.values())[0], "is_default:s3_encryption")[0][1], "hint")
        self.assertEqual(named(list(k.values())[0], "is_default:s3_encryption"), [])

    def test_public_access_block_inherited_only_from_a_configured_account_block(self):
        b = self.bucket({"SSEAlgorithm": "AES256"}, True)
        pab = Rec("cloudmap::S3::AccountPublicAccessBlock", A, A, {"BlockPublicAcls": True, "IgnorePublicAcls": False}, region="global")
        out = L.compute(ix_of(b, pab))
        l = named(out.labels[b.uid], "inherited:public_access_block")[0]
        self.assertEqual((l[1], l[3]["inherited_from"], l[3]["blocks"]), ("definitive", pab.uid, ["BlockPublicAcls"]))
        self.assertEqual(out.marks[b.uid], {"/supplementary/s3:GetPublicAccessBlock": "inherited"})
        none = Rec("cloudmap::S3::AccountPublicAccessBlock", A, A, {}, region="global")      # nobody configured it
        self.assertEqual(named(L.compute(ix_of(b, none)).labels[b.uid], "inherited:public_access_block"), [])

    def test_denied_reads_claim_no_default(self):
        pab = Rec("cloudmap::S3::AccountPublicAccessBlock", A, A, {"BlockPublicAcls": True}, region="global")
        denied = self.bucket({"SSEAlgorithm": "AES256"}, False)
        denied.supplementary["s3:GetPublicAccessBlock"] = {"status": "denied", "error_code": "AccessDenied"}
        self.assertEqual(named(L.compute(ix_of(denied, pab)).labels[denied.uid], "inherited:public_access_block"), [])
        unread_acct = Rec("cloudmap::S3::AccountPublicAccessBlock", A, A, {}, region="global",
                          supp={"s3control:GetPublicAccessBlock": {"status": "denied"}})
        b = self.bucket({"SSEAlgorithm": "AES256"}, True)
        self.assertEqual(named(L.compute(ix_of(b, unread_acct)).labels[b.uid], "inherited:public_access_block"), [])
        stub = Rec("AWS::Logs::LogGroup", A, "g", {})        # not a describe-shaped item: absence proves nothing
        self.assertEqual(named(labels(stub).get(stub.uid, []), "is_default:log_retention"), [])

    def test_log_retention_default(self):
        g0 = Rec("AWS::Logs::LogGroup", A, "g0", {"logGroupName": "g0"})
        g1 = Rec("AWS::Logs::LogGroup", A, "g1", {"logGroupName": "g1", "retentionInDays": 30})
        ls = labels(g0, g1)
        self.assertEqual(named(ls[g0.uid], "is_default:log_retention")[0][1], "definitive")
        self.assertEqual(named(ls[g1.uid], "is_default:log_retention"), [])


class OrgLabels(unittest.TestCase):
    def acct(self, a, effective=None, name=None):
        supp = {"organizations:DescribeEffectivePolicy": {"EffectivePolicy": {"PolicyContent": effective}}} if effective is not None else {}
        return Rec("AWS::Organizations::Account", a, a, {"Id": a, "Name": name}, region="global", supp=supp)

    def test_effective_tag_policy(self):
        pol = json.dumps({"tags": {"CostCenter": {}, "Owner": {}}})
        pos, empty, unread = self.acct(A, pol), self.acct(B, ""), self.acct(C)
        ls = labels(pos, empty, unread)
        p = named(ls[pos.uid], "tag_policy:effective")[0]
        self.assertEqual((p[1], p[3]["tag_keys"]), ("definitive", ["CostCenter", "Owner"]))
        self.assertEqual(named(ls[empty.uid], "tag_policy:none")[0][1], "definitive")
        self.assertNotIn(unread.uid, {u for u, v in ls.items() if any(x[0].startswith("tag_policy") for x in v)})   # not read: no claim

    def fake_org(self, trusted=(), names=("Management",), err=None):
        o = type("O", (), {})()
        o.org, o.management_account = {"Id": "o-1"}, A
        o.trusted = [{"service_principal": t} for t in trusted]
        o.accounts = {a: {"item": {"Name": n}} for a, n in zip((A, B, C, ORG_ONLY), list(names) + ["m2", "m3"])}
        o.error_of = lambda op: err
        return o

    def lz(self, org, *extra, read=lambda a, r, svc, op: True):
        ls = L.compute(ix_of(self.acct(A), Rec("AWS::IAM::Role", A, "r", {"RoleName": "plain"}), *extra, read=read), org).labels
        return {x[0]: x[1] for x in ls.get(mkuid("AWS::Organizations::Account", A, "global", A), []) if x[0].startswith("landing_zone")}

    def test_landing_zone(self):
        self.assertEqual(self.lz(self.fake_org(trusted=["controltower.amazonaws.com"])), {"landing_zone:control_tower": "definitive"})
        self.assertEqual(self.lz(self.fake_org(names=["Log Archive", "Audit"])), {"landing_zone:control_tower": "hint"})
        aft = Rec("AWS::IAM::Role", B, "a", {"RoleName": "AWSAFTExecution"})
        self.assertEqual(self.lz(self.fake_org(), aft), {"landing_zone:aft": "hint"})
        self.assertEqual(self.lz(self.fake_org()), {"landing_zone:hand_built": "hint"})
        self.assertEqual(self.lz(self.fake_org(err=("ListAWSServiceAccessForOrganization",))), {})   # could not look: no claim
        # a role listing that was denied in some account: no "hand built" claim
        ls = L.compute(ix_of(self.acct(A), Rec("AWS::IAM::Role", A, "r", {"RoleName": "plain"}), self.acct(B),
                             read=lambda a, r, svc, op: not (svc == "iam" and a == B)), self.fake_org()).labels
        self.assertEqual(ls.get(mkuid("AWS::Organizations::Account", A, "global", A), []), [])
        self.assertEqual(self.lz(self.fake_org(), read=None), {})


class Deterministic(unittest.TestCase):
    def test_same_input_same_output(self):
        recs = [Rec("AWS::EC2::SecurityGroup", A, f"sg-{i}", {"GroupName": f"launch-wizard-{i}"}) for i in range(5)]
        a = L.compute(ix_of(*recs)).labels
        b = L.compute(ix_of(*reversed(recs))).labels
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))


if __name__ == "__main__":
    unittest.main()
