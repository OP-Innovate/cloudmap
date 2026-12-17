"""Links W2 (links.md §2 items 2-5): AZ ID join, owner precedence, placeholder classes, labels. Pure and offline:
hand-made records over a ResourceIndex, no AWS."""
from __future__ import annotations

import json
import unittest

import test_cur__driver  # noqa: F401  (fake creds + sys.path)

from cloudmap.scan.edges import xaccount  # noqa: E402
from cloudmap.scan.edges._common import mkuid  # noqa: E402
from cloudmap.scan.edges.base import ResourceIndex  # noqa: E402
from cloudmap.scan.edges.generic_ref import GenericRefExtractor  # noqa: E402
from cloudmap.scan.edges.outside import OutsideExtractor  # noqa: E402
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
