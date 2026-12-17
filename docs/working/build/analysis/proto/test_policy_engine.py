"""Table-driven tests for the policy engine prototype. Vectors come from the AWS docs pages listed in
the part spec's verified_facts (condition operator tables, evaluation logic, SCP evaluation, RCPs)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from policy_engine import (  # noqa: E402
    ABSENT, OrgModel, Principal, RequestContext, Resource, arn_like, decide, eval_condition,
    glob, parse_policy, resource_glob, tri_of, T, F, U,
)

A = "111122223333"
B = "444455556666"
MGMT = "999999999999"


def pol(*stmts, ref="p"):
    return parse_policy({"Version": "2012-10-17", "Statement": list(stmts)}, ref)


def ctx(**kv):
    return RequestContext({k.replace("__", ":").replace("_SLASH_", "/").lower(): v for k, v in kv.items()})


# -------------------------------------------------------------- wildcard semantics (Resource element doc)
def test_resource_wildcards_doc_examples():
    pat = "arn:aws:s3:::amzn-s3-demo-bucket/*/test/*"
    yes = ["amzn-s3-demo-bucket/1/test/object.jpg", "amzn-s3-demo-bucket/1/2/test/object.jpg",
           "amzn-s3-demo-bucket/1/2/test/3/object.jpg", "amzn-s3-demo-bucket/1/2/3/test/4/object.jpg",
           "amzn-s3-demo-bucket/1///test///object.jpg", "amzn-s3-demo-bucket/1/test/.jpg",
           "amzn-s3-demo-bucket//test/object.jpg", "amzn-s3-demo-bucket/1/test/"]
    no = ["amzn-s3-demo-bucket/1-test/object.jpg", "amzn-s3-demo-bucket/test/object.jpg",
          "amzn-s3-demo-bucket/1/2/test.jpg"]
    for o in yes:
        assert resource_glob(pat, "arn:aws:s3:::" + o) is T, o
    for o in no:
        assert resource_glob(pat, "arn:aws:s3:::" + o) is F, o
    # trailing * of a segment may cross colons; a mid-segment * may not
    assert resource_glob("arn:aws:iam::*", f"arn:aws:iam::{A}:role/x") is T
    assert resource_glob("arn:aws:s3:::a*b", "arn:aws:s3:::a:x:b") is F
    assert glob("s3:Get*", "S3:GETOBJECT", ci=True) is T
    assert arn_like(f"arn:aws:iam::{A}:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_Admin_*",
                    f"arn:aws:iam::{A}:role/aws-reserved/sso.amazonaws.com/eu-west-2/AWSReservedSSO_Admin_12ab") is T


# -------------------------------------------------------------- condition operator tables
def cond(c, **kv):
    return tri_of(eval_condition(c, ctx(**kv), "t", "Allow"))


def test_forallvalues_with_null_table():
    c = {"ForAllValues:StringEquals": {"aws:TagKeys": ["environment", "cost-center"]},
         "Null": {"aws:TagKeys": "false"}}
    assert cond(c, aws__TagKeys=["environment"]) is T
    assert cond(c, aws__TagKeys=["environment", "cost-center"]) is T
    assert cond(c, aws__TagKeys=["environment", "dept"]) is F
    assert cond(c, aws__TagKeys=ABSENT) is F
    # without the Null guard, a missing key makes ForAllValues true (doc warning)
    assert cond({"ForAllValues:StringEquals": {"aws:TagKeys": ["environment"]}}, aws__TagKeys=ABSENT) is T


def test_foranyvalue_table():
    c = {"ForAnyValue:StringEquals": {"aws:TagKeys": ["environment", "cost-center"]}}
    assert cond(c, aws__TagKeys=["environment", "dept"]) is T
    assert cond(c, aws__TagKeys=["dept"]) is F
    assert cond(c, aws__TagKeys=ABSENT) is F


def test_negated_nor_and_missing_key():
    c = {"StringEquals": {"aws:PrincipalTag/department": ["finance", "hr", "legal"],
                          "aws:PrincipalTag/role": ["audit", "security"]},
         "ArnNotLike": {"aws:PrincipalArn": [f"arn:aws:iam::{B}:user/Ana", f"arn:aws:iam::{B}:user/Mary"]}}
    kv = dict(aws__PrincipalTag_SLASH_department=["legal"], aws__PrincipalTag_SLASH_role=["audit"])
    assert cond(c, **kv, aws__PrincipalArn=[f"arn:aws:iam::{B}:user/Nikki"]) is T
    assert cond(c, **kv, aws__PrincipalArn=[f"arn:aws:iam::{B}:user/Mary"]) is F
    # negated operator with an absent key evaluates to true
    assert cond({"StringNotEquals": {"aws:PrincipalOrgID": "o-abc"}}, aws__PrincipalOrgID=ABSENT) is T


def test_ifexists_and_policy_variables():
    c = {"StringLikeIfExists": {"ec2:InstanceType": ["t1.*", "t2.*", "m3.*"]}}
    assert cond(c, ec2__InstanceType=["t1.micro"]) is T
    assert cond(c, ec2__InstanceType=["m2.micro"]) is F
    assert cond(c, ec2__InstanceType=ABSENT) is T
    c2 = {"StringLike": {"s3:prefix": ["", "home/", "home/${aws:username}/"]}}
    assert cond(c2, s3__prefix=["home/martha_rivera/"], aws__username=["martha_rivera"]) is T
    assert cond(c2, s3__prefix=["home/nikki/"], aws__username=["martha_rivera"]) is F


def test_unknown_env_key_becomes_residual_and_chosen_key_is_favourable():
    c = {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}
    d = eval_condition(c, RequestContext({}), "s#0", "Allow")
    assert tri_of(d) is U and list(d[0])[0].key == "aws:SourceIp"
    # aws:SecureTransport is chosen by the requester: a Deny on 'false' is avoidable
    assert tri_of(eval_condition({"Bool": {"aws:SecureTransport": "false"}}, RequestContext({}), "s", "Deny")) is F


# -------------------------------------------------------------- evaluation logic
role_a = Principal(f"arn:aws:iam::{A}:role/app", "role", A, "o-1",
                   session_arn=f"arn:aws:sts::{A}:assumed-role/app/s1")
user_a = Principal(f"arn:aws:iam::{A}:user/carlos", "user", A, "o-1")
bucket = Resource("arn:aws:s3:::prod-data/key", A)


def test_carlos_doc_example_explicit_deny_wins():
    ident = (pol({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::*"},
                 {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::*log*"}),)
    d = decide(user_a, "s3:PutObject", Resource("arn:aws:s3:::carlos-logs/x", A), ctx(), identity=ident)
    assert d.effect == "DENY" and d.reason == "explicit deny"


def test_same_account_resource_grant_kinds_vs_boundary():
    boundary = pol({"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}, ref="boundary")
    for grant, expect in [(role_a.session_arn, "ALLOW"), (role_a.arn, "DENY"), (A, "DENY"), ("*", "ALLOW")]:
        r = Resource(bucket.arn, A, pol({"Effect": "Allow", "Principal": {"AWS": grant},
                                          "Action": "s3:GetObject", "Resource": bucket.arn}, ref="bp"))
        d = decide(role_a, "s3:GetObject", r, ctx(), identity=(), boundary=boundary)
        assert d.effect == expect, (grant, d.effect)
    # user ARN grant ignores identity implicit deny and boundary
    r = Resource(bucket.arn, A, pol({"Effect": "Allow", "Principal": {"AWS": user_a.arn},
                                      "Action": "s3:GetObject", "Resource": bucket.arn}))
    assert decide(user_a, "s3:GetObject", r, ctx(), boundary=boundary).effect == "ALLOW"


def test_kms_key_policy_required_even_same_account():
    ident = (pol({"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*"}),)
    key = Resource(f"arn:aws:kms:us-east-1:{A}:key/1", A, pol({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999:root"},
                                                                "Action": "kms:*", "Resource": "*"}))
    assert decide(role_a, "kms:Decrypt", key, ctx(), identity=ident).effect == "DENY"
    key2 = Resource(key.arn, A, pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:root"},
                                     "Action": "kms:*", "Resource": "*"}))
    assert decide(role_a, "kms:Decrypt", key2, ctx(), identity=ident).effect == "ALLOW"
    assert decide(role_a, "kms:Decrypt", key2, ctx(), identity=()).effect == "DENY"


def test_cross_account_needs_both_sides():
    role_b = Principal(f"arn:aws:iam::{B}:role/Demo", "role", B)
    ident = (pol({"Effect": "Allow", "Action": "s3:*Object*", "Resource": "arn:aws:s3:::prod/*"}),)
    r = Resource("arn:aws:s3:::prod/o", A, pol({"Effect": "Allow", "Principal": {"AWS": role_b.arn},
                                               "Action": ["s3:GetObject*", "s3:PutObject*"], "Resource": "arn:aws:s3:::prod/*"}))
    assert decide(role_b, "s3:PutObject", r, ctx(), identity=ident).effect == "ALLOW"
    assert decide(role_b, "s3:DeleteObject", r, ctx(), identity=ident).effect == "DENY"
    assert decide(role_b, "s3:PutObject", r, ctx(), identity=()).effect == "DENY"


def test_trust_policy_account_root_needs_identity_and_external_id_is_knowledge():
    trust = pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{B}:root"}, "Action": "sts:AssumeRole",
                 "Condition": {"StringEquals": {"sts:ExternalId": "vendor-123"}}})
    role = Resource(f"arn:aws:iam::{A}:role/vendor", A, trust)
    vendor = Principal(f"arn:aws:iam::{B}:role/scanner", "role", B)
    ident = (pol({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}),)
    d = decide(vendor, "sts:AssumeRole", role, ctx(), identity=ident)
    assert d.effect == "CONDITIONAL" and d.residual_labels()[0][0].startswith("sts:ExternalId")
    assert decide(vendor, "sts:AssumeRole", role, ctx(), identity=()).effect == "DENY"


def test_notaction_allow_and_scp_chain_needs_allow_at_every_level():
    ident = (pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}),)
    assert decide(role_a, "ec2:RunInstances", Resource("*", A), ctx(), identity=ident).effect == "ALLOW"
    assert decide(role_a, "iam:CreateUser", Resource("*", A), ctx(), identity=ident).effect == "DENY"
    full = pol({"Effect": "Allow", "Action": "*", "Resource": "*"}, ref="FullAWSAccess")
    ec2_only = pol({"Effect": "Allow", "Action": "ec2:*", "Resource": "*"}, ref="ou-ec2")
    org = OrgModel(MGMT, {A: [[full], [ec2_only], [full]]})
    admin = (pol({"Effect": "Allow", "Action": "*", "Resource": "*"}),)
    assert decide(role_a, "ec2:RunInstances", Resource("*", A), ctx(), identity=admin, org=org).effect == "ALLOW"
    d = decide(role_a, "s3:GetObject", bucket, ctx(), identity=admin, org=org)
    assert d.effect == "DENY" and "scp level1" in d.reason
    # management account principals and service-linked roles are not restricted by SCPs
    mgmt = Principal(f"arn:aws:iam::{MGMT}:role/admin", "role", MGMT)
    assert decide(mgmt, "s3:GetObject", Resource("arn:aws:s3:::m/x", MGMT), ctx(), identity=admin, org=org).effect == "ALLOW"
    slr = Principal(f"arn:aws:iam::{A}:role/aws-service-role/x", "role", A, service_linked=True)
    assert decide(slr, "s3:GetObject", bucket, ctx(), identity=admin, org=org).effect == "ALLOW"


def test_scp_region_deny_and_unreadable_level():
    full = pol({"Effect": "Allow", "Action": "*", "Resource": "*"}, ref="FullAWSAccess")
    region = pol({"Effect": "Deny", "NotAction": ["iam:*", "sts:*"], "Resource": "*",
                  "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}}}, ref="region")
    admin = (pol({"Effect": "Allow", "Action": "*", "Resource": "*"}),)
    org = OrgModel(MGMT, {A: [[full, region], [full]]})
    # requested region is requester-chosen: they can pick eu-west-1, so the deny is avoidable
    assert decide(role_a, "ec2:RunInstances", Resource("*", A), ctx(), identity=admin, org=org).effect == "ALLOW"
    assert decide(role_a, "ec2:RunInstances", Resource("*", A), ctx(aws__RequestedRegion=["us-east-1"]),
                  identity=admin, org=org).effect == "DENY"
    org2 = OrgModel(MGMT, {A: [[full], None]})  # OU level unreadable
    d = decide(role_a, "ec2:RunInstances", Resource("*", A), ctx(), identity=admin, org=org2)
    assert d.effect == "CONDITIONAL" and d.allow_if[0] and list(d.allow_if[0])[0].kind == "coverage"


def test_rcp_perimeter_applies_to_outsiders_not_to_mgmt_or_slr():
    rcpfull = pol({"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}, ref="RCPFullAWSAccess")
    perim = pol({"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
                 "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "o-1"},
                               "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}, ref="perimeter")
    org = OrgModel(MGMT, {}, rcp_chains={A: [[rcpfull, perim], [rcpfull]]})
    outsider = Principal(f"arn:aws:iam::{B}:role/x", "role", B, None)
    r = Resource(bucket.arn, A, pol({"Effect": "Allow", "Principal": {"AWS": outsider.arn},
                                    "Action": "s3:GetObject", "Resource": bucket.arn}))
    ident = (pol({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}),)
    c = ctx(aws__PrincipalOrgID=ABSENT, aws__PrincipalIsAWSService=["false"])
    assert decide(outsider, "s3:GetObject", r, c, identity=ident, org=org).effect == "DENY"
    r_m = Resource("arn:aws:s3:::mgmt/o", MGMT, pol({"Effect": "Allow", "Principal": {"AWS": outsider.arn},
                                                     "Action": "s3:GetObject", "Resource": "arn:aws:s3:::mgmt/o"}))
    assert decide(outsider, "s3:GetObject", r_m, c, identity=ident, org=org).effect == "ALLOW"
    # an org member passes the perimeter
    c2 = ctx(aws__PrincipalOrgID=["o-1"], aws__PrincipalIsAWSService=["false"])
    assert decide(role_a, "s3:GetObject", bucket, c2, identity=ident, org=org).effect == "ALLOW"


def test_url_encoded_policy_document():
    enc = "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3A%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"
    stmts = parse_policy(enc, "enc")
    assert stmts[0].actions == ("s3:*",)


def test_dp_bound_returns_unknown_not_hang():
    huge = "*a" * 3000
    assert glob(huge, "b" * 3000) is U


if __name__ == "__main__":
    import time
    fns = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    t0 = time.perf_counter()
    for fn in fns:
        fn()
        print("ok", fn.__name__)
    print(f"{len(fns)} tests passed in {time.perf_counter()-t0:.3f}s")
