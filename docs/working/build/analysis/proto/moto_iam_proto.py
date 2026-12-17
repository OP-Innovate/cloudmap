"""moto-backed prototype of the IAM normalizer (map/facts/identity.py) + trust inverted index
(map/policy/principals.py) + can-assume edges and admin detection through decide().
Runs only against moto with fake credentials (the caller sets env vars)."""
import json
import os
import sys
from collections import defaultdict

assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing", "fake credentials only"
assert os.environ.get("AWS_SHARED_CREDENTIALS_FILE") == "/dev/null"

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from policy_engine import Principal, RequestContext, Resource, decide, parse_policy  # noqa: E402

ACCT = "123456789012"  # moto's default account


def seed(iam):
    def doc(*stmts):
        return json.dumps({"Version": "2012-10-17", "Statement": list(stmts)})

    trust_ec2 = doc({"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"})
    trust_acct = doc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"})
    trust_ext = doc({"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::210987654321:root"}, "Action": "sts:AssumeRole"})
    trust_gh = doc({"Effect": "Allow", "Principal": {"Federated": f"arn:aws:iam::{ACCT}:oidc-provider/token.actions.githubusercontent.com"},
                    "Action": "sts:AssumeRoleWithWebIdentity",
                    "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": "sts.amazonaws.com"}}})
    iam.create_role(RoleName="web-role", AssumeRolePolicyDocument=trust_ec2)
    iam.create_role(RoleName="admin-role", AssumeRolePolicyDocument=trust_acct)
    iam.create_role(RoleName="vendor-role", AssumeRolePolicyDocument=trust_ext)
    iam.create_role(RoleName="gh-deploy", AssumeRolePolicyDocument=trust_gh)
    iam.attach_role_policy(RoleName="admin-role", PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    p = iam.create_policy(PolicyName="assume-admin", PolicyDocument=doc(
        {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:iam::{ACCT}:role/admin-*"}))
    iam.put_role_policy(RoleName="web-role", PolicyName="inline", PolicyDocument=doc(
        {"Effect": "Allow", "Action": ["s3:GetObject", "sts:AssumeRole"], "Resource": "*"}))
    iam.create_user(UserName="alice")
    iam.create_group(GroupName="ops")
    iam.add_user_to_group(GroupName="ops", UserName="alice")
    iam.attach_group_policy(GroupName="ops", PolicyArn=p["Policy"]["Arn"])
    bnd = iam.create_policy(PolicyName="boundary", PolicyDocument=doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}))
    # moto 5.2.5 lacks PutUserPermissionsBoundary; CreateUser accepts the boundary directly
    iam.create_user(UserName="bob", PermissionsBoundary=bnd["Policy"]["Arn"])
    iam.put_user_policy(UserName="bob", PolicyName="almost-admin", PolicyDocument=doc(
        {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}))
    iam.create_user(UserName="carol")
    iam.put_user_policy(UserName="carol", PolicyName="iam-star", PolicyDocument=doc(
        {"Effect": "Allow", "NotAction": "s3:*", "Resource": "*"}))


def paginate(iam):
    out = defaultdict(list)
    for page in iam.get_paginator("get_account_authorization_details").paginate():
        for k in ("UserDetailList", "GroupDetailList", "RoleDetailList", "Policies"):
            out[k] += page.get(k, [])
    return out


def normalize(details):
    """Typed principals with their policy sets (managed policy default versions resolved)."""
    managed = {}
    for pol in details["Policies"]:
        ver = next(v for v in pol["PolicyVersionList"] if v["IsDefaultVersion"])
        managed[pol["Arn"]] = parse_policy(ver["Document"], pol["Arn"])

    def managed_doc(arn):  # AWS-managed policies are not returned unless attached; moto returns them too
        return managed.get(arn) or ()

    groups = {}
    for g in details["GroupDetailList"]:
        pols = [parse_policy(i["PolicyDocument"], f"{g['Arn']}#inline:{i['PolicyName']}") for i in g.get("GroupPolicyList", [])]
        pols += [managed_doc(a["PolicyArn"]) for a in g.get("AttachedManagedPolicies", [])]
        groups[g["GroupName"]] = pols
    principals = {}
    for u in details["UserDetailList"]:
        pols = [parse_policy(i["PolicyDocument"], f"{u['Arn']}#inline:{i['PolicyName']}") for i in u.get("UserPolicyList", [])]
        pols += [managed_doc(a["PolicyArn"]) for a in u.get("AttachedManagedPolicies", [])]
        for gname in u.get("GroupList", []):
            pols += groups.get(gname, [])
        bnd = u.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
        principals[u["Arn"]] = dict(p=Principal(u["Arn"], "user", ACCT, "o-test"), identity=tuple(pols),
                                    boundary=managed_doc(bnd) if bnd else None, unique_id=u["UserId"])
    roles = {}
    for r in details["RoleDetailList"]:
        pols = [parse_policy(i["PolicyDocument"], f"{r['Arn']}#inline:{i['PolicyName']}") for i in r.get("RolePolicyList", [])]
        pols += [managed_doc(a["PolicyArn"]) for a in r.get("AttachedManagedPolicies", [])]
        trust = parse_policy(r["AssumeRolePolicyDocument"], f"{r['Arn']}#trust")
        slr = r.get("Path", "").startswith("/aws-service-role/")
        principals[r["Arn"]] = dict(p=Principal(r["Arn"], "role", ACCT, "o-test", service_linked=slr), identity=tuple(pols),
                                    boundary=None, unique_id=r["RoleId"])
        roles[r["Arn"]] = trust
    return principals, roles


def trust_index(roles):
    """key -> [(role_arn, statement_ref)]; keys: ('arn',x) ('account',id) ('any',) ('federated',x) ('service',x)."""
    idx = defaultdict(list)
    for role_arn, stmts in roles.items():
        for st in stmts:
            if st.effect != "Allow" or not st.principals:
                continue
            for typ, vals in st.principals.items():
                for v in vals:
                    if typ == "AWS":
                        if v == "*":
                            key = ("any",)
                        elif v.isdigit() or v.endswith(":root"):
                            key = ("account", v if v.isdigit() else v.split(":")[4])
                        else:
                            key = ("arn", v)
                    else:
                        key = (typ.lower(), v)
                    idx[key].append((role_arn, st.ref))
    return idx


def main():
    with mock_aws():
        iam = boto3.client("iam", region_name="us-east-1")
        seed(iam)
        details = paginate(iam)
        # test-only overlay (source=overlay): moto 5.2.5 drops user PermissionsBoundary, real UserDetail has it
        bnd_arn = f"arn:aws:iam::{ACCT}:policy/boundary"
        for u in details["UserDetailList"]:
            if u["UserName"] == "bob" and "PermissionsBoundary" not in u:
                u["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": bnd_arn}
                print("overlay applied: bob.PermissionsBoundary")
        principals, roles = normalize(details)
        idx = trust_index(roles)
        print("trust index keys:", sorted(k for k in idx))
        ctx = RequestContext({"aws:principalorgid": ["o-test"]})
        edges = []
        for key, entries in sorted(idx.items()):
            for role_arn, ref in entries:
                if key[0] == "arn":
                    cands = [key[1]]
                elif key[0] == "account" and key[1] == ACCT:
                    cands = [a for a in principals if a != role_arn]
                else:
                    edges.append((f"{key[0]}:{key[1]}", role_arn, "external-or-service", ref))
                    continue
                for c in sorted(cands):
                    pr = principals[c]
                    d = decide(pr["p"], "sts:AssumeRole", Resource(role_arn, ACCT, roles[role_arn]), ctx,
                               identity=pr["identity"], boundary=pr["boundary"])
                    if d.effect != "DENY":
                        edges.append((c, role_arn, d.effect, ref))
        for e in edges:
            print("can_assume:", e)
        # admin-equivalent: iam:* on every IAM resource of the account survives denies and boundary
        sentinels = ["iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:CreateAccessKey", "iam:PassRole", "iam:UpdateAssumeRolePolicy"]
        for arn, pr in sorted(principals.items()):
            ok = all(decide(pr["p"], a, Resource(f"arn:aws:iam::{ACCT}:role/*", ACCT), ctx, identity=pr["identity"],
                            boundary=pr["boundary"]).effect == "ALLOW" for a in sentinels)
            print(f"admin_equivalent={ok!s:5} {arn}")


if __name__ == "__main__":
    main()
