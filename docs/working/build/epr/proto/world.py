"""EPR prototype, step 1: build a small moto organization and collect it with read-only calls.

Runs entirely in-process against moto (mock_aws). Fake credentials only; never contacts AWS.
Writes mini_inventory.json (the subset of a cloudmap inventory the EPR needs) next to this file.

World:
  Root (r-) -- FullAWSAccess + DenyLeave (SCP); RCPFullAWSAccess + PerimeterRCP (RCP)
    OU Workloads -- RegionLock (SCP, Deny NotAction ... aws:RequestedRegion)
      OU Prod     -- account P (prod)
    OU Sandbox  -- FullAWSAccess replaced by AllowListSandbox (Allow s3:*, ec2:Describe*)
      account S (sandbox)
  management account M (moto default 123456789012)
IAM in P: role app (s3:GetObject on bucket), role admin (*:*), role bounded (boundary s3:List* only),
          user ops in group ops-admins (iam:* via group), role cross (trusts S root, ExternalId)
IAM in S: role dev (*:*)
Identity Center (in M): permission set DataAnalyst (inline s3:Get*), assigned to group DataEng in P;
          users alice, bob in DataEng; carol direct assignment of AdminPS in S.
"""
from __future__ import annotations

import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Hard safety rails: fake creds, no config files, temp HOME. Abort if anything looks real.
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing", "fake credentials required"
assert os.environ.get("AWS_SHARED_CREDENTIALS_FILE") == "/dev/null"
assert os.environ.get("AWS_CONFIG_FILE") == "/dev/null"
assert "/scratchpad/build/" in os.environ.get("HOME", ""), "HOME must be a temp dir under build/"

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

READ_PREFIXES = ("list_", "describe_", "get_")


def jdump(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), default=str)


SCP_DENY_LEAVE = {"Version": "2012-10-17", "Statement": [
    {"Sid": "DenyLeave", "Effect": "Deny", "Action": ["organizations:LeaveOrganization", "account:CloseAccount"],
     "Resource": "*"}]}
SCP_REGION_LOCK = {"Version": "2012-10-17", "Statement": [
    {"Sid": "RegionLock", "Effect": "Deny",
     "NotAction": ["iam:*", "sts:*", "organizations:*", "support:*", "cloudfront:*", "route53:*"],
     "Resource": "*",
     "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1", "us-east-1"]}}}]}
SCP_SANDBOX_ALLOWLIST = {"Version": "2012-10-17", "Statement": [
    {"Sid": "AllowSome", "Effect": "Allow", "Action": ["s3:*", "ec2:Describe*", "sts:*"], "Resource": "*"}]}
RCP_PERIMETER = {"Version": "2012-10-17", "Statement": [
    {"Sid": "EnforceOrgIdentities", "Effect": "Deny", "Principal": "*", "Action": ["s3:*", "sts:AssumeRole"],
     "Resource": "*",
     "Condition": {"StringNotEqualsIfExists": {"aws:PrincipalOrgID": "__ORG__"},
                   "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}}]}

TRUST_EC2 = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}


def trust_account(acct, external_id=None):
    st = {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"}, "Action": "sts:AssumeRole"}
    if external_id:
        st["Condition"] = {"StringEquals": {"sts:ExternalId": external_id}}
    return {"Version": "2012-10-17", "Statement": [st]}


def build_and_collect():
    mgmt = boto3.client("sts").get_caller_identity()["Account"]
    org = boto3.client("organizations", region_name="us-east-1")
    o = org.create_organization(FeatureSet="ALL")["Organization"]
    org_id = o["Id"]
    root_id = org.list_roots()["Roots"][0]["Id"]
    for pt in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
        try:
            org.enable_policy_type(RootId=root_id, PolicyType=pt)
        except Exception as e:  # moto may enable SCP by default
            print("enable_policy_type", pt, "->", type(e).__name__, str(e)[:120])
    ou_work = org.create_organizational_unit(ParentId=root_id, Name="Workloads")["OrganizationalUnit"]["Id"]
    ou_prod = org.create_organizational_unit(ParentId=ou_work, Name="Prod")["OrganizationalUnit"]["Id"]
    ou_sbx = org.create_organizational_unit(ParentId=root_id, Name="Sandbox")["OrganizationalUnit"]["Id"]

    def mk_account(name, parent):
        st = org.create_account(Email=f"{name}@example.invalid", AccountName=name)["CreateAccountStatus"]
        acct = st["AccountId"]
        org.move_account(AccountId=acct, SourceParentId=root_id, DestinationParentId=parent)
        return acct

    acct_p = mk_account("prod", ou_prod)
    acct_s = mk_account("sandbox", ou_sbx)

    def mk_policy(name, doc, ptype):
        return org.create_policy(Content=jdump(doc).replace("__ORG__", org_id), Description=name, Name=name,
                                 Type=ptype)["Policy"]["PolicySummary"]["Id"]

    p_leave = mk_policy("DenyLeave", SCP_DENY_LEAVE, "SERVICE_CONTROL_POLICY")
    p_region = mk_policy("RegionLock", SCP_REGION_LOCK, "SERVICE_CONTROL_POLICY")
    p_allow = mk_policy("AllowListSandbox", SCP_SANDBOX_ALLOWLIST, "SERVICE_CONTROL_POLICY")
    org.attach_policy(PolicyId=p_leave, TargetId=root_id)
    org.attach_policy(PolicyId=p_region, TargetId=ou_work)
    org.attach_policy(PolicyId=p_allow, TargetId=ou_sbx)
    try:
        org.detach_policy(PolicyId="p-FullAWSAccess", TargetId=ou_sbx)
    except Exception as e:
        print("detach FullAWSAccess from Sandbox ->", type(e).__name__, str(e)[:160])
    rcp_ok = True
    try:
        p_rcp = mk_policy("PerimeterRCP", RCP_PERIMETER, "RESOURCE_CONTROL_POLICY")
        org.attach_policy(PolicyId=p_rcp, TargetId=root_id)
    except Exception as e:
        rcp_ok = False
        print("RCP create/attach ->", type(e).__name__, str(e)[:160])

    # ---------------- IAM in member accounts (moto: assume OrganizationAccountAccessRole) -------------
    def session_for(acct):
        if acct == mgmt:
            return boto3.Session(region_name="us-east-1")
        c = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{acct}:role/OrganizationAccountAccessRole",
                                            RoleSessionName="epr-proto")["Credentials"]
        return boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                             aws_session_token=c["SessionToken"], region_name="us-east-1")

    sp = session_for(acct_p)
    iam_p = sp.client("iam")
    iam_p.create_role(RoleName="app", AssumeRolePolicyDocument=jdump(TRUST_EC2))
    iam_p.put_role_policy(RoleName="app", PolicyName="read-data", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject", "s3:ListBucket"],
                                                "Resource": ["arn:aws:s3:::prod-data", "arn:aws:s3:::prod-data/*"]}]}))
    iam_p.create_role(RoleName="admin", AssumeRolePolicyDocument=jdump(trust_account(acct_p)))
    iam_p.put_role_policy(RoleName="admin", PolicyName="all", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    bnd = iam_p.create_policy(PolicyName="ListOnlyBoundary", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:List*", "Resource": "*"}]}))["Policy"]["Arn"]
    iam_p.create_role(RoleName="bounded", AssumeRolePolicyDocument=jdump(TRUST_EC2), PermissionsBoundary=bnd)
    iam_p.put_role_policy(RoleName="bounded", PolicyName="s3all", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}))
    iam_p.create_role(RoleName="cross", AssumeRolePolicyDocument=jdump(trust_account(acct_s, "partner-42")))
    iam_p.put_role_policy(RoleName="cross", PolicyName="ro", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}))
    iam_p.create_group(GroupName="ops-admins")
    iam_p.put_group_policy(GroupName="ops-admins", PolicyName="iam", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}]}))
    iam_p.create_user(UserName="ops")
    iam_p.add_user_to_group(GroupName="ops-admins", UserName="ops")

    ss = session_for(acct_s)
    iam_s = ss.client("iam")
    iam_s.create_role(RoleName="dev", AssumeRolePolicyDocument=jdump(trust_account(acct_s)))
    iam_s.put_role_policy(RoleName="dev", PolicyName="all", PolicyDocument=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))

    # S3 bucket with policy in P (resource policy layer)
    s3p = sp.client("s3")
    s3p.create_bucket(Bucket="prod-data")
    s3p.put_bucket_policy(Bucket="prod-data", Policy=jdump({"Version": "2012-10-17", "Statement": [
        {"Sid": "SandboxDevRead", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct_s}:role/dev"},
         "Action": "s3:GetObject", "Resource": "arn:aws:s3:::prod-data/*"},
        {"Sid": "OnlyViaVpce", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::prod-data", "arn:aws:s3:::prod-data/*"],
         "Condition": {"StringNotEqualsIfExists": {"aws:SourceVpce": "vpce-0aaaabbbbcccc1111"},
                       "BoolIfExists": {"aws:ViaAWSService": "false"}}}]}))

    # ---------------- Identity Center (management account) -------------------------------------------
    sso = boto3.client("sso-admin", region_name="us-east-1")
    ids = boto3.client("identitystore", region_name="us-east-1")
    inst = sso.list_instances()["Instances"]
    print("sso instances (moto default):", len(inst))
    instance_arn = inst[0]["InstanceArn"]
    store_id = inst[0]["IdentityStoreId"]
    ps_data = sso.create_permission_set(Name="DataAnalyst", InstanceArn=instance_arn,
                                        SessionDuration="PT8H")["PermissionSet"]["PermissionSetArn"]
    sso.put_inline_policy_to_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_data, InlinePolicy=jdump({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]}))
    ps_admin = sso.create_permission_set(Name="AdminPS", InstanceArn=instance_arn)["PermissionSet"]["PermissionSetArn"]
    sso.attach_managed_policy_to_permission_set(InstanceArn=instance_arn, PermissionSetArn=ps_admin,
                                                ManagedPolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    g = ids.create_group(IdentityStoreId=store_id, DisplayName="DataEng")["GroupId"]
    users = {}
    for un in ("alice", "bob", "carol"):
        users[un] = ids.create_user(IdentityStoreId=store_id, UserName=un, DisplayName=un,
                                    Name={"GivenName": un, "FamilyName": "x"})["UserId"]
    for un in ("alice", "bob"):
        ids.create_group_membership(IdentityStoreId=store_id, GroupId=g, MemberId={"UserId": users[un]})
    sso.create_account_assignment(InstanceArn=instance_arn, TargetId=acct_p, TargetType="AWS_ACCOUNT",
                                  PermissionSetArn=ps_data, PrincipalType="GROUP", PrincipalId=g)
    sso.create_account_assignment(InstanceArn=instance_arn, TargetId=acct_s, TargetType="AWS_ACCOUNT",
                                  PermissionSetArn=ps_admin, PrincipalType="USER", PrincipalId=users["carol"])

    # =========================== COLLECTION (read-only calls only) ===================================
    calls = []

    def call(client, op, **kw):
        assert op.startswith(READ_PREFIXES), op  # read-only guard (prototype of the botocore allowlist)
        r = getattr(client, op)(**kw)
        r.pop("ResponseMetadata", None)
        calls.append({"service": client.meta.service_model.service_name, "op": op, "params": kw})
        return r

    inv = {"org": {}, "accounts": {}, "idc": {}}
    inv["org"]["describe_organization"] = call(org, "describe_organization")["Organization"]
    roots = call(org, "list_roots")["Roots"]
    inv["org"]["roots"] = roots
    nodes = []  # (id, kind, parent)

    def walk(parent_id):
        for ou in call(org, "list_organizational_units_for_parent", ParentId=parent_id)["OrganizationalUnits"]:
            nodes.append({"id": ou["Id"], "kind": "OU", "name": ou["Name"], "parent": parent_id})
            walk(ou["Id"])
        for a in call(org, "list_accounts_for_parent", ParentId=parent_id)["Accounts"]:
            nodes.append({"id": a["Id"], "kind": "ACCOUNT", "name": a["Name"], "parent": parent_id,
                          "status": a.get("Status"), "joined": a.get("JoinedMethod")})
    nodes.append({"id": root_id, "kind": "ROOT", "name": "Root", "parent": None})
    walk(root_id)
    inv["org"]["nodes"] = nodes
    # ListParents cross-check for one account (the scanner uses the walk; ListParents for single targets)
    inv["org"]["parents_of_p"] = call(org, "list_parents", ChildId=acct_p)["Parents"]
    pols = {}
    attach = []
    for n in nodes:
        for pt in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
            try:
                lst = call(org, "list_policies_for_target", TargetId=n["id"], Filter=pt)["Policies"]
            except Exception as e:
                inv["org"].setdefault("gaps", []).append({"target": n["id"], "type": pt, "err": type(e).__name__})
                continue
            for p in lst:
                attach.append({"policy_id": p["Id"], "target": n["id"], "type": pt})
                if p["Id"] not in pols:
                    d = call(org, "describe_policy", PolicyId=p["Id"])["Policy"]
                    pols[p["Id"]] = {"type": pt, "name": d["PolicySummary"]["Name"],
                                     "aws_managed": d["PolicySummary"].get("AwsManaged"),
                                     "content": json.loads(d["Content"])}
    inv["org"]["policies"] = pols
    inv["org"]["attachments"] = attach
    inv["org"]["rcp_supported_in_moto"] = rcp_ok

    for acct, sess in ((acct_p, sp), (acct_s, ss)):
        iam = sess.client("iam")
        pages = []
        marker = None
        while True:
            kw = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]}
            if marker:
                kw["Marker"] = marker
            r = call(iam, "get_account_authorization_details", **kw)
            pages.append(r)
            if not r.get("IsTruncated"):
                break
            marker = r["Marker"]
        res_pol = {}
        if acct == acct_p:
            res_pol["arn:aws:s3:::prod-data"] = json.loads(call(sess.client("s3"), "get_bucket_policy",
                                                                Bucket="prod-data")["Policy"])
        inv["accounts"][acct] = {"gaad": pages, "resource_policies": res_pol}

    idc = inv["idc"]
    idc["instance"] = call(sso, "list_instances")["Instances"][0]
    idc["permission_sets"] = {}
    for psa in call(sso, "list_permission_sets", InstanceArn=instance_arn)["PermissionSets"]:
        d = call(sso, "describe_permission_set", InstanceArn=instance_arn, PermissionSetArn=psa)["PermissionSet"]
        inline = call(sso, "get_inline_policy_for_permission_set", InstanceArn=instance_arn,
                      PermissionSetArn=psa).get("InlinePolicy") or None
        managed = call(sso, "list_managed_policies_in_permission_set", InstanceArn=instance_arn,
                       PermissionSetArn=psa)["AttachedManagedPolicies"]
        cmp_refs = call(sso, "list_customer_managed_policy_references_in_permission_set", InstanceArn=instance_arn,
                        PermissionSetArn=psa)["CustomerManagedPolicyReferences"]
        idc["permission_sets"][psa] = {"desc": d, "inline": json.loads(inline) if inline else None,
                                       "managed": managed, "cmp_refs": cmp_refs}
    idc["provisioned"] = {}
    idc["assignments"] = []
    for acct in (acct_p, acct_s):
        provisioned = call(sso, "list_permission_sets_provisioned_to_account", InstanceArn=instance_arn,
                           AccountId=acct).get("PermissionSets", [])
        idc["provisioned"][acct] = provisioned
        for psa in provisioned:
            idc["assignments"] += call(sso, "list_account_assignments", InstanceArn=instance_arn, AccountId=acct,
                                       PermissionSetArn=psa)["AccountAssignments"]
    idc["users"] = call(ids, "list_users", IdentityStoreId=store_id)["Users"]
    idc["groups"] = call(ids, "list_groups", IdentityStoreId=store_id)["Groups"]
    idc["memberships"] = {}
    for gr in idc["groups"]:
        idc["memberships"][gr["GroupId"]] = call(ids, "list_group_memberships", IdentityStoreId=store_id,
                                                 GroupId=gr["GroupId"])["GroupMemberships"]
    inv["meta"] = {"management_account": mgmt, "org_id": org_id, "accounts": {"P": acct_p, "S": acct_s},
                   "calls": len(calls), "ops": sorted({c["service"] + ":" + c["op"] for c in calls})}
    return inv


if __name__ == "__main__":
    with mock_aws():
        inv = build_and_collect()
    out = os.path.join(HERE, "mini_inventory.json")
    with open(out, "w") as f:
        json.dump(inv, f, indent=1, sort_keys=True, default=str)
    print("wrote", out)
    print("read-only ops used:", len(inv["meta"]["ops"]), inv["meta"]["calls"], "calls")
    for op in inv["meta"]["ops"]:
        print("  ", op)
    print("org policies:", {k: (v["type"], v["name"]) for k, v in inv["org"]["policies"].items()})
    print("attachments:", len(inv["org"]["attachments"]))
    sys.exit(0)
