"""moto-backed prototype run for the org-deploy part. Fake credentials only; never contacts AWS."""
from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
BUILD = HERE.parent
OUT = BUILD / "out"
OUT.mkdir(exist_ok=True)
for k, v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
             "AWS_DEFAULT_REGION": "us-east-1", "AWS_CONFIG_FILE": "/dev/null",
             "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "HOME": str(BUILD / "home")}.items():
    os.environ[k] = v
sys.path.insert(0, str(HERE))

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402
from moto import mock_aws  # noqa: E402

import names  # noqa: E402
import policy_gen  # noqa: E402
import scp_eval  # noqa: E402
import templates  # noqa: E402
from access import SessionBroker, classify_assume_error, plan_access  # noqa: E402
from trust import OrgContext, bootstrap_session_policy, check_trust_size, hub_trust, member_trust  # noqa: E402

REGIONS = ["us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-1", "sa-east-1"]

# Representative manifest-declared actions of MVP collectors (the real set is generated from manifests).
REQUIRED = {
    "organizations:DescribeOrganization", "organizations:ListRoots", "organizations:ListAccounts",
    "organizations:ListOrganizationalUnitsForParent", "organizations:ListAccountsForParent",
    "organizations:ListPolicies", "organizations:DescribePolicy", "organizations:ListTargetsForPolicy",
    "organizations:ListDelegatedAdministrators", "organizations:ListAWSServiceAccessForOrganization",
    "organizations:DescribeEffectivePolicy", "organizations:ListTagsForResource", "account:ListRegions",
    "account:GetAlternateContact", "ec2:DescribeRegions", "ec2:DescribeAvailabilityZones", "ec2:DescribeVpcs",
    "ec2:DescribeSubnets", "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "ec2:DescribeNetworkAcls",
    "ec2:DescribeInternetGateways", "ec2:DescribeNatGateways", "ec2:DescribeInstances",
    "ec2:DescribeLaunchTemplates", "ec2:DescribeLaunchTemplateVersions", "ec2:DescribeTransitGateways",
    "ec2:DescribeTransitGatewayAttachments", "ec2:DescribeVpcEndpoints", "ec2:DescribeVpcPeeringConnections",
    "ec2:GetEbsEncryptionByDefault", "ec2:GetEbsDefaultKmsKeyId", "ec2:GetInstanceMetadataDefaults",
    "ec2:GetSerialConsoleAccessStatus", "ec2:DescribeVpcBlockPublicAccessOptions",
    "ec2:GetImageBlockPublicAccessState", "ec2:GetSnapshotBlockPublicAccessState", "ec2:DescribeIpamPools",
    "ec2:GetIpamPoolAllocations", "ec2:DescribeFlowLogs", "iam:GetAccountAuthorizationDetails",
    "iam:ListAccessKeys", "iam:GetAccessKeyLastUsed", "iam:ListMFADevices", "iam:GetLoginProfile",
    "iam:GetAccountPasswordPolicy", "iam:GetAccountSummary", "iam:ListOpenIDConnectProviders",
    "iam:GetOpenIDConnectProvider", "iam:ListSAMLProviders", "iam:GetCredentialReport",
    "s3:ListAllMyBuckets", "s3:GetBucketLocation", "s3:GetBucketPolicy", "s3:GetBucketPolicyStatus",
    "s3:GetBucketPublicAccessBlock", "s3:GetBucketOwnershipControls", "s3:GetBucketAcl", "s3:GetEncryptionConfiguration",
    "s3:GetAccountPublicAccessBlock", "rds:DescribeDBInstances", "rds:DescribeDBClusters", "rds:DescribeDBSnapshots",
    "dynamodb:ListTables", "dynamodb:DescribeTable", "kms:ListKeys", "kms:DescribeKey", "kms:GetKeyPolicy",
    "kms:GetKeyRotationStatus", "kms:ListAliases", "secretsmanager:ListSecrets", "secretsmanager:DescribeSecret",
    "secretsmanager:GetResourcePolicy", "lambda:ListFunctions", "lambda:GetFunctionConfiguration",
    "lambda:GetPolicy", "lambda:ListFunctionUrlConfigs", "lambda:ListTags", "elasticloadbalancing:DescribeLoadBalancers",
    "elasticloadbalancing:DescribeListeners", "elasticloadbalancing:DescribeRules",
    "elasticloadbalancing:DescribeTargetGroups", "autoscaling:DescribeAutoScalingGroups",
    "cloudtrail:DescribeTrails", "cloudtrail:GetTrailStatus", "cloudtrail:GetEventSelectors",
    "cloudtrail:LookupEvents", "guardduty:ListDetectors", "guardduty:GetDetector",
    "config:DescribeConfigurationRecorders", "config:DescribeConfigurationRecorderStatus",
    "securityhub:DescribeHub", "access-analyzer:ListAnalyzers", "logs:DescribeMetricFilters",
    "logs:DescribeLogGroups", "cloudwatch:DescribeAlarms", "sns:ListTopics", "sns:ListSubscriptionsByTopic",
    "sns:GetTopicAttributes", "tag:GetResources", "tag:GetTagKeys", "tag:GetTagValues",
    "resource-explorer-2:ListIndexes", "resource-explorer-2:ListResources", "cloudformation:ListResources",
    "cloudformation:DescribeStacks", "ram:GetResourceShares", "sso:ListInstances", "iam:ListOrganizationsFeatures",
}


def build_org():
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    try:
        org.enable_policy_type(RootId=root, PolicyType="SERVICE_CONTROL_POLICY")
    except ClientError:
        pass
    ous = {n: org.create_organizational_unit(ParentId=root, Name=n)["OrganizationalUnit"]["Id"]
           for n in ["Security", "Infrastructure", "Workloads", "Sandbox"]}
    accts = {}
    for name, ou in [("audit", "Security"), ("log-archive", "Security"), ("network", "Infrastructure"),
                     ("prod", "Workloads"), ("dev", "Workloads"), ("sandbox-1", "Sandbox"), ("under-root", None)]:
        st = org.create_account(Email=f"aws+{name}@example.com", AccountName=name)["CreateAccountStatus"]
        aid = org.describe_create_account_status(CreateAccountRequestId=st["Id"])["CreateAccountStatus"]["AccountId"]
        if ou:
            org.move_account(AccountId=aid, SourceParentId=root, DestinationParentId=ous[ou])
        accts[name] = aid
    region_deny = {"Version": "2012-10-17", "Statement": [{
        "Sid": "RegionDeny", "Effect": "Deny",
        "NotAction": ["iam:*", "organizations:*", "sts:*", "account:*", "cloudtrail:LookupEvents", "config:*",
                      "kms:*", "tag:GetResources", "ec2:DescribeRegions", "ec2:DescribeTransitGateways",
                      "resource-explorer-2:*", "s3:GetAccountPublicAccessBlock", "s3:ListAllMyBuckets",
                      "s3:GetBucketLocation", "access-analyzer:*", "sso:*"],
        "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1", "eu-central-1"]},
                      "ArnNotLike": {"aws:PrincipalARN": ["arn:*:iam::*:role/AWSControlTowerExecution"]}}}]}
    deny_leave = {"Version": "2012-10-17", "Statement": [{"Sid": "NoLeave", "Effect": "Deny",
                                                          "Action": ["organizations:LeaveOrganization"],
                                                          "Resource": "*"}]}
    p1 = org.create_policy(Content=json.dumps(region_deny), Description="region deny", Name="region-deny",
                           Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"]
    p2 = org.create_policy(Content=json.dumps(deny_leave), Description="deny leave", Name="deny-leave",
                           Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"]
    org.attach_policy(PolicyId=p1, TargetId=ous["Workloads"])
    org.attach_policy(PolicyId=p2, TargetId=root)
    org.register_delegated_administrator(AccountId=accts["audit"], ServicePrincipal="guardduty.amazonaws.com")
    return org, root, ous, accts


def chain_for(org, target_id):
    """Root..OU..account chain of SCP documents (policy id + content) for one account."""
    chain = [target_id]
    cur = target_id
    while True:
        parents = org.list_parents(ChildId=cur)["Parents"]
        if not parents:
            break
        cur = parents[0]["Id"]
        chain.append(cur)
        if parents[0]["Type"] == "ROOT":
            break
    chain.reverse()
    levels = []
    for node in chain:
        pols = org.list_policies_for_target(TargetId=node, Filter="SERVICE_CONTROL_POLICY")["Policies"]
        docs = []
        for p in pols:
            content = org.describe_policy(PolicyId=p["Id"])["Policy"]["Content"]
            docs.append((p["Id"], json.loads(content)))
        levels.append((node, docs))
    return levels


def creds_in(account_id: str, role="OrganizationAccountAccessRole"):
    sts = boto3.client("sts", region_name="us-east-1")
    c = sts.assume_role(RoleArn=f"arn:aws:iam::{account_id}:role/{role}", RoleSessionName="setup")["Credentials"]
    return boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                         aws_session_token=c["SessionToken"], region_name="us-east-1")


def main():
    results = {}
    with mock_aws():
        org, root, ous, accts = build_org()
        mgmt = boto3.client("sts").get_caller_identity()["Account"]
        org_id = org.describe_organization()["Organization"]["Id"]
        ctx = OrgContext(partition="aws", org_id=org_id, management_account=mgmt, hub_account=accts["audit"],
                         operator_principal_patterns=(
                             f"arn:aws:iam::{accts['audit']}:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_CloudmapOperator_*",
                             f"arn:aws:iam::{accts['audit']}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_CloudmapOperator_*"),
                         operator_accounts=(accts["audit"],))
        # ---------------- 1. policy generation -----------------------------------------------------------------
        sa = json.load(open(BUILD / "ref" / "SecurityAudit.v95.json"))
        voa = json.load(open(BUILD / "ref" / "ViewOnlyAccess.v49.excerpt.json"))
        bundle = policy_gen.generate(REQUIRED, [sa, voa])
        results["policy"] = bundle.report
        (OUT / "cloudmap-readonly-deny.json").write_text(json.dumps(bundle.deny_base, indent=1))
        (OUT / "cloudmap-readonly-deny-optin.json").write_text(json.dumps(bundle.deny_optin, indent=1))
        # ---------------- 2. trust policies --------------------------------------------------------------------
        results["trust_sizes"] = {"member": check_trust_size(member_trust(ctx)), "hub": check_trust_size(hub_trust(ctx))}
        arns, inline, size = bootstrap_session_policy([a for a in bundle.deny_base["Statement"][0]["Action"]][:60])
        results["bootstrap_session_policy_chars"] = size
        # ---------------- 3. templates + cfn-lint ---------------------------------------------------------------
        ph = SimpleNamespace(hub_arn="__HUB__", org_id="__ORG__", source_identity_mode="cloudmap")
        tmpl = {"cloudmap-readonly-stackset.json": templates.member_template(bundle, ph),
                "cloudmap-mgmt-readonly.json": templates.member_template(bundle, ph, mgmt=True),
                "cloudmap-hub.json": templates.hub_template(ctx),
                "cloudmap-hub-alarm.json": templates.hub_alarm_template(ctx)}
        for fn, doc in tmpl.items():
            (OUT / fn).write_text(templates.canonical(doc))
        lint = subprocess.run([str(BUILD.parent.parent / "motoenv" / "bin" / "cfn-lint"), "--format", "parseable",
                               *[str(OUT / f) for f in tmpl]], capture_output=True, text=True)
        results["cfn_lint_rc"] = lint.returncode
        results["cfn_lint_findings"] = [l for l in lint.stdout.splitlines() if l][:20]
        results["template_bytes"] = {f: len((OUT / f).read_bytes()) for f in tmpl}
        # determinism: regenerate and compare bytes
        again = templates.canonical(templates.member_template(policy_gen.generate(REQUIRED, [sa, voa]), ph))
        results["deterministic_member_template"] = again == (OUT / "cloudmap-readonly-stackset.json").read_text()
        # ---------------- 4. deploy into moto (stand-in for the customer's deployment) ---------------------------
        audit = creds_in(accts["audit"])
        cfn_audit = audit.client("cloudformation")
        cfn_audit.create_stack(StackName="cloudmap-hub", TemplateBody=json.dumps(tmpl["cloudmap-hub.json"]),
                               Capabilities=["CAPABILITY_NAMED_IAM"])
        hub_role = audit.client("iam").get_role(RoleName="cloudmap-hub")["Role"]
        results["hub_deployed"] = hub_role["Arn"]
        params = [{"ParameterKey": "HubRoleArn", "ParameterValue": ctx.hub_arn},
                  {"ParameterKey": "OrgId", "ParameterValue": org_id}]
        cfn_mgmt = boto3.client("cloudformation", region_name="us-east-1")
        stackset_ok = False
        try:
            cfn_mgmt.create_stack_set(StackSetName="cloudmap-readonly",
                                      TemplateBody=json.dumps(tmpl["cloudmap-readonly-stackset.json"]),
                                      PermissionModel="SERVICE_MANAGED", Parameters=params,
                                      AutoDeployment={"Enabled": True, "RetainStacksOnAccountRemoval": False},
                                      Capabilities=["CAPABILITY_NAMED_IAM"])
            cfn_mgmt.create_stack_instances(StackSetName="cloudmap-readonly",
                                            DeploymentTargets={"OrganizationalUnitIds": [root]},
                                            Regions=["us-east-1"],
                                            OperationPreferences={"FailureTolerancePercentage": 10,
                                                                  "MaxConcurrentPercentage": 25})
            inst = cfn_mgmt.list_stack_instances(StackSetName="cloudmap-readonly")["Summaries"]
            results["stackset_instances"] = sorted((i["Account"], i.get("Status")) for i in inst)
            stackset_ok = any(i["Account"] == accts["prod"] for i in inst)
        except ClientError as e:
            results["stackset_error"] = str(e)
        deployed_by_stack = []
        for name, aid in accts.items():
            s = creds_in(aid)
            try:
                s.client("iam").get_role(RoleName="cloudmap-readonly")
            except ClientError:
                s.client("cloudformation").create_stack(StackName="cloudmap-readonly",
                                                        TemplateBody=json.dumps(tmpl["cloudmap-readonly-stackset.json"]),
                                                        Parameters=params, Capabilities=["CAPABILITY_NAMED_IAM"])
                deployed_by_stack.append(name)
        results["member_roles_via_plain_stack_fallback"] = deployed_by_stack
        cfn_mgmt.create_stack(StackName="cloudmap-mgmt-readonly",
                              TemplateBody=json.dumps(tmpl["cloudmap-mgmt-readonly.json"]), Parameters=params,
                              Capabilities=["CAPABILITY_NAMED_IAM"])
        prod_role = creds_in(accts["prod"]).client("iam").get_role(RoleName="cloudmap-readonly")["Role"]
        trust_live = prod_role["AssumeRolePolicyDocument"]
        if isinstance(trust_live, str):
            from urllib.parse import unquote
            trust_live = json.loads(unquote(trust_live))
        results["prod_trust_matches_generated"] = trust_live == member_trust(ctx)
        att = creds_in(accts["prod"]).client("iam").list_attached_role_policies(RoleName="cloudmap-readonly")
        results["prod_attached"] = sorted(p["PolicyName"] for p in att["AttachedPolicies"])
        # ---------------- 5. access plan + session broker with fake clock ----------------------------------------
        accounts = org.list_accounts()["Accounts"]
        plan = plan_access(accounts, ctx)
        clock = {"now": datetime.now(timezone.utc)}
        run = names.run_id()
        si = names.source_identity(names.operator_from_caller_arn(
            "arn:aws:sts::1:assumed-role/AWSReservedSSO_CloudmapOperator_ab12/jane.doe@example.com"), run)
        broker = SessionBroker(boto3.Session(region_name="eu-west-1"), ctx, run, si,
                               names.session_tags(run, "1.0.0"), "eu-west-1", clock=lambda: clock["now"])
        ok = 0
        for p in plan:
            if p.status != "planned":
                continue
            s = broker.session(p.account_id, p.role_arn)
            ident = s.client("sts").get_caller_identity()
            p.status = "ok" if ident["Account"] == p.account_id else "wrong_account"
            ok += p.status == "ok"
        n_before = len(broker.assume_log)
        clock["now"] += timedelta(minutes=46)          # past the 15-minute advisory window of a 60-minute session
        s = broker.session(accts["prod"], ctx.role_arn(accts["prod"], ctx.member_role))
        s._session._credentials.get_frozen_credentials()
        results["access_plan"] = {"accounts": len(plan), "ok": ok,
                                  "methods": sorted({(p.method) for p in plan}),
                                  "assume_calls_initial": n_before,
                                  "assume_calls_after_46min": len(broker.assume_log),
                                  "source_identity": si}
        # ---------------- 6. SCP region matrix for the scanner principal -----------------------------------------
        universe = sorted({policy_gen._norm(a) for a in REQUIRED})
        global_prefixes = ("iam:", "organizations:", "account:", "sts:")
        regional_idx = [i for i, a in enumerate(universe) if not a.startswith(global_prefixes)
                        and a not in ("s3:ListAllMyBuckets",)]
        matrix = {}
        for name in ["prod", "audit", "under-root"]:
            levels_raw = chain_for(org, accts[name])
            levels = [[st for pid, doc in docs for st in scp_eval.compile_policy(pid, doc, universe)]
                      for node, docs in levels_raw]
            base_ctx = {"aws:principalarn": ctx.role_arn(accts[name], ctx.member_role),
                        "aws:principalaccount": accts[name], "aws:principalorgid": org_id,
                        "aws:sourceidentity": si, "aws:principalisawsservice": "false",
                        "aws:multifactorauthpresent": scp_eval.UNKNOWN}
            m = scp_eval.region_matrix(levels, universe, regional_idx, REGIONS, base_ctx)
            matrix[name] = {r: (v["verdict"], v["denied"], v["allowed"]) for r, v in m.items()}
            if name == "prod":
                results["prod_us_east_1_still_allowed"] = m["us-east-1"]["still_allowed_examples"]
                results["prod_us_east_1_deny_evidence"] = m["us-east-1"]["deny_evidence"]
        results["scp_region_matrix"] = matrix
        # exemption variant: add the scanner role to ArnNotLike and re-evaluate prod
        levels_raw = chain_for(org, accts["prod"])
        patched = []
        for node, docs in levels_raw:
            sts_ = []
            for pid, doc in docs:
                d = json.loads(json.dumps(doc))
                for st in d["Statement"]:
                    c = st.get("Condition", {}).get("ArnNotLike")
                    if c:
                        c["aws:PrincipalARN"] = c["aws:PrincipalARN"] + ["arn:*:iam::*:role/cloudmap-readonly"]
                sts_ += scp_eval.compile_policy(pid, d, universe)
            patched.append(sts_)
        base_ctx = {"aws:principalarn": ctx.role_arn(accts["prod"], ctx.member_role)}
        m2 = scp_eval.region_matrix(patched, universe, regional_idx, REGIONS, base_ctx)
        results["prod_with_exemption"] = {r: v["verdict"] for r, v in m2.items()}
        # ---------------- 7. error classification --------------------------------------------------------------
        def ce(code, msg):
            return ClientError({"Error": {"Code": code, "Message": msg}}, "AssumeRole")
        samples = [
            ce("AccessDenied", "User: arn:aws:sts::2:assumed-role/cloudmap-hub/x is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::5:role/cloudmap-readonly"),
            ce("AccessDenied", "User: arn:aws:sts::2:assumed-role/cloudmap-hub/x is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::5:role/cloudmap-readonly with an explicit deny in a service control policy: arn:aws:organizations::1:policy/o-abc/service_control_policy/p-123"),
            ce("AccessDenied", "User: ... is not authorized to perform: sts:AssumeRole on resource: arn:aws:iam::5:role/cloudmap-readonly with an explicit deny in a resource control policy"),
            ce("AccessDenied", "User: ... is not authorized to perform: sts:AssumeRole because no identity-based policy allows the sts:AssumeRole action"),
            ce("ExpiredToken", "The security token included in the request is expired"),
        ]
        results["classify"] = [classify_assume_error(s) for s in samples]
    print(json.dumps(results, indent=1, default=str))
    (OUT / "proto_results.json").write_text(json.dumps(results, indent=1, default=str))


if __name__ == "__main__":
    main()
