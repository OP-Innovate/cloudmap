import os, json, boto3
from moto import mock_aws
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing" and "/scratchpad/build/" in os.environ["HOME"]
with mock_aws():
    org = boto3.client("organizations", region_name="us-east-1"); org.create_organization(FeatureSet="ALL")
    acct = org.create_account(Email="x@example.invalid", AccountName="x")["CreateAccountStatus"]["AccountId"]
    sso = boto3.client("sso-admin", region_name="us-east-1"); ids = boto3.client("identitystore", region_name="us-east-1")
    inst = sso.list_instances()["Instances"][0]; ia = inst["InstanceArn"]
    ps = sso.create_permission_set(Name="P1", InstanceArn=ia)["PermissionSet"]["PermissionSetArn"]
    g = ids.create_group(IdentityStoreId=inst["IdentityStoreId"], DisplayName="G")["GroupId"]
    r = sso.create_account_assignment(InstanceArn=ia, TargetId=acct, TargetType="AWS_ACCOUNT", PermissionSetArn=ps, PrincipalType="GROUP", PrincipalId=g)
    print("create status:", r["AccountAssignmentCreationStatus"]["Status"])
    print("provisioned_to_account:", sso.list_permission_sets_provisioned_to_account(InstanceArn=ia, AccountId=acct).get("PermissionSets"))
    print("accounts_for_provisioned_ps:", sso.list_accounts_for_provisioned_permission_set(InstanceArn=ia, PermissionSetArn=ps).get("AccountIds"))
    print("list_account_assignments:", sso.list_account_assignments(InstanceArn=ia, AccountId=acct, PermissionSetArn=ps)["AccountAssignments"])
    print("for_principal:", sso.list_account_assignments_for_principal(InstanceArn=ia, PrincipalId=g, PrincipalType="GROUP")["AccountAssignments"])
    try:
        sso.provision_permission_set(InstanceArn=ia, PermissionSetArn=ps, TargetType="AWS_ACCOUNT", TargetId=acct)
        print("after provision:", sso.list_permission_sets_provisioned_to_account(InstanceArn=ia, AccountId=acct).get("PermissionSets"))
    except Exception as e:
        print("provision err", type(e).__name__, e)
    # does moto create the AWSReservedSSO role in the member account?
    c = boto3.client("sts").assume_role(RoleArn=f"arn:aws:iam::{acct}:role/OrganizationAccountAccessRole", RoleSessionName="probe")["Credentials"]
    iam = boto3.client("iam", aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"])
    print("member roles:", [ (x["RoleName"], x["Path"]) for x in iam.list_roles()["Roles"]])
