"""Which org/region discovery calls does moto 5.2.5 support, and what does it return? (fake creds only)"""
import json, os, boto3
from moto import mock_aws
assert os.environ["AWS_ACCESS_KEY_ID"] == "testing"
out = {}
with mock_aws():
    s = boto3.session.Session(region_name="us-east-1")
    org = s.client("organizations")
    o = org.create_organization(FeatureSet="ALL")["Organization"]
    root = org.list_roots()["Roots"][0]
    out["root_policy_types"] = root.get("PolicyTypes")
    ou = org.create_organizational_unit(ParentId=root["Id"], Name="Workloads")["OrganizationalUnit"]
    acct = org.create_account(Email="aws+prod-pay@example.com", AccountName="prod-pay")["CreateAccountStatus"]
    accts = org.list_accounts_for_parent(ParentId=root["Id"])["Accounts"]
    out["account_keys"] = sorted(accts[0].keys())
    for call, kw in [("enable_policy_type", dict(RootId=root["Id"], PolicyType="RESOURCE_CONTROL_POLICY")),
                     ("list_policies", dict(Filter="RESOURCE_CONTROL_POLICY")),
                     ("list_policies", dict(Filter="SERVICE_CONTROL_POLICY")),
                     ("describe_effective_policy", dict(PolicyType="TAG_POLICY")),
                     ("list_delegated_administrators", {}),
                     ("list_aws_service_access_for_organization", {}),
                     ("describe_resource_policy", {})]:
        try:
            r = getattr(org, call)(**kw); r.pop("ResponseMetadata", None)
            out[f"{call}:{kw.get('Filter') or kw.get('PolicyType') or ''}"] = "ok " + json.dumps(r, default=str)[:160]
        except Exception as e:
            out[f"{call}:{kw.get('Filter') or kw.get('PolicyType') or ''}"] = f"{type(e).__name__}: {str(e)[:120]}"
    for svc, call, kw in [("account", "list_regions", {}), ("ec2", "describe_regions", {"AllRegions": True}),
                          ("ec2", "describe_availability_zones", {}), ("cloudcontrol", "list_resources", {"TypeName": "AWS::Logs::LogGroup"}),
                          ("resource-explorer-2", "list_indexes", {})]:
        try:
            r = getattr(s.client(svc), call)(**kw); r.pop("ResponseMetadata", None)
            out[f"{svc}.{call}"] = "ok " + json.dumps(r, default=str)[:200]
        except Exception as e:
            out[f"{svc}.{call}"] = f"{type(e).__name__}: {str(e)[:120]}"
print(json.dumps(out, indent=1))
