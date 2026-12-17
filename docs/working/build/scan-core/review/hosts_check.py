"""Resolve endpoint hosts locally (no requests sent) for services whose hosts may not end in amazonaws.com."""
import os, botocore.session
from botocore.config import Config
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"
s = botocore.session.get_session()
def host(svc, region, **cfg):
    c = s.create_client(svc, region_name=region, config=Config(**cfg) if cfg else None)
    seen = {}
    def grab(params, **kw):
        seen["url"] = params["url"]; raise SystemExit  # stop before signing/sending
    c.meta.events.register("before-call", grab)
    op = {"signin": ("create_o_auth2_token", {}), "sso": ("get_role_credentials", {"roleName": "r", "accountId": "123456789012", "accessToken": "x"}),
          "sso-oidc": ("create_token", {"clientId": "c", "clientSecret": "s", "grantType": "g"}),
          "sts": ("get_caller_identity", {}), "ec2": ("describe_vpcs", {}), "account": ("list_regions", {}),
          "organizations": ("describe_organization", {}), "cloudcontrol": ("list_resources", {"TypeName": "AWS::EC2::VPC"}),
          "s3": ("list_buckets", {}), "iam": ("list_roles", {})}[svc]
    try:
        getattr(c, op[0])(**op[1])
    except SystemExit:
        pass
    except Exception as e:
        return f"error before call: {type(e).__name__}: {str(e)[:120]}"
    return seen.get("url")
print(s.get_service_model("signin").operation_names)
for svc in ("signin", "sso", "sso-oidc", "sts", "ec2", "account", "organizations", "cloudcontrol", "s3", "iam"):
    print(svc, "->", host(svc, "eu-west-1"))
print("ec2 dualstack ->", host("ec2", "eu-west-1", use_dualstack_endpoint=True))
print("ec2 fips us-east-1 ->", host("ec2", "us-east-1", use_fips_endpoint=True))
print("sts global (no region) ->", host("sts", None) if False else "skipped")
