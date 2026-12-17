"""Review experiment R1: does a register_first before-send fault handler really pre-empt moto?
Fake credentials only, HOME redirected, run under `unshare -rn`. No AWS contact possible."""
import json, os, sys
for k in list(os.environ):
    if k.startswith("AWS_"):
        del os.environ[k]
here = os.path.dirname(os.path.abspath(__file__))
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_SESSION_TOKEN="testing",
                  AWS_DEFAULT_REGION="us-east-1", AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
                  AWS_EC2_METADATA_DISABLED="true", HOME=os.path.join(here, "home"))
import boto3, botocore
from botocore.awsrequest import AWSResponse
from moto import mock_aws
from moto.core import models as moto_models

out = {}
calls = {"moto": 0}
orig_call = type(moto_models.botocore_stubber).__call__
def counting_call(self, event_name, request, **kw):
    calls["moto"] += 1
    return orig_call(self, event_name, request, **kw)
type(moto_models.botocore_stubber).__call__ = counting_call

class Raw:
    def __init__(self, b): self.b = b
    def stream(self, **kw):
        yield self.b
    def read(self, *a, **kw):
        b, self.b = self.b, b""; return b

def deny_handler(request, **kw):
    body = (b'{"__type":"AccessDeniedException","message":"User: arn:aws:sts::123456789012:assumed-role/cloudmap-readonly/s '
            b'is not authorized to perform: organizations:DescribeOrganization with an explicit deny in a service control policy"}')
    return AWSResponse(request.url, 400, {"Content-Type": "application/x-amz-json-1.1"}, Raw(body))

with mock_aws():
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    # 1) racing: register_first on an implemented op -> who wins, and does moto still run?
    calls["moto"] = 0
    org.meta.events.register_first("before-send.organizations.DescribeOrganization", deny_handler)
    try:
        org.describe_organization(); out["race_implemented"] = "moto response won"
    except botocore.exceptions.ClientError as e:
        out["race_implemented"] = f"injected fault won ({e.response['Error']['Code']})"
    out["race_implemented_moto_handler_calls"] = calls["moto"]

    # 2) racing on an operation moto does not implement
    ce = boto3.client("organizations", region_name="us-east-1")
    unimpl = None
    for op, kwargs in [("describe_resource_policy", {}), ("list_handshakes_for_organization", {}), ("describe_effective_policy", {"PolicyType": "TAG_POLICY"})]:
        try:
            getattr(ce, op)(**kwargs)
        except NotImplementedError:
            unimpl = (op, kwargs); break
        except Exception:
            continue
    out["unimplemented_op_found"] = unimpl[0] if unimpl else None
    if unimpl:
        opname = "".join(w.capitalize() for w in unimpl[0].split("_"))
        ce.meta.events.register_first(f"before-send.organizations.{opname}", deny_handler)
        try:
            getattr(ce, unimpl[0])(**unimpl[1]); out["race_unimplemented"] = "no error?"
        except botocore.exceptions.ClientError as e:
            out["race_unimplemented"] = f"injected fault won ({e.response['Error']['Code']})"
        except NotImplementedError as e:
            out["race_unimplemented"] = f"moto NotImplementedError beat the injected fault: {e}"

    # 3) single dispatcher replacing moto's builtin entry: fault short-circuits moto
    from botocore import handlers as bh
    idx = [i for i, spec in enumerate(bh.BUILTIN_HANDLERS) if spec[1] is moto_models.botocore_stubber]
    plan = {"organizations.DescribeOrganization"}
    def dispatcher(request, event_name=None, **kw):
        svc_op = ".".join(event_name.split(".")[1:3])
        if svc_op in plan:
            return deny_handler(request)
        return moto_models.botocore_stubber(event_name, request, **kw)
    for i in idx:
        bh.BUILTIN_HANDLERS[i] = ("before-send", dispatcher)
    s = boto3.session.Session()
    org2 = s.client("organizations", region_name="us-east-1")
    calls["moto"] = 0
    try:
        org2.describe_organization(); out["dispatcher"] = "moto response won"
    except botocore.exceptions.ClientError as e:
        out["dispatcher"] = f"injected fault won ({e.response['Error']['Code']})"
    out["dispatcher_moto_handler_calls"] = calls["moto"]
    org2.list_roots(); out["dispatcher_passthrough_moto_calls"] = calls["moto"]
print(json.dumps(out, indent=1))
