"""Check: User-Agent produced by appid/extra, and that ignore_configured_endpoint_urls defeats AWS_ENDPOINT_URL_* (moto, fake creds)."""
import os, json, botocore.session
from botocore.config import Config
from moto import mock_aws
assert os.environ["AWS_ACCESS_KEY_ID"] == "testing"
seen = {}
def grab(request, **kw): seen["ua"] = request.headers.get("User-Agent"); seen["url"] = request.url
with mock_aws():
    for ignore in (False, True):
        s = botocore.session.Session(); s.set_config_variable("region", "us-east-1")
        if ignore: s.set_config_variable("ignore_configured_endpoint_urls", True)
        s.get_component("event_emitter").register_first("before-send.ec2.*", grab)
        c = s.create_client("ec2", config=Config(user_agent_appid="cloudmap-0.1.0-ro", user_agent_extra="cloudmap/0.1.0 read-only"))
        print("ignore_configured_endpoint_urls=", ignore, "endpoint_url=", c.meta.endpoint_url)
        try:
            c.describe_vpcs()
        except Exception as e:
            print("  call failed:", type(e).__name__)
print({k: (v.decode() if isinstance(v, bytes) else v) for k, v in seen.items()})
