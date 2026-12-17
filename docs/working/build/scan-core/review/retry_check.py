"""Local (canned transport via before-send, nothing leaves the machine): does botocore retry a throttle internally,
and does Config(retries={'total_max_attempts': 1}) disable it? Also time spent sleeping in botocore."""
import os, time
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"
import botocore.session
from botocore.awsrequest import AWSResponse
from botocore.config import Config

class Raw:
    def __init__(self, b): self._b = b
    def stream(self, **kw): yield self._b
BODY = (b'<?xml version="1.0" encoding="UTF-8"?><Response><Errors><Error><Code>RequestLimitExceeded</Code>'
        b'<Message>Request limit exceeded.</Message></Error></Errors><RequestID>r-1</RequestID></Response>')
def run(cfg):
    s = botocore.session.get_session()
    sent = []
    def canned(request, **kw):
        sent.append(time.monotonic())
        return AWSResponse(request.url, 503, {"Content-Type": "text/xml"}, Raw(BODY))
    c = s.create_client("ec2", region_name="eu-west-1", config=cfg)
    c.meta.events.register_first("before-send", canned)
    t0 = time.monotonic()
    try:
        c.describe_vpcs()
    except Exception as e:
        err = type(e).__name__ + ":" + getattr(e, "response", {}).get("Error", {}).get("Code", "")
    return len(sent), round(time.monotonic() - t0, 2), err
print("standard max_attempts=4 :", run(Config(retries={"mode": "standard", "max_attempts": 4})))
print("standard total_max_attempts=1 :", run(Config(retries={"mode": "standard", "total_max_attempts": 1})))
