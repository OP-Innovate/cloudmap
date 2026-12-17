"""Local check (no network): what happens when a before-send handler raises, and when provide-client-params raises."""
import os, json
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"
import botocore.session
from botocore.config import Config

class Violation(Exception):
    pass

events = []
s = botocore.session.get_session()
s.set_config_variable("region", "us-east-1")
def before_send(request, **kw):
    events.append("before-send")
    raise Violation("tripwire")
def needs_retry(**kw):
    events.append(f"needs-retry attempts={kw.get('attempts')} exc={type(kw.get('caught_exception')).__name__}")
def resp(response_dict, exception, context, **kw):
    events.append(f"response-received exc={type(exception).__name__} attempt={context.get('retries',{}).get('attempt')}")
s.register("before-send", before_send, unique_id="t1")
s.register("response-received", resp, unique_id="t2")
c = s.create_client("ec2", config=Config(retries={"mode": "standard", "max_attempts": 4}))
c.meta.events.register_first("needs-retry", needs_retry, unique_id="t3")
try:
    c.describe_vpcs()
except Violation as e:
    print("raised Violation out of the call:", e)
except Exception as e:
    print("raised other:", type(e).__name__, e)
print(events)

# Is the client's event emitter a copy taken at creation time?
late = []
s.register("provide-client-params", lambda **kw: late.append(1), unique_id="late")
try:
    c.describe_vpcs()
except Exception:
    pass
print("handler registered on session after client creation fired on old client:", bool(late))
