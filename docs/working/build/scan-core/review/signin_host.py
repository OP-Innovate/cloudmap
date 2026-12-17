import os, botocore.session
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"
s = botocore.session.get_session()
c = s.create_client("signin", region_name="eu-west-1")
seen = {}
def grab(params, **kw):
    seen["url"] = params["url"]; raise SystemExit
c.meta.events.register("before-call", grab)
try:
    c.create_o_auth2_token(tokenInput={"clientId": "x", "grantType": "refresh_token", "refreshToken": "r"})
except SystemExit:
    pass
except Exception as e:
    print("err", type(e).__name__, str(e)[:300])
print("signin CreateOAuth2Token ->", seen.get("url"))
ops = s.get_service_model("signin").operation_model("CreateOAuth2Token")
print("signin protocol:", s.get_service_model("signin").resolved_protocol, "auth:", ops.auth_type, getattr(ops, "auth", None))
