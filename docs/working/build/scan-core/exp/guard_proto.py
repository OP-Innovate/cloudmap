"""Prototype: read-only guard + capture + redaction on botocore events, against moto (fake creds only)."""
import hashlib, hmac, io, json, os, re, sys, time, zipfile, contextvars
from urllib.parse import urlsplit
import boto3, botocore.session
from botocore.config import Config
from moto import mock_aws

assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing", "fake creds only"

class ReadOnlyViolation(Exception):
    pass

CALL_CTX = contextvars.ContextVar("cloudmap_call_ctx", default=None)

class Guard:
    WRITE_VERB = re.compile(r"^(Create|Delete|Put|Update|Modify|Attach|Detach|Associate|Disassociate|Enable|Disable|Start|Stop|Reboot|Terminate|Run|Register|Deregister|Tag|Untag|Set|Add|Remove|Replace|Reset|Restore|Import|Export|Copy|Send|Publish|Invoke|Execute|Accept|Reject|Cancel|Authorize|Revoke|Allocate|Release|Request|Issue|Generate|Sign|Encrypt|Decrypt|Rotate|Purchase|Subscribe|Unsubscribe)")
    HARD_DENY = {("s3", "GetObject"), ("secretsmanager", "GetSecretValue"), ("ssm", "GetParameter"),
                 ("ssm", "GetParameters"), ("ssm", "GetParametersByPath"), ("kms", "Decrypt"),
                 ("lambda", "GetFunction"), ("ec2", "GetPasswordData"), ("ec2", "GetConsoleOutput"),
                 ("ec2", "DescribeInstanceAttribute"), ("cloudformation", "GetTemplate"),
                 ("resource-explorer-2", "Search"), ("dynamodb", "Scan"), ("dynamodb", "Query")}
    WRITE_EXCEPTIONS = {("sts", "AssumeRole")}
    def __init__(self, allow, assume_arns, host_suffixes=(".amazonaws.com",)):
        self.allow = set(allow); self.assume_arns = set(assume_arns); self.host_suffixes = host_suffixes
        self.sent = []          # (service, op) that reached before-send
        self.blocked = []
    def _check(self, model, params=None):
        key = (model.service_model.service_name, model.name)
        if key in self.HARD_DENY:
            raise ReadOnlyViolation(f"hard-denied {key}")
        if key not in self.allow:
            raise ReadOnlyViolation(f"undeclared {key}")
        if self.WRITE_VERB.match(model.name) and key not in self.WRITE_EXCEPTIONS:
            raise ReadOnlyViolation(f"write verb {key}")
        if key == ("sts", "AssumeRole") and params is not None and params.get("RoleArn") not in self.assume_arns:
            raise ReadOnlyViolation(f"AssumeRole into unplanned ARN {params.get('RoleArn')}")
        return key
    # earliest hook: before serialization and endpoint resolution
    def on_provide_params(self, params, model, context, **kw):
        try:
            self._check(model, params)
        except ReadOnlyViolation:
            self.blocked.append((model.service_model.service_name, model.name)); raise
        ctx = CALL_CTX.get()
        context["cloudmap"] = dict(ctx or {}, op=model.name, svc=model.service_model.service_name)
        return None
    def on_before_call(self, model, params, context, **kw):
        self._check(model)
        host = urlsplit(params["url"]).hostname or ""
        if not host.endswith(self.host_suffixes):
            raise ReadOnlyViolation(f"non-AWS host {host}")
        return None
    def on_before_send(self, request, event_name, **kw):
        _, svc_id, op = event_name.split(".", 2)
        self.sent.append((svc_id, op))
        return None

class Redactor:
    SECRET_KEYS = re.compile(r"(secret|token|password|passwd|pwd|api[_-]?key|private[_-]?key|credential)", re.I)
    AKID = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
    PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
    def __init__(self, key: bytes, key_id="k1"):
        self.key, self.key_id = key, key_id
    @staticmethod
    def bucket(n):
        for hi in (0, 8, 16, 32, 64, 128, 256):
            if n <= hi: return f"<={hi}"
        return ">256"
    def marker(self, value, kind, rule):
        raw = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"))
        fp = hmac.new(self.key, f"cloudmap/v1/{kind}\x00".encode() + raw.encode(), hashlib.sha256).hexdigest()[:32]
        return {"$redacted": {"v": 1, "kind": kind, "rule": rule, "len": self.bucket(len(raw)),
                              "fp": f"hmac-sha256:{self.key_id}:{fp}"}}
    def redact(self, obj, sensitive_paths, path=""):
        if isinstance(obj, dict):
            out = {}
            for k, v in obj.items():
                p = f"{path}/{k}"
                if any(re.fullmatch(sp, p) for sp in sensitive_paths):
                    if isinstance(v, dict):   # map of secrets: keep keys, mark values
                        out[k] = {kk: self.marker(vv, "secret", "model-sensitive") for kk, vv in v.items()}
                    else:
                        out[k] = self.marker(v, "secret", "model-sensitive")
                else:
                    out[k] = self.redact(v, sensitive_paths, p)
            return out
        if isinstance(obj, list):
            return [self.redact(v, sensitive_paths, f"{path}/*") for v in obj]
        if isinstance(obj, str) and (self.AKID.search(obj) or self.PEM.search(obj)):
            return self.marker(obj, "secret", "value-detector")
        return obj

def main():
    captured = []
    guard = Guard(
        allow={("ec2", "DescribeVpcs"), ("ec2", "DescribeSecurityGroups"), ("sts", "GetCallerIdentity"),
               ("sts", "AssumeRole"), ("lambda", "GetFunctionConfiguration"), ("lambda", "ListFunctions")},
        assume_arns={"arn:aws:iam::123456789012:role/cloudmap-hub"})
    red = Redactor(os.urandom(32))
    canary = "cm-canary-" + os.urandom(8).hex()
    with mock_aws():
        # Setup (outside the guarded session): a Lambda with a planted secret in env vars.
        setup = boto3.session.Session(region_name="us-east-1")
        iam = setup.client("iam")
        role = iam.create_role(RoleName="fn-role-x7k2qp", Path="/service-role/",
            AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow",
            "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}))["Role"]["Arn"]
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z: z.writestr("app.py", "def handler(e,c): return 1")
        setup.client("lambda").create_function(FunctionName="report-gen", Runtime="python3.12", Role=role,
            Handler="app.handler", Code={"ZipFile": buf.getvalue()},
            Environment={"Variables": {"API_TOKEN": canary, "STAGE": "prod"}})

        # Guarded scanner session
        bs = botocore.session.get_session()
        bs.set_config_variable("region", "us-east-1")
        ev = bs.get_component("event_emitter")
        bs.register("provide-client-params.*", guard.on_provide_params, unique_id="cm-guard-1")
        bs.register("before-call.*", guard.on_before_call, unique_id="cm-guard-2")
        ev.register_first("before-send.*", guard.on_before_send, unique_id="cm-guard-3")
        def on_response(response_dict, parsed_response, context, exception, **kw):
            if response_dict is None: return
            cm = context.get("cloudmap", {})
            body = response_dict.get("body") or b""
            captured.append({"op": cm.get("op"), "svc": cm.get("svc"), "status": response_dict["status_code"],
                             "request_id": response_dict["headers"].get("x-amzn-requestid") or response_dict["headers"].get("x-amz-request-id"),
                             "raw": body})
        bs.register("response-received.*", on_response, unique_id="cm-capture")
        sess = boto3.session.Session(botocore_session=bs)
        cfg = Config(retries={"mode": "standard", "max_attempts": 3}, user_agent_appid="cloudmap-ro",
                     user_agent_extra="cloudmap/0.1.0 read-only")
        ec2 = sess.client("ec2", config=cfg); lam = sess.client("lambda", config=cfg); sts = sess.client("sts", config=cfg)

        CALL_CTX.set({"task": "t-1", "account": "123456789012", "region": "us-east-1"})
        n_vpcs = len(ec2.describe_vpcs()["Vpcs"])
        results = {"describe_vpcs_ok": n_vpcs}
        # Forbidden write: must raise before signing and never reach before-send
        sent_before = len(guard.sent)
        try:
            ec2.create_vpc(CidrBlock="10.9.0.0/16"); results["create_vpc"] = "NOT BLOCKED"
        except ReadOnlyViolation as e:
            results["create_vpc"] = f"blocked: {e}"
        results["create_vpc_reached_send"] = len(guard.sent) - sent_before
        results["vpcs_after"] = len(ec2.describe_vpcs()["Vpcs"])
        # Hard-denied data read
        try:
            lam.get_function(FunctionName="report-gen"); results["get_function"] = "NOT BLOCKED"
        except ReadOnlyViolation as e:
            results["get_function"] = f"blocked: {e}"
        # AssumeRole into unplanned ARN
        try:
            sts.assume_role(RoleArn="arn:aws:iam::999999999999:role/admin", RoleSessionName="x"); results["assume_unplanned"] = "NOT BLOCKED"
        except ReadOnlyViolation as e:
            results["assume_unplanned"] = f"blocked: {e}"
        ok = sts.assume_role(RoleArn="arn:aws:iam::123456789012:role/cloudmap-hub", RoleSessionName="cloudmap-0193a2f4-jdoe",
                             SourceIdentity="cloudmap-jdoe-0193a2f4")
        results["assume_planned_source_identity"] = ok.get("SourceIdentity")
        # Capture + redact a JSON-protocol response from the raw wire body
        lam.get_function_configuration(FunctionName="report-gen")
        cap = [c for c in captured if c["op"] == "GetFunctionConfiguration"][-1]
        wire = json.loads(cap["raw"])   # raw wire JSON, nulls preserved
        sens = [r"/Environment/Variables"]   # from botocore 'sensitive' census for this op
        redacted = red.redact(wire, sens)
        blob = json.dumps(redacted, sort_keys=True)
        results["canary_in_redacted"] = canary in blob
        results["marker_example"] = redacted["Environment"]["Variables"]["API_TOKEN"]
        results["captured_ops"] = [(c["svc"], c["op"], c["status"]) for c in captured]
        results["guard_blocked"] = guard.blocked
        results["user_agent_sample"] = ec2._client_config.user_agent_appid
    print(json.dumps(results, indent=1, default=str))

if __name__ == "__main__":
    main()
