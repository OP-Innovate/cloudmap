"""Capture-time redaction into the inventory marker format (POC/inventory/reader.py parse_marker).

    cmap:redacted:v1:<kind>:hmac-sha256:<kid>:<32hex>:len=<bucket>:rule=<rule_id>[:pii=<cls>:domain=<d>:env=<t>]

Applied to every parsed response (and request params) before anything is written to the work DB or the inventory:
  1. pattern rules per (service, operation, pointer glob): user data, Lambda env values, VPN PSKs and CGW config,
     RDS master username, Organizations account emails (pii, keeps domain + env token);
  2. botocore `sensitive` shapes (a sensitive map keeps its keys and redacts each value);
  3. value detectors anywhere: AWS access key ids, PEM private keys;
  4. a wire string that already looks like a marker becomes a marker_collision marker.
The fingerprint is HMAC-SHA256(fp_key, value) truncated to 32 hex; the key never enters the inventory.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from fnmatch import fnmatchcase

MARKER_PREFIX = "cmap:redacted:"

# (service, operation, pointer glob, kind, rule_id)
PATTERN_RULES: list[tuple[str, str, str, str, str]] = [
    ("ec2", "DescribeInstanceAttribute", "/UserData/Value", "secret", "ec2.instance.user_data"),
    ("ec2", "DescribeLaunchTemplateVersions", "/LaunchTemplateVersions/*/LaunchTemplateData/UserData", "secret",
     "ec2.launch_template.user_data"),
    ("ec2", "DescribeVpnConnections", "/VpnConnections/*/CustomerGatewayConfiguration", "network_secret",
     "ec2.vpn.customer_gateway_configuration"),
    ("ec2", "DescribeVpnConnections", "/VpnConnections/*/Options/TunnelOptions/*/PreSharedKey", "network_secret",
     "ec2.vpn.pre_shared_key"),
    ("lambda", "GetFunctionConfiguration", "/Environment/Variables/*", "secret", "lambda.environment_value"),
    ("lambda", "GetFunction", "/Configuration/Environment/Variables/*", "secret", "lambda.environment_value"),
    ("lambda", "ListFunctions", "/Functions/*/Environment/Variables/*", "secret", "lambda.environment_value"),
    ("rds", "DescribeDBInstances", "/DBInstances/*/MasterUsername", "pii", "rds.master_username"),
    ("rds", "DescribeDBClusters", "/DBClusters/*/MasterUsername", "pii", "rds.master_username"),
    ("organizations", "ListAccounts", "/Accounts/*/Email", "pii", "org.account_email"),
    ("organizations", "ListAccountsForParent", "/Accounts/*/Email", "pii", "org.account_email"),
    ("organizations", "DescribeAccount", "/Account/Email", "pii", "org.account_email"),
    ("organizations", "DescribeOrganization", "/Organization/MasterAccountEmail", "pii", "org.account_email"),
    ("ecs", "DescribeTaskDefinition", "/taskDefinition/containerDefinitions/*/environment/*/value", "secret",
     "ecs.environment_value"),
    ("cloudformation", "DescribeStacks", "/Stacks/*/Parameters/*/ParameterValue", "secret", "cfn.parameter_value"),
]

# botocore marks these shapes sensitive although they are names the inventory needs (not secrets)
NOT_SECRET_SHAPES = {("organizations", "AccountName"), ("organizations", "HandshakePartyId")}

AKID = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")


def len_bucket(n: int) -> str:
    for lim, b in ((0, "0"), (7, "1-7"), (15, "8-15"), (31, "16-31"), (63, "32-63"), (127, "64-127")):
        if n <= lim:
            return b
    return "128+"


def _esc(tok: str) -> str:
    return tok.replace("~", "~0").replace("/", "~1")


def email_extra(value: str) -> str:
    local, _, domain = value.partition("@")
    extra = ":pii=email" + (f":domain={domain.replace(':', '')}" if domain else "")
    if "+" in local:
        tok = re.split(r"[-_.]", local.split("+", 1)[1])[0]
        if tok and re.fullmatch(r"[A-Za-z0-9]+", tok):
            extra += f":env={tok.lower()}"
    return extra


class Redactor:
    def __init__(self, fp_key: bytes, kid: str | None = None):
        self.key = fp_key
        self.kid = kid or ("k" + hashlib.sha256(b"cmap-kid:" + fp_key).hexdigest()[:6])

    def fp(self, raw: str) -> str:
        return hmac.new(self.key, raw.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()[:32]

    def marker(self, value, kind: str, rule: str, extra: str = "") -> str:
        raw = value if isinstance(value, str) else json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
        return f"cmap:redacted:v1:{kind}:hmac-sha256:{self.kid}:{self.fp(raw)}:len={len_bucket(len(raw))}:rule={rule}{extra}"

    def _rule_marker(self, v, kind, rule):
        if v is None:
            return None
        if isinstance(v, (dict, list)) and not v:
            return v
        extra = email_extra(v) if rule == "org.account_email" and isinstance(v, str) else ""
        return self.marker(v, kind, rule, extra)

    def _leaf(self, v, ptr, rules):
        for glob, kind, rule in rules:
            if fnmatchcase(ptr, glob) and ptr.count("/") == glob.count("/"):
                return self._rule_marker(v, kind, rule)
        return self._rule_marker(v, "secret", "botocore.sensitive")

    # ---- walking
    def redact(self, obj, service: str = "", op: str = "", shape=None):
        rules = [(g, k, r) for s, o, g, k, r in PATTERN_RULES if s == service and o == op]
        self._svc = service
        return self._walk(obj, "", shape, rules)

    def _walk(self, obj, ptr: str, shape, rules):
        for glob, kind, rule in rules:
            if fnmatchcase(ptr, glob) and ptr.count("/") == glob.count("/"):
                return self._rule_marker(obj, kind, rule)
        if shape is not None and (getattr(shape, "metadata", None) or {}).get("sensitive") \
                and (getattr(self, "_svc", ""), getattr(shape, "name", "")) not in NOT_SECRET_SHAPES:
            if getattr(shape, "type_name", "") == "map" and isinstance(obj, dict):
                return {k: self._leaf(v, f"{ptr}/{_esc(k)}", rules) for k, v in obj.items()}
            return self._rule_marker(obj, "secret", "botocore.sensitive")
        if isinstance(obj, dict):
            out = {}
            tn = getattr(shape, "type_name", None)
            for k, v in obj.items():
                sub = None
                if tn == "structure":
                    sub = shape.members.get(k)
                elif tn == "map":
                    sub = shape.value
                if k == "AccessKeyId" and isinstance(v, str) and not v.startswith(MARKER_PREFIX):
                    out[k] = v          # an identifier, not a secret (as access_session.access_key_id)
                    continue
                out[k] = self._walk(v, f"{ptr}/{_esc(k)}", sub, rules)
            return out
        if isinstance(obj, list):
            sub = shape.member if getattr(shape, "type_name", None) == "list" else None
            return [self._walk(v, f"{ptr}/{i}", sub, rules) for i, v in enumerate(obj)]
        if isinstance(obj, str):
            if obj.startswith(MARKER_PREFIX):
                return self.marker(obj, "marker_collision", "wire.marker_collision")
            if PEM.search(obj):
                return self.marker(obj, "secret", "value.private_key")
            if AKID.search(obj):
                return self.marker(obj, "secret", "value.aws_access_key_id")
        return obj

    def redact_text(self, text: str | None) -> str | None:
        if text is None:
            return None
        text = PEM.sub("[private key redacted]", text)
        return AKID.sub(lambda m: self.marker(m.group(0), "secret", "value.aws_access_key_id"), text)
