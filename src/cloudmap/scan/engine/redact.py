"""Capture-time redaction into the inventory marker format (POC/inventory/reader.py parse_marker).

    cmap:redacted:v1:<kind>:hmac-sha256:<kid>:<32hex>:len=<bucket>:rule=<rule_id>[:pii=<cls>:domain=<d>:env=<t>]

Applied to every parsed response (and request params) before anything is written to the work DB or the inventory:
  1. pattern rules per (service, operation, pointer glob): user data, Lambda env values, VPN PSKs and CGW config,
     RDS master username, Organizations account emails (pii, keeps domain + env token);
  2. botocore `sensitive` shapes (a sensitive map keeps its keys and redacts each value);
  2b. conditional rules (a sibling field decides): SNS email/SMS subscription endpoints (keyed fingerprint, no
      domain), Elastic Beanstalk environment-property values;
  3. value detectors anywhere: AWS access key ids, PEM private keys, URLs with embedded credentials;
  4. a wire string that already looks like a marker becomes a marker_collision marker.
The fingerprint is HMAC-SHA256(fp_key, value) truncated to 32 hex; the key never enters the inventory.

Collector specs add pointers of their own (spec `redact:`; W1 batch 2): the engine turns them into extra pattern rules
per (service, operation) with `add_rules`, applied at capture like the built-in ones, and re-applies them to the
resource document with `redact_pointers` (pointer rules only: existing markers are kept, no value detectors). A
glob that starts with `**` matches its tail at any depth (used when a spec's item path cannot be mapped exactly).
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
    # W1 item 15 and the secret-bearing reads found while completing the hard-deny list
    ("cloudformation", "DescribeStackSet", "/StackSet/Parameters/*/ParameterValue", "secret", "cfn.parameter_value"),
    ("cloudformation", "DescribeStackInstance", "/StackInstance/ParameterOverrides/*/ParameterValue", "secret",
     "cfn.parameter_value"),
    ("cloudformation", "DescribeChangeSet", "/Parameters/*/ParameterValue", "secret", "cfn.parameter_value"),
    ("cloudformation", "GetTemplateSummary", "/Parameters/*/DefaultValue", "secret", "cfn.parameter_default"),
    ("cloudformation", "DescribeStacks", "/Stacks/*/Outputs/*/OutputValue", "secret", "cfn.output_value"),
    ("cloudformation", "ListExports", "/Exports/*/Value", "secret", "cfn.output_value"),
    ("ecs", "DescribeTasks", "/tasks/*/overrides/containerOverrides/*/environment/*/value", "secret",
     "ecs.environment_value"),
    ("sns", "ListEndpointsByPlatformApplication", "/Endpoints/*/Attributes/Token", "secret", "sns.device_token"),
    ("sns", "GetEndpointAttributes", "/Attributes/Token", "secret", "sns.device_token"),
    ("sns", "ListPlatformApplications", "/PlatformApplications/*/Attributes/PlatformCredential", "secret",
     "sns.platform_credential"),
    ("sns", "GetPlatformApplicationAttributes", "/Attributes/PlatformCredential", "secret", "sns.platform_credential"),
    ("sns", "ListPhoneNumbersOptedOut", "/phoneNumbers/*", "pii", "sns.phone_number"),
    ("sns", "ListSMSSandboxPhoneNumbers", "/PhoneNumbers/*/PhoneNumber", "pii", "sns.phone_number"),
    ("glue", "GetConnection", "/Connection/ConnectionProperties/PASSWORD", "secret", "glue.connection_password"),
    ("glue", "GetConnection", "/Connection/ConnectionProperties/ENCRYPTED_PASSWORD", "secret",
     "glue.connection_password"),
    ("glue", "GetConnections", "/ConnectionList/*/ConnectionProperties/PASSWORD", "secret", "glue.connection_password"),
    ("glue", "GetConnections", "/ConnectionList/*/ConnectionProperties/ENCRYPTED_PASSWORD", "secret",
     "glue.connection_password"),
    ("apigateway", "GetApiKeys", "/items/*/value", "secret", "apigateway.api_key_value"),
    ("apigateway", "GetApiKey", "/value", "secret", "apigateway.api_key_value"),
    ("eks", "DescribeCluster", "/cluster/connectorConfig/activationCode", "secret", "eks.connector_activation_code"),
    ("codebuild", "BatchGetProjects", "/projects/*/webhook/secret", "secret", "codebuild.webhook_secret"),
    ("codebuild", "BatchGetProjects", "**/environmentVariables/*/value", "secret", "codebuild.environment_value"),
    ("batch", "DescribeJobDefinitions", "**/environment/*/value", "secret", "batch.environment_value"),
    ("directconnect", "DescribeVirtualInterfaces", "**/authKey", "network_secret", "directconnect.bgp_auth_key"),
    ("directconnect", "DescribeVirtualInterfaces", "**/customerRouterConfig", "network_secret",
     "directconnect.customer_router_config"),
    ("emr", "DescribeCluster", "/Cluster/KerberosAttributes/KdcAdminPassword", "secret", "emr.kerberos_password"),
    ("emr", "DescribeCluster", "/Cluster/KerberosAttributes/CrossRealmTrustPrincipalPassword", "secret",
     "emr.kerberos_password"),
    ("emr", "DescribeCluster", "/Cluster/KerberosAttributes/ADDomainJoinPassword", "secret", "emr.kerberos_password"),
    ("glue", "GetJob", "**/AuthToken", "secret", "glue.source_control_token"),
    ("glue", "GetJobs", "**/AuthToken", "secret", "glue.source_control_token"),
    ("glue", "BatchGetJobs", "**/AuthToken", "secret", "glue.source_control_token"),
    ("iotwireless", "GetWirelessDevice", "**/PrivateKeys", "secret", "iotwireless.private_key"),
    # a grant's encryption context can name tenants, users or secrets: keep the keys, fingerprint the values
    *[("kms", op, f"/Grants/*/Constraints/{c}/*", "secret", "kms.grant_encryption_context")
      for op in ("ListGrants", "ListRetirableGrants") for c in ("EncryptionContextSubset", "EncryptionContextEquals")],
    # S3 owner and grantee names and e-mail grantees are personal data; canonical ids and group URIs stay (the edges need them)
    ("s3", "ListBuckets", "/Owner/DisplayName", "pii", "s3.display_name"),
    ("s3", "GetBucketAcl", "/Owner/DisplayName", "pii", "s3.display_name"),
    ("s3", "GetBucketAcl", "/Grants/*/Grantee/DisplayName", "pii", "s3.display_name"),
    ("s3", "GetBucketAcl", "/Grants/*/Grantee/EmailAddress", "pii", "s3.grantee_email"),
    # load balancer rules and default actions: a header or query value, or a URL rewrite's replacement (only the target sees it), can
    # be a shared secret (an origin-verify header, a backend key); a redirect is kept: it goes to every client, and its query is
    # nearly always AWS's "#{query}"
    *[("elbv2", op, f"**/{ptr}", kind, rule) for op in ("DescribeListeners", "DescribeRules") for ptr, kind, rule in (
        ("HttpHeaderConfig/Values/*", "secret", "elbv2.rule_header_value"),
        ("HttpHeaderConfig/RegexValues/*", "secret", "elbv2.rule_header_value"),
        ("QueryStringConfig/Values/*/Value", "secret", "elbv2.rule_query_value"),
        ("AuthenticateOidcConfig/ClientSecret", "secret", "elbv2.oidc_client_secret"),
        ("JwtValidationConfig/AdditionalClaims/*/Values/*", "pii", "elbv2.jwt_claim_value"),
        ("FixedResponseConfig/MessageBody", "pii", "elbv2.fixed_response_body"),
        ("UrlRewriteConfig/Rewrites/*/Replace", "secret", "elbv2.rewrite_value"))],
]

# Rules that depend on a sibling field: (service, operation, element glob, key field, key values, value field,
# kind, rule_id). When the dict at the element pointer has key field in key values, its value field is redacted.
# SNS subscription endpoints are PII only for email/SMS (an sqs/lambda/https endpoint is an ARN or URL the edges need);
# Elastic Beanstalk option values are secrets only in the environment-properties namespace.
SNS_PII_PROTOCOLS = ("email", "email-json", "sms")
CONDITIONAL_RULES: list[tuple[str, str, str, str, tuple, str, str, str]] = [
    ("sns", "ListSubscriptions", "/Subscriptions/*", "Protocol", SNS_PII_PROTOCOLS, "Endpoint", "pii",
     "sns.subscription_endpoint"),
    ("sns", "ListSubscriptionsByTopic", "/Subscriptions/*", "Protocol", SNS_PII_PROTOCOLS, "Endpoint", "pii",
     "sns.subscription_endpoint"),
    ("sns", "GetSubscriptionAttributes", "/Attributes", "Protocol", SNS_PII_PROTOCOLS, "Endpoint", "pii",
     "sns.subscription_endpoint"),
    ("elasticbeanstalk", "DescribeConfigurationSettings", "/ConfigurationSettings/*/OptionSettings/*", "Namespace",
     ("aws:elasticbeanstalk:application:environment",), "Value", "secret", "eb.environment_value"),
    ("elbv2", "DescribeRules", "/Rules/*/Conditions/*", "Field", ("http-header",), "RegexValues", "secret",
     "elbv2.rule_header_value"),
]

# botocore marks these shapes sensitive although they are names the inventory needs (not secrets)
NOT_SECRET_SHAPES = {("organizations", "AccountName"), ("organizations", "HandshakePartyId")}

# environment and stage variables in any service: a map of strings, or a list of name/value pairs, under such a name
ENV_NAME = re.compile(r"(environment|environmentvariables?|stagevariables|env|envvars|variables)$", re.I)

AKID = re.compile(r"\b(AKIA|ASIA)[A-Z0-9]{16}\b")
PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
URL_CREDS = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@")   # scheme://user:password@host
EMAIL = re.compile(r"^[^@\s/]+@[^@\s/]+$")


def len_bucket(n: int) -> str:
    for lim, b in ((0, "0"), (7, "1-7"), (15, "8-15"), (31, "16-31"), (63, "32-63"), (127, "64-127")):
        if n <= lim:
            return b
    return "128+"


def _esc(tok: str) -> str:
    return tok.replace("~", "~0").replace("/", "~1")


RULE_KINDS = ("secret", "pii", "network_secret")


def ptr_match(ptr: str, glob: str) -> bool:
    """RFC 6901 pointer vs a glob of the same depth (`*` = one token), or `**/tail`: the tail at any depth."""
    if glob.startswith("**"):
        tail = glob[2:].split("/")[1:]
        toks = ptr.split("/")[1:]
        return len(toks) >= len(tail) and all(fnmatchcase(p, t) for p, t in zip(toks[len(toks) - len(tail):], tail))
    return fnmatchcase(ptr, glob) and ptr.count("/") == glob.count("/")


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
        self.extra_rules: tuple = ()      # (service, operation, pointer glob, kind, rule_id) from collector specs

    def add_rules(self, rules) -> None:
        """Extra pattern rules (spec `redact` pointers mapped to response pointers). Set up before the workers start;
        the tuple is replaced, never mutated, so a concurrent `redact` sees the old or the new set, never half."""
        new = []
        for svc, op, glob, kind, rule in rules:
            if kind not in RULE_KINDS:
                raise ValueError(f"redaction kind {kind!r} not in {RULE_KINDS}")
            if not re.fullmatch(r"[A-Za-z0-9_.\-]+", rule):
                raise ValueError(f"redaction rule id {rule!r} (allowed: letters, digits, _ . -)")
            new.append((svc, op, glob, kind, rule))
        self.extra_rules = tuple(dict.fromkeys(self.extra_rules + tuple(new)))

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
        extra = ""
        if rule == "org.account_email" and isinstance(v, str):
            extra = email_extra(v)
        elif kind == "pii" and rule.startswith("sns.") and isinstance(v, str):
            extra = ":pii=email" if EMAIL.match(v) else ":pii=phone"     # keyed fingerprint only: no domain
        return self.marker(v, kind, rule, extra)

    def _leaf(self, v, ptr, rules):
        for glob, kind, rule in rules:
            if ptr_match(ptr, glob):
                return self._rule_marker(v, kind, rule)
        return self._rule_marker(v, "secret", "botocore.sensitive")

    def _env(self, v, ptr, sh, rules):
        """The value of an ENV_NAME member with every variable's value redacted, or None when it is not shaped like one."""
        tn = getattr(sh, "type_name", None)
        if tn == "map" and sh.value.type_name == "string" and isinstance(v, dict):
            return {k: self._env_leaf(x, f"{ptr}/{_esc(k)}", rules) for k, x in v.items()}
        if tn == "list" and sh.member.type_name == "structure" and isinstance(v, list):
            names = {m.lower() for m in sh.member.members}
            if "value" in names and names & {"name", "key"}:
                return [{k: self._env_leaf(x, f"{ptr}/{i}/{_esc(k)}", rules) if k.lower() == "value" else x
                         for k, x in item.items()} for i, item in enumerate(v)]
        return None

    def _env_leaf(self, v, ptr, rules):
        for glob, kind, rule in rules:
            if ptr_match(ptr, glob):
                return self._rule_marker(v, kind, rule)
        return self._rule_marker(v, "secret", "env.value")

    # ---- walking
    def redact(self, obj, service: str = "", op: str = "", shape=None):
        rules = [(g, k, r) for s, o, g, k, r in PATTERN_RULES + list(self.extra_rules) if s == service and o == op]
        cond = [c[2:] for c in CONDITIONAL_RULES if c[0] == service and c[1] == op]
        return self._walk(obj, "", shape, rules, service, cond)   # no per-call state on self: workers share it

    def redact_pointers(self, obj, rules, ptr: str = ""):
        """Pointer rules [(glob, kind, rule_id)] only, over an already captured document (a resource row): a value
        that is already a marker is kept as is; no value detectors, no marker-collision pass (capture did those)."""
        if isinstance(obj, str) and obj.startswith(MARKER_PREFIX):
            return obj
        for glob, kind, rule in rules:
            if ptr_match(ptr, glob):
                return self._rule_marker(obj, kind, rule)
        if isinstance(obj, dict):
            return {k: self.redact_pointers(v, rules, f"{ptr}/{_esc(k)}") for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.redact_pointers(v, rules, f"{ptr}/{i}") for i, v in enumerate(obj)]
        return obj

    def _walk(self, obj, ptr: str, shape, rules, svc: str = "", cond=()):
        for glob, kind, rule in rules:
            if ptr_match(ptr, glob):
                return self._rule_marker(obj, kind, rule)
        if shape is not None and (getattr(shape, "metadata", None) or {}).get("sensitive") \
                and (svc, getattr(shape, "name", "")) not in NOT_SECRET_SHAPES:
            if getattr(shape, "type_name", "") == "map" and isinstance(obj, dict):
                return {k: self._leaf(v, f"{ptr}/{_esc(k)}", rules) for k, v in obj.items()}
            return self._rule_marker(obj, "secret", "botocore.sensitive")
        if isinstance(obj, dict):
            hit = None
            for glob, kf, kv, vf, kind, rule in cond:
                if fnmatchcase(ptr, glob) and ptr.count("/") == glob.count("/") and obj.get(kf) in kv and vf in obj:
                    hit = (vf, kind, rule)
                    break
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
                if hit is not None and k == hit[0]:
                    out[k] = self._rule_marker(v, hit[1], hit[2])
                    continue
                if ENV_NAME.search(k) and not (getattr(sub, "metadata", None) or {}).get("sensitive"):
                    env = self._env(v, f"{ptr}/{_esc(k)}", sub, rules)
                    if env is not None:
                        out[k] = env
                        continue
                out[k] = self._walk(v, f"{ptr}/{_esc(k)}", sub, rules, svc, cond)
            return out
        if isinstance(obj, list):
            sub = shape.member if getattr(shape, "type_name", None) == "list" else None
            return [self._walk(v, f"{ptr}/{i}", sub, rules, svc, cond) for i, v in enumerate(obj)]
        if isinstance(obj, str):
            if obj.startswith(MARKER_PREFIX):
                return self.marker(obj, "marker_collision", "wire.marker_collision")
            if PEM.search(obj):
                return self.marker(obj, "secret", "value.private_key")
            if AKID.search(obj):
                return self.marker(obj, "secret", "value.aws_access_key_id")
            if URL_CREDS.search(obj):
                return self.marker(obj, "secret", "value.url_credentials")
        return obj

    def redact_text(self, text: str | None) -> str | None:
        if text is None:
            return None
        text = PEM.sub("[private key redacted]", text)
        text = URL_CREDS.sub(lambda m: m.group(0).split("://", 1)[0] + "://[credentials redacted]@", text)
        return AKID.sub(lambda m: self.marker(m.group(0), "secret", "value.aws_access_key_id"), text)
