"""Built-in, org-independent reference data for the view-model builder.

Nothing in here describes a particular organization. It is product knowledge that a real cloudmap ships with:
- a small vendor catalog (how to recognise a SaaS party from an OIDC issuer, a DNS target or an account name,
  which logo to draw and whether a cloudmap connector exists for it);
- the contents of a handful of AWS managed policies (public documentation; simplified where marked);
- the baseline guardrails an OU is expected to inherit;
- the icon key for each view node type (keys from design/icons/icons.json).
"""
from __future__ import annotations

CATALOG_VERSION = "2026.11-poc"

# ------------------------------------------------------------------ vendors
# match: oidc = OIDC issuer host, dns = DNS target suffix, name = case-insensitive word in a party name
VENDORS = [
    {"party": "GitHub", "label": "GitHub Actions", "icon": "githubactions", "connector": "available",
     "oidc": ["token.actions.githubusercontent.com"], "dns": ["github.io"], "name": ["github"]},
    {"party": "Okta", "label": "Okta", "icon": "okta", "connector": "none",
     "oidc": [], "dns": ["okta.com", "oktapreview.com"], "name": ["okta"]},
    {"party": "Datadog", "label": "Datadog", "icon": "datadog", "connector": "none",
     "oidc": [], "dns": ["datadoghq.com"], "name": ["datadog"]},
    {"party": "Snowflake", "label": "Snowflake", "icon": "snowflake", "connector": "later",
     "oidc": [], "dns": ["snowflakecomputing.com"], "name": ["snowflake"]},
    {"party": "Google Workspace", "label": "Google Workspace", "icon": "google", "connector": "none",
     "oidc": ["accounts.google.com"], "dns": ["google.com", "googlemail.com"], "name": ["google"]},
    {"party": "Statuspage", "label": "Statuspage", "icon": "statuspage", "connector": "none",
     "oidc": [], "dns": ["statuspage.io"], "name": ["statuspage"]},
]


def vendor_by_name(name: str | None):
    n = (name or "").lower()
    for v in VENDORS:
        if any(w in n for w in v["name"]):
            return v
    return None


def vendor_by_oidc(url: str | None):
    u = (url or "").lower().replace("https://", "").rstrip("/")
    for v in VENDORS:
        if u in v["oidc"]:
            return v
    return None


def vendor_by_dns(target: str | None):
    t = (target or "").lower().rstrip(".")
    t = t.split()[-1] if t else t          # MX values are "<prio> <host>"
    t = t.rstrip(".")
    for v in VENDORS:
        if any(t == s or t.endswith("." + s) for s in v["dns"]):
            return v
    return None


# ------------------------------------------------------------------ AWS managed policies (public docs)
_READ_VERBS = ["*:Describe*", "*:Get*", "*:List*", "*:BatchGet*", "*:Search*", "*:Lookup*", "*:View*"]
MANAGED_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Statement": [
            {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles",
                                           "organizations:DescribeOrganization", "account:ListRegions",
                                           "account:GetAccountInformation"], "Resource": "*"}]},
    # simplified: the real documents enumerate services; the read-only shape is what matters here
    "arn:aws:iam::aws:policy/SecurityAudit": {"Statement": [{"Effect": "Allow", "Action": _READ_VERBS, "Resource": "*"}],
                                              "simplified": True},
    "arn:aws:iam::aws:policy/ReadOnlyAccess": {"Statement": [{"Effect": "Allow", "Action": _READ_VERBS, "Resource": "*"}],
                                               "simplified": True},
    "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess": {
        "Statement": [{"Effect": "Allow", "Action": ["*:Describe*", "*:List*"], "Resource": "*"}], "simplified": True},
}

# services whose resources RCPs can govern (AWS docs, 2026)
RCP_SERVICES = {"s3", "sts", "sqs", "secretsmanager", "kms", "ecr", "dynamodb", "cognito-identity", "logs"}

# ------------------------------------------------------------------ baseline guardrails
# Each guardrail is "enforced" for a target when an explicit Deny on its chain matches every listed action,
# unconditionally (or, for region-deny, conditionally on aws:RequestedRegion).
GUARDRAILS = [
    {"name": "deny-leave-org", "actions": ["organizations:LeaveOrganization"], "condition_key": None,
     "label": "deny-leave-org"},
    {"name": "protect-cloudtrail-and-guardduty",
     "actions": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "guardduty:DeleteDetector"], "condition_key": None,
     "label": "protect trail + GD"},
    {"name": "region-deny", "actions": ["ec2:RunInstances"], "condition_key": "aws:RequestedRegion",
     "label": "region-deny"},
]

# ------------------------------------------------------------------ icons (keys of design/icons/icons.json)
TYPE_ICON = {
    "identity-center": "identity-center", "sso-group": "users", "iam-role": "iam-role", "permission-set": "iam-permissions",
    "bucket-policy": "credentials", "route53-zone": "route53", "vpc": "vpc-group", "subnet": "private-subnet",
    "subnet-public": "public-subnet", "network-firewall": "network-firewall", "nat-gateway": "nat",
    "internet-gateway": "igw", "transit-gateway": "tgw", "tgw-route-table": "router", "vpn-connection": "vpn-connection",
    "vpn-gateway": "vpn-gateway", "tgw-attachment": "tgw-attachment", "ec2-instance": "ec2-instance",
    "load-balancer": "alb", "vpc-endpoint": "vpc-endpoint", "s3-bucket": "s3-bucket", "rds-instance": "rds",
    "org-root": "organization", "ou": "ou", "account": "account-group", "management-account": "management-account",
    "cloudtrail": "cloudtrail", "guardduty": "guardduty",
}

PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
DOC_NETS = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]   # RFC 5737
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
