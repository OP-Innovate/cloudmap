"""Built-in, org-independent reference data for the model builder.

Nothing in here describes a particular organization. It is product knowledge that cloudmap ships with:
- a small vendor catalog (how to recognise a party from an OIDC issuer, a DNS target, a published address range or an
  account name, which logo to draw and whether a cloudmap connector exists for it);
- the contents of a handful of AWS managed policies (public documentation; simplified where marked);
- the baseline guardrails an OU is expected to inherit;
- the plane and icon of each kind of token (icon keys from web/icons.json).
"""
from __future__ import annotations

import ipaddress
import re

CATALOG_VERSION = "2026-12-20"

# ------------------------------------------------------------------ vendors
# match: oidc = OIDC issuer host, dns = DNS target suffix, name = case-insensitive word in a party name,
#        nets = published address ranges, accounts = published AWS account numbers
# shortcut: few vendors publish their account number, the others show up as unidentified; add one only from the vendor's own guide
VENDORS = [
    {"party": "GitHub", "label": "GitHub Actions", "icon": "githubactions", "connector": "available",
     "oidc": ["token.actions.githubusercontent.com"], "dns": ["github.io"], "name": ["github"]},
    {"party": "Okta", "label": "Okta", "icon": "okta", "connector": "none",
     "oidc": [], "dns": ["okta.com", "oktapreview.com"], "name": ["okta"]},
    {"party": "Datadog", "label": "Datadog", "icon": "datadog", "connector": "none",
     "oidc": [], "dns": ["datadoghq.com"], "name": ["datadog"], "accounts": {"464622532012"}},     # its AWS integration guide
    {"party": "Snowflake", "label": "Snowflake", "icon": "snowflake", "connector": "later",
     "oidc": [], "dns": ["snowflakecomputing.com"], "name": ["snowflake"]},
    {"party": "Google Workspace", "label": "Google Workspace", "icon": "google", "connector": "none",
     "oidc": ["accounts.google.com"], "dns": ["google.com", "googlemail.com"], "name": ["google"]},
    {"party": "Statuspage", "label": "Statuspage", "icon": "statuspage", "connector": "none",
     "oidc": [], "dns": ["statuspage.io"], "name": ["statuspage"]},
    {"party": "Zoho", "label": "Zoho Mail", "icon": "generic-app", "connector": "none",
     "oidc": [], "dns": ["zoho.com", "zoho.eu"], "name": ["zoho"]},
    {"party": "Cloudflare", "label": "Cloudflare", "icon": "globe", "connector": "none",      # cloudflare.com/ips-v4, ips-v6
     "oidc": [], "dns": ["cloudflare.com", "cloudflare.net"], "name": ["cloudflare"],
     "nets": ["173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
              "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
              "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22", "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
              "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29", "2c0f:f248::/32"]},
    # AWS's own service names: nobody outside AWS, but not this organization either
    {"party": "AWS", "label": "AWS services", "icon": "aws-cloud", "connector": "none", "recon": "CLOUD_RANGE",
     "oidc": [], "dns": ["amazonses.com", "acm-validations.aws", "awsapps.com"], "name": [],
     "accounts": {                              # the accounts that write load balancer access logs, one per Region (ELB user guide)
         "127311923021", "033677994240", "027434742980", "797873946194", "098369216593", "754344448648", "589379963580",
         "718504428378", "383597477331", "600734575887", "114774131450", "783225319266", "582318560864", "985666609251",
         "054676820928", "156460612806", "652711504416", "635631232127", "009996457667", "897822967062", "076674570225",
         "507241528517", "048591011584", "190560391635", "638102146993", "037604701340"}},
]
# names that AWS gives to its customers' resources, and the settings in which a resource holds its own
AWS_HOSTED = re.compile(r"\.(amazonaws\.com(\.cn)?|cloudfront\.net|awsglobalaccelerator\.com|awsapprunner\.com|elasticbeanstalk\.com)$")
DNS_KEYS = ("DNSName", "DomainName", "RegionalDomainName", "DistributionDomainName", "CNAME", "ServiceUrl")
OWN_NAME = re.compile(r'"(?:PublicDnsName|DnsName|PublicIp(?:Address)?|Ipv6Address|(?:Reader|Configuration)?Endpoint(?:": \{"Address)?)": "([^"]+)"')
EKS_ISSUER = re.compile(r"oidc\.eks\.([a-z0-9-]+)\.amazonaws\.com(?:\.cn)?/id/([0-9A-Fa-f]+)$")


def vendor_by_name(name: str | None):
    n = (name or "").lower()
    for v in VENDORS:
        if any(w in n for w in v["name"]):
            return v
    return None


def vendor_by_account(acct: str):
    return next((v for v in VENDORS if acct in v.get("accounts", ())), None)


def vendor_by_oidc(url: str | None):
    u = (url or "").replace("https://", "").rstrip("/")
    m = EKS_ISSUER.search(u)
    if m:
        return {"party": "Amazon EKS", "label": f"EKS cluster {m[2][:8]} · {m[1]}", "icon": "eks", "connector": "none"}
    return next((v for v in VENDORS if u.lower() in v["oidc"]), None)


def vendor_by_dns(target: str | None):
    t = (target or "").lower().rstrip(".")
    t = t.split()[-1] if t else t          # MX values are "<prio> <host>"
    t = t.rstrip(".")
    for v in VENDORS:
        if any(t == s or t.endswith("." + s) for s in v["dns"]):
            return v
    return None


NETS = [(ipaddress.ip_network(p), v) for v in VENDORS for p in v.get("nets", ())]


def vendor_by_range(cidr: str | None):
    try:
        n = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return None
    return next((v for p, v in NETS if p.version == n.version and n.subnet_of(p)), None)


# a Lambda function or a template has security groups, but nobody can connect to it
NO_SERVER = {"AWS::Lambda::Function", "AWS::EC2::LaunchTemplate", "AWS::AutoScaling::LaunchConfiguration", "AWS::CodeBuild::Project"}
PROTO = {"-1": "all", "1": "icmp", "4": "ipip", "6": "tcp", "17": "udp", "47": "gre", "50": "esp", "51": "ah", "58": "icmpv6"}
WEB = {"80/tcp", "443/tcp", "icmp", "icmpv6"}      # ports that are meant for everyone, and ping
# S3 bucket access lists: the groups that make a bucket public, and the IAM action each ACL permission stands for
ACL_GROUPS = {"http://acs.amazonaws.com/groups/global/AllUsers": "everyone",
              "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "any AWS account"}
# AWS's own accounts that an access list names by canonical user id: CloudFront standard logging (CloudFront developer guide)
# shortcut: the id outside the China Regions only; add another from the service's own guide when a scan shows one
AWS_CANONICAL_IDS = {"c4c1ede66af53448b93c283ce9448c4ba468c9432aa01d700d3878632f77d2d0": "CloudFront log delivery"}
ACL_ACTIONS = {"READ": ["s3:ListBucket"], "WRITE": ["s3:PutObject"], "READ_ACP": ["s3:GetBucketAcl"], "WRITE_ACP": ["s3:PutBucketAcl"]}
ACL_ACTIONS["FULL_CONTROL"] = sorted(a for v in ACL_ACTIONS.values() for a in v)
# ------------------------------------------------------------------ AWS managed policies (public docs)
PRIV_W = {"admin": 3, "write": 2, "read": 1, "unknown": 1, "none": 0}
READ = re.compile(r"([a-z0-9*-]+:)?(get|list|describe|batchget|search|lookup|view|head|query|scan|select|receive|decrypt)|restore$", re.I)
_READ_VERBS = ["*:Describe*", "*:Get*", "*:List*", "*:BatchGet*", "*:Search*", "*:Lookup*", "*:View*"]
MANAGED_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess": {
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/AWSDenyAll": {"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]},
    "arn:aws:iam::aws:policy/PowerUserAccess": {
        "Statement": [
            {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"},
            {"Effect": "Allow", "Action": ["iam:CreateServiceLinkedRole", "iam:DeleteServiceLinkedRole", "iam:ListRoles",
                                           "organizations:DescribeOrganization", "account:ListRegions",
                                           "account:GetAccountInformation"], "Resource": "*"}]},
    "arn:aws:iam::aws:policy/IAMFullAccess": {
        "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "iam:*", "organizations:DescribeAccount", "organizations:DescribeOrganization",
            "organizations:DescribeOrganizationalUnit", "organizations:DescribePolicy", "organizations:ListChildren",
            "organizations:ListParents", "organizations:ListPoliciesForTarget", "organizations:ListRoots",
            "organizations:ListPolicies", "organizations:ListTargetsForPolicy"]}]},
    # simplified: the real documents enumerate services; the read-only shape is what matters here
    "arn:aws:iam::aws:policy/SecurityAudit": {"Statement": [{"Effect": "Allow", "Action": _READ_VERBS, "Resource": "*"}],
                                              "simplified": True},
    "arn:aws:iam::aws:policy/ReadOnlyAccess": {"Statement": [{"Effect": "Allow", "Action": _READ_VERBS, "Resource": "*"}],
                                               "simplified": True},
    "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess": {
        "Statement": [{"Effect": "Allow", "Action": ["*:Describe*", "*:List*"], "Resource": "*"}], "simplified": True},
}


def managed_policy(arn: str | None):
    """The document of an AWS managed policy. GovCloud and China spell the start of the ARN their own way."""
    return MANAGED_POLICIES.get(re.sub("^arn:[^:]*:", "arn:aws:", arn or ""))


# ------------------------------------------------------------------ baseline guardrails
# Each guardrail is "enforced" for a target when an explicit Deny on its chain matches every listed action, for everyone
# but named principals (or, for region-deny, conditionally on aws:RequestedRegion).
GUARDRAILS = [
    {"name": "deny-leave-org", "actions": ["organizations:LeaveOrganization"], "condition_key": None,
     "label": "deny-leave-org"},
    {"name": "protect-cloudtrail-and-guardduty",
     "actions": ["cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "guardduty:DeleteDetector"], "condition_key": None,
     "label": "protect trail + GD"},
    {"name": "region-deny", "actions": ["ec2:RunInstances"], "condition_key": "aws:RequestedRegion",
     "label": "region-deny"},
]

# ------------------------------------------------------------------ planes and icons (keys of web/icons.json)
TYPE_ICON = {
    "identity-center": "identity-center", "sso-group": "users", "iam-role": "iam-role", "iam-user": "client", "iam-group": "users",
    "permission-set": "iam-permissions", "bucket-policy": "credentials", "route53-zone": "route53", "vpc": "vpc-group",
    "default-vpc": "vpc-group", "subnet": "private-subnet", "subnet-public": "public-subnet", "network-firewall": "network-firewall",
    "nat-gateway": "nat", "internet-gateway": "igw", "transit-gateway": "tgw", "tgw-route-table": "router",
    "vpn-connection": "vpn-connection", "vpn-gateway": "vpn-gateway", "tgw-attachment": "tgw-attachment",
    "ec2-instance": "ec2-instance", "load-balancer": "alb", "vpc-endpoint": "vpc-endpoint", "s3-bucket": "s3-bucket",
    "rds-instance": "rds", "rds-cluster": "rds", "org-root": "organization", "ou": "ou", "account": "account-group",
    "management-account": "management-account", "AWS::EC2::VPCPeeringConnection": "tgw-attachment", "AWS::EC2::Snapshot": "backup",
    "AWS::EC2::LaunchTemplate": "auto-scaling", "AWS::EC2::CustomerGateway": "datacenter-group", "AWS::EC2::FlowLog": "flow-logs",
}
# Services as CloudFormation and as botocore spell them. A service that is in no list is drawn on the accounts plane.
SERVICE_PLANE = {svc: plane for plane, svcs in {
    "identity": "iam sso sso-admin identitystore cognito cognito-idp cognito-identity ds rolesanywhere accessanalyzer "
                "verifiedpermissions",
    "network": "ec2 ecs eks lambda apprunner autoscaling batch lightsail elasticbeanstalk elb elbv2 elasticloadbalancing "
               "elasticloadbalancingv2 route53 route53domains route53resolver route53profiles cloudfront apigateway apigatewayv2 "
               "networkfirewall network-firewall networkmanager vpc-lattice globalaccelerator directconnect certificatemanager acm "
               "wafv2 waf waf-regional shield servicediscovery",
    "data": "s3 s3control s3tables glacier rds dynamodb dax elasticache memorydb redshift redshift-serverless docdb docdb-elastic "
            "neptune es opensearch opensearchserverless efs fsx backup glue lakeformation athena kinesis kinesisfirehose firehose "
            "kafka mq sqs sns ecr ecr-public secretsmanager kms logs keyspaces timestream timestream-write timestream-query "
            "storagegateway dms",
}.items() for svc in svcs.split()}
SERVICE_ICON = {svc: icon for icon, svcs in {
    "lambda": "lambda", "kms": "kms", "secrets-manager": "secretsmanager", "certificate-manager": "certificatemanager acm",
    "dynamodb": "dynamodb dax", "elasticache": "elasticache", "sqs": "sqs", "sns": "sns",
    "eventbridge": "events schemas scheduler pipes", "step-functions": "stepfunctions states", "ecr": "ecr ecr-public", "ecs": "ecs",
    "eks": "eks", "cloudfront": "cloudfront", "api-gateway": "apigateway apigatewayv2", "cloudformation": "cloudformation",
    "cloudwatch": "cloudwatch logs", "systems-manager": "ssm", "config": "config", "efs": "efs", "auto-scaling": "autoscaling",
    "backup": "backup", "kinesis": "kinesis kinesisfirehose firehose", "ec2-instance": "ec2", "s3-bucket": "s3 s3control",
    "rds": "rds docdb neptune", "iam-permissions": "iam", "identity-center": "sso sso-admin", "cloudtrail": "cloudtrail",
    "guardduty": "guardduty", "security-hub": "securityhub", "route53": "route53 route53domains route53resolver",
    "network-firewall": "networkfirewall network-firewall", "alb": "elb elbv2 elasticloadbalancing elasticloadbalancingv2",
}.items() for svc in svcs.split()}
# any of these on every resource is as good as admin: the principal can rewrite what it is allowed to do
SELF_GRANT = ["iam:" + a for a in ("AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy", "PutRolePolicy", "PutUserPolicy",
                                   "PutGroupPolicy", "CreatePolicyVersion", "SetDefaultPolicyVersion", "UpdateAssumeRolePolicy")]
LB = {"application": "ALB", "network": "NLB", "gateway": "GWLB"}
LISTENER_PROTO = {"UDP": ("udp",), "TCP_UDP": ("tcp", "udp"), "QUIC": ("udp",), "TCP_QUIC": ("tcp", "udp")}     # any other: tcp
ACRONYMS = {"iam", "sso", "s3", "ec2", "vpc", "nat", "rds", "tgw", "vpn"}


def place(rtype: str) -> tuple[str, str]:
    """(plane, icon key) of a resource type that has no token design of its own."""
    svc = rtype.split("::")[1].lower()
    plane = "data" if rtype in ("AWS::EC2::Volume", "AWS::EC2::Snapshot") else SERVICE_PLANE.get(svc, "accounts")
    return plane, SERVICE_ICON.get(svc, "generic-app")


PRIVATE_NETS = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10"]
DOC_NETS = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"]   # RFC 5737
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
