"""The invented organization of POC/inventory/build_sample.py, built inside moto (5.2.5).

    from fixtures.estate import build
    with mock_aws():                      # in-process
        info = build()
    # or against a ThreadedMotoServer on 127.0.0.1:
    info = build(endpoint_url="http://127.0.0.1:PORT")

SAFETY (SCANNER_CONTRACT.md): this module only ever talks to moto. `build()` refuses to run unless
  * endpoint_url is None and a moto mock (mock_aws) is active in this process, or
  * endpoint_url points at 127.0.0.1 / localhost;
and it always uses the fake credentials `testing/testing/testing`, never a profile, never ~/.aws
(AWS_CONFIG_FILE / AWS_SHARED_CREDENTIALS_FILE are forced to /dev/null if unset, IMDS is disabled).

Accounts. The organization is created from the management account (111100000000, reached by assuming a
role in it: moto maps assumed-role credentials to the role's account and never checks that the role exists
or that its trust policy allows the caller). Member accounts get the sample's ids (222200000001..7) by
patching moto's random-id helpers for the duration of each CreateAccount call, and a few things no moto API
can express are fixed directly in moto's backends afterwards (`_moto_fixups`: cross-account TGW routes and
attachment owners, TGW route attachments, orphaned default NACLs, the management account's name/email).
Both need moto IN THIS PROCESS: mock_aws, or a ThreadedMotoServer started by the test process. Against an
external moto_server process build() raises.

Every account has `cloudmap-readonly` (trusting the management account root; SecurityAudit + ViewOnlyAccess),
which is what the scanner assumes. The sample's own access roles (audit `cloudmap-scanner`, members'
`cloudmap-reader`, sandbox OAAR) are created as well, as estate content.

Determinism: names and structure are fixed; org/account/OU/policy ids are the sample's. Other ids come from
moto's random generator, which build() seeds (mock_random.seed, and POST /moto-api/seed for a server):
in-process (mock_aws) two builds give identical ids; through a ThreadedMotoServer ids differ run to run
(werkzeug's request handling draws from the same generator), so compare names/structure there.

Planted secrets: EstateInfo.secrets maps a label to a plaintext string that moto WILL return on some read
API (so a redaction test can grep the inventory for it); EstateInfo.secret_wire_forms adds the encoded forms
(base64 user data) that appear on the wire. See MOTO_GAPS.md for what moto cannot build.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from urllib.parse import urlparse

import boto3
from botocore.config import Config

# ------------------------------------------------------------------ constants (mirror build_sample.py)
ORG = "o-a1b2c3d4e5"
ROOT = "r-a1b2"
R = "us-east-1"
EU = "eu-west-1"
REGIONS = [EU, R]
SEED = 20261119

MGMT, LOG, AUDIT, NET, SHARED, PROD, DEV, SBX = ("111100000000", "222200000001", "222200000002", "222200000003",
                                               "222200000004", "222200000005", "222200000006", "222200000007")
ACCOUNTS = {  # id: (name, ou key, tags)
    MGMT: ("management", None, {"role": "management"}),
    LOG: ("log-archive", "sec", {"role": "logging"}),
    AUDIT: ("audit", "sec", {"role": "security"}),
    NET: ("network", "infra", {"role": "network-hub"}),
    SHARED: ("shared-services", "infra", {"role": "shared"}),
    PROD: ("prod", "work", {"env": "prod"}),
    DEV: ("dev", "work", {"env": "dev"}),
    SBX: ("sandbox-1", "sbx", {"env": "sandbox"}),
}
MEMBER_ORDER = [LOG, AUDIT, NET, SHARED, PROD, DEV, SBX]
NORTHWIND, PARTNER9999, DATADOG, SNOWFLAKE = "555544443333", "999988887777", "464622532012", "600011112222"
EXT_GITHUB_AUD = "sts.amazonaws.com"
READONLY_ROLE = "cloudmap-readonly"
FAKE = {"aws_access_key_id": "testing", "aws_secret_access_key": "testing", "aws_session_token": "testing"}


def hx(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


OU = {"sec": ("Security", "ou-a1b2-" + hx("ou-sec")[:8]), "infra": ("Infrastructure", "ou-a1b2-" + hx("ou-infra")[:8]),
      "work": ("Workloads", "ou-a1b2-" + hx("ou-work")[:8]), "sbx": ("Sandbox", "ou-a1b2-" + hx("ou-sbx")[:8])}
POLICY_IDS = {"region-deny": "p-" + hx("region-deny")[:8], "deny-leave-org": "p-" + hx("deny-leave-org")[:8]}

ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
POWER = "arn:aws:iam::aws:policy/PowerUserAccess"
AUDITP = "arn:aws:iam::aws:policy/SecurityAudit"
VIEW = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
SSO_SUFFIX = "1a2b3c4d5e6f7a8b"

# ------------------------------------------------------------------ planted secrets (plaintext, fixture-only)
USERDATA_SECRET = {k: f"cmapPLANT-ud-{k}-{hx('ud' + k)[:12]}" for k in ("app-1", "app-2", "dev-app")}
RDS_MASTER_USERNAME = "cmapplant" + hx("rds-master")[:6]          # 15 chars, starts with a letter
RDS_MASTER_PASSWORD = "cmapPLANT-rdspw-" + hx("rds-pw")[:12]       # write-only: never returned by moto/AWS
W2_SECRET = {k: f"cmapPLANT-{k}-{hx('w2' + k)[:12]}" for k in
             ("lambda-env", "lt-userdata", "secret-desc")}
VPN_PSK_REQUESTED = ["cmapPLANT_psk_tun1_" + hx("psk1")[:12], "cmapPLANT_psk_tun2_" + hx("psk2")[:12]]
MOTO_VPN_PSK = "Iw2IAN9XUsQeYUrkMGP3kP59ugFDkfHg"   # moto hard-codes this PSK in CustomerGatewayConfiguration
ACCOUNT_EMAIL = {a: f"cmap-planted+{ACCOUNTS[a][0]}@example.com" for a in ACCOUNTS}


def user_data(key: str) -> str:
    return ("#!/bin/bash\nset -e\n"
            f"export DB_HOST=orders-db.internal\nexport DB_PASSWORD={USERDATA_SECRET[key]}\n"
            "systemctl start app\n")


# runtime-detected gap ids; must equal the ids documented in MOTO_GAPS.md (test_fx_estate checks)
KNOWN_RUNTIME_GAPS = frozenset({"nfw-firewall-policy", "nfw-endpoint-route"})


@dataclass
class EstateInfo:
    endpoint_url: str | None
    org_id: str
    root_id: str
    management_account: str
    accounts: dict                       # account id -> name (management + members)
    account_ids: dict                    # name -> account id
    ous: dict                            # OU name -> id
    account_ou: dict                     # account id -> parent id (root or OU id)
    policies: dict                       # policy name -> id
    regions: list
    readonly_role_name: str
    role_arns: dict                      # account id -> arn of cloudmap-readonly in that account
    roles: dict = field(default_factory=dict)        # key -> role arn (estate roles)
    ids: dict = field(default_factory=dict)          # key -> provider id / arn of built resources
    secrets: dict = field(default_factory=dict)      # label -> plaintext moto returns on a read API
    secret_wire_forms: dict = field(default_factory=dict)  # label -> [encoded forms seen on the wire]
    write_only_secrets: dict = field(default_factory=dict)  # label -> value sent on create, never returned
    gaps: list = field(default_factory=list)         # runtime gap ids hit during this build
    sample_ids: bool = False             # True when account/OU/policy ids equal build_sample.py's

    def all_secret_strings(self) -> list[str]:
        out = list(self.secrets.values())
        for forms in self.secret_wire_forms.values():
            out += forms
        return out


# ------------------------------------------------------------------ safety
def _mock_active() -> bool:
    try:
        from moto.core.models import MockAWS
    except ImportError:
        return False
    return MockAWS._nested_count > 0


def _check_target(endpoint_url: str | None) -> None:
    if endpoint_url is None:
        if not _mock_active():
            raise RuntimeError("estate.build(): no endpoint_url and no active moto mock_aws; refusing (would reach AWS)")
    else:
        host = urlparse(endpoint_url).hostname
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise RuntimeError(f"estate.build(): endpoint {endpoint_url!r} is not local; refusing")
    for k, v in (("AWS_CONFIG_FILE", "/dev/null"), ("AWS_SHARED_CREDENTIALS_FILE", "/dev/null"),
                 ("AWS_EC2_METADATA_DISABLED", "true")):
        os.environ.setdefault(k, v)
    for k in ("AWS_CONFIG_FILE", "AWS_SHARED_CREDENTIALS_FILE"):
        if os.environ[k] != "/dev/null":
            raise RuntimeError(f"estate.build(): {k} must be /dev/null (never read ~/.aws)")
    os.environ.pop("AWS_PROFILE", None)
    # AWS managed policies (SecurityAudit, ViewOnlyAccess, ...) exist in moto only with this flag; it is read
    # when an account's IAM backend is first created, so it must be set before moto touches the account.
    os.environ.setdefault("MOTO_IAM_LOAD_MANAGED_POLICIES", "true")


# ------------------------------------------------------------------ moto id control
@contextlib.contextmanager
def _moto_ids(**fixed):
    """Patch moto.organizations.utils.make_random_<kind>_id to return the given value(s) while the block
    runs. Only effective when moto runs in this process; harmless otherwise."""
    try:
        from moto.organizations import utils as ou
    except ImportError:
        yield
        return
    saved = {}
    for kind, val in fixed.items():
        name = f"make_random_{kind}_id"
        saved[name] = getattr(ou, name)
        setattr(ou, name, (lambda *a, _v=val, **k: _v))
    try:
        yield
    finally:
        for name, fn in saved.items():
            setattr(ou, name, fn)


def _seed(endpoint_url: str | None) -> None:
    try:
        from moto.moto_api._internal import mock_random
        mock_random.seed(SEED)
    except ImportError:
        pass
    if endpoint_url:
        _moto_api(endpoint_url, f"/moto-api/seed?a={SEED}")


def _moto_api(endpoint_url: str, path: str, timeout: float = 300) -> None:
    import urllib.request
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # never via a proxy
    req = urllib.request.Request(endpoint_url.rstrip("/") + path, method="POST", data=b"")
    opener.open(req, timeout=timeout).read()


def reset_server(endpoint_url: str) -> None:
    """Wipe a (local) moto server's state, so the next build() starts fresh."""
    _check_target(endpoint_url)
    _moto_api(endpoint_url, "/moto-api/reset")


# ------------------------------------------------------------------ builder
class _B:
    def __init__(self, endpoint_url: str | None):
        self.ep = endpoint_url
        self.base = boto3.session.Session(region_name=R, **FAKE)
        self.sess: dict[str, boto3.session.Session] = {}
        self.clients: dict[tuple, object] = {}
        self.cfg = Config(retries={"max_attempts": 1}, s3={"addressing_style": "path"})
        self.ids: dict[str, str] = {}
        self.roles: dict[str, str] = {}
        self.gaps: list[str] = []
        self.xacct_tgw_routes: list[tuple] = []

    def session(self, acct: str) -> boto3.session.Session:
        if acct not in self.sess:
            sts = self.base.client("sts", endpoint_url=self.ep, config=self.cfg)
            c = sts.assume_role(RoleArn=f"arn:aws:iam::{acct}:role/cmap-fixture-builder",
                                RoleSessionName="cmap-fixture")["Credentials"]
            self.sess[acct] = boto3.session.Session(aws_access_key_id=c["AccessKeyId"],
                                                    aws_secret_access_key=c["SecretAccessKey"],
                                                    aws_session_token=c["SessionToken"], region_name=R)
        return self.sess[acct]

    def c(self, acct: str, svc: str, region: str = R):
        k = (acct, svc, region)
        if k not in self.clients:
            self.clients[k] = self.session(acct).client(svc, region_name=region, endpoint_url=self.ep, config=self.cfg)
        return self.clients[k]

    def gap(self, gid: str) -> None:
        if gid not in self.gaps:
            self.gaps.append(gid)


def tags(d: dict) -> list:
    return [{"Key": k, "Value": v} for k, v in sorted(d.items())]


def ec2_tags(rtype: str, d: dict) -> list:
    return [{"ResourceType": rtype, "Tags": tags(d)}]


def pdoc(*stmts) -> dict:
    return {"Version": "2012-10-17", "Statement": list(stmts)}


# ================================================================== Organizations
def build_org(b: _B, info: dict) -> None:
    org = b.c(MGMT, "organizations")
    with _moto_ids(org=ORG, root=ROOT):
        o = org.create_organization(FeatureSet="ALL")["Organization"]
    root_id = org.list_roots()["Roots"][0]["Id"]
    info["org_id"], info["root_id"] = o["Id"], root_id
    for pt in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY"):
        try:
            org.enable_policy_type(RootId=root_id, PolicyType=pt)
        except org.exceptions.PolicyTypeAlreadyEnabledException:
            pass
    ous = {}
    for key in ("sec", "infra", "work", "sbx"):
        name, oid = OU[key]
        with _moto_ids(ou=oid):
            ous[key] = org.create_organizational_unit(ParentId=root_id, Name=name)["OrganizationalUnit"]["Id"]
    accounts = {MGMT: "management"}
    account_ou = {MGMT: root_id}
    for acct in MEMBER_ORDER:
        name, oukey, t = ACCOUNTS[acct]
        with _moto_ids(account=acct):
            st = org.create_account(Email=ACCOUNT_EMAIL[acct], AccountName=name, Tags=tags(t))["CreateAccountStatus"]
        real = st["AccountId"]
        org.move_account(AccountId=real, SourceParentId=root_id, DestinationParentId=ous[oukey])
        accounts[real] = name
        account_ou[real] = ous[oukey]
    org.tag_resource(ResourceId=MGMT, Tags=tags(ACCOUNTS[MGMT][2]))
    info["accounts"], info["account_ou"] = accounts, account_ou
    info["ous"] = {OU[k][0]: v for k, v in ous.items()}
    sample = list(accounts) == [MGMT] + MEMBER_ORDER and all(ous[k] == OU[k][1] for k in OU) and o["Id"] == ORG
    info["sample_ids"] = sample
    if not sample:
        raise RuntimeError("estate: moto did not take the sample's account ids (moto running out of process?); "
                           "the fixture needs moto in this process (mock_aws or ThreadedMotoServer)")

    region_deny = pdoc({"Sid": "DenyOutsideAllowedRegions", "Effect": "Deny",
                        "NotAction": ["a4b:*", "budgets:*", "ce:*", "cloudfront:*", "globalaccelerator:*", "health:*", "iam:*",
                                      "kms:*", "organizations:*", "route53:*", "route53domains:*", "shield:*", "sts:*",
                                      "support:*", "trustedadvisor:*", "waf:*", "wafv2:*"],
                        "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1", "us-east-1"]}}})
    deny_leave = pdoc({"Sid": "DenyLeave", "Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"})
    pols = {"FullAWSAccess": "p-FullAWSAccess", "RCPFullAWSAccess": "p-RCPFullAWSAccess"}
    for name, desc, content, targets in (
            ("region-deny", "Deny all but us-east-1 and eu-west-1", region_deny, [root_id]),
            ("deny-leave-org", "Deny LeaveOrganization", deny_leave, [ous["sec"], ous["infra"]])):
        with _moto_ids(policy=POLICY_IDS[name]):
            pid = org.create_policy(Content=json.dumps(content, indent=4), Description=desc, Name=name,
                                    Type="SERVICE_CONTROL_POLICY")["Policy"]["PolicySummary"]["Id"]
        for t in targets:
            org.attach_policy(PolicyId=pid, TargetId=t)
        pols[name] = pid
    # FullAWSAccess on every OU and member account; RCPFullAWSAccess on every OU (as AWS does on creation)
    attached = {(t["TargetId"]) for t in org.list_targets_for_policy(PolicyId="p-FullAWSAccess")["Targets"]}
    for t in list(ous.values()) + [a for a in accounts if a != MGMT]:
        if t not in attached:
            org.attach_policy(PolicyId="p-FullAWSAccess", TargetId=t)
    attached = {(t["TargetId"]) for t in org.list_targets_for_policy(PolicyId="p-RCPFullAWSAccess")["Targets"]}
    for t in ous.values():
        if t not in attached:
            org.attach_policy(PolicyId="p-RCPFullAWSAccess", TargetId=t)
    info["policies"] = pols


# ================================================================== IAM
def role(b: _B, key: str, acct: str, name: str, trust: dict, attached=(), inline=None, path="/", desc=None,
         profile=False) -> str:
    iam = b.c(acct, "iam")
    kw = {"RoleName": name, "AssumeRolePolicyDocument": json.dumps(trust), "Path": path}
    if desc:
        kw["Description"] = desc
    arn = iam.create_role(**kw)["Role"]["Arn"]
    for a in attached:
        iam.attach_role_policy(RoleName=name, PolicyArn=a)
    for n, d in (inline or {}).items():
        iam.put_role_policy(RoleName=name, PolicyName=n, PolicyDocument=json.dumps(d))
    if profile:
        ip = iam.create_instance_profile(InstanceProfileName=name)["InstanceProfile"]
        iam.add_role_to_instance_profile(InstanceProfileName=name, RoleName=name)
        b.ids["profile:" + key] = ip["Arn"]
    b.roles[key] = arn
    return arn


def _delete_role(iam, name: str) -> None:
    for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
        iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
    for n in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=n)
    for ip in iam.list_instance_profiles_for_role(RoleName=name)["InstanceProfiles"]:
        iam.remove_role_from_instance_profile(InstanceProfileName=ip["InstanceProfileName"], RoleName=name)
    iam.delete_role(RoleName=name)


def build_iam(b: _B) -> dict:
    # the scanner's way in: cloudmap-readonly in every account, trusting the management account
    ro = {}
    for acct in ACCOUNTS:
        ro[acct] = role(b, f"readonly:{acct}", acct, READONLY_ROLE,
                        pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{MGMT}:root"}, "Action": "sts:AssumeRole"}),
                        attached=[AUDITP, VIEW], desc="cloudmap scanner read-only role (fixture)")
    hub_arn = f"arn:aws:iam::{AUDIT}:role/cloudmap-scanner"
    role(b, "scanner", AUDIT, "cloudmap-scanner",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{AUDIT}:root"}, "Action": "sts:AssumeRole",
               "Condition": {"StringEquals": {"aws:PrincipalTag/cloudmap-operator": "true"}}}),
         inline={"assume-readers": pdoc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                         "Resource": ["arn:aws:iam::*:role/cloudmap-reader",
                                                      "arn:aws:iam::*:role/OrganizationAccountAccessRole"]})},
         desc="cloudmap hub role")
    for acct in sorted(ACCOUNTS):
        if acct != SBX:
            role(b, f"reader:{acct}", acct, "cloudmap-reader",
                 pdoc({"Effect": "Allow", "Principal": {"AWS": hub_arn}, "Action": "sts:AssumeRole"}),
                 attached=[AUDITP, VIEW], desc="cloudmap read-only role")
    role(b, "datadog", MGMT, "datadog",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{DATADOG}:root"}, "Action": "sts:AssumeRole",
               "Condition": {"StringEquals": {"sts:ExternalId": "dd-7f3c2a9e41b84d0c"}}}), attached=[AUDITP])
    role(b, "snowflake", SHARED, "snowflake-int",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{SNOWFLAKE}:user/k7xq-s-v2st0001"},
               "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "EXAMPLEORG_SFCRole=2_aBcDeFgHiJkL"}}}),
         inline={"datalake-read": pdoc({"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                                        "Resource": "arn:aws:s3:::datalake/*"},
                                       {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::datalake"})})
    # prod: GitHub OIDC provider + ci-deploy trusting it with :aud only (no :sub)
    iam = b.c(PROD, "iam")
    oidc_arn = iam.create_open_id_connect_provider(
        Url="https://token.actions.githubusercontent.com", ClientIDList=[EXT_GITHUB_AUD],
        ThumbprintList=["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"],
    )["OpenIDConnectProviderArn"]
    b.ids["oidc"] = oidc_arn
    role(b, "ci", PROD, "ci-deploy",
         pdoc({"Effect": "Allow", "Principal": {"Federated": oidc_arn}, "Action": "sts:AssumeRoleWithWebIdentity",
               "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": EXT_GITHUB_AUD}}}),
         attached=[POWER], inline={"deploy-passrole": pdoc({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"})},
         desc="GitHub Actions deploy")
    role(b, "app", PROD, "app-role",
         pdoc({"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}),
         inline={"app-artifacts-read": pdoc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::artifacts/*"})},
         profile=True)
    role(b, "msp", DEV, "msp-support",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{NORTHWIND}:root"}, "Action": "sts:AssumeRole"}),
         attached=[ADMIN], desc="Northwind MSP support access")
    # moto's CreateAccount makes OrganizationAccountAccessRole (path "", trusting management) in every new
    # account. The sample lists it only in sandbox-1, with its trust edited to add dev: edit it there, delete the rest.
    for acct in MEMBER_ORDER:
        iam_m = b.c(acct, "iam")
        if acct == SBX:
            iam_m.update_assume_role_policy(RoleName="OrganizationAccountAccessRole", PolicyDocument=json.dumps(
                pdoc({"Effect": "Allow", "Principal": {"AWS": [f"arn:aws:iam::{MGMT}:root", f"arn:aws:iam::{DEV}:root"]},
                      "Action": "sts:AssumeRole"})))
            have = {p["PolicyArn"] for p in iam_m.list_attached_role_policies(RoleName="OrganizationAccountAccessRole")["AttachedPolicies"]}
            if ADMIN not in have:
                iam_m.attach_role_policy(RoleName="OrganizationAccountAccessRole", PolicyArn=ADMIN)
            b.roles["oaar"] = iam_m.get_role(RoleName="OrganizationAccountAccessRole")["Role"]["Arn"]
        else:
            _delete_role(iam_m, "OrganizationAccountAccessRole")
    meta = ('<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
            'entityID="https://portal.sso.us-east-1.amazonaws.com/saml/assertion/NzIyMzFhMmIzYzRkNWU2Zg"><md:IDPSSODescriptor '
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:KeyDescriptor use="signing">'
            '<ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>'
            + base64.b64encode(bytes.fromhex(hx("saml-cert-1") * 8)).decode() +   # fixture filler, not a real cert
            '</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor><md:SingleSignOnService '
            'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://portal.sso.us-east-1.amazonaws.com/saml/assertion/NzIyMzFhMmIzYzRkNWU2Zg"/>'
            '</md:IDPSSODescriptor></md:EntityDescriptor>')
    for acct in (PROD, DEV, SBX):
        saml = b.c(acct, "iam").create_saml_provider(SAMLMetadataDocument=meta,
                                                       Name=f"AWSSSO_{SSO_SUFFIX}_DO_NOT_DELETE")["SAMLProviderArn"]
        b.ids[f"saml:{acct}"] = saml
        role(b, f"sso:{acct}", acct, f"AWSReservedSSO_AdministratorAccess_{SSO_SUFFIX}",
             pdoc({"Effect": "Allow", "Principal": {"Federated": saml}, "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
                   "Condition": {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}}),
             attached=[ADMIN], path="/aws-reserved/sso.amazonaws.com/")
    return ro


# ================================================================== network
def _drop_default_vpcs(b: _B, acct: str, region: str, keep_az: str | None = None) -> None:
    """moto creates a default VPC (+6 subnets, IGW) in every account-region it touches; the sample has one only
    in management us-east-1, with a single default subnet. Delete the rest (keep_az keeps that VPC + one subnet)."""
    ec2 = b.c(acct, "ec2", region)
    for v in ec2.describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"]:
        vid = v["VpcId"]
        subs = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vid]}])["Subnets"]
        for s in subs:
            if keep_az and s["AvailabilityZone"] == keep_az:
                continue
            ec2.delete_subnet(SubnetId=s["SubnetId"])
        if keep_az:
            return
        for g in ec2.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [vid]}])["InternetGateways"]:
            ec2.detach_internet_gateway(InternetGatewayId=g["InternetGatewayId"], VpcId=vid)
            ec2.delete_internet_gateway(InternetGatewayId=g["InternetGatewayId"])
        ec2.delete_vpc(VpcId=vid)


def vpc(b: _B, key: str, acct: str, cidr: str, name: str) -> str:
    ec2 = b.c(acct, "ec2")
    vid = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=ec2_tags("vpc", {"Name": name}))["Vpc"]["VpcId"]
    ec2.modify_vpc_attribute(VpcId=vid, EnableDnsSupport={"Value": True})
    if key in ("shared", "prod"):
        ec2.modify_vpc_attribute(VpcId=vid, EnableDnsHostnames={"Value": True})
    b.ids["vpc:" + key] = vid
    b.ids["acct:vpc:" + key] = acct
    return vid


def subnet(b: _B, key: str, vkey: str, cidr: str, az: str, name: str, public=False) -> str:
    acct = b.ids["acct:vpc:" + vkey]
    ec2 = b.c(acct, "ec2")
    sid = ec2.create_subnet(VpcId=b.ids["vpc:" + vkey], CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=ec2_tags("subnet", {"Name": name}))["Subnet"]["SubnetId"]
    if public:
        ec2.modify_subnet_attribute(SubnetId=sid, MapPublicIpOnLaunch={"Value": True})
    b.ids["subnet:" + key] = sid
    return sid


def igw(b: _B, key: str, vkey: str, name: str) -> str:
    acct = b.ids["acct:vpc:" + vkey]
    ec2 = b.c(acct, "ec2")
    gid = ec2.create_internet_gateway(TagSpecifications=ec2_tags("internet-gateway", {"Name": name}))["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=gid, VpcId=b.ids["vpc:" + vkey])
    b.ids["igw:" + key] = gid
    return gid


def route_table(b: _B, key: str, vkey: str, name: str, routes, subnets=()) -> str:
    """routes: list of (dest, kwarg, target_id)."""
    acct = b.ids["acct:vpc:" + vkey]
    ec2 = b.c(acct, "ec2")
    rtb = ec2.create_route_table(VpcId=b.ids["vpc:" + vkey],
                                 TagSpecifications=ec2_tags("route-table", {"Name": name}))["RouteTable"]["RouteTableId"]
    _routes(b, acct, rtb, routes)
    for s in subnets:
        ec2.associate_route_table(RouteTableId=rtb, SubnetId=b.ids["subnet:" + s])
    b.ids["rtb:" + key] = rtb
    return rtb


def _routes(b: _B, acct: str, rtb: str, routes) -> None:
    ec2 = b.c(acct, "ec2")
    for dest, kw, tid in routes:
        ec2.create_route(RouteTableId=rtb, DestinationCidrBlock=dest, **{kw: tid})
        if kw == "TransitGatewayId" and acct != NET:
            b.xacct_tgw_routes.append((acct, rtb, dest, tid))   # moto drops the target; fixed in _moto_fixups


def sg(b: _B, key: str, vkey: str, name: str, desc: str, ingress: list) -> str:
    acct = b.ids["acct:vpc:" + vkey]
    ec2 = b.c(acct, "ec2")
    gid = ec2.create_security_group(GroupName=name, Description=desc, VpcId=b.ids["vpc:" + vkey],
                                    TagSpecifications=ec2_tags("security-group", {"Name": name}))["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=gid, IpPermissions=ingress)
    b.ids["sg:" + key] = gid
    return gid


def perm(proto: str, frm=None, to=None, cidrs=(), groups=(), desc=None) -> dict:
    p = {"IpProtocol": proto, "IpRanges": [dict({"CidrIp": c}, **({"Description": desc} if desc else {})) for c in cidrs],
         "UserIdGroupPairs": [{"GroupId": g, "UserId": a} for g, a in groups]}
    if proto != "-1":
        p["FromPort"], p["ToPort"] = frm, to
    return p


def build_network(b: _B) -> None:
    for acct in ACCOUNTS:
        _drop_default_vpcs(b, acct, EU)
        if acct != MGMT:
            _drop_default_vpcs(b, acct, R)
    _drop_default_vpcs(b, MGMT, R, keep_az="us-east-1a")
    mgmt_def = b.c(MGMT, "ec2").describe_vpcs(Filters=[{"Name": "is-default", "Values": ["true"]}])["Vpcs"][0]["VpcId"]
    b.ids["vpc:mgmt-default"], b.ids["acct:vpc:mgmt-default"] = mgmt_def, MGMT
    b.ids["subnet:mgmt-def-a"] = b.c(MGMT, "ec2").describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [mgmt_def]}])["Subnets"][0]["SubnetId"]
    m = b.c(MGMT, "ec2")
    gws = m.describe_internet_gateways(Filters=[{"Name": "attachment.vpc-id", "Values": [mgmt_def]}])["InternetGateways"]
    if gws:
        b.ids["igw:mgmt-default"] = gws[0]["InternetGatewayId"]
    else:   # moto's default VPC has no IGW / default route; AWS's does
        gid = m.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
        m.attach_internet_gateway(InternetGatewayId=gid, VpcId=mgmt_def)
        b.ids["igw:mgmt-default"] = gid
    main = m.describe_route_tables(Filters=[{"Name": "vpc-id", "Values": [mgmt_def]},
                                            {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]
    b.ids["rtb:mgmt-main"] = main["RouteTableId"]
    if not any(r.get("DestinationCidrBlock") == "0.0.0.0/0" for r in main["Routes"]):
        m.create_route(RouteTableId=main["RouteTableId"], DestinationCidrBlock="0.0.0.0/0", GatewayId=b.ids["igw:mgmt-default"])
    m.associate_route_table(RouteTableId=main["RouteTableId"], SubnetId=b.ids["subnet:mgmt-def-a"])

    vpc(b, "egress", NET, "10.0.0.0/22", "egress-vpc")
    vpc(b, "inspection", NET, "10.0.4.0/22", "inspection-vpc")
    vpc(b, "shared", SHARED, "10.3.0.0/16", "shared-vpc")
    vpc(b, "prod", PROD, "10.1.0.0/16", "prod-vpc")
    vpc(b, "dev", DEV, "10.2.0.0/16", "dev-vpc")

    subnet(b, "egr-pub-a", "egress", "10.0.0.0/24", "us-east-1a", "egress-public-a", public=True)
    subnet(b, "egr-tgw-a", "egress", "10.0.1.0/24", "us-east-1a", "egress-tgw-a")
    subnet(b, "insp-fw-a", "inspection", "10.0.4.0/24", "us-east-1a", "inspection-firewall-a")
    subnet(b, "insp-tgw-a", "inspection", "10.0.5.0/24", "us-east-1a", "inspection-tgw-a")
    subnet(b, "shared-priv-a", "shared", "10.3.0.0/20", "us-east-1a", "shared-private-a")
    subnet(b, "shared-priv-b", "shared", "10.3.16.0/20", "us-east-1b", "shared-private-b")
    subnet(b, "prod-pub-a", "prod", "10.1.0.0/24", "us-east-1a", "prod-public-a", public=True)
    subnet(b, "prod-pub-b", "prod", "10.1.1.0/24", "us-east-1b", "prod-public-b", public=True)
    subnet(b, "prod-app-a", "prod", "10.1.10.0/24", "us-east-1a", "prod-app-a")
    subnet(b, "prod-db-a", "prod", "10.1.20.0/24", "us-east-1a", "prod-db-a")
    subnet(b, "prod-db-b", "prod", "10.1.21.0/24", "us-east-1b", "prod-db-b")
    subnet(b, "dev-priv-a", "dev", "10.2.0.0/20", "us-east-1a", "dev-private-a")

    igw(b, "egress", "egress", "igw-egress")
    igw(b, "prod", "prod", "igw-prod")

    net = b.c(NET, "ec2")
    alloc = net.allocate_address(Domain="vpc", TagSpecifications=ec2_tags("elastic-ip", {"Name": "egress-nat-eip"}))
    b.ids["eip"], b.ids["eip:public_ip"] = alloc["AllocationId"], alloc["PublicIp"]
    nat = net.create_nat_gateway(SubnetId=b.ids["subnet:egr-pub-a"], AllocationId=alloc["AllocationId"],
                                 TagSpecifications=ec2_tags("natgateway", {"Name": "egress-nat"}))["NatGateway"]
    b.ids["nat"] = nat["NatGatewayId"]

    tgw = net.create_transit_gateway(
        Description="org hub",
        Options={"AmazonSideAsn": 64512, "AutoAcceptSharedAttachments": "enable", "DefaultRouteTableAssociation": "enable",
                 "DefaultRouteTablePropagation": "enable", "DnsSupport": "enable", "MulticastSupport": "disable",
                 "VpnEcmpSupport": "enable"},
        TagSpecifications=ec2_tags("transit-gateway", {"Name": "tgw-hub"}))["TransitGateway"]
    tgw_id = tgw["TransitGatewayId"]
    b.ids["tgw"] = tgw_id
    tgw_rt = net.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"][0]["Options"].get(
        "AssociationDefaultRouteTableId")
    if not tgw_rt:
        tgw_rt = net.create_transit_gateway_route_table(TransitGatewayId=tgw_id)["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    net.create_tags(Resources=[tgw_rt], Tags=tags({"Name": "rt-default"}))
    b.ids["tgw_rt"] = tgw_rt

    cgw = net.create_customer_gateway(BgpAsn=65000, PublicIp="198.51.100.7", Type="ipsec.1", DeviceName="hq-fw01",
                                      TagSpecifications=ec2_tags("customer-gateway", {"Name": "hq-datacenter"}))["CustomerGateway"]
    b.ids["cgw"] = cgw["CustomerGatewayId"]
    vpn = net.create_vpn_connection(
        CustomerGatewayId=cgw["CustomerGatewayId"], Type="ipsec.1", TransitGatewayId=tgw_id,
        Options={"StaticRoutesOnly": False, "TunnelOptions": [
            {"TunnelInsideCidr": "169.254.21.0/30", "PreSharedKey": VPN_PSK_REQUESTED[0]},
            {"TunnelInsideCidr": "169.254.22.0/30", "PreSharedKey": VPN_PSK_REQUESTED[1]}]},
        TagSpecifications=ec2_tags("vpn-connection", {"Name": "vpn-hq"}))["VpnConnection"]
    b.ids["vpn"] = vpn["VpnConnectionId"]
    vgw = net.create_vpn_gateway(Type="ipsec.1", AmazonSideAsn=64512,
                                 TagSpecifications=ec2_tags("vpn-gateway", {"Name": "vgw-legacy-hq"}))["VpnGateway"]
    net.attach_vpn_gateway(VpcId=b.ids["vpc:egress"], VpnGatewayId=vgw["VpnGatewayId"])
    net.detach_vpn_gateway(VpcId=b.ids["vpc:egress"], VpnGatewayId=vgw["VpnGatewayId"])
    b.ids["vgw"] = vgw["VpnGatewayId"]

    # TGW attachments: created by the TGW owner (network). moto keeps TGWs per account and does not validate
    # that the VpcId exists in the caller's account, so cross-account VPC attachments are created from network.
    att = {}
    for key, vkey, subs, name in (("shared", "shared", ["shared-priv-a", "shared-priv-b"], "att-shared"),
                                  ("inspection", "inspection", ["insp-tgw-a"], "att-inspection"),
                                  ("egress", "egress", ["egr-tgw-a"], "att-egress"),
                                  ("prod", "prod", ["prod-app-a"], "att-prod"),
                                  ("dev", "dev", ["dev-priv-a"], "att-dev")):
        a = net.create_transit_gateway_vpc_attachment(
            TransitGatewayId=tgw_id, VpcId=b.ids["vpc:" + vkey], SubnetIds=[b.ids["subnet:" + s] for s in subs],
            Options={"DnsSupport": "enable", "Ipv6Support": "disable", "ApplianceModeSupport": "disable"},
            TagSpecifications=ec2_tags("transit-gateway-attachment", {"Name": name}))["TransitGatewayVpcAttachment"]
        att[key] = a["TransitGatewayAttachmentId"]
        b.ids["att:" + key] = att[key]
        net.create_tags(Resources=[att[key]], Tags=tags({"Name": name}))   # moto drops TagSpecifications here
    vpn_att = [x for x in net.describe_transit_gateway_attachments(
        Filters=[{"Name": "resource-type", "Values": ["vpn"]}])["TransitGatewayAttachments"]]
    if vpn_att:
        att["vpn"] = vpn_att[0]["TransitGatewayAttachmentId"]
        b.ids["att:vpn"] = att["vpn"]
        net.create_tags(Resources=[att["vpn"]], Tags=tags({"Name": "att-vpn"}))
    else:
        b.gap("tgw-vpn-attachment")
    assoc = {x["TransitGatewayAttachmentId"] for x in net.get_transit_gateway_route_table_associations(
        TransitGatewayRouteTableId=tgw_rt)["Associations"]}
    props = {x["TransitGatewayAttachmentId"] for x in net.get_transit_gateway_route_table_propagations(
        TransitGatewayRouteTableId=tgw_rt)["TransitGatewayRouteTablePropagations"]}
    for k, aid in att.items():
        if aid not in assoc:
            net.associate_transit_gateway_route_table(TransitGatewayRouteTableId=tgw_rt, TransitGatewayAttachmentId=aid)
        if aid not in props:
            net.enable_transit_gateway_route_table_propagation(TransitGatewayRouteTableId=tgw_rt, TransitGatewayAttachmentId=aid)
    # static routes. moto does not compute propagated routes from VPC CIDRs, so the sample's propagated
    # entries are written as static routes (Type differs; see MOTO_GAPS.md), incl. 10.0.4.0/22 -> inspection.
    for dest, k in (("0.0.0.0/0", "egress"), ("10.0.0.0/22", "egress"), ("10.0.4.0/22", "inspection"),
                    ("10.1.0.0/16", "prod"), ("10.2.0.0/16", "dev"), ("10.3.0.0/16", "shared"), ("10.50.0.0/16", "vpn")):
        if k in att:
            net.create_transit_gateway_route(DestinationCidrBlock=dest, TransitGatewayRouteTableId=tgw_rt,
                                             TransitGatewayAttachmentId=att[k])

    # Network Firewall in the inspection VPC
    nfw = b.c(NET, "network-firewall")
    # moto implements no firewall-policy API (Create/Describe/ListFirewallPolicies): the firewall references the
    # sample's policy ARN, which a scanner can see but not describe. See MOTO_GAPS.md.
    fwp = {"FirewallPolicyArn": f"arn:aws:network-firewall:{R}:{NET}:firewall-policy/inspection-policy"}
    b.gap("nfw-firewall-policy")
    b.ids["fw_policy"] = fwp["FirewallPolicyArn"]
    fw = nfw.create_firewall(FirewallName="inspection-fw", FirewallPolicyArn=fwp["FirewallPolicyArn"],
                             VpcId=b.ids["vpc:inspection"], SubnetMappings=[{"SubnetId": b.ids["subnet:insp-fw-a"]}],
                             Description="central inspection", Tags=tags({"Name": "inspection-fw"}))["Firewall"]
    b.ids["fw"] = fw["FirewallArn"]

    # VPC route tables (each VPC's main table is moto's; custom ones as in the sample)
    T = ("TransitGatewayId", tgw_id)
    route_table(b, "egr-pub", "egress", "egress-public-rt",
                [("0.0.0.0/0", "GatewayId", b.ids["igw:egress"]), ("10.0.0.0/8",) + T], ["egr-pub-a"])
    route_table(b, "egr-tgw", "egress", "egress-tgw-rt", [("0.0.0.0/0", "NatGatewayId", b.ids["nat"])], ["egr-tgw-a"])
    # sample: 0.0.0.0/0 -> the firewall's VPC endpoint. moto's firewall has no endpoint id; see MOTO_GAPS.md
    route_table(b, "insp-tgw", "inspection", "inspection-tgw-rt", [], ["insp-tgw-a"])
    b.gap("nfw-endpoint-route")
    route_table(b, "insp-fw", "inspection", "inspection-fw-rt", [("0.0.0.0/0",) + T], ["insp-fw-a"])
    route_table(b, "shared-priv", "shared", "shared-private-rt", [("10.0.0.0/8",) + T], ["shared-priv-a", "shared-priv-b"])
    route_table(b, "prod-rt", "prod", "prod-rt",
                [("0.0.0.0/0", "GatewayId", b.ids["igw:prod"]), ("10.0.0.0/8",) + T],
                ["prod-pub-a", "prod-pub-b", "prod-app-a", "prod-db-a", "prod-db-b"])
    route_table(b, "dev-rt", "dev", "dev-rt", [("0.0.0.0/0",) + T, ("10.0.0.0/8",) + T], ["dev-priv-a"])

    # security groups
    sg(b, "prod-alb", "prod", "web-alb-sg", "web tier ALB", [perm("tcp", 443, 443, ["0.0.0.0/0"], desc="https from anywhere")])
    sg(b, "prod-app", "prod", "app-sg", "app servers",
       [perm("tcp", 8080, 8080, groups=[(b.ids["sg:prod-alb"], PROD)]), perm("tcp", 22, 22, ["10.0.0.0/8"], desc="ssh from internal")])
    sg(b, "prod-db", "prod", "orders-db-sg", "orders-db postgres", [perm("tcp", 5432, 5432, ["10.0.0.0/8"], desc="postgres from internal")])
    sg(b, "dev-app", "dev", "dev-app-sg", "dev app",
       [perm("-1", cidrs=["10.0.0.0/8"], desc="all internal"), perm("tcp", 22, 22, ["18.200.0.0/16"], desc="contractor jump hosts")])
    sg(b, "vpce-s3", "shared", "vpce-s3-sg", "S3 interface endpoint", [perm("tcp", 443, 443, ["10.1.0.0/16"], desc="prod only")])
    sg(b, "mgmt-ad", "mgmt-default", "legacy-ad-sg", "legacy AD",
       [perm("tcp", 3389, 3389, ["10.50.0.0/16"], desc="rdp from hq"), perm("tcp", 389, 389, ["172.31.0.0/16"])])

    # S3 interface endpoint (shared-services)
    vpce_policy = pdoc({"Sid": "OrgOnly", "Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*",
                        "Condition": {"StringEquals": {"aws:ResourceOrgID": ORG}}})
    vpce = b.c(SHARED, "ec2").create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=b.ids["vpc:shared"], ServiceName="com.amazonaws.us-east-1.s3",
        SubnetIds=[b.ids["subnet:shared-priv-a"], b.ids["subnet:shared-priv-b"]], SecurityGroupIds=[b.ids["sg:vpce-s3"]],
        PolicyDocument=json.dumps(vpce_policy, indent=4), PrivateDnsEnabled=True,
        TagSpecifications=ec2_tags("vpc-endpoint", {"Name": "s3-interface"}))["VpcEndpoint"]
    b.ids["vpce"] = vpce["VpcEndpointId"]
    b.ids["vpce:dns"] = json.dumps([e["DnsName"] for e in vpce.get("DnsEntries") or []])


# ================================================================== compute, LB, RDS
def instance(b: _B, key: str, acct: str, name: str, subnet_key: str, sg_keys, itype: str, ip: str, profile=None,
             ud=False, windows=False) -> str:
    ec2 = b.c(acct, "ec2")
    ami = ec2.describe_images(Owners=["amazon"], Filters=[{"Name": "platform", "Values": ["windows"]}] if windows else [])["Images"]
    ami = sorted(i["ImageId"] for i in ami if windows or i.get("Platform") != "windows")[0]
    kw = dict(ImageId=ami, MinCount=1, MaxCount=1, InstanceType=itype, SubnetId=b.ids["subnet:" + subnet_key],
              SecurityGroupIds=[b.ids["sg:" + k] for k in sg_keys], PrivateIpAddress=ip,
              TagSpecifications=ec2_tags("instance", {"Name": name}))
    if profile:
        kw["IamInstanceProfile"] = {"Arn": b.ids["profile:" + profile]}
    if ud:
        kw["UserData"] = user_data(key)
    if acct == PROD:   # sample: prod root volumes encrypted with aws/ebs
        kw["BlockDeviceMappings"] = [{"DeviceName": "/dev/xvda", "Ebs": {"VolumeSize": 20, "VolumeType": "gp3", "Encrypted": True,
                                                                          "DeleteOnTermination": True}}]
    iid = ec2.run_instances(**kw)["Instances"][0]["InstanceId"]
    b.ids["i:" + key] = iid
    return iid


def build_compute(b: _B) -> None:
    instance(b, "app-1", PROD, "app-1", "prod-app-a", ["prod-app"], "t3.medium", "10.1.10.11", profile="app", ud=True)
    instance(b, "app-2", PROD, "app-2", "prod-app-a", ["prod-app"], "t3.medium", "10.1.10.12", profile="app", ud=True)
    instance(b, "dev-app", DEV, "dev-app", "dev-priv-a", ["dev-app"], "t3.small", "10.2.3.40", ud=True)
    instance(b, "legacy-ad", MGMT, "legacy-ad", "mgmt-def-a", ["mgmt-ad"], "t3.large", "172.31.4.20", windows=True)

    elb = b.c(PROD, "elbv2")
    lb = elb.create_load_balancer(Name="web-alb", Subnets=[b.ids["subnet:prod-pub-a"], b.ids["subnet:prod-pub-b"]],
                                  SecurityGroups=[b.ids["sg:prod-alb"]], Scheme="internet-facing", Type="application",
                                  IpAddressType="ipv4", Tags=tags({"Name": "web-alb", "tier": "web"}))["LoadBalancers"][0]
    b.ids["alb"], b.ids["alb:dns"] = lb["LoadBalancerArn"], lb["DNSName"]
    tg = elb.create_target_group(Name="app-tg", Protocol="HTTP", Port=8080, VpcId=b.ids["vpc:prod"], HealthCheckEnabled=True,
                                 HealthCheckPath="/health", HealthCheckProtocol="HTTP", TargetType="instance",
                                 Matcher={"HttpCode": "200"}, UnhealthyThresholdCount=2)["TargetGroups"][0]
    b.ids["tg"] = tg["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=tg["TargetGroupArn"],
                         Targets=[{"Id": b.ids["i:app-1"], "Port": 8080}, {"Id": b.ids["i:app-2"], "Port": 8080}])
    acm = b.c(PROD, "acm")
    cert = acm.request_certificate(DomainName="app.example.com", ValidationMethod="DNS")["CertificateArn"]
    b.ids["cert"] = cert
    ln = elb.create_listener(LoadBalancerArn=lb["LoadBalancerArn"], Protocol="HTTPS", Port=443,
                             SslPolicy="ELBSecurityPolicy-2016-08", Certificates=[{"CertificateArn": cert}],
                             DefaultActions=[{"Type": "forward", "TargetGroupArn": tg["TargetGroupArn"]}])["Listeners"][0]
    b.ids["listener"] = ln["ListenerArn"]

    rds = b.c(PROD, "rds")
    rds.create_db_subnet_group(DBSubnetGroupName="orders-db-subnets", DBSubnetGroupDescription="orders-db subnets",
                               SubnetIds=[b.ids["subnet:prod-db-a"], b.ids["subnet:prod-db-b"]])
    db = rds.create_db_instance(
        DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.medium", Engine="postgres", EngineVersion="15.4",
        AllocatedStorage=100, DBName="orders", MasterUsername=RDS_MASTER_USERNAME, MasterUserPassword=RDS_MASTER_PASSWORD,
        DBSubnetGroupName="orders-db-subnets", VpcSecurityGroupIds=[b.ids["sg:prod-db"]], AvailabilityZone="us-east-1a",
        BackupRetentionPeriod=7, PreferredBackupWindow="03:00-04:00", PreferredMaintenanceWindow="sun:05:00-sun:06:00",
        MultiAZ=False, PubliclyAccessible=False, StorageEncrypted=False, StorageType="gp3", Iops=3000,
        Tags=tags({"Name": "orders-db", "data": "orders"}))["DBInstance"]
    b.ids["db"] = db["DBInstanceArn"]


# ================================================================== S3, KMS, CloudTrail, GuardDuty
def kms_key(b: _B, key: str, acct: str, alias: str, desc: str, policy: dict) -> str:
    kms = b.c(acct, "kms")
    md = kms.create_key(Description=desc, Policy=json.dumps(policy, indent=2), KeyUsage="ENCRYPT_DECRYPT",
                        KeySpec="SYMMETRIC_DEFAULT")["KeyMetadata"]
    kms.create_alias(AliasName=alias, TargetKeyId=md["KeyId"])
    kms.enable_key_rotation(KeyId=md["KeyId"])
    b.ids["kms:" + key] = md["Arn"]
    return md["Arn"]


def bucket(b: _B, name: str, acct: str, policy=None, kms=None, versioning=False, object_lock=None, tagset=None) -> None:
    s3 = b.c(acct, "s3")
    kw = {"Bucket": name}
    if object_lock:
        kw["ObjectLockEnabledForBucket"] = True
    s3.create_bucket(**kw)
    s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True})
    rule = ({"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": kms}, "BucketKeyEnabled": True}
            if kms else {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": False})
    s3.put_bucket_encryption(Bucket=name, ServerSideEncryptionConfiguration={"Rules": [rule]})
    if versioning:
        s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_ownership_controls(Bucket=name, OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
    if object_lock:
        s3.put_object_lock_configuration(Bucket=name, ObjectLockConfiguration=object_lock)
    if tagset:
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": tags(tagset)})
    if policy:
        s3.put_bucket_policy(Bucket=name, Policy=json.dumps(policy))
    b.ids["bucket:" + name] = acct


def build_data(b: _B) -> None:
    kms_key(b, "trail", LOG, "alias/org-trail", "org-trail log encryption", pdoc(
        {"Sid": "Enable IAM policies", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{LOG}:root"}, "Action": "kms:*", "Resource": "*"},
        {"Sid": "Allow CloudTrail", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": ["kms:GenerateDataKey*", "kms:DescribeKey"], "Resource": "*",
         "Condition": {"StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": f"arn:aws:cloudtrail:*:{MGMT}:trail/*"}}}))
    kms_key(b, "datalake", SHARED, "alias/datalake", "datalake SSE-KMS", pdoc(
        {"Sid": "Enable IAM policies", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{SHARED}:root"}, "Action": "kms:*", "Resource": "*"}))
    art_policy = pdoc(
        {"Sid": "OrgRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::artifacts/*",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": ORG}}},
        {"Sid": "PartnerDeploy", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{PARTNER9999}:root"},
         "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::artifacts/*"},
        {"Sid": "NetworkPerimeter", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::artifacts", "arn:aws:s3:::artifacts/*"],
         "Condition": {"StringNotEqualsIfExists": {"aws:SourceVpce": b.ids["vpce"]},
                       "NotIpAddressIfExists": {"aws:SourceIp": b.ids["eip:public_ip"] + "/32"},
                       "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}})
    bucket(b, "artifacts", SHARED, policy=art_policy, versioning=True, tagset={"class": "deploy-source"})
    bucket(b, "datalake", SHARED, kms=b.ids["kms:datalake"], versioning=True, tagset={"class": "confidential"})
    trail_policy = pdoc(
        {"Sid": "AWSCloudTrailAclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": "arn:aws:s3:::org-trail-logs"},
        {"Sid": "AWSCloudTrailWrite", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": [f"arn:aws:s3:::org-trail-logs/AWSLogs/{MGMT}/*", f"arn:aws:s3:::org-trail-logs/AWSLogs/{ORG}/*"],
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}})
    bucket(b, "org-trail-logs", LOG, policy=trail_policy, kms=b.ids["kms:trail"], versioning=True,
           object_lock={"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}}},
           tagset={"class": "audit-logs"})

    ct = b.c(MGMT, "cloudtrail")
    t = ct.create_trail(Name="org-trail", S3BucketName="org-trail-logs", IncludeGlobalServiceEvents=True,
                        IsMultiRegionTrail=True, IsOrganizationTrail=True, EnableLogFileValidation=True,
                        KmsKeyId=b.ids["kms:trail"])
    b.ids["trail"] = t["TrailARN"]
    ct.start_logging(Name="org-trail")
    ct.put_event_selectors(TrailName="org-trail", EventSelectors=[
        {"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [], "ExcludeManagementEventSources": []}])

    for acct in sorted(ACCOUNTS):
        if acct == PROD:
            continue
        gd = b.c(acct, "guardduty")
        did = gd.create_detector(Enable=True, FindingPublishingFrequency="SIX_HOURS", Features=[
            {"Name": n, "Status": "ENABLED"} for n in ("CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS", "S3_DATA_EVENTS")])["DetectorId"]
        b.ids["gd:" + acct] = did
    b.c(MGMT, "guardduty").enable_organization_admin_account(AdminAccountId=AUDIT)


# ================================================================== Route 53
def build_dns(b: _B) -> None:
    r53 = b.c(SHARED, "route53")
    pub = r53.create_hosted_zone(Name="example.com.", CallerReference="console-pub",
                                 HostedZoneConfig={"Comment": "", "PrivateZone": False})["HostedZone"]["Id"].split("/")[-1]
    # sample: private zone in shared-services associated with prod's VPC (cross-account). moto checks nothing
    # about the VPC's owner, so the zone is created with the prod VPC id directly.
    priv = r53.create_hosted_zone(Name="s3.us-east-1.amazonaws.com.", CallerReference="console-priv",
                                  HostedZoneConfig={"Comment": "S3 via vpce-0a1b for prod", "PrivateZone": True},
                                  VPC={"VPCRegion": R, "VPCId": b.ids["vpc:prod"]})["HostedZone"]["Id"].split("/")[-1]
    b.ids["zone:public"], b.ids["zone:private"] = pub, priv
    dns = json.loads(b.ids["vpce:dns"]) or [f"*.{b.ids['vpce']}.s3.us-east-1.vpce.amazonaws.com",
                                            f"{b.ids['vpce']}.s3.us-east-1.vpce.amazonaws.com"]
    wild = next((d for d in dns if d.startswith("*.")), dns[0])
    plain = next((d for d in dns if not d.startswith("*.")), dns[-1])
    pub_rr = [
        {"Name": "app.example.com.", "Type": "A", "AliasTarget": {"DNSName": f"dualstack.{b.ids['alb:dns']}.",
                                                                  "EvaluateTargetHealth": True, "HostedZoneId": "Z35SXDOTRQ7X7K"}},
        {"Name": "example.com.", "Type": "MX", "TTL": 3600, "ResourceRecords": [{"Value": "1 smtp.google.com"}]},
        {"Name": "legacy.example.com.", "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "3.120.55.21"}]},
        {"Name": "status.example.com.", "Type": "CNAME", "TTL": 300, "ResourceRecords": [{"Value": "example.statuspage.io"}]},
        {"Name": "vpn.example.com.", "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "198.51.100.7"}]},
    ]
    priv_rr = [
        {"Name": "s3.us-east-1.amazonaws.com.", "Type": "A",
         "AliasTarget": {"DNSName": plain + ".", "EvaluateTargetHealth": False, "HostedZoneId": "Z7HUB22UULQXV"}},
        {"Name": "*.s3.us-east-1.amazonaws.com.", "Type": "A",
         "AliasTarget": {"DNSName": wild + ".", "EvaluateTargetHealth": False, "HostedZoneId": "Z7HUB22UULQXV"}},
    ]
    for zid, rrs in ((pub, pub_rr), (priv, priv_rr)):
        r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Changes": [
            {"Action": "CREATE", "ResourceRecordSet": rr} for rr in rrs]})


# ================================================================== Identity Center
def build_sso(b: _B, accounts: dict) -> None:
    sso = b.c(MGMT, "sso-admin")
    inst = sso.list_instances()["Instances"]
    if not inst:
        b.gap("sso-instance")
        return
    ia, store = inst[0]["InstanceArn"], inst[0]["IdentityStoreId"]
    b.ids["sso:instance"], b.ids["sso:identity_store"] = ia, store
    ps = sso.create_permission_set(Name="AdministratorAccess", Description="Full admin", InstanceArn=ia,
                                   SessionDuration="PT8H")["PermissionSet"]["PermissionSetArn"]
    sso.attach_managed_policy_to_permission_set(InstanceArn=ia, PermissionSetArn=ps, ManagedPolicyArn=ADMIN)
    b.ids["sso:permission_set"] = ps
    gid = b.c(MGMT, "identitystore").create_group(IdentityStoreId=store, DisplayName="contractors",
                                                   Description="Okta SCIM")["GroupId"]
    b.ids["sso:group"] = gid
    for acct in (PROD, DEV, SBX):
        sso.create_account_assignment(InstanceArn=ia, TargetId=acct, TargetType="AWS_ACCOUNT", PermissionSetArn=ps,
                                      PrincipalType="GROUP", PrincipalId=gid)


# ================================================================== services with no curated collector (Tier B)
def build_tier_b(b: _B) -> None:
    app_role = b.roles["app"]
    sqs = b.c(PROD, "sqs")
    q = sqs.create_queue(QueueName="orders-events", tags={"team": "orders"})["QueueUrl"]
    qarn = sqs.get_queue_attributes(QueueUrl=q, AttributeNames=["QueueArn"])["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(QueueUrl=q, Attributes={"Policy": json.dumps(pdoc(
        {"Sid": "AppConsume", "Effect": "Allow", "Principal": {"AWS": app_role},
         "Action": ["sqs:ReceiveMessage", "sqs:DeleteMessage"], "Resource": qarn}))})
    b.ids["sqs:url"], b.ids["sqs:arn"] = q, qarn
    sns = b.c(PROD, "sns")
    t = sns.create_topic(Name="orders-alerts", Tags=[{"Key": "team", "Value": "orders"}])["TopicArn"]
    sns.subscribe(TopicArn=t, Protocol="sqs", Endpoint=qarn)
    b.ids["sns:arn"] = t
    ddb = b.c(PROD, "dynamodb")
    tbl = ddb.create_table(TableName="sessions", BillingMode="PAY_PER_REQUEST",
                           AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                           KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                           SSESpecification={"Enabled": True, "SSEType": "KMS"})["TableDescription"]
    b.ids["ddb:arn"] = tbl["TableArn"]


# ================================================================== W2 collector types (appended; prod account)
def build_w2(b: _B) -> None:
    """Resources for the W2 curated types. Every planted value is something the matching rule must redact."""
    iam, ec2 = b.c(PROD, "iam"), b.c(PROD, "ec2")
    iam.create_user(UserName="ci-bot", Tags=tags({"team": "platform"}))
    iam.create_access_key(UserName="ci-bot")
    iam.create_group(GroupName="deployers")
    iam.add_user_to_group(GroupName="deployers", UserName="ci-bot")
    iam.create_policy(PolicyName="deploy-read", PolicyDocument=json.dumps(pdoc(
        {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"], "Resource": "*"})))
    iam.create_service_linked_role(AWSServiceName="autoscaling.amazonaws.com")
    fn_role = iam.create_role(RoleName="orders-fn-role", AssumeRolePolicyDocument=json.dumps(pdoc(
        {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"})))["Role"]["Arn"]
    lam = b.c(PROD, "lambda")
    lam.create_function(FunctionName="orders-fn", Runtime="python3.12", Role=fn_role, Handler="app.handler",
                        Code={"ZipFile": b"PK\x05\x06" + b"\x00" * 18}, Environment={"Variables": {"API_TOKEN": W2_SECRET["lambda-env"]}},
                        Tags={"team": "orders"})
    ud = base64.b64encode(f"#!/bin/bash\nexport TOKEN={W2_SECRET['lt-userdata']}\n".encode()).decode()
    ami = sorted(i["ImageId"] for i in ec2.describe_images(Owners=["amazon"])["Images"] if i.get("Platform") != "windows")[0]
    ec2.create_launch_template(LaunchTemplateName="app-lt", LaunchTemplateData={
        "ImageId": ami, "InstanceType": "t3.small", "UserData": ud})
    # no AutoScalingGroup here: moto's autoscaling makes every later id differ between two builds (non-deterministic)
    b.c(PROD, "secretsmanager").create_secret(Name="orders/db", SecretString="not-read-by-the-scanner",
                                              Description=W2_SECRET["secret-desc"], Tags=tags({"data": "orders"}))
    rds = b.c(PROD, "rds")
    # no DBCluster here: moto stamps LatestRestorableTime at every read, and the type is not yet in writer.py's volatile map
    rds.create_db_snapshot(DBInstanceIdentifier="orders-db", DBSnapshotIdentifier="orders-db-manual")
    vol = ec2.create_volume(AvailabilityZone="us-east-1a", Size=1)["VolumeId"]
    ec2.create_snapshot(VolumeId=vol, Description="w2 snapshot")
    dh = ec2.create_dhcp_options(DhcpConfigurations=[{"Key": "domain-name", "Values": ["prod.internal"]}],
                                 TagSpecifications=ec2_tags("dhcp-options", {"Name": "prod-dhcp"}))["DhcpOptions"]["DhcpOptionsId"]
    b.ids["dhcp:prod"] = dh
    b.c(PROD, "s3").create_bucket(Bucket="prod-flowlogs")
    ec2.create_flow_logs(ResourceIds=[b.ids["vpc:prod"]], ResourceType="VPC", TrafficType="ALL", LogDestinationType="s3",
                         LogDestination="arn:aws:s3:::prod-flowlogs")
    peer = ec2.create_vpc_peering_connection(VpcId=b.ids["vpc:prod"], PeerVpcId=b.ids["vpc:dev"],
                                          PeerOwnerId=b.ids.get("peer:owner", DEV))
    b.ids["pcx"] = peer["VpcPeeringConnection"]["VpcPeeringConnectionId"]
    ec2.create_network_interface(SubnetId=b.ids["subnet:prod-app-a"], Description="w2 eni")
    topic = b.c(PROD, "sns").create_topic(Name="w2-alarms")["TopicArn"]
    b.c(PROD, "cloudwatch").put_metric_alarm(AlarmName="orders-5xx", MetricName="5XXError", Namespace="AWS/ApplicationELB",
                                             Statistic="Sum", Period=60, EvaluationPeriods=1, Threshold=1,
                                             ComparisonOperator="GreaterThanThreshold", AlarmActions=[topic])
    b.c(PROD, "sns").subscribe(TopicArn=topic, Protocol="email", Endpoint="cmapplant-oncall@example.com")
    logs = b.c(PROD, "logs")
    logs.create_log_group(logGroupName="/orders/app")
    logs.put_metric_filter(logGroupName="/orders/app", filterName="errors", filterPattern="ERROR",
                           metricTransformations=[{"metricName": "Errors", "metricNamespace": "Orders", "metricValue": "1"}])
    cfg = b.c(PROD, "config")
    cfg.put_configuration_recorder(ConfigurationRecorder={"name": "default", "roleARN": b.roles["app"]})
    cfg.put_delivery_channel(DeliveryChannel={"name": "default", "s3BucketName": "org-trail-logs"})


# ================================================================== in-process moto fix-ups
def _moto_fixups(b: _B) -> None:
    """Things no API can do in moto but the sample has. Touches moto's in-process backends (the fixture
    requires moto in this process anyway, see the module docstring)."""
    from moto.ec2.models import ec2_backends
    from moto.organizations.models import organizations_backends
    # 1) deleting moto's default VPCs leaves their default NACL behind, associated with deleted subnets
    for acct in ACCOUNTS:
        for region in REGIONS:
            be = ec2_backends[acct][region]
            vpcs = set(be.vpcs)
            subnets = {sid for per_az in be.subnets.values() for sid in per_az}
            for acl_id in [k for k, a in be.network_acls.items() if a.vpc_id not in vpcs]:
                del be.network_acls[acl_id]
            for a in be.network_acls.values():
                for assoc_id in [k for k, x in a._associations.items() if x.subnet_id not in subnets]:
                    del a._associations[assoc_id]
    # 2) moto stores a TGW route's attachment as a dict, which its serializer drops; AWS returns a list
    for region in REGIONS:
        for rt in ec2_backends[NET][region].transit_gateways_route_tables.values():
            for route in rt.routes.values():
                a = route.get("transitGatewayAttachments")
                if isinstance(a, dict):
                    route["transitGatewayAttachments"] = [a]
    # 2b) GetObjectLockConfiguration returns Days AND Years:0 (AWS returns only the one that was set; Terraform
    # rejects both). Unset the unused unit (moto only multiplies it when an object is written with lock).
    from moto.s3.models import s3_backends
    for be in s3_backends[LOG].values():
        bkt = getattr(be, "buckets", {}).get("org-trail-logs")
        if bkt is not None and bkt.default_lock_days and not bkt.default_lock_years:
            bkt.default_lock_years = None
    # 3) a route to a TGW owned by another account (shared via RAM in AWS) loses its target in moto
    from moto.ec2.utils import generate_route_id
    for acct, rtb, dest, tgw_id in b.xacct_tgw_routes:
        rt = ec2_backends[acct][R].route_tables[rtb]
        rt._routes[generate_route_id(rtb, dest)].transit_gateway = ec2_backends[NET][R].transit_gateways[tgw_id]
    # 4) TGW VPC attachments created by network for other accounts' VPCs: moto records network as the owner
    owner = {b.ids["vpc:" + k]: b.ids["acct:vpc:" + k] for k in ("egress", "inspection", "shared", "prod", "dev")}
    for att in ec2_backends[NET][R].transit_gateway_attachments.values():
        if att.resource_type == "vpc" and att.resource_id in owner:
            att.resource_owner_id = owner[att.resource_id]
    # 5) the management account is "master"/master@example.com in moto; the sample calls it "management"
    for be in organizations_backends[MGMT].values():
        if getattr(be, "org", None) is None:
            continue
        be.org.master_account_email = ACCOUNT_EMAIL[MGMT]
        for a in be.accounts:
            if a.id == MGMT:
                a.name, a.email = "management", ACCOUNT_EMAIL[MGMT]


# ================================================================== entry point
def build(endpoint_url: str | None = None) -> EstateInfo:
    _check_target(endpoint_url)
    _seed(endpoint_url)
    b = _B(endpoint_url)
    org: dict = {}
    build_org(b, org)
    ro = build_iam(b)
    build_network(b)
    build_compute(b)
    build_data(b)
    build_dns(b)
    build_sso(b, org["accounts"])
    build_tier_b(b)
    build_w2(b)
    _moto_fixups(b)

    secrets, wire = {}, {}
    for k in USERDATA_SECRET:
        secrets[f"ec2.user_data:{k}"] = USERDATA_SECRET[k]
        wire[f"ec2.user_data:{k}"] = [base64.b64encode(user_data(k).encode()).decode()]
    secrets["ec2.vpn.pre_shared_key:moto"] = MOTO_VPN_PSK
    secrets["lambda.environment_value:orders-fn"] = W2_SECRET["lambda-env"]
    secrets["ec2.launch_template.user_data:app-lt"] = W2_SECRET["lt-userdata"]
    secrets["secretsmanager.description:orders/db"] = W2_SECRET["secret-desc"]
    wire["ec2.launch_template.user_data:app-lt"] = [base64.b64encode(
        f"#!/bin/bash\nexport TOKEN={W2_SECRET['lt-userdata']}\n".encode()).decode()]
    secrets["rds.master_username:orders-db"] = RDS_MASTER_USERNAME
    for a in ACCOUNTS:
        secrets[f"org.account_email:{ACCOUNTS[a][0]}"] = ACCOUNT_EMAIL[a]
    write_only = {"rds.master_password:orders-db": RDS_MASTER_PASSWORD}
    for i, p in enumerate(VPN_PSK_REQUESTED, 1):
        write_only[f"ec2.vpn.pre_shared_key:requested-tunnel{i}"] = p

    accounts = org["accounts"]
    return EstateInfo(
        endpoint_url=endpoint_url, org_id=org["org_id"], root_id=org["root_id"], management_account=MGMT,
        accounts=accounts, account_ids={v: k for k, v in accounts.items()}, ous=org["ous"], account_ou=org["account_ou"],
        policies=org["policies"], regions=list(REGIONS), readonly_role_name=READONLY_ROLE, role_arns=ro,
        roles=dict(b.roles), ids={k: v for k, v in b.ids.items() if not k.startswith("acct:")},
        secrets=secrets, secret_wire_forms=wire, write_only_secrets=write_only, gaps=list(b.gaps),
        sample_ids=org["sample_ids"])


def management_session(info: EstateInfo) -> boto3.session.Session:
    """A boto3 session with fake credentials for the management account (what a scanner starts from).
    moto maps assumed-role credentials to the role's account."""
    _check_target(info.endpoint_url)
    base = boto3.session.Session(region_name=R, **FAKE)
    c = base.client("sts", endpoint_url=info.endpoint_url).assume_role(
        RoleArn=f"arn:aws:iam::{MGMT}:role/cmap-operator", RoleSessionName="cmap-operator")["Credentials"]
    return boto3.session.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"],
                                 aws_session_token=c["SessionToken"], region_name=R)


def signature(info: EstateInfo) -> dict:
    """Names and structure of the built estate, read back from moto (no ids): equal for any two builds."""
    b = _B(info.endpoint_url)

    def nm(t):
        return {x["Key"]: x["Value"] for x in t or []}.get("Name", "")

    def tgt(r):
        return next((k for k in ("GatewayId", "NatGatewayId", "TransitGatewayId", "VpcEndpointId") if r.get(k)), "?")

    out: dict = {}
    for acct in sorted(ACCOUNTS):
        ec2, iam = b.c(acct, "ec2"), b.c(acct, "iam")
        vpcs = {v["VpcId"]: nm(v.get("Tags")) or "default" for v in ec2.describe_vpcs()["Vpcs"]}
        a = out[acct] = {
            "vpcs": sorted((vpcs[v["VpcId"]], v["CidrBlock"]) for v in ec2.describe_vpcs()["Vpcs"]),
            "subnets": sorted((nm(x.get("Tags")), x["CidrBlock"], x["AvailabilityZone"], vpcs[x["VpcId"]])
                              for x in ec2.describe_subnets()["Subnets"]),
            "sgs": sorted((g["GroupName"], vpcs[g["VpcId"]], len(g["IpPermissions"])) for g in ec2.describe_security_groups()["SecurityGroups"]),
            "rtbs": sorted((nm(r.get("Tags")), vpcs[r["VpcId"]], len(r["Associations"]),
                            tuple(sorted((x.get("DestinationCidrBlock", ""), tgt(x)) for x in r["Routes"])))
                           for r in ec2.describe_route_tables()["RouteTables"]),
            "nacls": sorted((vpcs[n["VpcId"]], len(n["Associations"])) for n in ec2.describe_network_acls()["NetworkAcls"]),
            "instances": sorted(nm(i.get("Tags")) for r in ec2.describe_instances()["Reservations"] for i in r["Instances"]),
            "roles": sorted((r["RoleName"], r["Path"]) for r in iam.list_roles()["Roles"]),
            "buckets": sorted(x["Name"] for x in b.c(acct, "s3").list_buckets()["Buckets"]),
            "eu_vpcs": len(b.c(acct, "ec2", EU).describe_vpcs()["Vpcs"]),
            "gd": len(b.c(acct, "guardduty").list_detectors()["DetectorIds"]),
        }
        if acct == NET:
            a["tgw_routes"] = sorted((r["DestinationCidrBlock"], r["Type"],
                                      nm(next(iter(ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[
                                          r["TransitGatewayAttachments"][0]["TransitGatewayAttachmentId"]])["TransitGatewayAttachments"]))
                                         .get("Tags")))
                                     for r in ec2.search_transit_gateway_routes(TransitGatewayRouteTableId=info.ids["tgw_rt"], Filters=[
                                         {"Name": "state", "Values": ["active"]}])["Routes"])
            a["tgw_attachments"] = sorted((nm(x.get("Tags")), x["ResourceType"], x["ResourceOwnerId"])
                                          for x in ec2.describe_transit_gateway_attachments()["TransitGatewayAttachments"])
        if acct == SHARED:
            r53 = b.c(acct, "route53")
            a["zones"] = sorted((z["Name"], z["Config"]["PrivateZone"], tuple(sorted(
                (x["Name"], x["Type"]) for x in r53.list_resource_record_sets(HostedZoneId=z["Id"])["ResourceRecordSets"])))
                for z in r53.list_hosted_zones()["HostedZones"])
    org = b.c(MGMT, "organizations")
    out["org"] = {"accounts": sorted((x["Id"], x["Name"]) for x in org.list_accounts()["Accounts"]),
                  "ous": sorted(o["Name"] for o in org.list_organizational_units_for_parent(ParentId=info.root_id)["OrganizationalUnits"]),
                  "policies": sorted((p["Name"], tuple(sorted(t["TargetId"] for t in org.list_targets_for_policy(PolicyId=p["Id"])["Targets"])))
                                     for ty in ("SERVICE_CONTROL_POLICY", "RESOURCE_CONTROL_POLICY")
                                     for p in org.list_policies(Filter=ty)["Policies"])}
    return json.loads(json.dumps(out))   # tuples -> lists, so signatures compare cleanly


if __name__ == "__main__":  # quick manual run, in-process
    from moto import mock_aws
    t0 = time.time()
    with mock_aws():
        i = build()
    print(json.dumps({"accounts": i.accounts, "gaps": i.gaps, "n_ids": len(i.ids), "secs": round(time.time() - t0, 1)}, indent=1))


# ================================================================== canary secrets (core W1 item 16; appended)
# Not planted by build(): call plant_canaries(info) after build(). Every value is unique and >= 12 characters, so a
# plain substring grep of every output (work DB, inventory, logs) proves it never reached disk.
#   CANARY_REDACTED: moto returns these on reads the scanner makes; capture-time redaction must replace them.
#   CANARY_NEVER_READ: only a hard-denied call returns these (secret values, object bodies, messages, items,
#                      log events, template bodies); the guard must keep the scanner from ever reading them.
def _canary(label: str) -> str:
    return f"cmapCANARY-{label}-{hx('canary:' + label)[:12]}"


CANARY_URL_PASSWORD = _canary("url-pw")
CANARY_REDACTED = {
    "sns.subscription_endpoint:email": f"cmap-canary-{hx('canary:email')[:10]}@example.com",
    "sns.subscription_endpoint:sms": "+1555" + str(int(hx("canary:sms"), 16))[:7],
    "lambda.environment_value": _canary("lambda-env"),
    "ecs.environment_value": _canary("ecs-env"),
    "cfn.parameter_value": _canary("cfn-param"),
    "cfn.parameter_value:default": _canary("cfn-default"),
    "value.aws_access_key_id": "AKIA" + hx("canary:akid").upper()[:16],
    "value.url_credentials": CANARY_URL_PASSWORD,
    "kms.grant_encryption_context": _canary("kms-grant"),
    "elbv2.rule_header_value": _canary("alb-header"),
}
CANARY_NEVER_READ = {
    "secretsmanager.secret_value": _canary("secret-value"),
    "ssm.secure_string": _canary("ssm-secure"),
    "s3.object_body": _canary("s3-object"),
    "sqs.message_body": _canary("sqs-message"),
    "dynamodb.item": _canary("ddb-item"),
    "logs.event": _canary("log-event"),
    "cfn.template_body": _canary("cfn-template"),
}
CANARY_TIERB_SERVICES = ("cloudformation", "dynamodb", "ecs", "lambda", "logs", "secretsmanager", "sns", "sqs", "ssm")


def plant_canaries(info: EstateInfo) -> dict:
    """Plant every canary in the prod account (us-east-1) of a built estate. Returns {label: plaintext}."""
    import io
    import zipfile
    _check_target(info.endpoint_url)
    b = _B(info.endpoint_url)
    acct, red, never = PROD, CANARY_REDACTED, CANARY_NEVER_READ
    sns = b.c(acct, "sns")
    topic = sns.create_topic(Name="cmap-canary-alerts")["TopicArn"]
    sns.subscribe(TopicArn=topic, Protocol="email", Endpoint=red["sns.subscription_endpoint:email"])
    sns.subscribe(TopicArn=topic, Protocol="sms", Endpoint=red["sns.subscription_endpoint:sms"])
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", "def handler(e, c):\n    return 1\n")
    b.c(acct, "lambda").create_function(
        FunctionName="cmap-canary-fn", Runtime="python3.12", Role=info.roles["app"], Handler="app.handler",
        Code={"ZipFile": buf.getvalue()}, Environment={"Variables": {"API_TOKEN": red["lambda.environment_value"]}})
    b.c(acct, "ecs").register_task_definition(family="cmap-canary-task", containerDefinitions=[
        {"name": "app", "image": "public.ecr.aws/nginx/nginx:latest", "memory": 128,
         "environment": [{"name": "API_KEY", "value": red["ecs.environment_value"]}]}])
    template = {"AWSTemplateFormatVersion": "2010-09-09",
                "Parameters": {"ApiKey": {"Type": "String"},
                               "Fallback": {"Type": "String", "Default": red["cfn.parameter_value:default"]}},
                "Mappings": {"Canary": {"body": {"value": never["cfn.template_body"]}}},
                "Resources": {"Handle": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}}
    b.c(acct, "cloudformation").create_stack(StackName="cmap-canary-stack", TemplateBody=json.dumps(template),
                                             Parameters=[{"ParameterKey": "ApiKey",
                                                          "ParameterValue": red["cfn.parameter_value"]}])
    b.c(acct, "sqs").tag_queue(QueueUrl=info.ids["sqs:url"], Tags={
        "ci-key": red["value.aws_access_key_id"],
        "webhook": f"https://cmapuser:{red['value.url_credentials']}@hooks.example.com/notify"})
    kms = b.c(acct, "kms")
    kms.create_grant(KeyId=kms.create_key(Description="cmap canary")["KeyMetadata"]["KeyId"], GranteePrincipal=info.roles["app"],
                     Operations=["Decrypt"], Constraints={"EncryptionContextSubset": {"tenant": red["kms.grant_encryption_context"]}})
    b.c(acct, "elbv2").create_rule(ListenerArn=info.ids["listener"], Priority=10, Actions=[
        {"Type": "forward", "TargetGroupArn": info.ids["tg"]}], Conditions=[{"Field": "http-header", "HttpHeaderConfig": {
            "HttpHeaderName": "X-Origin-Verify", "Values": [red["elbv2.rule_header_value"]]}}])
    b.c(acct, "secretsmanager").create_secret(Name="cmap-canary-secret",
                                              SecretString=never["secretsmanager.secret_value"])
    b.c(acct, "ssm").put_parameter(Name="/cmap/canary", Type="SecureString", Value=never["ssm.secure_string"])
    s3 = b.c(acct, "s3")
    s3.create_bucket(Bucket=f"cmap-canary-{acct}")
    s3.put_object(Bucket=f"cmap-canary-{acct}", Key="canary.txt", Body=never["s3.object_body"].encode())
    b.c(acct, "sqs").send_message(QueueUrl=info.ids["sqs:url"], MessageBody=never["sqs.message_body"])
    b.c(acct, "dynamodb").put_item(TableName="sessions", Item={"pk": {"S": "canary"},
                                                               "secret": {"S": never["dynamodb.item"]}})
    logs = b.c(acct, "logs")
    logs.create_log_group(logGroupName="/cmap/canary")
    logs.create_log_stream(logGroupName="/cmap/canary", logStreamName="s1")
    logs.put_log_events(logGroupName="/cmap/canary", logStreamName="s1",
                        logEvents=[{"timestamp": 1_700_000_000_000, "message": never["logs.event"]}])
    return {**red, **never}
