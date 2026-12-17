"""Prototype of cloudmap/deploy/trust.py: trust and identity policies for the three cloudmap roles.

Design (org mode):
  operator (Identity Center role / jump-host instance role) --AssumeRole+SourceIdentity--> cloudmap-hub (audit acct)
  cloudmap-hub --AssumeRole (+tags)--> cloudmap-readonly (every member, hub account included)
  cloudmap-hub --AssumeRole (+tags)--> cloudmap-mgmt-readonly (management account, plain stack)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field

TRUST_POLICY_DEFAULT_LIMIT = 2048      # IAM quota "Role trust policy length", default (adjustable to 8192)
MANAGED_POLICY_LIMIT = 6144            # characters, whitespace not counted
ROLE_INLINE_AGGREGATE_LIMIT = 10240
SESSION_POLICY_LIMIT = 2048            # inline JSON + managed ARNs plaintext combined
ALLOWED_TAG_KEYS = ["cloudmap-run-id", "cloudmap-version"]


def iam_size(doc: dict) -> int:
    """Size as IAM counts it for managed/inline policies: characters excluding whitespace."""
    s = json.dumps(doc, separators=(",", ":"), sort_keys=False)
    return sum(1 for ch in s if not ch.isspace())


@dataclass(frozen=True)
class OrgContext:
    partition: str
    org_id: str
    management_account: str
    hub_account: str
    hub_role: str = "cloudmap-hub"
    member_role: str = "cloudmap-readonly"
    mgmt_role: str = "cloudmap-mgmt-readonly"
    role_path: str = "/"
    operator_principal_patterns: tuple[str, ...] = field(default_factory=tuple)  # ArnLike patterns
    operator_accounts: tuple[str, ...] = field(default_factory=tuple)
    trusted_operator_cidrs: tuple[str, ...] = field(default_factory=tuple)
    trusted_vpce_ids: tuple[str, ...] = field(default_factory=tuple)
    source_identity_mode: str = "cloudmap"   # "cloudmap" (require cloudmap-*) | "inherit" (IdP already sets one)

    def role_arn(self, account: str, name: str) -> str:
        return f"arn:{self.partition}:iam::{account}:role{self.role_path}{name}"

    @property
    def hub_arn(self) -> str:
        return self.role_arn(self.hub_account, self.hub_role)


def _si_condition(ctx: OrgContext, key: str) -> dict:
    if ctx.source_identity_mode == "inherit":
        return {"Null": {key: "false"}}
    return {"StringLike": {key: "cloudmap-*"}}


def member_trust(ctx: OrgContext) -> dict:
    """Trust of cloudmap-readonly / cloudmap-mgmt-readonly: exact hub role ARN, in-org, SourceIdentity, two tag keys.

    Role chaining requires sts:SetSourceIdentity in the target trust even though the identity is inherited.
    """
    hub = {"AWS": ctx.hub_arn}
    cond_common = {"StringEquals": {"aws:PrincipalOrgID": ctx.org_id}}
    si = _si_condition(ctx, "sts:SourceIdentity")
    assume_cond = {**cond_common}
    for op, kv in si.items():
        assume_cond.setdefault(op, {}).update(kv)
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "HubAssumeWithSourceIdentity", "Effect": "Allow", "Principal": hub,
             "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"], "Condition": assume_cond},
            {"Sid": "HubTagSessionLimitedKeys", "Effect": "Allow", "Principal": hub, "Action": "sts:TagSession",
             "Condition": {**cond_common,
                           "ForAllValues:StringEquals": {"aws:TagKeys": ALLOWED_TAG_KEYS},
                           "StringLike": {"aws:RequestTag/cloudmap-run-id": "?*"}}},
        ],
    }


def hub_trust(ctx: OrgContext) -> dict:
    """Trust of cloudmap-hub: operator principals via aws:PrincipalArn pattern (SSO role suffix changes), SourceIdentity."""
    if not ctx.operator_principal_patterns:
        raise ValueError("at least one operator principal pattern is required")
    accounts = sorted(set(ctx.operator_accounts or (ctx.hub_account,)))
    principal = {"AWS": [f"arn:{ctx.partition}:iam::{a}:root" for a in accounts]}
    cond: dict = {"ArnLike": {"aws:PrincipalArn": list(ctx.operator_principal_patterns)},
                  "StringEquals": {"aws:PrincipalOrgID": ctx.org_id}}
    for op, kv in _si_condition(ctx, "sts:SourceIdentity").items():
        cond.setdefault(op, {}).update(kv)
    if ctx.trusted_operator_cidrs and not ctx.trusted_vpce_ids:
        cond["IpAddress"] = {"aws:SourceIp": list(ctx.trusted_operator_cidrs)}
    if ctx.trusted_vpce_ids:
        cond.setdefault("StringEquals", {})["aws:SourceVpce"] = list(ctx.trusted_vpce_ids)
    if len(principal["AWS"]) == 1:
        principal = {"AWS": principal["AWS"][0]}
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OperatorAssumeWithSourceIdentity", "Effect": "Allow", "Principal": principal,
             "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"], "Condition": cond},
        ],
    }


def hub_permissions(ctx: OrgContext, extra_role_arns: tuple[str, ...] = ()) -> dict:
    """Inline policy of cloudmap-hub (AWSOrganizationsReadOnlyAccess is attached separately as a managed policy)."""
    targets = [f"arn:{ctx.partition}:iam::*:role{ctx.role_path}{ctx.member_role}",
               ctx.role_arn(ctx.management_account, ctx.mgmt_role), *extra_role_arns]
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AssumeCloudmapRolesInOrg", "Effect": "Allow",
             "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
             "Resource": targets,
             "Condition": {"StringEquals": {"aws:ResourceOrgID": ctx.org_id}}},
            {"Sid": "DenyEverythingElseOnSts", "Effect": "Deny",
             "Action": ["sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity",
                        "sts:GetFederationToken", "sts:AssumeRoot"],
             "NotResource": targets},
            {"Sid": "NoWritesFromHub", "Effect": "Deny",
             "NotAction": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession", "sts:GetCallerIdentity",
                           "organizations:Describe*", "organizations:List*"],
             "Resource": "*"},
        ],
    }


def operator_permission_set_inline(ctx: OrgContext) -> dict:
    """Inline policy for the Identity Center permission set 'CloudmapOperator' (assigned in the hub account)."""
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AssumeHubWithSourceIdentity", "Effect": "Allow",
             "Action": ["sts:AssumeRole", "sts:SetSourceIdentity", "sts:TagSession"],
             "Resource": ctx.hub_arn,
             "Condition": {"StringLike": {"sts:SourceIdentity": "cloudmap-*"}}},
        ],
    }


def bootstrap_session_policy(denies: list[str]) -> tuple[list[str], dict, int]:
    """Session policy used ONLY behind --allow-bootstrap-fallback when assuming OrganizationAccountAccessRole etc.

    Managed session policies must exist in the role's account; AWS managed policies exist everywhere.
    Returns (policy_arns, inline_doc, plaintext_size) and raises if over the 2,048-character session-policy limit.
    """
    arns = ["arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"]
    inline = {"Version": "2012-10-17",
              "Statement": [{"Effect": "Deny", "Action": sorted(denies), "Resource": "*"}]}
    size = len(json.dumps(inline, separators=(",", ":"))) + sum(len(a) for a in arns)
    if size > SESSION_POLICY_LIMIT:
        raise ValueError(f"bootstrap session policy {size} > {SESSION_POLICY_LIMIT}; compress denies")
    return arns, inline, size


def check_trust_size(doc: dict, limit: int = TRUST_POLICY_DEFAULT_LIMIT) -> int:
    n = len(json.dumps(doc, separators=(",", ":")))
    if n > limit:
        raise ValueError(f"trust policy {n} chars > {limit}")
    return n
