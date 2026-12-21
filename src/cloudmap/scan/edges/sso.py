"""IAM Identity Center edges: assignment -> permission set (assigns), assignment -> account (sso_target),
assignment -> the AWSReservedSSO_<permission set>_<suffix> role it provisions in that account (provisions, inferred).
Principals stay as the opaque id (or the pseudonym the collector put in attrs["principal_name"])."""
from __future__ import annotations

from ._common import attrs_of, cfg, edge, find, org_accounts

PS, ASG, ROLE = "AWS::SSO::PermissionSet", "AWS::SSO::Assignment", "AWS::IAM::Role"
RESERVED_PATH = "/aws-reserved/sso.amazonaws.com/"


class SsoExtractor:
    name = "sso"

    def extract(self, ix):
        out = []
        accts = org_accounts(ix)
        ps_by_arn = {p.provider_id: p for p in ix.by_type(PS)}
        roles = ix.by_type(ROLE)
        for a in ix.by_type(ASG):
            c = cfg(a)
            ps = ps_by_arn.get(c.get("PermissionSetArn"))
            if ps:
                out.append(edge(a.uid, "assigns", ps.uid, "/PermissionSetArn"))
            acct = c.get("AccountId") or c.get("TargetId")
            tgt = accts.get(acct)
            pname = attrs_of(a).get("principal_name")
            src = attrs_of(a).get("principal_source")
            principal = f"{c.get('PrincipalType')} {pname or c.get('PrincipalId')}" + (f" ({src.split()[0]})" if src else "")
            if tgt:
                out.append(edge(a.uid, "sso_target", tgt.uid, "/AccountId", {"principal": principal}))
            if ps:
                want = f"AWSReservedSSO_{cfg(ps).get('Name')}"     # + "_<suffix>"; a set name can hold "_" (Admin_ReadOnly)
                for r in roles:
                    rc = cfg(r)
                    if r.account == acct and str(rc.get("RoleName", r.provider_id)).rpartition("_")[0] == want \
                            and rc.get("Path", RESERVED_PATH).startswith(RESERVED_PATH):
                        out.append(edge(a.uid, "provisions", r.uid, "", basis="inferred", rule_id="sso.reserved_role_name"))
        return out


EXTRACTORS = [SsoExtractor()]
