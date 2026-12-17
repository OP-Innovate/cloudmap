"""Organization labels on the account rows: the effective tag policy and the landing-zone fingerprint.
Nothing is credited when the source could not be read (R3): no response, no label."""
from __future__ import annotations

import hashlib
import json

from ..edges._common import cfg, policy_doc, supp, supp_ptr
from ._base import lab

ROLE = "organizations:DescribeEffectivePolicy"
TRUST = "organizations:ListAWSServiceAccessForOrganization"
LZ_ROLES = {"control_tower": ("AWSControlTowerExecution", "aws-controltower-"), "aft": ("AWSAFTExecution", "AWSAFTAdmin", "AWSAFTService"),
            "lza": ("AWSAccelerator-",)}


def tag_policies(ix) -> dict:
    out: dict = {}
    for a in ix.by_type("AWS::Organizations::Account"):
        ep = (supp(a, ROLE) or {}).get("EffectivePolicy")
        if not isinstance(ep, dict):
            continue
        content = ep.get("PolicyContent")
        doc = policy_doc(content) if content else None
        keys = sorted(((doc or {}).get("tags") or {}))
        sha = hashlib.sha256(json.dumps(doc, sort_keys=True).encode()).hexdigest()[:16]
        out[a.uid] = [lab("tag_policy:effective" if doc else "tag_policy:none", "definitive", "org.effective_tag_policy",
                          pointer=supp_ptr(ROLE, "/EffectivePolicy/PolicyContent"), tag_keys=keys, policy_sha256=sha if doc else None)]
    return out


def landing_zone(ix, org) -> dict:
    """Label on the management account. Service access is definitive for Control Tower; role and account names are hints."""
    if org is None or not getattr(org, "org", None) or org.management_account is None:
        return {}
    mg = next((a for a in ix.by_type("AWS::Organizations::Account") if a.provider_id == org.management_account), None)
    if mg is None:
        return {}
    found = {}
    roles = [r for r in ix.by_type("AWS::IAM::Role")]
    for eng, names in LZ_ROLES.items():
        hit = sorted({r.uid for r in roles if (cfg(r).get("RoleName") or "").startswith(names)})
        if hit:
            found[eng] = ("hint", {"source": "member role names", "roles": hit[:5], "n": len(hit)})
    for t in org.trusted:
        if t["service_principal"] == "controltower.amazonaws.com":
            found["control_tower"] = ("definitive", {"source": TRUST, "service_principal": t["service_principal"]})
    names = {a["item"].get("Name") for a in org.accounts.values()}
    if {"Log Archive", "Audit"} <= names and "control_tower" not in found:
        found["control_tower"] = ("hint", {"source": "account names", "accounts": ["Audit", "Log Archive"]})
    if not found:
        # "hand built" is an absence claim: needs the service-access list and every account's role listing read in full
        accts = set(org.accounts) | {r.account for r in roles}
        if org.error_of("ListAWSServiceAccessForOrganization") or not roles or \
                not all(ix.listed(a, None, "iam", "GetAccountAuthorizationDetails") for a in accts):
            return {}      # could not look: say nothing rather than "hand built"
        found["hand_built"] = ("hint", {"source": TRUST, "why": "no service access or fingerprint role found"})
    return {mg.uid: [lab(f"landing_zone:{e}", s, f"org.lz_{e}", **ev) for e, (s, ev) in sorted(found.items())]}
