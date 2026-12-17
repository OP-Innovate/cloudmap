"""Console (ClickOps) fingerprints. A name pattern alone is a `hint`; it becomes `definitive` only when a second,
independent artifact the console writes agrees (description text, partner group, the function that uses the role, the
wizard's policy statements). Every label names the pointers it rests on."""
from __future__ import annotations

import re

from ..edges._common import cfg, policy_doc, statements, supp, supp_ptr
from ._base import lab

SG = "AWS::EC2::SecurityGroup"
LW = re.compile(r"^launch-wizard-(\d+)$")
LW_DESC = re.compile(r"^launch-wizard-(\d+) created \d{4}-\d\d-\d\dT")
RDS_EC2 = re.compile(r"^rds-ec2-(\d+)$")
ROLE_RE = re.compile(r"^(?P<fn>.+)-role-[a-z0-9]{8}$")
KMS_WIZARD_SIDS = {"Allow access for Key Administrators", "Allow use of the key", "Allow attachment of persistent resources"}


def fingerprints(ix) -> dict:
    """uid -> [label]"""
    out: dict = {}

    def add(r, *l):
        out.setdefault(r.uid, []).extend(l)

    sgs = {(r.account, r.region, cfg(r).get("VpcId"), cfg(r).get("GroupName")): r for r in ix.by_type(SG)}
    for r in ix.by_type(SG):
        c = cfg(r)
        name, desc = c.get("GroupName") or "", c.get("Description") or ""
        m = LW.match(name)
        if m:
            d = LW_DESC.match(desc)
            ok = bool(d) and d.group(1) == m.group(1)
            add(r, lab("clickops:launch_wizard", "definitive" if ok else "hint", "fp.launch_wizard", pointer="/configuration/GroupName",
                       value=name, corroborated_by="/configuration/Description" if ok else None))
        m = RDS_EC2.match(name)
        if m:
            p = sgs.get((r.account, r.region, c.get("VpcId"), f"ec2-rds-{m.group(1)}"))
            ok = p is not None and (cfg(p).get("Description") or "").startswith("Security group attached to")
            add(r, lab("clickops:rds_ec2_pair", "definitive" if ok else "hint", "fp.rds_ec2_pair", pointer="/configuration/GroupName",
                       value=name, partner=p.uid if ok else None))
            if ok:
                add(p, lab("clickops:rds_ec2_pair", "definitive", "fp.rds_ec2_pair", pointer="/configuration/GroupName",
                           value=cfg(p).get("GroupName"), partner=r.uid))
    fns = {}
    for f in ix.by_type("AWS::Lambda::Function"):
        fns[(f.account, cfg(f).get("Role"))] = cfg(f).get("FunctionName")
    for r in ix.by_type("AWS::IAM::Role"):
        m = ROLE_RE.match(cfg(r).get("RoleName") or r.provider_id)
        if m:
            ok = fns.get((r.account, r.arn)) == m.group("fn")
            add(r, lab("clickops:lambda_console_role", "definitive" if ok else "hint", "fp.lambda_console_role",
                       pointer="/configuration/RoleName", value=cfg(r).get("RoleName"), path=cfg(r).get("Path"),
                       used_by_function=m.group("fn") if ok else None))
    role = "kms:GetKeyPolicy"
    for k in ix.by_type("AWS::KMS::Key"):
        doc = policy_doc((supp(k, role) or {}).get("Policy"))
        sids = {s.get("Sid") for s in statements(doc)}
        if KMS_WIZARD_SIDS <= sids:
            add(k, lab("clickops:kms_console_policy", "definitive", "fp.kms_console_policy",
                       pointer=supp_ptr(role, "/Policy"), sids=sorted(KMS_WIZARD_SIDS)))
    return out
