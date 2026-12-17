"""Cross-account and organization stitching (runs once every account is read).

- member_of:        account -> OU (parent from res.attrs["parent_id"], set by the organizations collector)
- policy_attached:  organization policy -> OU / account (ListTargetsForPolicy); root targets have no resource row
- associated_with:  private hosted zone -> VPC, across accounts (GetHostedZone VPCs), props cross_account_association
- ram_shares / ram_shared_with: RAM share -> shared resource / principal account (new kinds)
- TGW attachments seen from the spoke side: when a spoke account also holds a row for the same attachment id
  (collector keeps only the owner's row, so normally absent), it confirms the owner's attaches edge (confirmed_by=both).
Network edges that cross accounts by id (route -> TGW in the hub, attachment -> spoke VPC) are emitted by
network.py, which resolves ids across accounts.
"""
from __future__ import annotations

from ._common import attrs_of, cfg, edge, find, org_accounts, supp, supp_ptr

NEW_EDGE_KINDS = [("ram_shares", "share", 1, "RAM resource share includes the resource"),
                  ("ram_shared_with", "share", 1, "RAM resource share is shared with the principal")]


class StitchExtractor:
    name = "stitch"

    def extract(self, ix):
        out = []
        out += list(self._org(ix))
        out += list(self._zones(ix))
        out += list(self._ram(ix))
        out += list(self._tgw_both_sides(ix))
        return out

    def _org(self, ix):
        ous = {o.provider_id: o for o in ix.by_type("AWS::Organizations::OrganizationalUnit")}
        accts = org_accounts(ix)
        for a in ix.by_type("AWS::Organizations::Account"):
            parent = attrs_of(a).get("parent_id")
            if parent in ous:
                yield edge(a.uid, "member_of", ous[parent].uid, "")
        for o in ous.values():
            parent = attrs_of(o).get("parent_id")
            if parent in ous:
                yield edge(o.uid, "member_of", ous[parent].uid, "")
        for p in ix.by_type("AWS::Organizations::Policy"):
            role = "organizations:ListTargetsForPolicy"
            ptype = (cfg(p).get("PolicySummary") or {}).get("Type")
            for i, t in enumerate((supp(p, role) or {}).get("Targets") or []):
                tid = t.get("TargetId")
                dst = ous.get(tid) if t.get("Type") == "ORGANIZATIONAL_UNIT" else accts.get(tid) if t.get("Type") == "ACCOUNT" else None
                if dst:
                    yield edge(p.uid, "policy_attached", dst.uid, [("src", p.uid, supp_ptr(role, f"/Targets/{i}/TargetId"))],
                               {"policy_type": ptype})

    def _zones(self, ix):
        role = "route53:GetHostedZone"
        for z in ix.by_type("AWS::Route53::HostedZone"):
            for i, v in enumerate((supp(z, role) or {}).get("VPCs") or []):
                vpc = find(ix, "AWS::EC2::VPC", v.get("VPCId"), None, v.get("VPCRegion"))
                if vpc:
                    yield edge(z.uid, "associated_with", vpc.uid, [("src", z.uid, supp_ptr(role, f"/VPCs/{i}/VPCId"))],
                               {"cross_account_association": vpc.account != z.account, "vpc_owner": vpc.account})

    def _ram(self, ix):
        accts = org_accounts(ix)
        for s in ix.by_type("AWS::RAM::ResourceShare"):
            for i, r in enumerate((supp(s, "ram:ListResources") or {}).get("resources") or []):
                t = ix.by_arn(r.get("arn")) if r.get("arn") else None
                if t:
                    yield edge(s.uid, "ram_shares", t.uid, [("src", s.uid, supp_ptr("ram:ListResources", f"/resources/{i}/arn"))])
            for i, p in enumerate((supp(s, "ram:ListPrincipals") or {}).get("principals") or []):
                pid = p.get("id")
                t = accts.get(pid) or (ix.by_arn(pid) if pid and pid.startswith("arn:") else None)
                if t:
                    yield edge(s.uid, "ram_shared_with", t.uid, [("src", s.uid, supp_ptr("ram:ListPrincipals", f"/principals/{i}/id"))])

    def _tgw_both_sides(self, ix):
        rows: dict = {}
        for a in ix.by_type("AWS::EC2::TransitGatewayAttachment"):
            rows.setdefault(a.provider_id, []).append(a)
        for aid, rs in rows.items():
            owner = [r for r in rs if cfg(r).get("TransitGatewayOwnerId") in (None, r.account)]
            spoke = [r for r in rs if r not in owner]
            if not owner or not spoke:
                continue
            o = owner[0]
            t = find(ix, "AWS::EC2::VPC", cfg(o).get("ResourceId"), cfg(o).get("ResourceOwnerId"), o.region)
            if t:
                yield edge(o.uid, "attaches", t.uid, [("src", o.uid, "/configuration/ResourceId"),
                                                      ("dst", spoke[0].uid, "/configuration/ResourceId")], confirmed_by="both")


EXTRACTORS = [StitchExtractor()]
