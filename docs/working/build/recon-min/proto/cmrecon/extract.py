"""Indicator extraction from inventory rows (prototype of cloudmap/map/recon/extract/).

Input rows are Config-item-shaped: {uid, resource_type, account_id, region,
configuration, supplementary}. Every occurrence keeps an RFC 6901 JSON pointer
into the row so the map can show the exact evidence.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

from .ipspace import NetParseError, parse_net

ACCT_RX = re.compile(r"^\d{12}$")
ARN_RX = re.compile(r"^arn:(?P<part>aws[a-z-]*):(?P<svc>[a-z0-9-]+):(?P<region>[a-z0-9-]*):(?P<acct>\d{12})?:")
ORG_RX = re.compile(r"^o-[a-z0-9]{10,32}$")
IP_KEYS = {"aws:sourceip", "aws:vpcsourceip"}
ACCOUNT_KEYS = {"aws:sourceaccount", "aws:principalaccount", "aws:resourceaccount", "aws:sourceowner"}
ORG_KEYS = {"aws:principalorgid", "aws:resourceorgid", "aws:sourceorgid"}


@dataclass
class Occurrence:
    kind: str                 # ip | cidr | account | org | hostname | bucket | invalid
    value: str                # canonical value
    raw: str
    uid: str
    account_id: str
    region: str
    pointer: str
    position: str             # ingress_source | egress_destination | deny_source | allowlist_via_deny
                              # allow_except | trust_principal | grantee | condition_account
                              # network_peer | data_destination | vpn_peer | route_destination | org_condition
    effect: str = "n/a"       # allow | deny | n/a
    ports: str = "all"
    extra: dict = field(default_factory=dict)


def _esc(k) -> str:
    return str(k).replace("~", "~0").replace("/", "~1")


def _ports(perm: dict) -> str:
    proto = str(perm.get("IpProtocol", "-1"))
    if proto in ("-1", "all"):
        return "all"
    fp, tp = perm.get("FromPort"), perm.get("ToPort")
    return f"{proto}:{fp}-{tp}" if fp != tp else f"{proto}:{fp}"


def _net_occ(text, row, ptr, position, effect="allow", ports="all", extra=None):
    try:
        net = parse_net(text)
    except NetParseError as e:
        return Occurrence("invalid", str(text)[:64], str(text)[:64], row["uid"], row["account_id"],
                          row["region"], ptr, position, effect, ports, {"error": str(e)[:80]})
    kind = "ip" if net.single else "cidr"
    ex = dict(extra or {})
    if net.noncanonical:
        ex["noncanonical"] = True
    return Occurrence(kind, net.canonical, text, row["uid"], row["account_id"], row["region"],
                      ptr, position, effect, ports, ex)


def extract_security_group(row: dict, prefix_lists: dict[str, list[str]]):
    cfg = row["configuration"]
    for field_name, direction in (("IpPermissions", "ingress_source"), ("IpPermissionsEgress", "egress_destination")):
        for i, perm in enumerate(cfg.get(field_name, [])):
            ports = _ports(perm)
            base = f"/{field_name}/{i}"
            for j, r in enumerate(perm.get("IpRanges", [])):
                yield _net_occ(r["CidrIp"], row, f"{base}/IpRanges/{j}/CidrIp", direction, "allow", ports)
            for j, r in enumerate(perm.get("Ipv6Ranges", [])):
                yield _net_occ(r["CidrIpv6"], row, f"{base}/Ipv6Ranges/{j}/CidrIpv6", direction, "allow", ports)
            for j, r in enumerate(perm.get("PrefixListIds", [])):
                plid = r["PrefixListId"]
                for k, cidr in enumerate(prefix_lists.get(plid, [])):
                    yield _net_occ(cidr, row, f"{base}/PrefixListIds/{j}/PrefixListId", direction, "allow",
                                   ports, {"prefix_list": plid, "entry": k})
            for j, r in enumerate(perm.get("UserIdGroupPairs", [])):
                acct = r.get("UserId")
                if acct and ACCT_RX.match(acct):
                    yield Occurrence("account", acct, acct, row["uid"], row["account_id"], row["region"],
                                     f"{base}/UserIdGroupPairs/{j}/UserId", "network_peer", "allow", ports,
                                     {"group": r.get("GroupId")})


def nacl_effective(entries: list[dict], egress: bool) -> list[tuple[dict, list]]:
    """First-match semantics (lowest RuleNumber first). Returns, per allow rule,
    the part of its CIDR not already decided by a lower-numbered rule.
    Prototype: ignores protocol/port buckets (production splits by them)."""
    from .ipspace import subtract_intervals, merge_intervals
    decided = {4: [], 6: []}
    out = []
    for e in sorted((x for x in entries if bool(x.get("Egress")) == egress), key=lambda x: x["RuleNumber"]):
        cidr = e.get("CidrBlock") or e.get("Ipv6CidrBlock")
        net = parse_net(cidr)
        span = [(net.start, net.end)]
        eff = subtract_intervals(span, decided[net.family])
        if e["RuleAction"] == "allow" and eff:
            out.append((e, eff))
        decided[net.family] = merge_intervals(decided[net.family] + span)
    return out


def extract_nacl(row: dict):
    entries = row["configuration"].get("Entries", [])
    for egress, position in ((False, "ingress_source"), (True, "egress_destination")):
        idx = {id(e): i for i, e in enumerate(entries)}
        for e, eff in nacl_effective(entries, egress):
            cidr = e.get("CidrBlock") or e.get("Ipv6CidrBlock")
            i = idx[id(e)]
            occ = _net_occ(cidr, row, f"/Entries/{i}/{'CidrBlock' if 'CidrBlock' in e else 'Ipv6CidrBlock'}",
                           position, "allow", "all" if e.get("Protocol") == "-1" else f"proto:{e.get('Protocol')}",
                           {"rule_number": e["RuleNumber"], "effective_intervals": len(eff),
                            "effective": eff})
            yield occ


def _as_list(v):
    return v if isinstance(v, list) else [v]


def walk_policy(doc: dict, row: dict, base: str, principal_position: str):
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    for si, st in enumerate(stmts):
        eff = str(st.get("Effect", "")).lower()
        sp = f"{base}/Statement/{si}" if isinstance(doc.get("Statement"), list) else f"{base}/Statement"
        pr = st.get("Principal")
        if isinstance(pr, dict):
            for ptype, vals in pr.items():
                if ptype != "AWS":
                    continue
                for vi, v in enumerate(_as_list(vals)):
                    acct = None
                    if isinstance(v, str) and ACCT_RX.match(v):
                        acct = v
                    elif isinstance(v, str):
                        m = ARN_RX.match(v)
                        acct = m.group("acct") if m else None
                    if acct:
                        ptr = f"{sp}/Principal/AWS" + (f"/{vi}" if isinstance(vals, list) else "")
                        yield Occurrence("account", acct, v, row["uid"], row["account_id"], row["region"],
                                         ptr, principal_position, eff)
        for op, kv in (st.get("Condition") or {}).items():
            op_l = op.lower()
            for key, vals in kv.items():
                k = key.lower()
                for vi, v in enumerate(_as_list(vals)):
                    ptr = f"{sp}/Condition/{_esc(op)}/{_esc(key)}" + (f"/{vi}" if isinstance(vals, list) else "")
                    if k in IP_KEYS:
                        negated = op_l.startswith("notipaddress")
                        if eff == "allow" and not negated:
                            pos = "ingress_source"
                        elif eff == "deny" and negated:
                            pos = "allowlist_via_deny"
                        elif eff == "deny":
                            pos = "deny_source"
                        else:
                            pos = "allow_except"
                        yield _net_occ(v, row, ptr, pos, eff, "api", {"condition_key": key, "operator": op})
                    elif k in ACCOUNT_KEYS and isinstance(v, str) and ACCT_RX.match(v):
                        pos = "data_destination" if k == "aws:resourceaccount" else "condition_account"
                        yield Occurrence("account", v, v, row["uid"], row["account_id"], row["region"],
                                         ptr, pos, eff, "api", {"condition_key": key})
                    elif k in ORG_KEYS and isinstance(v, str) and ORG_RX.match(v):
                        yield Occurrence("org", v, v, row["uid"], row["account_id"], row["region"],
                                         ptr, "org_condition", eff, "api", {"condition_key": key})


def extract_row(row: dict, prefix_lists: dict[str, list[str]]):
    rt = row["resource_type"]
    cfg = row["configuration"]
    sup = row.get("supplementary", {})
    if rt == "AWS::EC2::SecurityGroup":
        yield from extract_security_group(row, prefix_lists)
    elif rt == "AWS::EC2::NetworkAcl":
        yield from extract_nacl(row)
    elif rt == "AWS::EC2::RouteTable":
        for i, r in enumerate(cfg.get("Routes", [])):
            for k in ("DestinationCidrBlock", "DestinationIpv6CidrBlock"):
                if r.get(k):
                    yield _net_occ(r[k], row, f"/Routes/{i}/{k}", "route_destination", "n/a")
    elif rt == "AWS::IAM::Role":
        doc = cfg.get("AssumeRolePolicyDocument") or {}
        yield from walk_policy(doc, row, "/AssumeRolePolicyDocument", "trust_principal")
    elif rt == "AWS::S3::Bucket":
        pol = (sup.get("BucketPolicy") or {}).get("Policy")
        if pol:
            yield from walk_policy(pol, row, "/supplementary/BucketPolicy/Policy", "grantee")
    elif rt == "AWS::EC2::VPCEndpoint":
        pol = cfg.get("PolicyDocument")
        if pol:
            yield from walk_policy(pol, row, "/PolicyDocument", "grantee")
    elif rt == "AWS::CloudTrail::Trail":
        b = cfg.get("S3BucketName")
        if b:
            yield Occurrence("bucket", b, b, row["uid"], row["account_id"], row["region"],
                             "/S3BucketName", "data_destination", "n/a", "n/a", {"service": "cloudtrail"})
    elif rt == "AWS::EC2::CustomerGateway":
        ip = cfg.get("IpAddress")
        if ip:
            yield _net_occ(ip, row, "/IpAddress", "vpn_peer", "n/a")
    elif rt == "AWS::RAM::ResourceShare":
        for i, a in enumerate(sup.get("PrincipalAssociations", [])):
            ent = a.get("associatedEntity", "")
            if ACCT_RX.match(ent):
                yield Occurrence("account", ent, ent, row["uid"], row["account_id"], row["region"],
                                 f"/supplementary/PrincipalAssociations/{i}/associatedEntity", "grantee", "allow")
