"""Build POC/inventory/sample.cmap.sqlite: the invented organization of POC/sample/view.json as a sealed
cloudmap inventory (schema 1.0), with Config-item-shaped `configuration`, the evidence tier (api_call/body),
redaction markers with matching `redaction` rows, edges, coverage and gaps.

    python3 build_sample.py [OUT]

Deterministic: fixed timestamps, ids derived from names with sha256, calls numbered in the seal's canonical order,
bodies numbered in sha256 order, rows inserted in primary-key order. Uses the inventory prototype's canon.py
(cmap-canon/1) and proto.py (DDL split, table digests) from SP/build/inventory.
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
POC = HERE.parent
SP = POC.parent
os.environ["CMAP_SCHEMA"] = str(HERE / "schema.sql")
sys.path.insert(0, str(SP / "build" / "inventory"))
sys.path.insert(0, str(HERE))
import canon  # noqa: E402
import proto  # noqa: E402
from reader import find_markers, parse_marker  # noqa: E402

# ------------------------------------------------------------------ constants
ORG = "o-a1b2c3d4e5"
ROOT = "r-a1b2"
PART = "aws"
SCAN_ID = "019a9b4e-6f00-7d2e-8f30-415263748596"
STARTED, FINISHED, CAPTURED = "2026-11-19T08:00:00Z", "2026-11-19T08:12:00Z", "2026-11-19T08:06:00Z"
REGIONS_READ = ["eu-west-1", "us-east-1"]
ALL_REGIONS = sorted(["us-east-1", "us-east-2", "us-west-1", "us-west-2", "ap-south-1", "ap-northeast-1",
                      "ap-northeast-2", "ap-northeast-3", "ap-southeast-1", "ap-southeast-2", "ca-central-1",
                      "eu-central-1", "eu-west-1", "eu-west-2", "eu-west-3", "eu-north-1", "sa-east-1"])
KID = "k1"
FP_KEY = b"cloudmap-poc-fixed-fingerprint-key-k1"   # PoC only: real fp keys live outside the inventory
R = "us-east-1"
G = "global"

MGMT, LOG, AUDIT, NET, SHARED, PROD, DEV, SBX = ("111100000000", "222200000001", "222200000002", "222200000003",
                                               "222200000004", "222200000005", "222200000006", "222200000007")
ACCOUNTS = {  # id: (name, ou key, env token, tags)
    MGMT: ("management", None, None, {"role": "management"}),
    LOG: ("log-archive", "sec", None, {"role": "logging"}),
    AUDIT: ("audit", "sec", None, {"role": "security"}),
    NET: ("network", "infra", None, {"role": "network-hub"}),
    SHARED: ("shared-services", "infra", None, {"role": "shared"}),
    PROD: ("prod", "work", "prod", {"env": "prod"}),
    DEV: ("dev", "work", "dev", {"env": "dev"}),
    SBX: ("sandbox-1", "sbx", "sandbox", {"env": "sandbox"}),
}
EXT_GITHUB_AUD = "sts.amazonaws.com"
NORTHWIND, PARTNER9999, DATADOG, SNOWFLAKE = "555544443333", "999988887777", "464622532012", "600011112222"
AZ_ID = {"us-east-1a": "use1-az1", "us-east-1b": "use1-az2", "us-east-1c": "use1-az4"}


def hx(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def nid(prefix: str, key: str, n: int = 17) -> str:
    """Realistic AWS id: prefix-0 + 16 hex, derived from a stable key."""
    return f"{prefix}-0{hx(prefix + ':' + key)[:n - 1]}"


def upid(prefix: str, key: str) -> str:
    return prefix + hx("upid:" + key)[:17].upper()


def esc(p: str) -> str:
    return p.replace("%", "%25").replace("|", "%7C")


def mkuid(rtype: str, acct: str, region: str, *parts: str) -> str:
    return "|".join([rtype, PART, acct, region] + [esc(p) for p in parts])


def tl(d: dict) -> list:
    return [{"Key": k, "Value": d[k]} for k in sorted(d)]


def pdoc(*stmts) -> dict:
    return {"Version": "2012-10-17", "Statement": list(stmts)}


def secret(label: str, kind: str, rule: str, lenb: str, extra: str = "") -> str:
    """Inventory marker for a value that is never stored. The fp is an HMAC of a label, not of a real secret."""
    fp = hmac.new(FP_KEY, label.encode(), hashlib.sha256).hexdigest()[:32]
    return f"cmap:redacted:v1:{kind}:hmac-sha256:{KID}:{fp}:len={lenb}:rule={rule}{extra}"


PROTOCOL = {"ec2": "ec2", "s3control": "rest-xml", "iam": "query", "rds": "query", "elbv2": "query", "s3": "rest-xml", "route53": "rest-xml",
            "organizations": "json", "sso-admin": "json", "cloudtrail": "json", "guardduty": "rest-json",
            "network-firewall": "json", "kms": "json", "sts": "query"}
IAM_PREFIX = {"elbv2": "elasticloadbalancing", "s3control": "s3", "sso-admin": "sso", "network-firewall": "network-firewall"}


# ------------------------------------------------------------------ builder
class Builder:
    def __init__(self):
        self.calls: dict[tuple, dict] = {}
        self.res: dict[str, dict] = {}
        self.edges: dict[tuple, dict] = {}
        self.labels: list[tuple] = []
        self.attrs: set[tuple] = set()
        self.field_status: list[tuple] = []
        self.gaps: list[dict] = []

    # ---- calls
    def _call(self, acct, region, svc, op, params, list_key=None, error=None):
        params = params or {}
        k = (acct, region, svc, op, canon.dumps(params))
        if k not in self.calls:
            self.calls[k] = {"acct": acct, "region": region, "svc": svc, "op": op, "params": params,
                             "body": ({list_key: []} if list_key else None), "error": error, "list_key": list_key}
        return k

    def lcall(self, acct, region, svc, op, list_key, item, params=None):
        k = self._call(acct, region, svc, op, params, list_key)
        lst = self.calls[k]["body"][list_key]
        lst.append(item)
        return k, f"/{list_key}/{len(lst) - 1}"

    def empty(self, acct, region, svc, op, list_key, params=None):
        return self._call(acct, region, svc, op, params, list_key)

    def instance_call(self, acct, region, inst):
        k = self._call(acct, region, "ec2", "DescribeInstances", None, "Reservations")
        lst = self.calls[k]["body"]["Reservations"]
        lst.append({"Groups": [], "Instances": [inst], "OwnerId": acct,
                    "ReservationId": nid("r", inst["InstanceId"])})
        return k, f"/Reservations/{len(lst) - 1}/Instances/0"

    def wcall(self, acct, region, svc, op, params, body=None, ptr="", error=None):
        k = self._call(acct, region, svc, op, params, error=error)
        if body is not None:
            self.calls[k]["body"] = body
        return k, ptr

    # ---- resources
    def add(self, rtype, acct, region, pid, cfg, src, *, id_parts=None, name=None, arn=None, tags=None, supp=None,
            parent=None, az=None, created=None, unique_id=None, labels=(), attrs=None, collector=None):
        id_parts = id_parts or [pid]
        uid = mkuid(rtype, acct, region, *id_parts)
        assert uid not in self.res, uid
        if tags is None and isinstance(cfg, dict):
            tlist = cfg.get("Tags") or cfg.get("TagList")
            if isinstance(tlist, list):
                tags = {t["Key"]: t["Value"] for t in tlist}
        self.res[uid] = dict(uid=uid, rtype=rtype, acct=acct, region=region, id_parts=id_parts, pid=pid, cfg=cfg,
                             src=src, name=name or (tags or {}).get("Name"), arn=arn, tags=tags, supp=supp or [],
                             parent=parent, az=az, created=created, unique_id=unique_id, capture="recorded",
                             reason=None, collector=collector or src[0][2])
        for lab, strength, rule in labels:
            self.labels.append((uid, lab, strength, rule, src))
        for key, vals in (attrs or {}).items():
            for v in ([vals] if isinstance(vals, str) else vals):
                self.attrs.add((uid, key, v))
        if isinstance(cfg, dict):
            for ck, ak in (("VpcId", "vpc_id"), ("SubnetId", "subnet_id")):
                if isinstance(cfg.get(ck), str):
                    self.attrs.add((uid, ak, cfg[ck]))
        if az:
            self.attrs.add((uid, "az_id", AZ_ID.get(az, az)))
        return uid

    def ph(self, rtype, acct, region, pid, reason, name=None):
        uid = mkuid(rtype, acct, region, pid)
        if uid not in self.res:
            self.res[uid] = dict(uid=uid, rtype=rtype, acct=acct, region=region, id_parts=[pid], pid=pid, cfg=None,
                                 src=None, name=name, arn=None, tags=None, supp=[], parent=None, az=None, created=None,
                                 unique_id=None, capture="referenced_only", reason=reason, collector=None)
        return uid

    def edge(self, src, rel, dst, ev, props=None, basis="api", certainty="definite", side="src", rule=None):
        k = (src, rel, dst)
        e = self.edges.setdefault(k, {"basis": basis, "certainty": certainty, "props": props, "ev": [], "sides": set()})
        e["ev"].append((ev[0], ev[1], side, rule))
        e["sides"].add(side)

    def gap(self, kind, subject, severity, acct=None, region=None, rtype=None, call=None, detail=None):
        self.gaps.append(dict(kind=kind, subject=subject, severity=severity, acct=acct, region=region, rtype=rtype,
                              call=call, detail=detail))


B = Builder()


# ================================================================== the estate
def sg_rule(proto_, frm, to, cidrs=(), groups=(), desc=None):
    r = {"IpProtocol": proto_, "IpRanges": [dict({"CidrIp": c}, **({"Description": desc} if desc else {})) for c in cidrs],
         "Ipv6Ranges": [], "PrefixListIds": [],
         "UserIdGroupPairs": [{"GroupId": g, "UserId": acct} for g, acct in groups]}
    if proto_ != "-1":
        r["FromPort"], r["ToPort"] = frm, to
    return r


def sg_rules_supp(acct, sgid, ingress, egress):
    """What DescribeSecurityGroupRules(Filters=[group-id]) returns for one SG: one rule per source, with a
    deterministic SecurityGroupRuleId (sgr- + 17 hex of a hash of the group id and the rule content)."""
    rules = []
    for is_egress, perms in ((False, ingress), (True, egress)):
        for p in perms:
            base = {"GroupId": sgid, "GroupOwnerId": acct, "IsEgress": is_egress, "IpProtocol": p["IpProtocol"],
                    "FromPort": p.get("FromPort", -1), "ToPort": p.get("ToPort", -1)}
            srcs = [dict({"CidrIpv4": x["CidrIp"]}, **({"Description": x["Description"]} if x.get("Description") else {}))
                    for x in p.get("IpRanges") or []]
            srcs += [dict({"CidrIpv6": x["CidrIpv6"]}, **({"Description": x["Description"]} if x.get("Description") else {}))
                     for x in p.get("Ipv6Ranges") or []]
            srcs += [{"PrefixListId": x["PrefixListId"]} for x in p.get("PrefixListIds") or []]
            srcs += [{"ReferencedGroupInfo": {"GroupId": x["GroupId"], "UserId": x["UserId"]}}
                     for x in p.get("UserIdGroupPairs") or []]
            for src in srcs:
                rule = dict(base, **src)
                rule["SecurityGroupRuleId"] = "sgr-" + hx("sgr:" + sgid + ":" + canon.dumps(rule))[:17]
                rules.append(rule)
    rules.sort(key=lambda r: r["SecurityGroupRuleId"])
    assert len({r["SecurityGroupRuleId"] for r in rules}) == len(rules)
    k, ptr = B.wcall(acct, R, "ec2", "DescribeSecurityGroupRules",
                     {"Filters": [{"Name": "group-id", "Values": [sgid]}]}, {"SecurityGroupRules": rules})
    return [("ec2:DescribeSecurityGroupRules", k, ptr, "ok")]


ALL_OUT = {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "PrefixListIds": [],
           "UserIdGroupPairs": []}

VPCS: dict[str, dict] = {}     # key -> {id, uid, acct, cidr}
SUBNETS: dict[str, dict] = {}
SGS: dict[str, dict] = {}
IDS: dict[str, str] = {}       # misc ids by key
UIDS: dict[str, str] = {}


def vpc(key, acct, cidr, name, default=False, created="2024-03-04T10:00:00Z"):
    vid = nid("vpc", key)
    cfg = {"CidrBlock": cidr, "CidrBlockAssociationSet": [{"AssociationId": nid("vpc-cidr-assoc", key), "CidrBlock": cidr,
           "CidrBlockState": {"State": "associated"}}], "DhcpOptionsId": nid("dopt", acct), "InstanceTenancy": "default",
           "IsDefault": default, "OwnerId": acct, "State": "available", "VpcId": vid,
           "BlockPublicAccessStates": {"InternetGatewayBlockMode": "off"}}
    if name:
        cfg["Tags"] = tl({"Name": name})
    src = B.lcall(acct, R, "ec2", "DescribeVpcs", "Vpcs", cfg)
    supp = []
    for attr, val in (("enableDnsSupport", True), ("enableDnsHostnames", default or key in ("shared", "prod"))):
        cap = attr[0].upper() + attr[1:]
        supp.append((f"ec2:DescribeVpcAttribute#{attr}",) + B.wcall(acct, R, "ec2", "DescribeVpcAttribute",
                    {"Attribute": attr, "VpcId": vid}, {"VpcId": vid, cap: {"Value": val}}) + ("ok",))
    u = B.add("AWS::EC2::VPC", acct, R, vid, cfg, src, arn=f"arn:aws:ec2:{R}:{acct}:vpc/{vid}", supp=supp,
              name=name or "default", labels=[("is_default", "definitive", "ec2.vpc.is_default")] if default else ())
    VPCS[key] = {"id": vid, "uid": u, "acct": acct, "cidr": cidr}
    # default SG and default NACL exist in every VPC
    sgid = nid("sg", key + ":default")
    sgcfg = {"Description": "default VPC security group", "GroupName": "default", "GroupId": sgid, "OwnerId": acct,
             "VpcId": vid, "SecurityGroupArn": f"arn:aws:ec2:{R}:{acct}:security-group/{sgid}",
             "IpPermissions": [sg_rule("-1", None, None, groups=[(sgid, acct)])], "IpPermissionsEgress": [ALL_OUT]}
    s = B.lcall(acct, R, "ec2", "DescribeSecurityGroups", "SecurityGroups", sgcfg)
    su = B.add("AWS::EC2::SecurityGroup", acct, R, sgid, sgcfg, s, arn=sgcfg["SecurityGroupArn"],
               supp=sg_rules_supp(acct, sgid, sgcfg["IpPermissions"], sgcfg["IpPermissionsEgress"]),
               name=f"default ({name or 'default VPC'})", labels=[("is_default", "definitive", "ec2.sg.default_name")])
    B.edge(su, "in_vpc", u, (s[0], s[1] + "/VpcId"))
    SGS[key + ":default"] = {"id": sgid, "uid": su}
    VPCS[key]["nacl_assoc"] = []
    return u


def nacl_defaults():
    for key, v in VPCS.items():
        acl = nid("acl", key)
        assoc = [{"NetworkAclAssociationId": nid("aclassoc", key + s), "NetworkAclId": acl, "SubnetId": SUBNETS[s]["id"]}
                 for s in v["nacl_assoc"]]
        ent = []
        for egress in (True, False):
            ent.append({"CidrBlock": "0.0.0.0/0", "Egress": egress, "Protocol": "-1", "RuleAction": "allow", "RuleNumber": 100})
            ent.append({"CidrBlock": "0.0.0.0/0", "Egress": egress, "Protocol": "-1", "RuleAction": "deny", "RuleNumber": 32767})
        cfg = {"Associations": assoc, "Entries": ent, "IsDefault": True, "NetworkAclId": acl, "OwnerId": v["acct"],
               "Tags": [], "VpcId": v["id"]}
        src = B.lcall(v["acct"], R, "ec2", "DescribeNetworkAcls", "NetworkAcls", cfg)
        u = B.add("AWS::EC2::NetworkAcl", v["acct"], R, acl, cfg, src, name=f"default NACL ({key})",
                  arn=f"arn:aws:ec2:{R}:{v['acct']}:network-acl/{acl}",
                  labels=[("is_default", "definitive", "ec2.nacl.is_default")])
        B.edge(u, "in_vpc", v["uid"], (src[0], src[1] + "/VpcId"))
        for i, s in enumerate(v["nacl_assoc"]):
            B.edge(u, "associated_with", SUBNETS[s]["uid"], (src[0], f"{src[1]}/Associations/{i}/SubnetId"))


def subnet(key, vkey, cidr, az, name, public=False, free=250):
    v = VPCS[vkey]
    sid = nid("subnet", key)
    cfg = {"AssignIpv6AddressOnCreation": False, "AvailabilityZone": az, "AvailabilityZoneId": AZ_ID[az],
           "AvailableIpAddressCount": free, "CidrBlock": cidr, "DefaultForAz": False, "EnableDns64": False,
           "Ipv6CidrBlockAssociationSet": [], "Ipv6Native": False, "MapCustomerOwnedIpOnLaunch": False,
           "MapPublicIpOnLaunch": public, "OwnerId": v["acct"],
           "PrivateDnsNameOptionsOnLaunch": {"EnableResourceNameDnsAAAARecord": False,
                                             "EnableResourceNameDnsARecord": False, "HostnameType": "ip-name"},
           "State": "available", "SubnetArn": f"arn:aws:ec2:{R}:{v['acct']}:subnet/{sid}", "SubnetId": sid,
           "Tags": tl({"Name": name}), "VpcId": v["id"]}
    src = B.lcall(v["acct"], R, "ec2", "DescribeSubnets", "Subnets", cfg)
    u = B.add("AWS::EC2::Subnet", v["acct"], R, sid, cfg, src, arn=cfg["SubnetArn"], az=az, parent=v["uid"])
    B.edge(u, "in_vpc", v["uid"], (src[0], src[1] + "/VpcId"))
    SUBNETS[key] = {"id": sid, "uid": u, "az": az, "cidr": cidr, "vpc": vkey}
    v["nacl_assoc"].append(key)
    return u


def route_table(key, vkey, name, routes, subnets=(), main=False):
    """routes: list of (dest, target_kind, target_id, target_uid)."""
    v = VPCS[vkey]
    rtb = nid("rtb", key)
    rs = [{"DestinationCidrBlock": v["cidr"], "GatewayId": "local", "Origin": "CreateRouteTable", "State": "active"}]
    for dest, kind, tid, _ in routes:
        rs.append({"DestinationCidrBlock": dest, kind: tid, "Origin": "CreateRoute", "State": "active"})
    assoc = []
    if main:
        assoc.append({"AssociationState": {"State": "associated"}, "Main": True,
                      "RouteTableAssociationId": nid("rtbassoc", key + ":main"), "RouteTableId": rtb})
    for s in subnets:
        assoc.append({"AssociationState": {"State": "associated"}, "Main": False,
                      "RouteTableAssociationId": nid("rtbassoc", key + s), "RouteTableId": rtb,
                      "SubnetId": SUBNETS[s]["id"]})
    cfg = {"Associations": assoc, "OwnerId": v["acct"], "PropagatingVgws": [], "RouteTableId": rtb, "Routes": rs,
           "VpcId": v["id"]}
    if name:
        cfg["Tags"] = tl({"Name": name})
    src = B.lcall(v["acct"], R, "ec2", "DescribeRouteTables", "RouteTables", cfg)
    u = B.add("AWS::EC2::RouteTable", v["acct"], R, rtb, cfg, src, arn=f"arn:aws:ec2:{R}:{v['acct']}:route-table/{rtb}",
              name=name or f"main ({vkey})", parent=v["uid"],
              labels=[("is_default", "definitive", "ec2.rtb.main_unmodified")] if main and not routes else ())
    B.edge(u, "in_vpc", v["uid"], (src[0], src[1] + "/VpcId"))
    for i, (dest, kind, tid, tuid) in enumerate(routes, start=1):
        if tuid:
            B.edge(u, "routes_to", tuid, (src[0], f"{src[1]}/Routes/{i}/{kind}"),
                   props={"destinations": [dest]} if (u, "routes_to", tuid) not in B.edges else None)
            e = B.edges[(u, "routes_to", tuid)]
            if dest not in e["props"]["destinations"]:
                e["props"]["destinations"].append(dest)
    off = 1 if main else 0
    for i, s in enumerate(subnets):
        B.edge(u, "associated_with", SUBNETS[s]["uid"], (src[0], f"{src[1]}/Associations/{i + off}/SubnetId"))
    return u


def sg(key, vkey, name, desc, ingress, egress=None):
    v = VPCS[vkey]
    sgid = nid("sg", key)
    cfg = {"Description": desc, "GroupId": sgid, "GroupName": name, "IpPermissions": ingress,
           "IpPermissionsEgress": egress if egress is not None else [ALL_OUT], "OwnerId": v["acct"],
           "SecurityGroupArn": f"arn:aws:ec2:{R}:{v['acct']}:security-group/{sgid}", "Tags": tl({"Name": name}),
           "VpcId": v["id"]}
    src = B.lcall(v["acct"], R, "ec2", "DescribeSecurityGroups", "SecurityGroups", cfg)
    u = B.add("AWS::EC2::SecurityGroup", v["acct"], R, sgid, cfg, src, arn=cfg["SecurityGroupArn"], parent=v["uid"],
              supp=sg_rules_supp(v["acct"], sgid, cfg["IpPermissions"], cfg["IpPermissionsEgress"]))
    B.edge(u, "in_vpc", v["uid"], (src[0], src[1] + "/VpcId"))
    SGS[key] = {"id": sgid, "uid": u}
    return u


def igw(key, vkey, name):
    v = VPCS[vkey]
    gid = nid("igw", key)
    cfg = {"Attachments": [{"State": "available", "VpcId": v["id"]}], "InternetGatewayId": gid, "OwnerId": v["acct"],
           "Tags": tl({"Name": name}) if name else []}
    src = B.lcall(v["acct"], R, "ec2", "DescribeInternetGateways", "InternetGateways", cfg)
    u = B.add("AWS::EC2::InternetGateway", v["acct"], R, gid, cfg, src, name=name or f"igw ({vkey})",
              arn=f"arn:aws:ec2:{R}:{v['acct']}:internet-gateway/{gid}", parent=v["uid"],
              labels=[("is_default", "definitive", "ec2.igw.default_vpc")] if not name else ())
    B.edge(u, "attached_to", v["uid"], (src[0], src[1] + "/Attachments/0/VpcId"))
    IDS["igw:" + key], UIDS["igw:" + key] = gid, u
    return u


def build_network():
    # ---------------- network account: egress + inspection VPCs, TGW, VPN
    vpc("egress", NET, "10.0.0.0/22", "egress-vpc")
    vpc("inspection", NET, "10.0.4.0/22", "inspection-vpc")
    vpc("shared", SHARED, "10.3.0.0/16", "shared-vpc")
    vpc("prod", PROD, "10.1.0.0/16", "prod-vpc")
    vpc("dev", DEV, "10.2.0.0/16", "dev-vpc")
    vpc("mgmt-default", MGMT, "172.31.0.0/16", None, default=True, created="2019-06-01T09:00:00Z")

    subnet("egr-pub-a", "egress", "10.0.0.0/24", "us-east-1a", "egress-public-a", public=True)
    subnet("egr-tgw-a", "egress", "10.0.1.0/24", "us-east-1a", "egress-tgw-a")
    subnet("insp-fw-a", "inspection", "10.0.4.0/24", "us-east-1a", "inspection-firewall-a")
    subnet("insp-tgw-a", "inspection", "10.0.5.0/24", "us-east-1a", "inspection-tgw-a")
    subnet("shared-priv-a", "shared", "10.3.0.0/20", "us-east-1a", "shared-private-a", free=4080)
    subnet("shared-priv-b", "shared", "10.3.16.0/20", "us-east-1b", "shared-private-b", free=4085)
    subnet("prod-pub-a", "prod", "10.1.0.0/24", "us-east-1a", "prod-public-a", public=True)
    subnet("prod-pub-b", "prod", "10.1.1.0/24", "us-east-1b", "prod-public-b", public=True)
    subnet("prod-app-a", "prod", "10.1.10.0/24", "us-east-1a", "prod-app-a", free=247)
    subnet("prod-db-a", "prod", "10.1.20.0/24", "us-east-1a", "prod-db-a")
    subnet("prod-db-b", "prod", "10.1.21.0/24", "us-east-1b", "prod-db-b")
    subnet("dev-priv-a", "dev", "10.2.0.0/20", "us-east-1a", "dev-private-a", free=4089)
    subnet("mgmt-def-a", "mgmt-default", "172.31.0.0/20", "us-east-1a", "default-a", public=True, free=4090)

    igw("egress", "egress", "igw-egress")
    igw("prod", "prod", "igw-prod")
    igw("mgmt-default", "mgmt-default", None)

    # EIP + NAT (egress VPC)
    alloc, eni_nat = nid("eipalloc", "nat-egress"), nid("eni", "nat-egress")
    nat_id = nid("nat", "egress")
    eip_cfg = {"AllocationId": alloc, "AssociationId": nid("eipassoc", "nat-egress"), "Domain": "vpc",
               "NetworkBorderGroup": R, "NetworkInterfaceId": eni_nat, "NetworkInterfaceOwnerId": NET,
               "PrivateIpAddress": "10.0.0.10", "PublicIp": "3.120.0.10", "PublicIpv4Pool": "amazon",
               "Tags": tl({"Name": "egress-nat-eip"})}
    s = B.lcall(NET, R, "ec2", "DescribeAddresses", "Addresses", eip_cfg)
    eip_u = B.add("AWS::EC2::EIP", NET, R, alloc, eip_cfg, s, arn=f"arn:aws:ec2:{R}:{NET}:elastic-ip/{alloc}",
                  attrs={"public_ip": "3.120.0.10"})
    nat_cfg = {"ConnectivityType": "public", "CreateTime": "2024-03-04T11:20:00Z",
               "NatGatewayAddresses": [{"AllocationId": alloc, "AssociationId": eip_cfg["AssociationId"],
                                        "IsPrimary": True, "NetworkInterfaceId": eni_nat, "PrivateIp": "10.0.0.10",
                                        "PublicIp": "3.120.0.10", "Status": "succeeded"}],
               "NatGatewayId": nat_id, "State": "available", "SubnetId": SUBNETS["egr-pub-a"]["id"],
               "Tags": tl({"Name": "egress-nat"}), "VpcId": VPCS["egress"]["id"]}
    s2 = B.lcall(NET, R, "ec2", "DescribeNatGateways", "NatGateways", nat_cfg)
    nat_u = B.add("AWS::EC2::NatGateway", NET, R, nat_id, nat_cfg, s2, arn=f"arn:aws:ec2:{R}:{NET}:natgateway/{nat_id}",
                  attrs={"public_ip": "3.120.0.10"}, created=nat_cfg["CreateTime"])
    B.edge(nat_u, "in_subnet", SUBNETS["egr-pub-a"]["uid"], (s2[0], s2[1] + "/SubnetId"))
    B.edge(eip_u, "associated_with", nat_u, (s[0], s[1] + "/NetworkInterfaceId"), side="src")
    B.edge(eip_u, "associated_with", nat_u, (s2[0], s2[1] + "/NatGatewayAddresses/0/AllocationId"), side="dst")
    IDS["nat"], UIDS["nat"] = nat_id, nat_u

    # Transit Gateway
    tgw_id, tgw_rt = nid("tgw", "main"), nid("tgw-rtb", "default")
    tgw_cfg = {"CreationTime": "2024-03-04T10:30:00Z", "Description": "org hub", "OwnerId": NET, "State": "available",
               "Options": {"AmazonSideAsn": 64512, "AssociationDefaultRouteTableId": tgw_rt,
                           "AutoAcceptSharedAttachments": "enable", "DefaultRouteTableAssociation": "enable",
                           "DefaultRouteTablePropagation": "enable", "DnsSupport": "enable",
                           "MulticastSupport": "disable", "PropagationDefaultRouteTableId": tgw_rt,
                           "SecurityGroupReferencingSupport": "disable", "VpnEcmpSupport": "enable"},
               "Tags": tl({"Name": "tgw-hub"}), "TransitGatewayArn": f"arn:aws:ec2:{R}:{NET}:transit-gateway/{tgw_id}",
               "TransitGatewayId": tgw_id}
    s = B.lcall(NET, R, "ec2", "DescribeTransitGateways", "TransitGateways", tgw_cfg)
    tgw_u = B.add("AWS::EC2::TransitGateway", NET, R, tgw_id, tgw_cfg, s, arn=tgw_cfg["TransitGatewayArn"],
                  created=tgw_cfg["CreationTime"])
    IDS["tgw"], UIDS["tgw"] = tgw_id, tgw_u

    # customer gateway + VPN (terminates on the TGW)
    cgw_id = nid("cgw", "hq")
    cgw_cfg = {"BgpAsn": "65000", "CustomerGatewayId": cgw_id, "DeviceName": "hq-fw01", "IpAddress": "198.51.100.7",
               "State": "available", "Tags": tl({"Name": "hq-datacenter"}), "Type": "ipsec.1"}
    s = B.lcall(NET, R, "ec2", "DescribeCustomerGateways", "CustomerGateways", cgw_cfg)
    cgw_u = B.add("AWS::EC2::CustomerGateway", NET, R, cgw_id, cgw_cfg, s,
                  arn=f"arn:aws:ec2:{R}:{NET}:customer-gateway/{cgw_id}", attrs={"public_ip": "198.51.100.7"})
    vpn_id = nid("vpn", "hq")
    tunnels, telem = [], []
    for n, (outside, inside) in enumerate((("44.210.17.21", "169.254.21.0/30"), ("52.4.183.90", "169.254.22.0/30")), 1):
        tunnels.append({"DpdTimeoutAction": "clear", "DpdTimeoutSeconds": 30, "EnableTunnelLifecycleControl": False,
                        "IkeVersions": [{"Value": "ikev2"}], "LogOptions": {"CloudWatchLogOptions": {"LogEnabled": False}},
                        "OutsideIpAddress": outside, "Phase1DHGroupNumbers": [{"Value": 14}],
                        "Phase1EncryptionAlgorithms": [{"Value": "AES256"}], "Phase1IntegrityAlgorithms": [{"Value": "SHA2-256"}],
                        "Phase1LifetimeSeconds": 28800, "Phase2DHGroupNumbers": [{"Value": 14}],
                        "Phase2EncryptionAlgorithms": [{"Value": "AES256"}], "Phase2IntegrityAlgorithms": [{"Value": "SHA2-256"}],
                        "Phase2LifetimeSeconds": 3600,
                        "PreSharedKey": secret(f"vpn-hq-tunnel{n}-psk", "network_secret", "ec2.vpn.pre_shared_key", "32-63"),
                        "RekeyFuzzPercentage": 100, "RekeyMarginTimeSeconds": 540, "ReplayWindowSize": 1024,
                        "StartupAction": "add", "TunnelInsideCidr": inside})
        telem.append({"AcceptedRouteCount": 1, "LastStatusChange": "2026-11-18T22:41:07Z", "OutsideIpAddress": outside,
                      "Status": "UP", "StatusMessage": "1 BGP ROUTES"})
    vpn_cfg = {"Category": "VPN", "CustomerGatewayConfiguration": secret("vpn-hq-cgw-config", "network_secret",
               "ec2.vpn.customer_gateway_configuration", "128+"), "CustomerGatewayId": cgw_id,
               "Options": {"EnableAcceleration": False, "LocalIpv4NetworkCidr": "0.0.0.0/0", "OutsideIpAddressType": "PublicIpv4",
                           "RemoteIpv4NetworkCidr": "0.0.0.0/0", "StaticRoutesOnly": False, "TunnelInsideIpVersion": "ipv4",
                           "TunnelOptions": tunnels},
               "Routes": [], "State": "available", "Tags": tl({"Name": "vpn-hq"}), "TransitGatewayId": tgw_id,
               "Type": "ipsec.1", "VgwTelemetry": telem, "VpnConnectionId": vpn_id}
    s = B.lcall(NET, R, "ec2", "DescribeVpnConnections", "VpnConnections", vpn_cfg)
    vpn_u = B.add("AWS::EC2::VPNConnection", NET, R, vpn_id, vpn_cfg, s, arn=f"arn:aws:ec2:{R}:{NET}:vpn-connection/{vpn_id}")
    B.edge(vpn_u, "connects_to", cgw_u, (s[0], s[1] + "/CustomerGatewayId"))
    B.edge(vpn_u, "attached_to", tgw_u, (s[0], s[1] + "/TransitGatewayId"))
    # A detached virtual private gateway left over from before the TGW (ClickOps leftover; not drawn in view.json)
    vgw_id = nid("vgw", "legacy-hq")
    vgw_cfg = {"AmazonSideAsn": 64512, "State": "available", "Tags": tl({"Name": "vgw-legacy-hq"}), "Type": "ipsec.1",
               "VpcAttachments": [{"State": "detached", "VpcId": VPCS["egress"]["id"]}], "VpnGatewayId": vgw_id}
    s = B.lcall(NET, R, "ec2", "DescribeVpnGateways", "VpnGateways", vgw_cfg)
    B.add("AWS::EC2::VPNGateway", NET, R, vgw_id, vgw_cfg, s, arn=f"arn:aws:ec2:{R}:{NET}:vpn-gateway/{vgw_id}",
          labels=[("clickops:orphaned", "hint", "ec2.vgw.detached")])

    # TGW attachments (rows live with the TGW owner, the network account)
    att = {}
    rt_ptr = []
    for key, vkey, subs, name in (("shared", "shared", ["shared-priv-a", "shared-priv-b"], "att-shared"),
                                  ("inspection", "inspection", ["insp-tgw-a"], "att-inspection"),
                                  ("egress", "egress", ["egr-tgw-a"], "att-egress"),
                                  ("prod", "prod", ["prod-app-a"], "att-prod"),
                                  ("dev", "dev", ["dev-priv-a"], "att-dev"),
                                  ("vpn", None, None, "att-vpn")):
        aid = nid("tgw-attach", key)
        v = VPCS.get(vkey) if vkey else None
        cfg = {"Association": {"State": "associated", "TransitGatewayRouteTableId": tgw_rt},
               "CreationTime": "2024-03-05T09:00:00Z", "ResourceId": v["id"] if v else vpn_id,
               "ResourceOwnerId": v["acct"] if v else NET, "ResourceType": "vpc" if v else "vpn", "State": "available",
               "Tags": tl({"Name": name}), "TransitGatewayAttachmentId": aid, "TransitGatewayId": tgw_id,
               "TransitGatewayOwnerId": NET}
        s = B.lcall(NET, R, "ec2", "DescribeTransitGatewayAttachments", "TransitGatewayAttachments", cfg)
        supp = []
        if v:
            vcfg = {"CreationTime": cfg["CreationTime"], "Options": {"ApplianceModeSupport": "disable", "DnsSupport": "enable",
                    "Ipv6Support": "disable", "SecurityGroupReferencingSupport": "enable"},
                    "State": "available", "SubnetIds": [SUBNETS[x]["id"] for x in subs], "Tags": cfg["Tags"],
                    "TransitGatewayAttachmentId": aid, "TransitGatewayId": tgw_id, "VpcId": v["id"], "VpcOwnerId": v["acct"]}
            sv = B.wcall(NET, R, "ec2", "DescribeTransitGatewayVpcAttachments", {"TransitGatewayAttachmentIds": [aid]},
                         {"TransitGatewayVpcAttachments": [vcfg]}, ptr="/TransitGatewayVpcAttachments/0")
            supp.append(("ec2:DescribeTransitGatewayVpcAttachments",) + sv + ("ok",))
        u = B.add("AWS::EC2::TransitGatewayAttachment", NET, R, aid, cfg, s,
                  arn=f"arn:aws:ec2:{R}:{NET}:transit-gateway-attachment/{aid}", supp=supp,
                  attrs={"resource_owner": cfg["ResourceOwnerId"]})
        B.edge(u, "attached_to", tgw_u, (s[0], s[1] + "/TransitGatewayId"))
        B.edge(u, "attaches", v["uid"] if v else vpn_u, (s[0], s[1] + "/ResourceId"))
        if v:
            for i, x in enumerate(subs):
                B.edge(u, "in_subnet", SUBNETS[x]["uid"], (sv[0], f"/TransitGatewayVpcAttachments/0/SubnetIds/{i}"))
        att[key] = {"id": aid, "uid": u, "rid": cfg["ResourceId"], "rtype": cfg["ResourceType"]}
    IDS.update({"att:" + k: a["id"] for k, a in att.items()})
    UIDS.update({"att:" + k: a["uid"] for k, a in att.items()})

    # the one flat TGW route table: per-VPC propagated routes, static default to egress, nothing via inspection
    routes_spec = [("10.0.0.0/22", "egress", "propagated"), ("10.0.4.0/22", "inspection", "propagated"),
                   ("10.1.0.0/16", "prod", "propagated"), ("10.2.0.0/16", "dev", "propagated"),
                   ("10.3.0.0/16", "shared", "propagated"), ("10.50.0.0/16", "vpn", "propagated"),
                   ("0.0.0.0/0", "egress", "static")]
    a_ref = lambda k: {"ResourceId": att[k]["rid"], "ResourceType": att[k]["rtype"], "TransitGatewayAttachmentId": att[k]["id"]}
    rt_cfg = {"CreationTime": "2024-03-04T10:30:00Z", "DefaultAssociationRouteTable": True,
              "DefaultPropagationRouteTable": True, "State": "available", "Tags": tl({"Name": "rt-default"}),
              "TransitGatewayId": tgw_id, "TransitGatewayRouteTableId": tgw_rt}
    s = B.lcall(NET, R, "ec2", "DescribeTransitGatewayRouteTables", "TransitGatewayRouteTables", rt_cfg)
    p = {"TransitGatewayRouteTableId": tgw_rt}
    s_routes = B.wcall(NET, R, "ec2", "SearchTransitGatewayRoutes", dict(p, Filters=[{"Name": "state", "Values": ["active", "blackhole"]}]),
                       {"AdditionalRoutesAvailable": False,
                        "Routes": [{"DestinationCidrBlock": d, "State": "active", "TransitGatewayAttachments": [a_ref(k)], "Type": t}
                                   for d, k, t in routes_spec]})
    keys = ["shared", "inspection", "egress", "prod", "dev", "vpn"]
    s_assoc = B.wcall(NET, R, "ec2", "GetTransitGatewayRouteTableAssociations", p,
                      {"Associations": [dict(a_ref(k), State="associated") for k in keys]})
    s_prop = B.wcall(NET, R, "ec2", "GetTransitGatewayRouteTablePropagations", p,
                     {"TransitGatewayRouteTablePropagations": [dict(a_ref(k), State="enabled") for k in keys]})
    rt_u = B.add("AWS::EC2::TransitGatewayRouteTable", NET, R, tgw_rt, rt_cfg, s,
                 arn=f"arn:aws:ec2:{R}:{NET}:transit-gateway-route-table/{tgw_rt}",
                 supp=[("ec2:SearchTransitGatewayRoutes",) + s_routes + ("ok",),
                       ("ec2:GetTransitGatewayRouteTableAssociations",) + s_assoc + ("ok",),
                       ("ec2:GetTransitGatewayRouteTablePropagations",) + s_prop + ("ok",)])
    B.edge(rt_u, "attached_to", tgw_u, (s[0], s[1] + "/TransitGatewayId"))
    for i, k in enumerate(keys):
        B.edge(rt_u, "tgw_associates", att[k]["uid"], (s_assoc[0], f"/Associations/{i}/TransitGatewayAttachmentId"),
               props={"propagating": True})
        B.edge(rt_u, "tgw_propagates", att[k]["uid"], (s_prop[0], f"/TransitGatewayRouteTablePropagations/{i}/TransitGatewayAttachmentId"))
    for i, (d, k, t) in enumerate(routes_spec):
        e = B.edges.get((rt_u, "routes_to", att[k]["uid"]))
        B.edge(rt_u, "routes_to", att[k]["uid"], (s_routes[0], f"/Routes/{i}/TransitGatewayAttachments/0/TransitGatewayAttachmentId"),
               props={"destinations": []} if e is None else None)
        B.edges[(rt_u, "routes_to", att[k]["uid"])]["props"]["destinations"].append(d)
    IDS["tgw_rt"], UIDS["tgw_rt"] = tgw_rt, rt_u

    # Network Firewall (in the bypassed inspection VPC)
    fwp_arn = f"arn:aws:network-firewall:{R}:{NET}:firewall-policy/inspection-policy"
    fwp_cfg = {"FirewallPolicy": {"StatefulDefaultActions": ["aws:drop_strict", "aws:alert_strict"],
                                  "StatefulEngineOptions": {"RuleOrder": "STRICT_ORDER"},
                                  "StatefulRuleGroupReferences": [], "StatelessDefaultActions": ["aws:forward_to_sfe"],
                                  "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"]},
               "FirewallPolicyResponse": {"FirewallPolicyArn": fwp_arn, "FirewallPolicyId": hx("fwp")[:8] + "-" + hx("fwp")[8:12] + "-4c1d-9e2f-" + hx("fwp")[12:24],
                                          "FirewallPolicyName": "inspection-policy", "FirewallPolicyStatus": "ACTIVE",
                                          "NumberOfAssociations": 1, "Tags": []}}
    sp = B.wcall(NET, R, "network-firewall", "DescribeFirewallPolicy", {"FirewallPolicyArn": fwp_arn},
                 dict(fwp_cfg, UpdateToken=hx("fwp-token")[:36]), ptr="")
    fwp_u = B.add("AWS::NetworkFirewall::FirewallPolicy", NET, R, fwp_arn, fwp_cfg, sp, arn=fwp_arn, name="inspection-policy")
    fw_arn = f"arn:aws:network-firewall:{R}:{NET}:firewall/inspection-fw"
    fw = {"DeleteProtection": False, "Description": "central inspection", "EncryptionConfiguration": {"Type": "AWS_OWNED_KMS_KEY"},
          "FirewallArn": fw_arn, "FirewallId": hx("fw")[:8] + "-1a2b-4c3d-8e4f-" + hx("fw")[8:20], "FirewallName": "inspection-fw",
          "FirewallPolicyArn": fwp_arn, "FirewallPolicyChangeProtection": False,
          "SubnetChangeProtection": False, "SubnetMappings": [{"IPAddressType": "IPV4", "SubnetId": SUBNETS["insp-fw-a"]["id"]}],
          "Tags": tl({"Name": "inspection-fw"}), "VpcId": VPCS["inspection"]["id"]}
    fw_ep = nid("vpce", "fw-endpoint-a")
    body = {"Firewall": fw, "FirewallStatus": {"ConfigurationSyncStateSummary": "IN_SYNC", "Status": "READY",
            "SyncStates": {"us-east-1a": {"Attachment": {"EndpointId": fw_ep, "Status": "READY", "SubnetId": SUBNETS["insp-fw-a"]["id"]}}}},
            "UpdateToken": hx("fw-token")[:36]}
    s = B.wcall(NET, R, "network-firewall", "DescribeFirewall", {"FirewallArn": fw_arn}, body, ptr="/Firewall")
    ss = (s[0], "/FirewallStatus")
    fw_u = B.add("AWS::NetworkFirewall::Firewall", NET, R, fw_arn, fw, s, arn=fw_arn,
                 supp=[("network-firewall:DescribeFirewall#FirewallStatus",) + ss + ("ok",)])
    B.edge(fw_u, "in_subnet", SUBNETS["insp-fw-a"]["uid"], (s[0], "/Firewall/SubnetMappings/0/SubnetId"))
    B.edge(fw_u, "uses_policy", fwp_u, (s[0], "/Firewall/FirewallPolicyArn"))
    B.edge(fw_u, "in_vpc", VPCS["inspection"]["uid"], (s[0], "/Firewall/VpcId"))

    # ---------------- VPC route tables
    tgw = ("TransitGatewayId", tgw_id, tgw_u)
    route_table("egr-main", "egress", None, [], main=True)
    route_table("egr-pub", "egress", "egress-public-rt",
                [("0.0.0.0/0", "GatewayId", IDS["igw:egress"], UIDS["igw:egress"]), ("10.0.0.0/8",) + tgw], ["egr-pub-a"])
    route_table("egr-tgw", "egress", "egress-tgw-rt", [("0.0.0.0/0", "NatGatewayId", nat_id, nat_u)], ["egr-tgw-a"])
    route_table("insp-main", "inspection", None, [], main=True)
    route_table("insp-tgw", "inspection", "inspection-tgw-rt", [("0.0.0.0/0", "VpcEndpointId", fw_ep, None)], ["insp-tgw-a"])
    route_table("insp-fw", "inspection", "inspection-fw-rt", [("0.0.0.0/0",) + tgw], ["insp-fw-a"])
    route_table("shared-main", "shared", None, [], main=True)
    route_table("shared-priv", "shared", "shared-private-rt", [("10.0.0.0/8",) + tgw], ["shared-priv-a", "shared-priv-b"])
    route_table("prod-main", "prod", None, [], main=True)
    route_table("prod-rt", "prod", "prod-rt",
                [("0.0.0.0/0", "GatewayId", IDS["igw:prod"], UIDS["igw:prod"]), ("10.0.0.0/8",) + tgw],
                ["prod-pub-a", "prod-pub-b", "prod-app-a", "prod-db-a", "prod-db-b"])
    route_table("dev-main", "dev", None, [], main=True)
    route_table("dev-rt", "dev", "dev-rt", [("0.0.0.0/0",) + tgw, ("10.0.0.0/8",) + tgw], ["dev-priv-a"])
    route_table("mgmt-main", "mgmt-default", None,
                [("0.0.0.0/0", "GatewayId", IDS["igw:mgmt-default"], UIDS["igw:mgmt-default"])], ["mgmt-def-a"], main=True)

    # ---------------- security groups
    sg("prod-alb", "prod", "web-alb-sg", "web tier ALB", [sg_rule("tcp", 443, 443, ["0.0.0.0/0"], desc="https from anywhere")])
    sg("prod-app", "prod", "app-sg", "app servers",
       [sg_rule("tcp", 8080, 8080, groups=[(SGS["prod-alb"]["id"], PROD)]), sg_rule("tcp", 22, 22, ["10.0.0.0/8"], desc="ssh from internal")])
    sg("prod-db", "prod", "orders-db-sg", "orders-db postgres", [sg_rule("tcp", 5432, 5432, ["10.0.0.0/8"], desc="postgres from internal")])
    sg("dev-app", "dev", "dev-app-sg", "dev app",
       [sg_rule("-1", None, None, ["10.0.0.0/8"], desc="all internal"), sg_rule("tcp", 22, 22, ["18.200.0.0/16"], desc="contractor jump hosts")])
    sg("vpce-s3", "shared", "vpce-s3-sg", "S3 interface endpoint",
       [sg_rule("tcp", 443, 443, ["10.1.0.0/16"], desc="prod only")])
    sg("mgmt-ad", "mgmt-default", "legacy-ad-sg", "legacy AD",
       [sg_rule("tcp", 3389, 3389, ["10.50.0.0/16"], desc="rdp from hq"), sg_rule("tcp", 389, 389, ["172.31.0.0/16"])])
    nacl_defaults()

    # ---------------- S3 interface endpoint vpce-0a1b (shared-services)
    vpce_id = "vpce-0a1b2c3d4e5f60718"
    vpce_policy = pdoc({"Sid": "OrgOnly", "Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*",
                        "Condition": {"StringEquals": {"aws:ResourceOrgID": ORG}}})
    enis = [nid("eni", "vpce-a"), nid("eni", "vpce-b")]
    vpce_cfg = {"CreationTimestamp": "2024-05-14T13:02:00Z",
                "DnsEntries": [{"DnsName": f"*.{vpce_id}-7h3kq9xm.s3.us-east-1.vpce.amazonaws.com", "HostedZoneId": "Z7HUB22UULQXV"},
                               {"DnsName": f"{vpce_id}-7h3kq9xm.s3.us-east-1.vpce.amazonaws.com", "HostedZoneId": "Z7HUB22UULQXV"}],
                "DnsOptions": {"DnsRecordIpType": "ipv4", "PrivateDnsOnlyForInboundResolverEndpoint": False},
                "Groups": [{"GroupId": SGS["vpce-s3"]["id"], "GroupName": "vpce-s3-sg"}], "IpAddressType": "ipv4",
                "NetworkInterfaceIds": enis, "OwnerId": SHARED, "PolicyDocument": json.dumps(vpce_policy, indent=4),
                "PrivateDnsEnabled": True, "RequesterManaged": False, "RouteTableIds": [],
                "ServiceName": "com.amazonaws.us-east-1.s3", "State": "available",
                "SubnetIds": [SUBNETS["shared-priv-a"]["id"], SUBNETS["shared-priv-b"]["id"]],
                "Tags": tl({"Name": "s3-interface"}), "VpcEndpointId": vpce_id, "VpcEndpointType": "Interface",
                "VpcId": VPCS["shared"]["id"]}
    s = B.lcall(SHARED, R, "ec2", "DescribeVpcEndpoints", "VpcEndpoints", vpce_cfg)
    vu = B.add("AWS::EC2::VPCEndpoint", SHARED, R, vpce_id, vpce_cfg, s, arn=f"arn:aws:ec2:{R}:{SHARED}:vpc-endpoint/{vpce_id}",
               created=vpce_cfg["CreationTimestamp"])
    B.edge(vu, "in_vpc", VPCS["shared"]["uid"], (s[0], s[1] + "/VpcId"))
    for i, k in enumerate(("shared-priv-a", "shared-priv-b")):
        B.edge(vu, "in_subnet", SUBNETS[k]["uid"], (s[0], f"{s[1]}/SubnetIds/{i}"))
    B.edge(vu, "uses_sg", SGS["vpce-s3"]["uid"], (s[0], s[1] + "/Groups/0/GroupId"))
    IDS["vpce"], UIDS["vpce"] = vpce_id, vu


# ------------------------------------------------------------------ IAM
ROLES: dict[str, str] = {}
GAAD: dict[str, dict] = {}


def gaad_call(acct):
    return B._call(acct, G, "iam", "GetAccountAuthorizationDetails", {"Filter": ["Role"]}, "RoleDetailList")


def role(key, acct, name, trust, attached=(), inline=None, path="/", desc=None, last_used=None, labels=(), profile=False,
         created="2024-04-02T12:00:00Z", boundary=None):
    rid = upid("AROA", f"{acct}:{name}")
    arn = f"arn:aws:iam::{acct}:role{path}{name}"
    ips = []
    if profile:
        ips.append({"Arn": f"arn:aws:iam::{acct}:instance-profile/{name}", "CreateDate": created,
                    "InstanceProfileId": upid("AIPA", f"{acct}:{name}"), "InstanceProfileName": name, "Path": "/",
                    "Roles": [{"Arn": arn, "AssumeRolePolicyDocument": trust, "CreateDate": created, "Path": path,
                               "RoleId": rid, "RoleName": name}]})
    cfg = {"Arn": arn, "AssumeRolePolicyDocument": trust,
           "AttachedManagedPolicies": [{"PolicyArn": a, "PolicyName": a.rsplit("/", 1)[1]} for a in attached],
           "CreateDate": created, "InstanceProfileList": ips, "Path": path,
           "RoleLastUsed": last_used or {}, "RoleId": rid, "RoleName": name,
           "RolePolicyList": [{"PolicyDocument": d, "PolicyName": n} for n, d in (inline or {}).items()], "Tags": []}
    if desc:
        cfg["Description"] = desc
    if boundary:
        cfg["PermissionsBoundary"] = {"PermissionsBoundaryArn": boundary, "PermissionsBoundaryType": "Policy"}
    src = B.lcall(acct, G, "iam", "GetAccountAuthorizationDetails", "RoleDetailList", cfg, {"Filter": ["Role"]})
    u = B.add("AWS::IAM::Role", acct, G, name, cfg, src, arn=arn, unique_id=rid, name=name, created=created,
              labels=labels, attrs={"role_arn": arn}, collector="iam")
    ROLES[key] = u
    GAAD[key] = {"src": src, "cfg": cfg}
    if profile:
        ip = copy.deepcopy(ips[0])
        ip["Tags"] = []
        s = B.lcall(acct, G, "iam", "ListInstanceProfiles", "InstanceProfiles", ip)
        pu = B.add("AWS::IAM::InstanceProfile", acct, G, name, ip, s, arn=ip["Arn"], unique_id=ip["InstanceProfileId"],
                   name=name, collector="iam")
        B.edge(pu, "has_role", u, (s[0], s[1] + "/Roles/0/Arn"))
        UIDS["profile:" + key] = pu
        IDS["profile:" + key] = ip["Arn"]
    return u


ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
POWER = "arn:aws:iam::aws:policy/PowerUserAccess"
AUDITP = "arn:aws:iam::aws:policy/SecurityAudit"
VIEW = "arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"
SSO_SUFFIX = "1a2b3c4d5e6f7a8b"
SSO_INSTANCE = "arn:aws:sso:::instance/ssoins-72231a2b3c4d5e6f"
PS_ARN = f"arn:aws:sso:::permissionSet/ssoins-72231a2b3c4d5e6f/ps-{SSO_SUFFIX}"
GROUP_ID = "90676e5b3c-4f1d2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a5b"


def build_iam():
    hub_arn = f"arn:aws:iam::{AUDIT}:role/cloudmap-scanner"
    # cloudmap scanner hub (audit) and read-only member roles (not in sandbox-1: fallback through OAAR)
    role("scanner", AUDIT, "cloudmap-scanner",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{AUDIT}:root"}, "Action": "sts:AssumeRole",
               "Condition": {"StringEquals": {"aws:PrincipalTag/cloudmap-operator": "true"}}}),
         inline={"assume-readers": pdoc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                         "Resource": ["arn:aws:iam::*:role/cloudmap-reader",
                                                      "arn:aws:iam::*:role/OrganizationAccountAccessRole"]})},
         desc="cloudmap hub role", last_used={"LastUsedDate": "2026-11-19T08:00:01Z", "Region": R})
    for acct in sorted(ACCOUNTS):
        if acct == SBX:
            continue
        role(f"reader:{acct}", acct, "cloudmap-reader",
             pdoc({"Effect": "Allow", "Principal": {"AWS": hub_arn}, "Action": "sts:AssumeRole"}),
             attached=[AUDITP, VIEW], desc="cloudmap read-only role",
             last_used={"LastUsedDate": "2026-11-19T08:00:05Z", "Region": R})
    # management: datadog
    role("datadog", MGMT, "datadog",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{DATADOG}:root"}, "Action": "sts:AssumeRole",
               "Condition": {"StringEquals": {"sts:ExternalId": "dd-7f3c2a9e41b84d0c"}}}),
         attached=[AUDITP], last_used={"LastUsedDate": "2026-11-19T07:55:12Z", "Region": R})
    # shared-services: snowflake-int
    role("snowflake", SHARED, "snowflake-int",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{SNOWFLAKE}:user/k7xq-s-v2st0001"},
               "Action": "sts:AssumeRole", "Condition": {"StringEquals": {"sts:ExternalId": "EXAMPLEORG_SFCRole=2_aBcDeFgHiJkL"}}}),
         inline={"datalake-read": pdoc({"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                                        "Resource": "arn:aws:s3:::datalake/*"},
                                       {"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::datalake"})},
         last_used={"LastUsedDate": "2026-11-19T06:00:44Z", "Region": R})
    # prod: ci-deploy (GitHub OIDC, aud only) and app-role (instance profile)
    oidc_arn = f"arn:aws:iam::{PROD}:oidc-provider/token.actions.githubusercontent.com"
    role("ci", PROD, "ci-deploy",
         pdoc({"Effect": "Allow", "Principal": {"Federated": oidc_arn}, "Action": "sts:AssumeRoleWithWebIdentity",
               "Condition": {"StringEquals": {"token.actions.githubusercontent.com:aud": EXT_GITHUB_AUD}}}),
         attached=[POWER], inline={"deploy-passrole": pdoc({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"})},
         desc="GitHub Actions deploy", last_used={"LastUsedDate": "2026-11-18T17:21:09Z", "Region": R})
    role("app", PROD, "app-role",
         pdoc({"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}),
         inline={"app-artifacts-read": pdoc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::artifacts/*"})},
         profile=True, last_used={"LastUsedDate": "2026-11-19T08:03:00Z", "Region": R})
    # dev: msp-support (no ExternalId)
    role("msp", DEV, "msp-support",
         pdoc({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{NORTHWIND}:root"}, "Action": "sts:AssumeRole"}),
         attached=[ADMIN], desc="Northwind MSP support access", last_used={"LastUsedDate": "2026-11-12T10:14:51Z", "Region": R})
    # sandbox-1: OrganizationAccountAccessRole trusting management AND dev
    role("oaar", SBX, "OrganizationAccountAccessRole",
         pdoc({"Effect": "Allow", "Principal": {"AWS": [f"arn:aws:iam::{MGMT}:root", f"arn:aws:iam::{DEV}:root"]},
               "Action": "sts:AssumeRole"}),
         attached=[ADMIN], created="2023-09-12T08:00:00Z", last_used={"LastUsedDate": "2026-11-19T08:00:07Z", "Region": R},
         labels=[("managed_by:organizations", "hint", "iam.role.oaar_name"), ("clickops:trust_edited", "hint", "iam.oaar.extra_principal")])
    # Identity Center provisioned roles + SAML providers (prod, dev, sandbox-1)
    for acct in (PROD, DEV, SBX):
        saml = f"arn:aws:iam::{acct}:saml-provider/AWSSSO_{SSO_SUFFIX}_DO_NOT_DELETE"
        role(f"sso:{acct}", acct, f"AWSReservedSSO_AdministratorAccess_{SSO_SUFFIX}",
             pdoc({"Effect": "Allow", "Principal": {"Federated": saml}, "Action": ["sts:AssumeRoleWithSAML", "sts:TagSession"],
                   "Condition": {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}}),
             attached=[ADMIN], path="/aws-reserved/sso.amazonaws.com/", created="2024-02-01T09:00:00Z",
             last_used={"LastUsedDate": "2026-11-17T15:02:33Z", "Region": R},
             labels=[("managed_by:identity_center", "definitive", "iam.role.sso_reserved_path")])
        meta = ('<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" '
                'entityID="https://portal.sso.us-east-1.amazonaws.com/saml/assertion/NzIyMzFhMmIzYzRkNWU2Zg"><md:IDPSSODescriptor '
                'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><md:SingleSignOnService '
                'Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://portal.sso.us-east-1.amazonaws.com/saml/assertion/NzIyMzFhMmIzYzRkNWU2Zg"/>'
                '</md:IDPSSODescriptor></md:EntityDescriptor>')
        body = {"CreateDate": "2024-02-01T09:00:00Z", "SAMLMetadataDocument": meta, "SAMLProviderUUID": hx("saml" + acct)[:8] + "-0c1d-4e2f-8a3b-" + hx("saml" + acct)[8:20],
                "Tags": [], "ValidUntil": "2124-02-01T09:00:00Z"}
        s = B.wcall(acct, G, "iam", "GetSAMLProvider", {"SAMLProviderArn": saml}, body)
        su = B.add("AWS::IAM::SAMLProvider", acct, G, saml, body, s, arn=saml, name=f"AWSSSO_{SSO_SUFFIX}_DO_NOT_DELETE",
                   labels=[("managed_by:identity_center", "definitive", "iam.saml.sso_name")], collector="iam")
        B.edge(su, "can_assume", ROLES[f"sso:{acct}"],
               (GAAD[f"sso:{acct}"]["src"][0], GAAD[f"sso:{acct}"]["src"][1] + "/AssumeRolePolicyDocument/Statement/0/Principal/Federated"),
               props={"action": "sts:AssumeRoleWithSAML", "conditions": {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}})
    # GitHub OIDC provider (prod)
    body = {"ClientIDList": [EXT_GITHUB_AUD], "CreateDate": "2024-06-20T14:10:00Z", "Tags": [],
            "ThumbprintList": ["6938fd4d98bab03faadb97b34396831e3780aea1", "1c58a3a8518e8759bf075b76b750d4f2df264fcd"],
            "Url": "token.actions.githubusercontent.com"}
    s = B.wcall(PROD, G, "iam", "GetOpenIDConnectProvider", {"OpenIDConnectProviderArn": oidc_arn}, body)
    ou = B.add("AWS::IAM::OIDCProvider", PROD, G, oidc_arn, body, s, arn=oidc_arn, name="token.actions.githubusercontent.com",
               collector="iam")
    ci = GAAD["ci"]["src"]
    B.edge(ou, "can_assume", ROLES["ci"], (ci[0], ci[1] + "/AssumeRolePolicyDocument/Statement/0/Principal/Federated"),
           props={"action": "sts:AssumeRoleWithWebIdentity", "conditions": {"StringEquals": {"token.actions.githubusercontent.com:aud": EXT_GITHUB_AUD}},
                  "missing_conditions": ["token.actions.githubusercontent.com:sub"], "audience_only": True})
    UIDS["oidc"] = ou

    # identity edges from outside principals (placeholders)
    def trust_edge(principal_uid, key, props, stmt=0, ptr="/AssumeRolePolicyDocument/Statement/0/Principal/AWS"):
        g = GAAD[key]["src"]
        B.edge(principal_uid, "can_assume", ROLES[key], (g[0], g[1] + ptr), props=props)

    nw = B.ph("AWS::Account", NORTHWIND, G, NORTHWIND, "outside_org", name="Northwind MSP")
    trust_edge(nw, "msp", {"action": "sts:AssumeRole", "conditions": {}, "external_id": False})
    dd = B.ph("AWS::Account", DATADOG, G, DATADOG, "outside_org", name="Datadog")
    trust_edge(dd, "datadog", {"action": "sts:AssumeRole", "external_id": True})
    sf = B.ph("AWS::Account", SNOWFLAKE, G, SNOWFLAKE, "outside_org", name="Snowflake")
    trust_edge(sf, "snowflake", {"action": "sts:AssumeRole", "external_id": True})
    ec2sp = B.ph("AWS::ServicePrincipal", "aws", G, "ec2.amazonaws.com", "service_principal", name="ec2.amazonaws.com")
    trust_edge(ec2sp, "app", {"action": "sts:AssumeRole"}, ptr="/AssumeRolePolicyDocument/Statement/0/Principal/Service")
    trust_edge(mkuid("AWS::Organizations::Account", MGMT, G, MGMT), "oaar", {"action": "sts:AssumeRole", "conditions": {}},
               ptr="/AssumeRolePolicyDocument/Statement/0/Principal/AWS/0")
    trust_edge(mkuid("AWS::Organizations::Account", MGMT, G, DEV), "oaar", {"action": "sts:AssumeRole", "conditions": {}},
               ptr="/AssumeRolePolicyDocument/Statement/0/Principal/AWS/1")
    trust_edge(ROLES["msp"], "oaar", {"action": "sts:AssumeRole", "via": "dev account root trust"},
               ptr="/AssumeRolePolicyDocument/Statement/0/Principal/AWS/1")
    for acct in sorted(ACCOUNTS):
        if acct != SBX:
            trust_edge(ROLES["scanner"], f"reader:{acct}", {"action": "sts:AssumeRole"})
    trust_edge(ROLES["scanner"], "oaar", {"action": "sts:AssumeRole", "fallback": True, "session_policies": [AUDITP, VIEW]},
               ptr="/AssumeRolePolicyDocument/Statement/0/Principal/AWS/0")
    ci = GAAD["ci"]["src"]
    B.edge(ROLES["ci"], "can_pass_role", ROLES["app"], (ci[0], ci[1] + "/RolePolicyList/0/PolicyDocument/Statement/0/Resource"),
           props={"resource": "*"})


# ------------------------------------------------------------------ compute, LB, RDS (prod/dev/mgmt)
def instance(key, acct, name, subnet_key, sg_keys, itype, ami, ip, profile=None, user_data_label=None, platform="Linux/UNIX",
             launch="2025-08-11T09:30:00Z"):
    s = SUBNETS[subnet_key]
    iid = nid("i", key)
    eni = nid("eni", key)
    groups = [{"GroupId": SGS[k]["id"], "GroupName": next(r for r in B.res.values() if r["uid"] == SGS[k]["uid"])["cfg"]["GroupName"]}
              for k in sg_keys]
    cfg = {"AmiLaunchIndex": 0, "Architecture": "x86_64",
           "BlockDeviceMappings": [{"DeviceName": "/dev/xvda" if platform.startswith("Linux") else "/dev/sda1",
                                    "Ebs": {"AttachTime": launch, "DeleteOnTermination": True, "Status": "attached",
                                            "VolumeId": nid("vol", key)}}],
           "CapacityReservationSpecification": {"CapacityReservationPreference": "open"}, "ClientToken": "",
           "CpuOptions": {"CoreCount": 1, "ThreadsPerCore": 2}, "CurrentInstanceBootMode": "legacy-bios",
           "EbsOptimized": True, "EnaSupport": True, "EnclaveOptions": {"Enabled": False},
           "HibernationOptions": {"Configured": False}, "Hypervisor": "xen", "ImageId": ami, "InstanceId": iid,
           "InstanceType": itype, "LaunchTime": launch,
           "MaintenanceOptions": {"AutoRecovery": "default"},
           "MetadataOptions": {"HttpEndpoint": "enabled", "HttpProtocolIpv6": "disabled", "HttpPutResponseHopLimit": 1,
                               "HttpTokens": "optional", "InstanceMetadataTags": "disabled", "State": "applied"},
           "Monitoring": {"State": "disabled"},
           "NetworkInterfaces": [{"Attachment": {"AttachTime": launch, "AttachmentId": nid("eni-attach", key),
                                                 "DeleteOnTermination": True, "DeviceIndex": 0, "Status": "attached"},
                                  "Groups": groups, "InterfaceType": "interface", "MacAddress": "0e:" + ":".join(hx(key)[i:i + 2] for i in range(0, 10, 2)),
                                  "NetworkInterfaceId": eni, "OwnerId": acct, "PrivateIpAddress": ip,
                                  "PrivateIpAddresses": [{"Primary": True, "PrivateIpAddress": ip}],
                                  "SourceDestCheck": True, "Status": "in-use", "SubnetId": s["id"],
                                  "VpcId": VPCS[s["vpc"]]["id"]}],
           "Placement": {"AvailabilityZone": s["az"], "GroupName": "", "Tenancy": "default"},
           "PlatformDetails": platform, "PrivateDnsName": f"ip-{ip.replace('.', '-')}.ec2.internal",
           "PrivateIpAddress": ip, "PublicDnsName": "", "RootDeviceName": "/dev/xvda" if platform.startswith("Linux") else "/dev/sda1",
           "RootDeviceType": "ebs", "SecurityGroups": groups, "SourceDestCheck": True,
           "State": {"Code": 16, "Name": "running"}, "SubnetId": s["id"], "Tags": tl({"Name": name}),
           "UsageOperation": "RunInstances" if platform.startswith("Linux") else "RunInstances:0002",
           "VirtualizationType": "hvm", "VpcId": VPCS[s["vpc"]]["id"]}
    if platform != "Linux/UNIX":
        cfg["Platform"] = "windows"
    if profile:
        cfg["IamInstanceProfile"] = {"Arn": IDS["profile:" + profile], "Id": upid("AIPA", f"{acct}:{profile}-role")}
    src = B.instance_call(acct, R, cfg)
    ud = {"InstanceId": iid, "UserData": {"Value": secret(user_data_label, "secret", "ec2.instance.user_data", "512+" if False else "128+")}} \
        if user_data_label else {"InstanceId": iid, "UserData": {}}
    sud = B.wcall(acct, R, "ec2", "DescribeInstanceAttribute", {"Attribute": "userData", "InstanceId": iid}, ud)
    win = platform != "Linux/UNIX"
    vol = {"Attachments": [{"AttachTime": launch, "DeleteOnTermination": True, "Device": cfg["RootDeviceName"],
                            "InstanceId": iid, "State": "attached", "VolumeId": nid("vol", key)}],
           "AvailabilityZone": s["az"], "CreateTime": launch, "Encrypted": acct == PROD, "Iops": 3000,
           "MultiAttachEnabled": False, "Size": 50 if win else 20, "SnapshotId": nid("snap", ami), "State": "in-use",
           "Throughput": 125, "VolumeId": nid("vol", key), "VolumeType": "gp3"}
    if acct == PROD:
        vol["KmsKeyId"] = f"arn:aws:kms:{R}:{acct}:alias/aws/ebs"
    svol = B.wcall(acct, R, "ec2", "DescribeVolumes", {"VolumeIds": [nid("vol", key)]}, {"Volumes": [vol]})
    u = B.add("AWS::EC2::Instance", acct, R, iid, cfg, src, arn=f"arn:aws:ec2:{R}:{acct}:instance/{iid}", az=s["az"],
              supp=[("ec2:DescribeInstanceAttribute#userData",) + sud + ("ok",),
                    ("ec2:DescribeVolumes#root",) + svol + ("ok",)], created=launch,
              attrs={"private_ip": ip, "sg_id": [SGS[k]["id"] for k in sg_keys]})
    B.edge(u, "in_subnet", s["uid"], (src[0], src[1] + "/SubnetId"))
    for i, k in enumerate(sg_keys):
        B.edge(u, "uses_sg", SGS[k]["uid"], (src[0], f"{src[1]}/SecurityGroups/{i}/GroupId"))
    if profile:
        B.edge(u, "uses_profile", UIDS["profile:" + profile], (src[0], src[1] + "/IamInstanceProfile/Arn"))
    UIDS["i:" + key], IDS["i:" + key] = u, iid
    return u


def build_compute():
    instance("app-1", PROD, "app-1", "prod-app-a", ["prod-app"], "t3.medium", "ami-0a8b4cd432b1c3e2f", "10.1.10.11",
             profile="app", user_data_label="app-1-userdata")
    instance("app-2", PROD, "app-2", "prod-app-a", ["prod-app"], "t3.medium", "ami-0a8b4cd432b1c3e2f", "10.1.10.12",
             profile="app", user_data_label="app-2-userdata")
    instance("dev-app", DEV, "dev-app", "dev-priv-a", ["dev-app"], "t3.small", "ami-0a8b4cd432b1c3e2f", "10.2.3.40",
             user_data_label="dev-app-userdata", launch="2026-01-20T16:45:00Z")
    instance("legacy-ad", MGMT, "legacy-ad", "mgmt-def-a", ["mgmt-ad"], "t3.large", "ami-0f3c1a9d7e5b20c41", "172.31.4.20",
             platform="Windows", launch="2021-02-03T11:00:00Z")

    # ALB web tier
    lb_name = "web-alb"
    lb_arn = f"arn:aws:elasticloadbalancing:{R}:{PROD}:loadbalancer/app/{lb_name}/{hx('alb')[:16]}"
    dns = f"{lb_name}-{int(hx('albdns')[:8], 16) % 10**10}.us-east-1.elb.amazonaws.com"
    lb = {"AvailabilityZones": [{"LoadBalancerAddresses": [], "SubnetId": SUBNETS[k]["id"], "ZoneName": SUBNETS[k]["az"]}
                                for k in ("prod-pub-a", "prod-pub-b")],
          "CanonicalHostedZoneId": "Z35SXDOTRQ7X7K", "CreatedTime": "2025-08-11T10:02:00Z", "DNSName": dns,
          "IpAddressType": "ipv4", "LoadBalancerArn": lb_arn, "LoadBalancerName": lb_name, "Scheme": "internet-facing",
          "SecurityGroups": [SGS["prod-alb"]["id"]], "State": {"Code": "active"}, "Type": "application",
          "VpcId": VPCS["prod"]["id"]}
    s = B.lcall(PROD, R, "elbv2", "DescribeLoadBalancers", "LoadBalancers", lb)
    sa = B.wcall(PROD, R, "elbv2", "DescribeLoadBalancerAttributes", {"LoadBalancerArn": lb_arn},
                 {"Attributes": [{"Key": k, "Value": v} for k, v in (
                     ("access_logs.s3.enabled", "false"), ("deletion_protection.enabled", "false"),
                     ("idle_timeout.timeout_seconds", "60"), ("routing.http.drop_invalid_header_fields.enabled", "false"),
                     ("routing.http2.enabled", "true"))]})
    st = B.wcall(PROD, R, "elbv2", "DescribeTags", {"ResourceArns": [lb_arn]},
                 {"TagDescriptions": [{"ResourceArn": lb_arn, "Tags": tl({"Name": "web-alb", "tier": "web"})}]})
    lbu = B.add("AWS::ElasticLoadBalancingV2::LoadBalancer", PROD, R, lb_arn, lb, s, arn=lb_arn, name=lb_name,
                tags={"Name": "web-alb", "tier": "web"}, created=lb["CreatedTime"],
                supp=[("elbv2:DescribeLoadBalancerAttributes",) + sa + ("ok",), ("elbv2:DescribeTags",) + st + ("ok",)],
                attrs={"dns_name": dns})
    for i, k in enumerate(("prod-pub-a", "prod-pub-b")):
        B.edge(lbu, "in_subnet", SUBNETS[k]["uid"], (s[0], f"{s[1]}/AvailabilityZones/{i}/SubnetId"))
    B.edge(lbu, "uses_sg", SGS["prod-alb"]["uid"], (s[0], s[1] + "/SecurityGroups/0"))
    tg_arn = f"arn:aws:elasticloadbalancing:{R}:{PROD}:targetgroup/app-tg/{hx('tg')[:16]}"
    tg = {"HealthCheckEnabled": True, "HealthCheckIntervalSeconds": 30, "HealthCheckPath": "/health",
          "HealthCheckPort": "traffic-port", "HealthCheckProtocol": "HTTP", "HealthCheckTimeoutSeconds": 5,
          "HealthyThresholdCount": 5, "IpAddressType": "ipv4", "LoadBalancerArns": [lb_arn], "Matcher": {"HttpCode": "200"},
          "Port": 8080, "Protocol": "HTTP", "ProtocolVersion": "HTTP1", "TargetGroupArn": tg_arn, "TargetGroupName": "app-tg",
          "TargetType": "instance", "UnhealthyThresholdCount": 2, "VpcId": VPCS["prod"]["id"]}
    s = B.lcall(PROD, R, "elbv2", "DescribeTargetGroups", "TargetGroups", tg)
    sh = B.wcall(PROD, R, "elbv2", "DescribeTargetHealth", {"TargetGroupArn": tg_arn},
                 {"TargetHealthDescriptions": [{"HealthCheckPort": "8080", "Target": {"Id": IDS["i:" + k], "Port": 8080},
                                                "TargetHealth": {"State": "healthy"}} for k in ("app-1", "app-2")]})
    tgu = B.add("AWS::ElasticLoadBalancingV2::TargetGroup", PROD, R, tg_arn, tg, s, arn=tg_arn, name="app-tg",
                supp=[("elbv2:DescribeTargetHealth",) + sh + ("ok",)])
    for i, k in enumerate(("app-1", "app-2")):
        B.edge(tgu, "targets", UIDS["i:" + k], (sh[0], f"/TargetHealthDescriptions/{i}/Target/Id"), props={"port": 8080})
    B.edge(tgu, "in_vpc", VPCS["prod"]["uid"], (s[0], s[1] + "/VpcId"))
    ln_arn = f"arn:aws:elasticloadbalancing:{R}:{PROD}:listener/app/{lb_name}/{hx('alb')[:16]}/{hx('l443')[:16]}"
    cert = f"arn:aws:acm:{R}:{PROD}:certificate/{hx('cert')[:8]}-4b2c-4d3e-9f40-{hx('cert')[8:20]}"
    ln = {"Certificates": [{"CertificateArn": cert}],
          "DefaultActions": [{"ForwardConfig": {"TargetGroupStickinessConfig": {"Enabled": False},
                                                "TargetGroups": [{"TargetGroupArn": tg_arn, "Weight": 1}]},
                              "Order": 1, "TargetGroupArn": tg_arn, "Type": "forward"}],
          "ListenerArn": ln_arn, "LoadBalancerArn": lb_arn, "Port": 443, "Protocol": "HTTPS",
          "SslPolicy": "ELBSecurityPolicy-2016-08"}
    s = B.lcall(PROD, R, "elbv2", "DescribeListeners", "Listeners", ln, {"LoadBalancerArn": lb_arn})
    lnu = B.add("AWS::ElasticLoadBalancingV2::Listener", PROD, R, ln_arn, ln, s, arn=ln_arn, name="web-alb:443")
    B.edge(lnu, "listener_of", lbu, (s[0], s[1] + "/LoadBalancerArn"))
    B.edge(lnu, "forwards_to", tgu, (s[0], s[1] + "/DefaultActions/0/TargetGroupArn"))
    B.gap("unresolved_reference", f"{lnu}#/configuration/Certificates/0/CertificateArn", "minor", PROD, R,
          "AWS::CertificateManager::Certificate", s[0], {"arn": cert, "reason": "ACM collector not in the PoC catalog"})
    UIDS["alb"], IDS["alb_dns"] = lbu, dns

    # orders-db (unencrypted)
    db_arn = f"arn:aws:rds:{R}:{PROD}:db:orders-db"
    db = {"ActivityStreamStatus": "stopped", "AllocatedStorage": 100, "AutoMinorVersionUpgrade": True,
          "AvailabilityZone": "us-east-1a", "BackupRetentionPeriod": 7, "BackupTarget": "region",
          "CACertificateIdentifier": "rds-ca-rsa2048-g1", "CopyTagsToSnapshot": False, "CustomerOwnedIpEnabled": False,
          "DBInstanceArn": db_arn, "DBInstanceClass": "db.t3.medium", "DBInstanceIdentifier": "orders-db",
          "DBInstanceStatus": "available", "DBName": "orders",
          "DBParameterGroups": [{"DBParameterGroupName": "default.postgres15", "ParameterApplyStatus": "in-sync"}],
          "DBSecurityGroups": [],
          "DBSubnetGroup": {"DBSubnetGroupDescription": "orders-db subnets", "DBSubnetGroupName": "orders-db-subnets",
                            "SubnetGroupStatus": "Complete",
                            "Subnets": [{"SubnetAvailabilityZone": {"Name": SUBNETS[k]["az"]}, "SubnetIdentifier": SUBNETS[k]["id"],
                                         "SubnetOutpost": {}, "SubnetStatus": "Active"} for k in ("prod-db-a", "prod-db-b")],
                            "VpcId": VPCS["prod"]["id"]},
          "DbInstancePort": 0, "DbiResourceId": "db-" + hx("orders-db")[:26].upper(), "DeletionProtection": False,
          "Endpoint": {"Address": "orders-db.c9akciq32xyz.us-east-1.rds.amazonaws.com", "HostedZoneId": "Z2R2ITUGPM61AM", "Port": 5432},
          "Engine": "postgres", "EngineVersion": "15.4", "IAMDatabaseAuthenticationEnabled": False,
          "InstanceCreateTime": "2024-07-08T19:12:00Z", "Iops": 3000, "LicenseModel": "postgresql-license",
          "MasterUsername": secret("orders-db-master-username", "pii", "rds.master_username", "8-15"),
          "MultiAZ": False, "NetworkType": "IPV4",
          "OptionGroupMemberships": [{"OptionGroupName": "default:postgres-15", "Status": "in-sync"}],
          "PerformanceInsightsEnabled": False, "PreferredBackupWindow": "03:00-04:00",
          "PreferredMaintenanceWindow": "sun:05:00-sun:06:00", "PubliclyAccessible": False, "StorageEncrypted": False,
          "StorageThroughput": 125, "StorageType": "gp3", "TagList": tl({"Name": "orders-db", "data": "orders"}),
          "VpcSecurityGroups": [{"Status": "active", "VpcSecurityGroupId": SGS["prod-db"]["id"]}]}
    s = B.lcall(PROD, R, "rds", "DescribeDBInstances", "DBInstances", db)
    dbu = B.add("AWS::RDS::DBInstance", PROD, R, "orders-db", db, s, arn=db_arn, unique_id=db["DbiResourceId"],
                az="us-east-1a", created=db["InstanceCreateTime"])
    B.edge(dbu, "uses_sg", SGS["prod-db"]["uid"], (s[0], s[1] + "/VpcSecurityGroups/0/VpcSecurityGroupId"))
    for i, k in enumerate(("prod-db-a", "prod-db-b")):
        B.edge(dbu, "in_subnet", SUBNETS[k]["uid"], (s[0], f"{s[1]}/DBSubnetGroup/Subnets/{i}/SubnetIdentifier"))
    B.field_status.append((dbu, "/configuration/MasterUserPassword", "write_only", s[0],
                           {"note": "never returned by DescribeDBInstances"}))
    UIDS["db"] = dbu


# ------------------------------------------------------------------ S3, KMS, CloudTrail, GuardDuty
def kms_key(key, acct, alias, desc, policy):
    kid = f"{hx('kms' + key)[:8]}-{hx('kms' + key)[8:12]}-4{hx('kms' + key)[12:15]}-8{hx('kms' + key)[15:18]}-{hx('kms' + key)[18:30]}"
    arn = f"arn:aws:kms:{R}:{acct}:key/{kid}"
    md = {"AWSAccountId": acct, "Arn": arn, "CreationDate": "2024-03-01T10:00:00Z", "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT",
          "Description": desc, "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"], "Enabled": True, "KeyId": kid,
          "KeyManager": "CUSTOMER", "KeySpec": "SYMMETRIC_DEFAULT", "KeyState": "Enabled", "KeyUsage": "ENCRYPT_DECRYPT",
          "MultiRegion": False, "Origin": "AWS_KMS"}
    s = B.wcall(acct, R, "kms", "DescribeKey", {"KeyId": kid}, {"KeyMetadata": md}, ptr="/KeyMetadata")
    sp = B.wcall(acct, R, "kms", "GetKeyPolicy", {"KeyId": kid, "PolicyName": "default"},
                 {"Policy": json.dumps(policy, indent=2), "PolicyName": "default"})
    sr = B.wcall(acct, R, "kms", "GetKeyRotationStatus", {"KeyId": kid}, {"KeyId": arn, "KeyRotationEnabled": True,
                                                                          "RotationPeriodInDays": 365})
    sal = B.lcall(acct, R, "kms", "ListAliases", "Aliases", {"AliasArn": f"arn:aws:kms:{R}:{acct}:{alias}", "AliasName": alias,
                                                             "CreationDate": "2024-03-01T10:00:00Z", "TargetKeyId": kid})
    u = B.add("AWS::KMS::Key", acct, R, kid, md, s, arn=arn, name=alias, created=md["CreationDate"],
              supp=[("kms:GetKeyPolicy",) + sp + ("ok",), ("kms:GetKeyRotationStatus",) + sr + ("ok",),
                    ("kms:ListAliases",) + sal + ("ok",)])
    UIDS["kms:" + key], IDS["kms:" + key] = u, arn
    return u


def bucket(name, acct, created, policy=None, enc=None, versioning=None, object_lock=None, tags=None):
    cfg = {"BucketRegion": R, "CreationDate": created, "Name": name}
    src = B.lcall(acct, R, "s3", "ListBuckets", "Buckets", cfg)
    supp = []
    p = {"Bucket": name}
    if policy is not None:
        supp.append(("s3:GetBucketPolicy",) + B.wcall(acct, R, "s3", "GetBucketPolicy", p, {"Policy": json.dumps(policy)}) + ("ok",))
    else:
        supp.append(("s3:GetBucketPolicy",) + B.wcall(acct, R, "s3", "GetBucketPolicy", p,
                    error=("NoSuchBucketPolicy", "absent", "The bucket policy does not exist")) + ("absent",))
    supp.append(("s3:GetPublicAccessBlock",) + B.wcall(acct, R, "s3", "GetPublicAccessBlock", p, {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "BlockPublicPolicy": True, "IgnorePublicAcls": True, "RestrictPublicBuckets": True}}) + ("ok",))
    supp.append(("s3:GetBucketEncryption",) + B.wcall(acct, R, "s3", "GetBucketEncryption", p, {"ServerSideEncryptionConfiguration": {
        "Rules": [enc or {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}, "BucketKeyEnabled": False}]}}) + ("ok",))
    supp.append(("s3:GetBucketVersioning",) + B.wcall(acct, R, "s3", "GetBucketVersioning", p,
                ({"MFADelete": "Disabled", "Status": versioning} if versioning else {})) + ("ok",))
    supp.append(("s3:GetBucketOwnershipControls",) + B.wcall(acct, R, "s3", "GetBucketOwnershipControls", p,
                {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}}) + ("ok",))
    if object_lock:
        supp.append(("s3:GetObjectLockConfiguration",) + B.wcall(acct, R, "s3", "GetObjectLockConfiguration", p,
                    {"ObjectLockConfiguration": object_lock}) + ("ok",))
    else:
        supp.append(("s3:GetObjectLockConfiguration",) + B.wcall(acct, R, "s3", "GetObjectLockConfiguration", p,
                    error=("ObjectLockConfigurationNotFoundError", "absent", "Object Lock configuration does not exist for this bucket")) + ("absent",))
    if tags:
        supp.append(("s3:GetBucketTagging",) + B.wcall(acct, R, "s3", "GetBucketTagging", p, {"TagSet": tl(tags)}) + ("ok",))
    else:
        supp.append(("s3:GetBucketTagging",) + B.wcall(acct, R, "s3", "GetBucketTagging", p,
                    error=("NoSuchTagSet", "absent", "The TagSet does not exist")) + ("absent",))
    u = B.add("AWS::S3::Bucket", acct, R, name, cfg, src, arn=f"arn:aws:s3:::{name}", name=name, tags=tags or {},
              supp=supp, created=created, unique_id=created)
    UIDS["b:" + name] = u
    return u, supp


def build_data():
    trail_key = kms_key("trail", LOG, "alias/org-trail", "org-trail log encryption", pdoc(
        {"Sid": "Enable IAM policies", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{LOG}:root"}, "Action": "kms:*", "Resource": "*"},
        {"Sid": "Allow CloudTrail", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": ["kms:GenerateDataKey*", "kms:DescribeKey"], "Resource": "*",
         "Condition": {"StringLike": {"kms:EncryptionContext:aws:cloudtrail:arn": f"arn:aws:cloudtrail:*:{MGMT}:trail/*"}}}))
    lake_key = kms_key("datalake", SHARED, "alias/datalake", "datalake SSE-KMS", pdoc(
        {"Sid": "Enable IAM policies", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{SHARED}:root"}, "Action": "kms:*", "Resource": "*"}))
    vpce = IDS["vpce"]
    art_policy = pdoc(
        {"Sid": "OrgRead", "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::artifacts/*",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": ORG}}},
        {"Sid": "PartnerDeploy", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{PARTNER9999}:root"},
         "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::artifacts/*"},
        {"Sid": "NetworkPerimeter", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": ["arn:aws:s3:::artifacts", "arn:aws:s3:::artifacts/*"],
         "Condition": {"StringNotEqualsIfExists": {"aws:SourceVpce": vpce},
                       "NotIpAddressIfExists": {"aws:SourceIp": "3.120.0.10/32"},
                       "BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}})
    art, art_supp = bucket("artifacts", SHARED, "2024-05-14T12:40:00Z", policy=art_policy, versioning="Enabled",
                           tags={"class": "deploy-source"})
    lake, _ = bucket("datalake", SHARED, "2024-06-02T08:15:00Z", versioning="Enabled", tags={"class": "confidential"},
                     enc={"ApplyServerSideEncryptionByDefault": {"KMSMasterKeyID": IDS["kms:datalake"], "SSEAlgorithm": "aws:kms"},
                          "BucketKeyEnabled": True})
    trail_policy = pdoc(
        {"Sid": "AWSCloudTrailAclCheck", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:GetBucketAcl", "Resource": "arn:aws:s3:::org-trail-logs"},
        {"Sid": "AWSCloudTrailWrite", "Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": [f"arn:aws:s3:::org-trail-logs/AWSLogs/{MGMT}/*", f"arn:aws:s3:::org-trail-logs/AWSLogs/{ORG}/*"],
         "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}})
    trail_b, _ = bucket("org-trail-logs", LOG, "2023-09-12T09:00:00Z", policy=trail_policy, versioning="Enabled",
                        object_lock={"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Days": 365, "Mode": "COMPLIANCE"}}},
                        tags={"class": "audit-logs"},
                        enc={"ApplyServerSideEncryptionByDefault": {"KMSMasterKeyID": IDS["kms:trail"], "SSEAlgorithm": "aws:kms"},
                             "BucketKeyEnabled": True})
    pol = next(x for x in art_supp if x[0] == "s3:GetBucketPolicy")
    p9999 = B.ph("AWS::Account", PARTNER9999, G, PARTNER9999, "outside_org", name="999988887777 (unidentified)")
    B.edge(p9999, "grants_access", art, (pol[1], "/Policy"), props={
        "via": "bucket_policy", "sid": "PartnerDeploy", "actions": ["s3:GetObject", "s3:PutObject"],
        "constrained_by": ["NetworkPerimeter"], "satisfiable": "dormant: perimeter requires SourceVpce vpce-0a1b or SourceIp 3.120.0.10"})
    B.edge(UIDS["vpce"], "perimeter_allows", art, (pol[1], "/Policy"), props={"condition_key": "aws:SourceVpce", "sid": "NetworkPerimeter"})
    B.edge(UIDS["nat"], "perimeter_allows", art, (pol[1], "/Policy"), props={"condition_key": "aws:SourceIp", "value": "3.120.0.10/32",
                                                                            "sid": "NetworkPerimeter"})
    g = GAAD["app"]["src"]
    B.edge(ROLES["app"], "data_access", art, (g[0], g[1] + "/RolePolicyList/0/PolicyDocument/Statement/0/Resource"),
           props={"actions": ["s3:GetObject"]})
    g = GAAD["snowflake"]["src"]
    B.edge(ROLES["snowflake"], "data_access", lake, (g[0], g[1] + "/RolePolicyList/0/PolicyDocument/Statement/0/Resource"),
           props={"actions": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket"]})
    for b, k in ((lake, "datalake"), (trail_b, "trail")):
        r = B.res[b]
        enc = next(x for x in r["supp"] if x[0] == "s3:GetBucketEncryption")
        B.edge(b, "encrypted_by", UIDS["kms:" + k], (enc[1], "/ServerSideEncryptionConfiguration/Rules/0/ApplyServerSideEncryptionByDefault/KMSMasterKeyID"))

    # CloudTrail organization trail (management, home us-east-1)
    t_arn = f"arn:aws:cloudtrail:{R}:{MGMT}:trail/org-trail"
    trail = {"HasCustomEventSelectors": False, "HasInsightSelectors": False, "HomeRegion": R, "IncludeGlobalServiceEvents": True,
             "IsMultiRegionTrail": True, "IsOrganizationTrail": True, "KmsKeyId": IDS["kms:trail"], "LogFileValidationEnabled": True,
             "Name": "org-trail", "S3BucketName": "org-trail-logs", "TrailARN": t_arn}
    s = B.lcall(MGMT, R, "cloudtrail", "DescribeTrails", "trailList", trail, {"includeShadowTrails": False})
    sst = B.wcall(MGMT, R, "cloudtrail", "GetTrailStatus", {"Name": t_arn},
                  {"IsLogging": True, "LatestDeliveryAttemptSucceeded": "2026-11-19T08:04:51Z", "LatestDeliveryTime": "2026-11-19T08:04:51Z",
                   "StartLoggingTime": "2023-09-12T09:05:00Z"})
    sev = B.wcall(MGMT, R, "cloudtrail", "GetEventSelectors", {"TrailName": t_arn},
                  {"EventSelectors": [{"DataResources": [], "ExcludeManagementEventSources": [], "IncludeManagementEvents": True,
                                       "ReadWriteType": "All"}], "TrailARN": t_arn})
    tu = B.add("AWS::CloudTrail::Trail", MGMT, R, t_arn, trail, s, arn=t_arn, name="org-trail",
               supp=[("cloudtrail:GetTrailStatus",) + sst + ("ok",), ("cloudtrail:GetEventSelectors",) + sev + ("ok",)])
    B.edge(tu, "delivers_to", trail_b, (s[0], s[1] + "/S3BucketName"))
    B.edge(tu, "encrypted_by", UIDS["kms:trail"], (s[0], s[1] + "/KmsKeyId"))
    g = GAAD["scanner"]["src"]

    # GuardDuty: every account except prod (CM-LOG-002); audit is the delegated admin
    for acct in sorted(ACCOUNTS):
        if acct == PROD:
            B.empty(acct, R, "guardduty", "ListDetectors", "DetectorIds")
            continue
        did = hx("gd" + acct)[:32]
        B.lcall(acct, R, "guardduty", "ListDetectors", "DetectorIds", did)
        body = {"CreatedAt": "2023-09-15T10:00:00.000Z",
                "Features": [{"Name": n, "Status": "ENABLED", "UpdatedAt": "2025-01-10T12:00:00.000Z"}
                             for n in ("CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS", "S3_DATA_EVENTS")],
                "FindingPublishingFrequency": "SIX_HOURS",
                "ServiceRole": f"arn:aws:iam::{acct}:role/aws-service-role/guardduty.amazonaws.com/AWSServiceRoleForAmazonGuardDuty",
                "Status": "ENABLED", "Tags": {}, "UpdatedAt": "2025-01-10T12:00:00.000Z"}
        s = B.wcall(acct, R, "guardduty", "GetDetector", {"DetectorId": did}, body)
        B.add("AWS::GuardDuty::Detector", acct, R, did, body, s, arn=f"arn:aws:guardduty:{R}:{acct}:detector/{did}",
              name=f"detector ({ACCOUNTS[acct][0]})", tags={},
              labels=[("managed_by:guardduty_admin", "hint", "gd.member_of_admin")] if acct != AUDIT else ())


# ------------------------------------------------------------------ Route 53
def build_dns():
    pub_id, priv_id = "Z0" + hx("zone-pub")[:19].upper(), "Z0" + hx("zone-priv")[:19].upper()
    zones = {}
    for zid, name, private, count in ((pub_id, "example.com.", False, 7), (priv_id, "s3.us-east-1.amazonaws.com.", True, 4)):
        z = {"CallerReference": f"console-{hx(zid)[:8]}", "Config": {"Comment": "" if not private else "S3 via vpce-0a1b for prod",
             "PrivateZone": private}, "Id": f"/hostedzone/{zid}", "Name": name, "ResourceRecordSetCount": count}
        s = B.lcall(SHARED, G, "route53", "ListHostedZones", "HostedZones", z)
        gz = {"HostedZone": z}
        if private:
            gz["VPCs"] = [{"VPCId": VPCS["prod"]["id"], "VPCRegion": R}]
        else:
            gz["DelegationSet"] = {"NameServers": ["ns-1043.awsdns-02.org", "ns-1720.awsdns-23.co.uk", "ns-251.awsdns-31.com",
                                                   "ns-901.awsdns-48.net"]}
        sg_ = B.wcall(SHARED, G, "route53", "GetHostedZone", {"Id": zid}, gz)
        u = B.add("AWS::Route53::HostedZone", SHARED, G, zid, z, s, arn=f"arn:aws:route53:::hostedzone/{zid}", name=name.rstrip("."),
                  supp=[("route53:GetHostedZone",) + sg_ + ("ok",)], tags={}, collector="route53")
        if private:
            B.edge(u, "associated_with", VPCS["prod"]["uid"], (sg_[0], "/VPCs/0/VPCId"),
                   props={"cross_account_association": True, "vpc_owner": PROD})
        zones[zid] = (u, name)
    ns = {"Name": "example.com.", "ResourceRecords": [{"Value": v + "."} for v in ("ns-1043.awsdns-02.org", "ns-1720.awsdns-23.co.uk",
          "ns-251.awsdns-31.com", "ns-901.awsdns-48.net")], "TTL": 172800, "Type": "NS"}
    soa = lambda zn: {"Name": zn, "ResourceRecords": [{"Value": "ns-1043.awsdns-02.org. awsdns-hostmaster.amazon.com. 1 7200 900 1209600 86400"}],
                      "TTL": 900, "Type": "SOA"}
    vdns = next(r for r in B.res.values() if r["uid"] == UIDS["vpce"])["cfg"]["DnsEntries"]
    records = [
        (pub_id, {"AliasTarget": {"DNSName": f"dualstack.{IDS['alb_dns']}.", "EvaluateTargetHealth": True,
                                  "HostedZoneId": "Z35SXDOTRQ7X7K"}, "Name": "app.example.com.", "Type": "A"}, UIDS["alb"], "dns_alias"),
        (pub_id, {"Name": "example.com.", "ResourceRecords": [{"Value": "1 smtp.google.com"}], "TTL": 3600, "Type": "MX"}, None, None),
        (pub_id, ns, None, None),
        (pub_id, soa("example.com."), None, None),
        (pub_id, {"Name": "legacy.example.com.", "ResourceRecords": [{"Value": "3.120.55.21"}], "TTL": 300, "Type": "A"}, "dangling", "dns_points_to"),
        (pub_id, {"Name": "status.example.com.", "ResourceRecords": [{"Value": "example.statuspage.io"}], "TTL": 300, "Type": "CNAME"}, None, None),
        (pub_id, {"Name": "vpn.example.com.", "ResourceRecords": [{"Value": "198.51.100.7"}], "TTL": 300, "Type": "A"}, None, None),
        (priv_id, {"AliasTarget": {"DNSName": vdns[1]["DnsName"] + ".", "EvaluateTargetHealth": False, "HostedZoneId": "Z7HUB22UULQXV"},
                   "Name": "s3.us-east-1.amazonaws.com.", "Type": "A"}, UIDS["vpce"], "dns_alias"),
        (priv_id, {"AliasTarget": {"DNSName": vdns[0]["DnsName"] + ".", "EvaluateTargetHealth": False, "HostedZoneId": "Z7HUB22UULQXV"},
                   "Name": "\\052.s3.us-east-1.amazonaws.com.", "Type": "A"}, UIDS["vpce"], "dns_alias"),
        (priv_id, dict(ns, Name="s3.us-east-1.amazonaws.com."), None, None),
        (priv_id, soa("s3.us-east-1.amazonaws.com."), None, None),
    ]
    for zid, rr, target, rel in records:
        zu, zname = zones[zid]
        s = B.lcall(SHARED, G, "route53", "ListResourceRecordSets", "ResourceRecordSets", rr, {"HostedZoneId": zid})
        pid = f"{zid}_{rr['Name'].rstrip('.')}_{rr['Type']}"
        lab = [("aws_managed", "definitive", "route53.zone_apex_ns_soa")] if rr["Type"] in ("NS", "SOA") else []
        u = B.add("AWS::Route53::RecordSet", SHARED, G, pid, rr, s, id_parts=[zid, rr["Name"], rr["Type"]],
                  name=f"{rr['Name'].rstrip('.')} {rr['Type']}", parent=zu, tags={}, labels=lab, collector="route53")
        B.edge(u, "in_zone", zu, (s[0], s[1]))
        if target == "dangling":
            d = B.ph("cloudmap::IPAddress", "aws", R, "3.120.55.21", "dangling", name="3.120.55.21 (no EIP/ENI in 8/8 accounts)")
            B.edge(u, rel, d, (s[0], s[1] + "/ResourceRecords/0/Value"), basis="inferred", certainty="definite", rule="dns.a_record_unowned_cloud_ip",
                   props={"ip": "3.120.55.21", "range": "EC2 us-east-1 (ip-ranges 2026-11-12)", "searched": "8/8 accounts, 2 regions"})
            B.gap("unresolved_reference", f"{u}#/configuration/ResourceRecords/0/Value", "major", SHARED, G, "AWS::Route53::RecordSet",
                  s[0], {"value": "3.120.55.21", "reason": "dangling: no EIP or ENI owns this address in any scanned account"})
        elif target:
            B.edge(u, rel, target, (s[0], s[1] + "/AliasTarget/DNSName"), basis="inferred", rule="dns.alias_dnsname_match")


# ------------------------------------------------------------------ Organizations + Identity Center
OU = {"sec": ("Security", "ou-a1b2-" + hx("ou-sec")[:8]), "infra": ("Infrastructure", "ou-a1b2-" + hx("ou-infra")[:8]),
      "work": ("Workloads", "ou-a1b2-" + hx("ou-work")[:8]), "sbx": ("Sandbox", "ou-a1b2-" + hx("ou-sbx")[:8])}
ORG_ROWS: dict[str, list] = {"node": [], "policy": [], "target": []}
PENDING: list = []   # edges whose destination is built later


def build_org():
    org_arn = f"arn:aws:organizations::{MGMT}:organization/{ORG}"
    s_org = B.wcall(MGMT, G, "organizations", "DescribeOrganization", {}, {"Organization": {
        "Arn": org_arn, "FeatureSet": "ALL", "Id": ORG, "MasterAccountArn": f"arn:aws:organizations::{MGMT}:account/{ORG}/{MGMT}",
        "MasterAccountId": MGMT, "AvailablePolicyTypes": [{"Status": "ENABLED", "Type": "SERVICE_CONTROL_POLICY"}]}})
    s_root = B.lcall(MGMT, G, "organizations", "ListRoots", "Roots", {
        "Arn": f"arn:aws:organizations::{MGMT}:root/{ORG}/{ROOT}", "Id": ROOT, "Name": "Root",
        "PolicyTypes": [{"Status": "ENABLED", "Type": "SERVICE_CONTROL_POLICY"}, {"Status": "ENABLED", "Type": "RESOURCE_CONTROL_POLICY"}]})
    cid = lambda k: k  # call key placeholder
    ORG_ROWS["node"].append(dict(node_id=ORG, kind="organization", parent_id=None, name=ORG, arn=org_arn, path=f"{ORG}/", depth=0,
                                 uid=None, call=s_org[0], ptr="/Organization"))
    ORG_ROWS["node"].append(dict(node_id=ROOT, kind="root", parent_id=ORG, name="Root",
                                 arn=f"arn:aws:organizations::{MGMT}:root/{ORG}/{ROOT}", path=f"{ORG}/{ROOT}/", depth=1, uid=None,
                                 call=s_root[0], ptr=s_root[1]))
    ou_uid = {}
    for key in ("sec", "infra", "work", "sbx"):
        name, oid = OU[key]
        arn = f"arn:aws:organizations::{MGMT}:ou/{ORG}/{oid}"
        cfg = {"Arn": arn, "Id": oid, "Name": name}
        s = B.lcall(MGMT, G, "organizations", "ListOrganizationalUnitsForParent", "OrganizationalUnits", cfg, {"ParentId": ROOT})
        u = B.add("AWS::Organizations::OrganizationalUnit", MGMT, G, oid, cfg, s, arn=arn, name=name, tags={},
                  attrs={"parent_id": ROOT}, collector="organizations")
        ou_uid[key] = u
        ORG_ROWS["node"].append(dict(node_id=oid, kind="ou", parent_id=ROOT, name=name, arn=arn, path=f"{ORG}/{ROOT}/{oid}/",
                                     depth=2, uid=u, call=s[0], ptr=s[1]))
    acct_uid = {}
    for acct in sorted(ACCOUNTS):
        name, oukey, env, tags = ACCOUNTS[acct]
        parent = OU[oukey][1] if oukey else ROOT
        arn = f"arn:aws:organizations::{MGMT}:account/{ORG}/{acct}"
        extra = f":pii=email:domain=example.com" + (f":env={env}" if env else "")
        cfg = {"Arn": arn, "Email": secret(f"email:{name}", "pii", "org.account_email", "16-31", extra), "Id": acct,
               "JoinedMethod": "CREATED" if acct != MGMT else "CREATED",
               "JoinedTimestamp": "2019-06-01T09:00:00Z" if acct == MGMT else "2023-09-12T08:00:00Z",
               "Name": name, "State": "ACTIVE", "Status": "ACTIVE"}
        s = B.lcall(MGMT, G, "organizations", "ListAccounts", "Accounts", cfg)
        st = B.wcall(MGMT, G, "organizations", "ListTagsForResource", {"ResourceId": acct}, {"Tags": tl(tags)})
        u = B.add("AWS::Organizations::Account", MGMT, G, acct, cfg, s, arn=arn, name=name, tags=tags,
                  supp=[("organizations:ListTagsForResource",) + st + ("ok",)], attrs={"parent_id": parent},
                  collector="organizations", labels=[("is_management", "definitive", "org.master_account_id")] if acct == MGMT else ())
        acct_uid[acct] = u
        ORG_ROWS["node"].append(dict(node_id=acct, kind="account", parent_id=parent, name=name, arn=arn,
                                     path=f"{ORG}/{ROOT}/" + (f"{parent}/" if oukey else "") + f"{acct}/", depth=3 if oukey else 2,
                                     uid=u, call=s[0], ptr=s[1]))
        if oukey:
            B.edge(u, "member_of", ou_uid[oukey], (s[0], s[1]), basis="api")
    # policies
    region_deny = pdoc({"Sid": "DenyOutsideAllowedRegions", "Effect": "Deny",
                        "NotAction": ["a4b:*", "budgets:*", "ce:*", "cloudfront:*", "globalaccelerator:*", "health:*", "iam:*",
                                      "kms:*", "organizations:*", "route53:*", "route53domains:*", "shield:*", "sts:*",
                                      "support:*", "trustedadvisor:*", "waf:*", "wafv2:*"],
                        "Resource": "*", "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1", "us-east-1"]}}})
    pols = [
        ("p-FullAWSAccess", "FullAWSAccess", "SERVICE_CONTROL_POLICY", True, "Allows access to every operation",
         pdoc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
         [(ROOT, "ROOT")] + [(OU[k][1], "ORGANIZATIONAL_UNIT") for k in OU] + [(a, "ACCOUNT") for a in sorted(ACCOUNTS)]),
        ("p-" + hx("region-deny")[:8], "region-deny", "SERVICE_CONTROL_POLICY", False, "Deny all but us-east-1 and eu-west-1",
         region_deny, [(ROOT, "ROOT")]),
        ("p-" + hx("deny-leave-org")[:8], "deny-leave-org", "SERVICE_CONTROL_POLICY", False, "Deny LeaveOrganization",
         pdoc({"Sid": "DenyLeave", "Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"}),
         [(OU["sec"][1], "ORGANIZATIONAL_UNIT"), (OU["infra"][1], "ORGANIZATIONAL_UNIT")]),
        ("p-RCPFullAWSAccess", "RCPFullAWSAccess", "RESOURCE_CONTROL_POLICY", True, "Allows access to every operation",
         pdoc({"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}),
         [(ROOT, "ROOT")] + [(OU[k][1], "ORGANIZATIONAL_UNIT") for k in OU]),
    ]
    for pid, name, ptype, managed, desc, content, targets in pols:
        arn = (f"arn:aws:organizations::aws:policy/{'service_control_policy' if ptype.startswith('SERVICE') else 'resource_control_policy'}/{pid}"
               if managed else f"arn:aws:organizations::{MGMT}:policy/{ORG}/service_control_policy/{pid}")
        cfg = {"Content": json.dumps(content, indent=4), "PolicySummary": {"Arn": arn, "AwsManaged": managed, "Description": desc,
               "Id": pid, "Name": name, "Type": ptype}}
        s = B.wcall(MGMT, G, "organizations", "DescribePolicy", {"PolicyId": pid}, {"Policy": cfg}, ptr="/Policy")
        st = B.wcall(MGMT, G, "organizations", "ListTargetsForPolicy", {"PolicyId": pid},
                     {"Targets": [{"Arn": f"arn:aws:organizations::{MGMT}:{'root' if k == 'ROOT' else 'ou' if k == 'ORGANIZATIONAL_UNIT' else 'account'}/{ORG}/{t}",
                                   "Name": t, "TargetId": t, "Type": k} for t, k in targets]})
        u = B.add("AWS::Organizations::Policy", MGMT, G, pid, cfg, s, arn=arn, name=name, tags={},
                  supp=[("organizations:ListTargetsForPolicy",) + st + ("ok",)], collector="organizations",
                  labels=[("aws_managed", "definitive", "org.policy.aws_managed")] if managed else ())
        ORG_ROWS["policy"].append(dict(policy_id=pid, policy_type=ptype, name=name, aws_managed=int(managed),
                                       content_sha256=canon.sha256_hex(content), uid=u, call=s[0]))
        for i, (t, k) in enumerate(targets):
            ORG_ROWS["target"].append(dict(policy_id=pid, target_id=t, target_kind=k, call=st[0]))
            dst = ou_uid.get(next((kk for kk in OU if OU[kk][1] == t), "")) if k == "ORGANIZATIONAL_UNIT" else acct_uid.get(t)
            if dst:
                B.edge(u, "policy_attached", dst, (st[0], f"/Targets/{i}/TargetId"), props={"policy_type": ptype})
    UIDS.update({"acct:" + a: u for a, u in acct_uid.items()})

    # Identity Center (home region us-east-1, management account)
    ps = {"CreatedDate": "2024-02-01T09:00:00Z", "Description": "Full admin", "Name": "AdministratorAccess",
          "PermissionSetArn": PS_ARN, "SessionDuration": "PT8H"}
    s = B.wcall(MGMT, R, "sso-admin", "DescribePermissionSet", {"InstanceArn": SSO_INSTANCE, "PermissionSetArn": PS_ARN},
                {"PermissionSet": ps}, ptr="/PermissionSet")
    sm = B.wcall(MGMT, R, "sso-admin", "ListManagedPoliciesInPermissionSet", {"InstanceArn": SSO_INSTANCE, "PermissionSetArn": PS_ARN},
                 {"AttachedManagedPolicies": [{"Arn": ADMIN, "Name": "AdministratorAccess"}]})
    si = B.wcall(MGMT, R, "sso-admin", "GetInlinePolicyForPermissionSet", {"InstanceArn": SSO_INSTANCE, "PermissionSetArn": PS_ARN},
                 {"InlinePolicy": ""})
    psu = B.add("AWS::SSO::PermissionSet", MGMT, R, PS_ARN, ps, s, id_parts=[SSO_INSTANCE, PS_ARN], arn=PS_ARN,
                name="AdministratorAccess", tags={}, attrs={"instance_arn": SSO_INSTANCE},
                supp=[("sso-admin:ListManagedPoliciesInPermissionSet",) + sm + ("ok",),
                      ("sso-admin:GetInlinePolicyForPermissionSet",) + si + ("ok",)])
    for acct in (PROD, DEV, SBX):
        a = {"AccountId": acct, "PermissionSetArn": PS_ARN, "PrincipalId": GROUP_ID, "PrincipalType": "GROUP"}
        s = B.lcall(MGMT, R, "sso-admin", "ListAccountAssignments", "AccountAssignments", a,
                    {"AccountId": acct, "InstanceArn": SSO_INSTANCE, "PermissionSetArn": PS_ARN})
        au = B.add("AWS::SSO::Assignment", MGMT, R, f"{GROUP_ID},GROUP,{acct},AWS_ACCOUNT,{PS_ARN},{SSO_INSTANCE}", a, s,
                   id_parts=[SSO_INSTANCE, PS_ARN, acct, "GROUP", GROUP_ID], name=f"contractors -> AdministratorAccess @ {ACCOUNTS[acct][0]}",
                   tags={}, attrs={"principal_name": "contractors", "principal_source": "Okta SCIM"})
        B.edge(au, "assigns", psu, (s[0], s[1] + "/PermissionSetArn"))
        B.edge(au, "sso_target", acct_uid[acct], (s[0], s[1] + "/AccountId"), props={"principal": "GROUP contractors (Okta)"})
        PENDING.append(lambda au=au, acct=acct, s=s: B.edge(au, "provisions", ROLES[f"sso:{acct}"], (s[0], s[1]),
                                                            basis="inferred", rule="sso.reserved_role_name"))


# ------------------------------------------------------------------ eu-west-1 (read, empty) and coverage details
def build_empty_regions():
    for acct in sorted(ACCOUNTS):
        for op, key in (("DescribeVpcs", "Vpcs"), ("DescribeInstances", "Reservations"), ("DescribeSecurityGroups", "SecurityGroups")):
            B._call(acct, "eu-west-1", "ec2", op, None, key)
        B._call(acct, "eu-west-1", "guardduty", "ListDetectors", None, "DetectorIds")


# ================================================================== emit
TYPE_MAP = {  # resource_type: (terraform_type, config_type, owner collector, id_props, set_pointers, volatile_pointers, modeled)
    "AWS::EC2::VPC": ("aws_vpc", "AWS::EC2::VPC", "ec2", ["VpcId"], [], [], 1),
    "cloudmap::EC2::RegionalSettings": ("aws_ebs_encryption_by_default", None, "ec2", ["AccountId", "Region"], [], [], 1),
    "cloudmap::S3::AccountPublicAccessBlock": ("aws_s3_account_public_access_block", None, "s3control", ["AccountId"], [], [], 1),
    "cloudmap::IAM::AccountPasswordPolicy": ("aws_iam_account_password_policy", None, "iam", ["AccountId"], [], [], 1),
    "AWS::EC2::Subnet": ("aws_subnet", "AWS::EC2::Subnet", "ec2", ["SubnetId"], [], ["/configuration/AvailableIpAddressCount"], 1),
    "AWS::EC2::RouteTable": ("aws_route_table", "AWS::EC2::RouteTable", "ec2", ["RouteTableId"], ["/configuration/Routes", "/configuration/Associations"], [], 1),
    "AWS::EC2::InternetGateway": ("aws_internet_gateway", "AWS::EC2::InternetGateway", "ec2", ["InternetGatewayId"], [], [], 1),
    "AWS::EC2::NatGateway": ("aws_nat_gateway", "AWS::EC2::NatGateway", "ec2", ["NatGatewayId"], [], [], 1),
    "AWS::EC2::EIP": ("aws_eip", "AWS::EC2::EIP", "ec2", ["AllocationId"], [], [], 1),
    "AWS::EC2::TransitGateway": ("aws_ec2_transit_gateway", "AWS::EC2::TransitGateway", "ec2", ["TransitGatewayId"], [], [], 1),
    "AWS::EC2::TransitGatewayAttachment": ("aws_ec2_transit_gateway_vpc_attachment", "AWS::EC2::TransitGatewayAttachment", "ec2", ["TransitGatewayAttachmentId"], [], [], 1),
    "AWS::EC2::TransitGatewayRouteTable": ("aws_ec2_transit_gateway_route_table", "AWS::EC2::TransitGatewayRouteTable", "ec2", ["TransitGatewayRouteTableId"], [], [], 1),
    "AWS::EC2::VPCEndpoint": ("aws_vpc_endpoint", "AWS::EC2::VPCEndpoint", "ec2", ["VpcEndpointId"], ["/configuration/SubnetIds", "/configuration/NetworkInterfaceIds"], [], 1),
    "AWS::EC2::SecurityGroup": ("aws_security_group", "AWS::EC2::SecurityGroup", "ec2", ["GroupId"], ["/configuration/IpPermissions", "/configuration/IpPermissionsEgress"], [], 1),
    "AWS::EC2::NetworkAcl": ("aws_network_acl", "AWS::EC2::NetworkAcl", "ec2", ["NetworkAclId"], ["/configuration/Entries"], [], 1),
    "AWS::EC2::VPNConnection": ("aws_vpn_connection", "AWS::EC2::VPNConnection", "ec2", ["VpnConnectionId"], [], ["/configuration/VgwTelemetry"], 1),
    "AWS::EC2::CustomerGateway": ("aws_customer_gateway", "AWS::EC2::CustomerGateway", "ec2", ["CustomerGatewayId"], [], [], 1),
    "AWS::EC2::VPNGateway": ("aws_vpn_gateway", "AWS::EC2::VPNGateway", "ec2", ["VpnGatewayId"], [], [], 1),
    "AWS::EC2::Instance": ("aws_instance", "AWS::EC2::Instance", "ec2", ["InstanceId"], [], ["/configuration/State"], 1),
    "AWS::ElasticLoadBalancingV2::LoadBalancer": ("aws_lb", "AWS::ElasticLoadBalancingV2::LoadBalancer", "elbv2", ["LoadBalancerArn"], [], ["/configuration/State"], 1),
    "AWS::ElasticLoadBalancingV2::Listener": ("aws_lb_listener", "AWS::ElasticLoadBalancingV2::Listener", "elbv2", ["ListenerArn"], [], [], 1),
    "AWS::ElasticLoadBalancingV2::TargetGroup": ("aws_lb_target_group", "AWS::ElasticLoadBalancingV2::TargetGroup", "elbv2", ["TargetGroupArn"], [], ["/supplementary/elbv2:DescribeTargetHealth"], 1),
    "AWS::RDS::DBInstance": ("aws_db_instance", "AWS::RDS::DBInstance", "rds", ["DBInstanceIdentifier"], [], ["/configuration/DBInstanceStatus"], 1),
    "AWS::S3::Bucket": ("aws_s3_bucket", "AWS::S3::Bucket", "s3", ["BucketName"], [], [], 1),
    "AWS::IAM::Role": ("aws_iam_role", "AWS::IAM::Role", "iam", ["RoleName"], ["/configuration/AttachedManagedPolicies", "/configuration/RolePolicyList"], ["/configuration/RoleLastUsed"], 1),
    "AWS::IAM::InstanceProfile": ("aws_iam_instance_profile", None, "iam", ["InstanceProfileName"], [], [], 1),
    "AWS::IAM::OIDCProvider": ("aws_iam_openid_connect_provider", None, "iam", ["Arn"], ["/configuration/ThumbprintList"], [], 1),
    "AWS::IAM::SAMLProvider": ("aws_iam_saml_provider", None, "iam", ["Arn"], [], [], 1),
    "AWS::SSO::PermissionSet": ("aws_ssoadmin_permission_set", None, "sso-admin", ["InstanceArn", "PermissionSetArn"], [], [], 1),
    "AWS::SSO::Assignment": ("aws_ssoadmin_account_assignment", None, "sso-admin", ["InstanceArn", "PermissionSetArn", "TargetId", "PrincipalType", "PrincipalId"], [], [], 1),
    "AWS::Organizations::OrganizationalUnit": ("aws_organizations_organizational_unit", None, "organizations", ["Id"], [], [], 1),
    "AWS::Organizations::Account": ("aws_organizations_account", None, "organizations", ["AccountId"], [], [], 1),
    "AWS::Organizations::Policy": ("aws_organizations_policy", None, "organizations", ["Id"], [], [], 1),
    "AWS::CloudTrail::Trail": ("aws_cloudtrail", "AWS::CloudTrail::Trail", "cloudtrail", ["TrailName"], [], ["/supplementary/cloudtrail:GetTrailStatus"], 1),
    "AWS::GuardDuty::Detector": ("aws_guardduty_detector", "AWS::GuardDuty::Detector", "guardduty", ["Id"], ["/configuration/Features"], ["/configuration/UpdatedAt"], 1),
    "AWS::Route53::HostedZone": ("aws_route53_zone", "AWS::Route53::HostedZone", "route53", ["Id"], [], ["/configuration/ResourceRecordSetCount"], 1),
    "AWS::Route53::RecordSet": ("aws_route53_record", None, "route53", ["HostedZoneId", "Name", "Type"], ["/configuration/ResourceRecords"], [], 1),
    "AWS::NetworkFirewall::Firewall": ("aws_networkfirewall_firewall", "AWS::NetworkFirewall::Firewall", "network-firewall", ["FirewallArn"], [], ["/supplementary/network-firewall:DescribeFirewall#FirewallStatus"], 1),
    "AWS::NetworkFirewall::FirewallPolicy": ("aws_networkfirewall_firewall_policy", "AWS::NetworkFirewall::FirewallPolicy", "network-firewall", ["FirewallPolicyArn"], [], [], 1),
    "AWS::KMS::Key": ("aws_kms_key", "AWS::KMS::Key", "kms", ["KeyId"], [], [], 1),
    # placeholders for principals and addresses outside the inventory (never generated)
    "AWS::Account": (None, None, None, ["AccountId"], [], [], 0),
    "AWS::ServicePrincipal": (None, None, None, ["Service"], [], [], 0),
    "cloudmap::IPAddress": (None, None, None, ["Address"], [], [], 0),
}
EDGE_KINDS = {
    "in_vpc": ("containment", 1, "resource is placed in the VPC"),
    "in_subnet": ("containment", 1, "resource has a network interface or mapping in the subnet"),
    "in_zone": ("containment", 0, "record set belongs to the hosted zone"),
    "listener_of": ("containment", 0, "listener belongs to the load balancer"),
    "attached_to": ("network", 1, "gateway / attachment / route table is attached to the VPC or transit gateway"),
    "attaches": ("network", 1, "transit gateway attachment connects this VPC or VPN"),
    "associated_with": ("network", 1, "route table / NACL / EIP / private zone association"),
    "routes_to": ("network", 1, "route table sends props.destinations to the target"),
    "tgw_associates": ("network", 1, "TGW route table is associated with the attachment"),
    "tgw_propagates": ("network", 0, "attachment propagates its routes into the TGW route table"),
    "connects_to": ("network", 1, "VPN connection terminates on the customer gateway"),
    "uses_sg": ("network", 0, "resource uses the security group"),
    "forwards_to": ("network", 1, "listener forwards to the target group"),
    "targets": ("network", 1, "target group sends traffic to the target"),
    "uses_policy": ("reference", 0, "firewall uses the firewall policy"),
    "perimeter_allows": ("data", 0, "network source satisfies the resource policy perimeter condition"),
    "dns_alias": ("reference", 1, "Route 53 alias record points at the resource"),
    "dns_points_to": ("reference", 1, "Route 53 record value points at the address"),
    "uses_profile": ("identity", 1, "instance runs with the instance profile"),
    "has_role": ("identity", 1, "instance profile carries the role"),
    "can_assume": ("identity", 1, "principal can assume the role (trust policy)"),
    "can_pass_role": ("identity", 1, "role may iam:PassRole the destination role"),
    "provisions": ("identity", 0, "Identity Center assignment provisions the reserved role"),
    "assigns": ("identity", 0, "assignment uses the permission set"),
    "sso_target": ("identity", 1, "assignment grants access in the account"),
    "grants_access": ("data", 1, "resource policy grants the principal access"),
    "data_access": ("data", 1, "identity policy grants access to the data store"),
    "delivers_to": ("data", 0, "trail delivers logs to the bucket"),
    "encrypted_by": ("data", 0, "data is encrypted with the KMS key"),
    "member_of": ("org", 0, "account is a member of the OU"),
    "policy_attached": ("org", 0, "organization policy is attached to the target"),
}
PH_CLASS = {"outside_org": "outside_org", "service_principal": "service_principal", "dangling": "dangling",
            "aws_managed": "aws_managed", "other_account_unscanned": "other_account"}


def jptr_get(obj, ptr):
    if ptr in ("", None):
        return obj
    for tok in ptr.lstrip("/").split("/"):
        tok = tok.replace("~1", "/").replace("~0", "~")
        obj = obj[int(tok)] if isinstance(obj, list) else obj[tok]
    return obj


def len_bucket(n):
    for lim, b in ((0, "0"), (7, "1-7"), (15, "8-15"), (31, "16-31"), (63, "32-63"), (127, "64-127")):
        if n <= lim:
            return b
    return "128+"


# ------------------------------------------------------------------ account- and Region-level settings
SETTINGS_PROFILE = {  # account -> (ebs default encryption, IMDS account defaults, image BPA, snapshot BPA, S3 PAB on)
    MGMT: (False, {}, "unblocked", "unblocked", True),
    LOG: (True, {}, "block-new-sharing", "block-all-sharing", True),
    AUDIT: (True, {}, "block-new-sharing", "block-all-sharing", True),
    NET: (True, {}, "block-new-sharing", "unblocked", True),
    SHARED: (True, {}, "block-new-sharing", "unblocked", True),
    PROD: (True, {"HttpTokens": "required", "HttpPutResponseHopLimit": 2, "HttpEndpoint": "enabled",
                  "InstanceMetadataTags": "disabled"}, "block-new-sharing", "block-all-sharing", True),
    DEV: (False, {}, "unblocked", "unblocked", True),
    SBX: (False, {}, "unblocked", "unblocked", False),
}


def build_settings():
    for acct in sorted(ACCOUNTS):
        ebs, imds, img, snap, pab = SETTINGS_PROFILE[acct]
        name = ACCOUNTS[acct][0]
        cfg = {"EbsEncryptionByDefault": ebs, "EbsDefaultKmsKeyId": f"arn:aws:kms:{R}:{acct}:alias/aws/ebs",
               "ImageBlockPublicAccessState": img, "InstanceMetadataDefaults": imds,
               "SerialConsoleAccessEnabled": False, "SnapshotBlockPublicAccessState": snap}
        src = B.wcall(acct, R, "ec2", "GetEbsEncryptionByDefault", {}, {"EbsEncryptionByDefault": ebs, "SseType": "sse-ebs"})
        supp = [("ec2:GetEbsDefaultKmsKeyId",) + B.wcall(acct, R, "ec2", "GetEbsDefaultKmsKeyId", {},
                                                          {"KmsKeyId": cfg["EbsDefaultKmsKeyId"]}) + ("ok",),
                ("ec2:GetInstanceMetadataDefaults",) + B.wcall(acct, R, "ec2", "GetInstanceMetadataDefaults", {},
                                                                {"AccountLevel": imds}) + ("ok",),
                ("ec2:GetSerialConsoleAccessStatus",) + B.wcall(acct, R, "ec2", "GetSerialConsoleAccessStatus", {},
                                                                 {"SerialConsoleAccessEnabled": False}) + ("ok",),
                ("ec2:GetImageBlockPublicAccessState",) + B.wcall(acct, R, "ec2", "GetImageBlockPublicAccessState", {},
                                                                   {"ImageBlockPublicAccessState": img}) + ("ok",),
                ("ec2:GetSnapshotBlockPublicAccessState",) + B.wcall(acct, R, "ec2", "GetSnapshotBlockPublicAccessState",
                                                                      {}, {"State": snap}) + ("ok",)]
        B.add("cloudmap::EC2::RegionalSettings", acct, R, f"{acct}:{R}", cfg, src, name=f"ec2 settings ({name} {R})",
              tags={}, supp=supp)
        p = {"BlockPublicAcls": pab, "BlockPublicPolicy": pab, "IgnorePublicAcls": pab, "RestrictPublicBuckets": pab}
        s3 = B.wcall(acct, R, "s3control", "GetPublicAccessBlock", {"AccountId": acct}, {"PublicAccessBlockConfiguration": p})
        B.add("cloudmap::S3::AccountPublicAccessBlock", acct, "global", acct, p, s3, name=f"s3 account PAB ({name})", tags={})
        if acct == MGMT:
            pp = {"AllowUsersToChangePassword": True, "ExpirePasswords": True, "HardExpiry": False, "MaxPasswordAge": 90,
                  "MinimumPasswordLength": 14, "PasswordReusePrevention": 24, "RequireLowercaseCharacters": True,
                  "RequireNumbers": True, "RequireSymbols": True, "RequireUppercaseCharacters": True}
            ps = B.wcall(acct, "global", "iam", "GetAccountPasswordPolicy", {}, {"PasswordPolicy": pp}, ptr="/PasswordPolicy")
            B.add("cloudmap::IAM::AccountPasswordPolicy", acct, "global", acct, pp, ps, name=f"password policy ({name})", tags={})
        else:  # NoSuchEntity: no policy is set (recorded explicitly, so "not set" differs from "not collected")
            ps = B.wcall(acct, "global", "iam", "GetAccountPasswordPolicy", {},
                         error=("NoSuchEntity", "absent", "The Password Policy with domain name {} cannot be found."))
            B.add("cloudmap::IAM::AccountPasswordPolicy", acct, "global", acct, {}, ps, name=f"password policy ({name})",
                  tags={}, supp=[("iam:GetAccountPasswordPolicy",) + ps + ("absent",)])


def build_all():
    build_org()  # account uids needed by IAM trust edges
    build_network()
    build_iam()
    for f in PENDING:
        f()
    build_compute()
    build_data()
    build_dns()
    build_settings()
    build_empty_regions()
    # gaps (beyond unresolved references added inline)
    for acct in sorted(ACCOUNTS):
        B.gap("region_unscannable", f"{acct}|*|*", "major", acct, None, None, None,
              {"regions_not_read": [r for r in ALL_REGIONS if r not in REGIONS_READ], "reason": "excluded_by_config",
               "meaning": "unknown, not assumed empty"})
    B.gap("blind_access_denied", "securityhub:GetFindings#/", "minor", AUDIT, R, "AWS::SecurityHub::Hub", None,
          {"error_code": "AccessDeniedException", "detail": "scanner role lacks securityhub:GetFindings in audit"})
    B.gap("partial_capture", f"{SBX}|*|*", "minor", SBX, None, None, None,
          {"reason": "fallback role", "role": f"arn:aws:iam::{SBX}:role/OrganizationAccountAccessRole",
           "session_policies": [AUDITP, VIEW]})
    B.gap("foreign_reference", mkuid("AWS::Account", PARTNER9999, G, PARTNER9999), "major", SHARED, G, "AWS::Account", None,
          {"principal": f"arn:aws:iam::{PARTNER9999}:root", "recon": "UNIDENTIFIED: not named in cloudmap.toml",
           "referenced_by": UIDS["b:artifacts"]})
    B.gap("foreign_reference", mkuid("AWS::Account", NORTHWIND, G, NORTHWIND), "info", DEV, G, "AWS::Account", None,
          {"principal": f"arn:aws:iam::{NORTHWIND}:root", "recon": "NAMED: Northwind MSP (cloudmap.toml)"})
    B.gap("unmodeled_field", "ec2:DescribeVpnConnections#/VpnConnections/0/CustomerGatewayConfiguration", "info", NET, R,
          "AWS::EC2::VPNConnection", None, {"reason": "redacted wholesale (contains the tunnel pre-shared keys)"})


def emit(out: Path):
    build_all()
    # ---- calls: canonical order, ids 1..N
    order = sorted(B.calls, key=lambda k: (k[0], k[1], k[2], k[3], k[4]))
    cid = {k: i for i, k in enumerate(order, start=1)}
    bodies = {}
    for k in order:
        c = B.calls[k]
        if c["body"] is not None:
            txt = canon.dumps(c["body"]).encode()
            bodies.setdefault(hashlib.sha256(txt).hexdigest(), txt)
    bid = {sha: i for i, sha in enumerate(sorted(bodies), start=1)}

    rows: dict[str, list[tuple]] = {}
    add = lambda t, *r: rows.setdefault(t, []).append(r)

    for k in order:
        c = B.calls[k]
        i = cid[k]
        sha = hashlib.sha256(canon.dumps(c["body"]).encode()).hexdigest() if c["body"] is not None else None
        err = c["error"]
        svc = c["svc"]
        add("api_call", i, "aws", ORG, c["acct"], PART, ORG, c["region"], svc, c["op"],
            f"{IAM_PREFIX.get(svc, svc)}:{c['op']}", PROTOCOL[svc], canon.dumps(c["params"]), None, None, 0,
            (404 if err else 200), "req-" + hx("req" + str(k))[:24], ("error" if err else "ok"), err[0] if err else None,
            err[1] if err else None, err[2] if err else None, None, None, 0, STARTED[:-1].replace("08:00:00", "08:0%d:%02d" % (i // 60 % 10, i % 60)) + "Z",
            40 + i % 37, ("empty" if err else ("wire_json" if PROTOCOL[svc] in ("json", "rest-json") else "parsed_xml")),
            bid[sha] if sha else None, None, None, svc, "0.1.0-poc")
        if c["body"] is not None:
            for ptr, m in find_markers(c["body"]):
                add("redaction", i, "body", ptr, m["rule_id"], m["kind"], m["fp"], m["len_bucket"])
    for sha in sorted(bodies):
        txt = bodies[sha]
        if len(txt) >= 512:
            add("body", bid[sha], sha, len(txt), "zlib", zlib.compress(txt, 6))
        else:
            add("body", bid[sha], sha, len(txt), "identity", txt)

    # ---- resources
    rec_by_type: dict[tuple, int] = {}
    for uid in sorted(B.res):
        r = B.res[uid]
        supp = {}
        if r["capture"] == "recorded":
            for role_, ck, ptr, status in r["supp"]:
                if status == "ok":
                    supp[role_] = {"status": "ok", "value": copy.deepcopy(jptr_get(B.calls[ck]["body"], ptr))}
                else:
                    supp[role_] = {"status": status, "error_code": B.calls[ck]["error"][0]}
            cfg = copy.deepcopy(r["cfg"])
            tags = r["tags"] if r["tags"] is not None else {}
        else:
            cfg, tags = None, None
        whole = {"configuration": cfg, "supplementary": supp, "tags": tags}
        cfg_sha = canon.sha256_hex(whole)
        stable = copy.deepcopy(whole)
        for vp in TYPE_MAP[r["rtype"]][5]:
            parts = vp.lstrip("/").split("/")
            o = stable
            for p in parts[:-1]:
                o = o.get(p) if isinstance(o, dict) else None
                if o is None:
                    break
            if isinstance(o, dict):
                o.pop(parts[-1], None)
        src_cid = cid[r["src"][0]] if r["src"] else None
        add("resource", uid, "aws", ORG, PART, r["acct"], ORG, r["region"], r["rtype"], canon.dumps(r["id_parts"]), r["pid"],
            r["arn"], r["unique_id"], r["name"], r["parent"], r["capture"], r["reason"], "unknown",
            canon.dumps([f"collector:{r['collector']}"] if r["src"] else ["link"]),
            canon.dumps(cfg) if cfg is not None else None, canon.dumps(supp), canon.dumps(tags) if tags is not None else None,
            r["az"], AZ_ID.get(r["az"]) if r["az"] else None, r["created"], CAPTURED, cfg_sha, canon.sha256_hex(stable),
            r["collector"], "0.1.0-poc" if r["src"] else None, src_cid, r["src"][1] if r["src"] else None)
        if r["src"]:
            add("resource_evidence", uid, "primary", src_cid, r["src"][1], "ok", None)
            for role_, ck, ptr, status in r["supp"]:
                add("resource_evidence", uid, role_, cid[ck], ptr, status, B.calls[ck]["error"][0] if status != "ok" else None)
            for col, base in (("configuration", r["src"]), ):
                for ptr, m in find_markers(cfg, "/configuration"):
                    add("field_status", uid, ptr, "redacted", src_cid, canon.dumps({"kind": m["kind"], "rule": m["rule_id"]}))
            for role_, ck, ptr, status in r["supp"]:
                if status == "ok":
                    rp = "/supplementary/" + role_.replace("~", "~0").replace("/", "~1") + "/value"
                    for p2, m in find_markers(supp[role_]["value"], rp):
                        add("field_status", uid, p2, "redacted", cid[ck], canon.dumps({"kind": m["kind"], "rule": m["rule_id"]}))
            rec_by_type[(r["acct"], r["region"], r["collector"], r["rtype"])] = rec_by_type.get(
                (r["acct"], r["region"], r["collector"], r["rtype"]), 0) + 1
    for uid, ptr, kind, ck, detail in B.field_status:
        add("field_status", uid, ptr, kind, cid[ck], canon.dumps(detail))
    for uid, key, val in sorted(B.attrs):
        add("attr", uid, key, val)
    for uid, lab, strength, rule, src in B.labels:
        add("label", uid, lab, strength, rule, canon.dumps({"call_id": cid[src[0]], "pointer": src[1], "rule_version": 1,
                                                            "source": "unverified"}))

    # ---- edges
    for (s, rel, d), e in sorted(B.edges.items()):
        rd = B.res[d]
        dcls = "in_inventory" if rd["capture"] == "recorded" else PH_CLASS[rd["reason"]]
        sa, da = B.res[s]["acct"], rd["acct"]
        cross = int(sa != da and da != "aws" and sa != "aws")
        sides = e["sides"]
        conf = "both" if {"src", "dst"} <= sides else ("src" if "src" in sides else "dst" if "dst" in sides else "none")
        add("edge", s, rel, d, e["basis"], e["certainty"], dcls, cross, conf, canon.dumps(e["props"]) if e["props"] else None)
        evs = sorted({(cid[ck], ptr, side, rule or "") for ck, ptr, side, rule in e["ev"]})
        for n, (c, ptr, side, rule) in enumerate(evs, start=1):
            add("edge_evidence", s, rel, d, n, side, c, ptr, rule or None)

    # ---- organization
    for n in ORG_ROWS["node"]:
        add("org_node", n["node_id"], n["kind"], n["parent_id"], n["name"], n["arn"], n["path"], n["depth"], n["uid"],
            cid[n["call"]], n["ptr"])
    for p in ORG_ROWS["policy"]:
        add("org_policy", p["policy_id"], p["policy_type"], p["name"], p["aws_managed"], "ok", p["content_sha256"], p["uid"], cid[p["call"]])
    for t in ORG_ROWS["target"]:
        add("org_policy_target", t["policy_id"], t["target_id"], t["target_kind"], cid[t["call"]])
    for sp in ("guardduty.amazonaws.com", "securityhub.amazonaws.com"):
        add("org_delegated_admin", AUDIT, sp, "2023-09-15T10:00:00Z", None)
    for sp in ("cloudtrail.amazonaws.com", "guardduty.amazonaws.com", "member.org.stacksets.cloudformation.amazonaws.com",
               "ram.amazonaws.com", "securityhub.amazonaws.com", "sso.amazonaws.com"):
        add("org_trusted_service", sp, "2023-09-12T08:30:00Z", None)
    add("landing_zone_evidence", "hand_built", "no_control_tower_artifacts", "org", "hint", None, None,
        canon.dumps({"checked": ["AWSControlTowerExecution role", "aws-controltower-* stacks", "LZA config"], "found": []}))
    add("landing_zone_evidence", "hand_built", "console_created_resources", "org", "hint", None, None,
        canon.dumps({"note": "no CloudFormation/Terraform tags on network resources"}))

    for acct in sorted(ACCOUNTS):
        name, oukey, env, tags = ACCOUNTS[acct]
        parent = OU[oukey][1] if oukey else ROOT
        email = jptr_get(B.calls[B.res[UIDS['acct:' + acct]]["src"][0]]["body"], B.res[UIDS['acct:' + acct]]["src"][1])["Email"]
        m = parse_marker(email)
        path = f"{ORG}/{ROOT}/" + (f"{parent}/" if oukey else "") + f"{acct}/"
        add("account", acct, PART, ORG, "aws", ORG, name, m["fp"], "example.com", env, "ACTIVE", "CREATED",
            "2019-06-01T09:00:00Z" if acct == MGMT else "2023-09-12T08:00:00Z", parent, canon.dumps([path]),
            int(acct == MGMT), int(acct == AUDIT), 1, "ok", canon.dumps(tags), UIDS["acct:" + acct])
        for region in ALL_REGIONS:
            read = region in REGIONS_READ
            pred = "EXEMPT" if acct == MGMT else ("ALLOW" if read else "DENY")
            add("region_status", acct, PART, ORG, region, "ENABLED_BY_DEFAULT", "account:ListRegions", int(read),
                None if acct == MGMT else int(not read), pred, None if acct == MGMT else hx("chain" + acct)[:64],
                0, 0, 0, None, "not_probed" if not read else "ok", None, None, None,
                "full" if read else "skipped_config", None)
        sbx = acct == SBX
        role_arn = f"arn:aws:iam::{acct}:role/" + ("OrganizationAccountAccessRole" if sbx else "cloudmap-reader")
        add("access_path", acct, PART, ORG, role_arn, 2, "mgmt_role" if sbx else "hub", "ok", None, None, None, None, None,
            R, "cloudmap-" + SCAN_ID[:8], hx("sessionpolicy")[:64] if sbx else None, None, "absent" if sbx else "CURRENT/SUCCEEDED",
            None if sbx else "1.0.0", "none", STARTED, STARTED, 1, None,
            "partial_capture" if sbx else None, f"{acct}|*|*" if sbx else None)
        add("access_session", acct, PART, ORG, 0, "mgmt" if sbx else "acct", role_arn, "cloudmap-" + SCAN_ID[:8],
            "ASIA" + hx("akid" + acct)[:16].upper(), STARTED, "2026-11-19T09:00:00Z", f"sts.{R}.amazonaws.com",
            hx("stsreq" + acct)[:8] + "-1111-4222-8333-" + hx("stsreq" + acct)[8:20], 14, None)
        add("source_capability", acct, PART, ORG, R, "resource_explorer", "not_enabled", None, 0, 0.0, None)
        add("source_capability", acct, PART, ORG, R, "tagging_api", "available", "lower_bound", 1, 0.0, None)

    # ---- coverage from the calls
    opcov: dict[tuple, list] = {}
    for k in order:
        c = B.calls[k]
        o = opcov.setdefault((c["acct"], c["region"], c["svc"], c["op"]), [0, 0, 0, None, False])
        o[0] += 1
        o[1] += 1
        empty_list = c["list_key"] and not c["body"][c["list_key"]]
        if c["error"] and c["error"][1] != "absent":
            o[2] += 1
            o[3] = o[3] or c["error"][0]
        o[4] = o[4] or not empty_list
    for (a, rg, svc, op), (calls, pages, errs, code, nonempty) in sorted(opcov.items()):
        add("operation_coverage", a, PART, ORG, rg, svc, op, "ok" if nonempty else "ok_empty", calls, pages, errs, code, None)
    seen = set()
    for (a, rg, col, rt), n in sorted(rec_by_type.items()):
        add("collection_attempt", a, PART, ORG, rg, col, rt, "ok", n, n, n, 0, 0, 0, 0, 0, None, None, None, None, None, None,
            STARTED, 1200, None, None)
        seen.add((a, rg, col, rt))
    for acct in sorted(ACCOUNTS):
        for rt, col in (("AWS::EC2::VPC", "ec2"), ("AWS::EC2::Instance", "ec2"), ("AWS::EC2::SecurityGroup", "ec2"),
                        ("AWS::GuardDuty::Detector", "guardduty")):
            if (acct, "eu-west-1", col, rt) not in seen:
                add("collection_attempt", acct, PART, ORG, "eu-west-1", col, rt, "ok_empty", 0, 1, 1, 0, 0, 0, 0, 0, None, None,
                    None, None, None, None, STARTED, 300, None, None)
        if (acct, R, "guardduty", "AWS::GuardDuty::Detector") not in seen:
            add("collection_attempt", acct, PART, ORG, R, "guardduty", "AWS::GuardDuty::Detector", "not_enabled", 0, 1, 1, 0, 0,
                0, 0, 0, None, "guardduty:ListDetectors returned no detector", None, None, None, None, STARTED, 150, None, None)
        for region in ALL_REGIONS:
            if region not in REGIONS_READ:
                add("collection_attempt", acct, PART, ORG, region, "*", "*", "skipped", None, None, None, 0, 0, 0, 0, 0, None, None,
                    None, None, "excluded_by_config", None, None, None, None, None)
    add("collection_attempt", AUDIT, PART, ORG, R, "securityhub", "AWS::SecurityHub::Finding", "access_denied", None, None, 1, 0, 0,
        0, 0, 0, "AccessDeniedException", "not authorized to perform: securityhub:GetFindings", "identity-based", None, None,
        None, STARTED, 90, None, None)

    for g in B.gaps:
        add("gap", g["kind"], g["subject"], g["acct"], PART, ORG, g["region"], g["rtype"], g["severity"],
            cid[g["call"]] if g["call"] else None, canon.dumps(g["detail"]) if g["detail"] is not None else None)

    # ---- self-description
    for rt, (tf, cfgt, owner, idp, setp, volp, modeled) in sorted(TYPE_MAP.items()):
        add("type_map", rt, modeled, "cfn:primaryIdentifier" if modeled else "cloudmap:placeholder", canon.dumps(idp),
            "direct" if modeled else "none", cfgt, rt if modeled else None, None, None, None, tf, rt if modeled else None,
            rt.lower().replace("::", "_") if modeled else None, owner, canon.dumps(setp), canon.dumps(volp))
    for rel, (cat, trav, desc) in sorted(EDGE_KINDS.items()):
        add("edge_kind", rel, cat, trav, desc)

    add("scan", SCAN_ID, "acme", PART, ORG, "aws", ORG, "organization", "complete", STARTED, FINISHED, AUDIT,
        "hmac-sha256:k1:" + hx("caller")[:32], f"arn:aws:iam::{AUDIT}:role/cloudmap-scanner", None, hx("plan")[:64],
        hx("scanner-policy")[:64], hx("cloudmap.toml")[:64],
        canon.dumps({"botocore": "1.44.6", "cloudmap": "0.1.0-poc", "python": "3.12", "sqlite": "3.45.1"}),
        canon.dumps({"argv": ["cloudmap", "scan", "--org", "--regions", "us-east-1,eu-west-1", "--deterministic"]}),
        None, 0.0, 0, canon.dumps(["regions_partial: 2 of 17 enabled regions read", "fallback_role: sandbox-1"]))
    for k, v in (("format", "cloudmap-inventory"), ("schema_version", "1.0"), ("min_reader_version", "1.0"),
                 ("canon", canon.CANON_ID), ("scan_id", SCAN_ID), ("org_key", "acme"), ("fp_key_id", KID),
                 ("redaction_policy_version", "1"), ("marker_format", "cmap:redacted:v1:<kind>:hmac-sha256:<kid>:<32hex>:len=<bucket>:rule=<rule_id>"),
                 ("generator", "poc/inventory/build_sample.py"), ("view_scan_id", "scan-20261119-0812")):
        add("meta", k, v)

    # ---- write (rows in primary-key order, indexes after data, then seal keys)
    tmp = out.with_name(out.name + ".building")
    for p in (tmp,):
        if p.exists():
            p.unlink()
    con = sqlite3.connect(tmp, isolation_level=None)
    con.execute("PRAGMA page_size=4096")
    con.execute("PRAGMA auto_vacuum=NONE")
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA application_id=1129136464")
    con.execute("PRAGMA user_version=1000")
    con.execute("BEGIN")
    for ddl in proto.TABLE_DDL:
        con.execute(ddl)
    for t in proto.REG:
        rs = rows.get(t["name"], [])
        if not rs:
            continue
        cols = t["cols"]
        assert all(len(r) == len(cols) for r in rs), (t["name"], len(cols), {len(r) for r in rs})
        pk_idx = [cols.index(c) for c in t["pk"]]
        rs = sorted(rs, key=lambda r: tuple((0, "") if r[i] is None else (1, r[i]) for i in pk_idx))
        con.executemany(f"INSERT INTO {t['name']} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", rs)
    con.execute("COMMIT")
    con.execute("BEGIN")
    for ddl in proto.INDEX_DDL:
        con.execute(ddl)
    con.execute("COMMIT")
    content, digests, counts = proto.table_digests(con)
    state = hashlib.sha256()
    for uid, cs in con.execute("SELECT uid, config_sha256 FROM resource ORDER BY uid"):
        state.update(f"{uid}\t{cs}\n".encode())
    chain = canon.sha256_hex({"prev": None, "content_sha256": content, "scan_id": SCAN_ID})
    con.execute("BEGIN")
    for k, v in (("content_sha256", content), ("table_sha256", canon.dumps(digests)), ("state_sha256", state.hexdigest()),
                 ("row_counts", canon.dumps(counts)), ("chain_sha256", chain), ("prev_content_sha256", ""),
                 ("sealed_by_sqlite", sqlite3.sqlite_version)):
        con.execute("INSERT INTO meta(key, value) VALUES (?, ?)", (k, v))
    con.execute("COMMIT")
    con.close()
    os.replace(tmp, out)
    return {"content_sha256": content, "counts": counts}


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE / "sample.cmap.sqlite"
    r = emit(out)
    print(json.dumps({"out": str(out), "content_sha256": r["content_sha256"],
                      "resources": r["counts"]["resource"], "edges": r["counts"]["edge"],
                      "api_calls": r["counts"]["api_call"], "redactions": r["counts"]["redaction"]}))
