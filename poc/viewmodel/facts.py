"""Facts: an indexed, read-only view of one cloudmap inventory, read only through POC/inventory/reader.py.

Everything the view-model builder, the rules and the resolver know about the estate comes from here.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "inventory"))
from reader import open_inventory  # noqa: E402

import catalog  # noqa: E402
import policy as pol  # noqa: E402

EC2_ID = re.compile(r"^[a-z]+(?:-[a-z]+)*-[0-9a-f]{8,17}$")


def slug(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", str(s)).strip("-").lower()
    return s or "x"


def net(c):
    try:
        return ipaddress.ip_network(c, strict=False)
    except (ValueError, TypeError):
        return None


def covers(outer, inner) -> bool:
    a, b = net(outer), net(inner)
    return bool(a and b and a.version == b.version and b.subnet_of(a))


def overlaps(x, y) -> bool:
    a, b = net(x), net(y)
    return bool(a and b and a.version == b.version and a.overlaps(b))


def is_private(c) -> bool:
    return any(covers(p, c) for p in catalog.PRIVATE_NETS)


def is_doc(c) -> bool:
    return any(covers(p, c) for p in catalog.DOC_NETS)


class Facts:
    def __init__(self, path, ip_ranges=None):
        self.inv = inv = open_inventory(path)
        self.meta = inv.meta()
        self.scan = inv.scan()
        self.org = inv.org()
        self.accounts = {a["account_id"]: a for a in inv.accounts()}
        self.res = {}
        self.by_type = defaultdict(list)
        for r in inv.resources():
            self.res[r["uid"]] = r
            self.by_type[r["resource_type"]].append(r)
        self.rowid = {row["uid"]: row["rowid"] for row in inv._q("SELECT rowid, uid FROM resource")}
        self.org_rowid = {row["node_id"]: row["rowid"] for row in inv._q("SELECT rowid, node_id FROM org_node")}
        self.acct_rowid = {row["account_id"]: row["rowid"] for row in inv._q("SELECT rowid, account_id FROM account")}
        self.pid = {}
        for r in self.res.values():
            self.pid.setdefault((r["resource_type"], r["primary_id"]), r)
            self.pid.setdefault(("*", r["primary_id"]), r)
        self.edges = inv.edges()
        self.out = defaultdict(list)
        self.inn = defaultdict(list)
        for e in self.edges:
            self.out[e["src_uid"]].append(e)
            self.inn[e["dst_uid"]].append(e)
        self.labels = defaultdict(set)
        for row in inv._q("SELECT uid, label FROM label ORDER BY uid, label"):
            self.labels[row["uid"]].add(row["label"])
        self.attr = defaultdict(lambda: defaultdict(list))
        for row in inv._q("SELECT uid, key, value FROM attr ORDER BY uid, key, value"):
            self.attr[row["uid"]][row["key"]].append(row["value"])
        self.gaps = inv.gaps()
        self.attempts = inv.coverage()
        self.op_cov = [dict(r) for r in inv._q("SELECT * FROM operation_coverage ORDER BY 1, 4, 5, 6")]
        self.region_status = [dict(r) for r in inv._q("SELECT * FROM region_status ORDER BY account_id, region")]
        self.access_path = [dict(r) for r in inv._q("SELECT * FROM access_path ORDER BY account_id, hop")]
        self.egress_events = inv._q("SELECT count(*) FROM egress_event")[0][0]
        # the scanner's standard access role is the most common role name on the access paths; any other role used to
        # reach an account is a fallback (e.g. OrganizationAccountAccessRole downscoped by session policies)
        names = sorted(p["role_arn"].split("/")[-1] for p in self.access_path if p["role_arn"])
        self.access_role_name = max(sorted(set(names)), key=names.count) if names else None
        self.access_roles = {p["role_arn"] for p in self.access_path if p["role_arn"] and p["role_arn"].split("/")[-1] == self.access_role_name}
        self.fallback_paths = [p for p in self.access_path if p["role_arn"] and p["role_arn"] not in self.access_roles
                               and p["status"] == "ok"]
        self.edge_ops = sorted({f"{r['service']}:{r['operation']}" for r in inv._q(
            "SELECT DISTINCT a.service, a.operation FROM edge_evidence ev JOIN api_call a ON a.call_id = ev.call_id")})
        self.ip_ranges = None
        if ip_ranges:
            d = json.loads(Path(ip_ranges).read_text())
            self.ip_ranges = {"date": d.get("createDate", "")[:10],
                              "prefixes": sorted(((p["ip_prefix"], p["service"], p["region"]) for p in d.get("prefixes", [])
                                                  if p.get("service") != "AMAZON"), key=lambda x: (x[0], x[1], x[2]))}
        self._index_network()

    # ------------------------------------------------------------------ generic helpers
    def t(self, rtype):
        return self.by_type.get(rtype, [])

    def name(self, r) -> str:
        return (r or {}).get("name") or (r or {}).get("primary_id") or "?"

    def acct_name(self, acct) -> str:
        a = self.accounts.get(acct)
        return a["name"] if a else acct

    def cfg(self, r) -> dict:
        return (r or {}).get("configuration") or {}

    def supp(self, r, key) -> dict | None:
        s = ((r or {}).get("supplementary") or {}).get(key)
        if s and s.get("status") == "ok":
            return s.get("value")
        return None

    def get_ec2(self, rtype, pid):
        return self.pid.get((rtype, pid))

    def org_id(self) -> str:
        return self.scan.get("org_id") or self.org.get("id") or ""

    def mgmt_account(self):
        for a in self.accounts.values():
            if a["is_management"]:
                return a["account_id"]
        return None

    def ou_chain(self, acct_or_ou) -> list[str]:
        """[root, ou..., target] ids, from org_node paths."""
        nodes = {n["node_id"]: n for n in self.inv._q("SELECT node_id, path FROM org_node")}
        n = nodes.get(acct_or_ou)
        if not n:
            return []
        return [x for x in n["path"].split("/") if x][1:]

    def policies_on(self, target, kind) -> list[dict]:
        return [p for p in self.org["policies"] if p["kind"] == kind and any(t["target_id"] == target for t in p["targets"])]

    def chain_docs(self, target, kind, include_target=True):
        chain = self.ou_chain(target)
        if not include_target:
            chain = chain[:-1]
        return [(lvl, self.policies_on(lvl, kind)) for lvl in chain]

    def label_of(self, uid, prefix) -> list[str]:
        return sorted(lb for lb in self.labels.get(uid, ()) if lb.startswith(prefix))

    # ------------------------------------------------------------------ IAM
    def role_docs(self, role) -> list[tuple[str, dict]]:
        c = self.cfg(role)
        docs = []
        for p in c.get("AttachedManagedPolicies", []) or []:
            arn = p.get("PolicyArn")
            if arn in catalog.MANAGED_POLICIES:
                docs.append((p.get("PolicyName") or arn, catalog.MANAGED_POLICIES[arn]))
            else:
                mp = self.pid.get(("AWS::IAM::ManagedPolicy", arn))
                if mp:
                    docs.append((p.get("PolicyName") or arn, self.cfg(mp).get("PolicyDocument") or {}))
                else:
                    docs.append((p.get("PolicyName") or arn, None))     # unknown content
        for p in c.get("RolePolicyList", []) or []:
            docs.append((p.get("PolicyName"), p.get("PolicyDocument")))
        return docs

    def ps_docs(self, ps) -> list[tuple[str, dict]]:
        docs = []
        mp = self.supp(ps, "sso-admin:ListManagedPoliciesInPermissionSet") or {}
        for p in mp.get("AttachedManagedPolicies", []) or []:
            arn = p.get("Arn")
            docs.append((p.get("Name") or arn, catalog.MANAGED_POLICIES.get(arn)))
        inl = (self.supp(ps, "sso-admin:GetInlinePolicyForPermissionSet") or {}).get("InlinePolicy")
        if inl:
            docs.append(("inline", inl))
        return docs

    def privilege(self, docs) -> tuple[str, str]:
        """('admin'|'write'|'read'|'unknown', why) for a list of (name, doc)."""
        known = [(n, d) for n, d in docs if d is not None]
        unknown = [n for n, d in docs if d is None]
        allow_all = power = passrole_any = False
        write = read = False
        for n, d in known:
            for st in pol.parse_doc(d)["Statement"]:
                if st.get("Effect") != "Allow":
                    continue
                res_all = "*" in pol.as_list(st.get("Resource", "*"))
                acts = pol.as_list(st.get("Action"))
                if "Action" in st and "*" in acts and res_all and not st.get("Condition"):
                    allow_all = True
                if "NotAction" in st and res_all:
                    na = [a.lower() for a in pol.as_list(st["NotAction"])]
                    if "iam:*" in na:
                        power = True
                    else:
                        allow_all = True
                if any(pol.wild(a, "iam:PassRole") for a in acts) and res_all:
                    passrole_any = True
                for a in acts:
                    verb = a.split(":")[-1]
                    if verb == "*" or not re.match(r"^(Get|List|Describe|BatchGet|Search|Lookup|View|Head)", verb):
                        write = True
                    else:
                        read = True
        if allow_all:
            return "admin", "Allow * on *"
        if power and passrole_any:
            return "admin", "PowerUser-style NotAction iam:* plus iam:PassRole on * (role escalation)"
        if power:
            return "write", "everything except IAM"
        if write:
            return "write", "write actions"
        if read:
            return "read", "read-only actions"
        if unknown:
            return "unknown", "policy contents not in the inventory: " + ", ".join(unknown)
        return "read", "no permissions"

    def role_privilege(self, role):
        return self.privilege(self.role_docs(role))

    def actions_privilege(self, actions) -> str:
        acts = pol.as_list(actions)
        if any(a == "*" or a.endswith(":*") for a in acts):
            return "admin"
        if any(not re.match(r"^[a-z0-9-]+:(Get|List|Describe|Head)", a) for a in acts):
            return "write"
        return "read"

    def trust_statements(self, role):
        return pol.parse_doc(self.cfg(role).get("AssumeRolePolicyDocument"))["Statement"]

    # ------------------------------------------------------------------ S3
    def bucket_policy(self, b) -> dict | None:
        v = self.supp(b, "s3:GetBucketPolicy")
        if not v or not v.get("Policy"):
            return None
        return pol.parse_doc(v["Policy"])

    def bucket_tags(self, b) -> dict:
        v = self.supp(b, "s3:GetBucketTagging") or {}
        return {t["Key"]: t["Value"] for t in v.get("TagSet", [])}

    def bucket_encryption(self, b) -> str:
        v = self.supp(b, "s3:GetBucketEncryption")
        if not v:
            return "unknown"
        rules = (v.get("ServerSideEncryptionConfiguration") or {}).get("Rules", [])
        algs = [r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") for r in rules]
        return "SSE-KMS" if "aws:kms" in algs else ("SSE-S3" if "AES256" in algs else "none")

    # ------------------------------------------------------------------ network index
    def _index_network(self):
        self.vpc = {self.cfg(r).get("VpcId") or r["primary_id"]: r for r in self.t("AWS::EC2::VPC")}
        self.subnet = {r["primary_id"]: r for r in self.t("AWS::EC2::Subnet")}
        self.rtb = {r["primary_id"]: r for r in self.t("AWS::EC2::RouteTable")}
        self.sg = {r["primary_id"]: r for r in self.t("AWS::EC2::SecurityGroup")}
        self.igw = {r["primary_id"]: r for r in self.t("AWS::EC2::InternetGateway")}
        self.nat = {r["primary_id"]: r for r in self.t("AWS::EC2::NatGateway")}
        self.vpce = {r["primary_id"]: r for r in self.t("AWS::EC2::VPCEndpoint")}
        self.tgw = {r["primary_id"]: r for r in self.t("AWS::EC2::TransitGateway")}
        self.tgw_att = {r["primary_id"]: r for r in self.t("AWS::EC2::TransitGatewayAttachment")}
        self.tgw_rt = {r["primary_id"]: r for r in self.t("AWS::EC2::TransitGatewayRouteTable")}
        self.vpn = {r["primary_id"]: r for r in self.t("AWS::EC2::VPNConnection")}
        self.cgw = {r["primary_id"]: r for r in self.t("AWS::EC2::CustomerGateway")}
        self.eip = {r["primary_id"]: r for r in self.t("AWS::EC2::EIP")}
        self.subnet_rt = {}
        self.main_rt = {}
        for rid, rt in sorted(self.rtb.items()):
            for a in self.cfg(rt).get("Associations", []) or []:
                if a.get("Main"):
                    self.main_rt[self.cfg(rt).get("VpcId")] = rid
                elif a.get("SubnetId"):
                    self.subnet_rt[a["SubnetId"]] = rid

    def vpc_of(self, r):
        c = self.cfg(r)
        v = c.get("VpcId") or (c.get("DBSubnetGroup") or {}).get("VpcId")
        if not v:
            vs = self.attr.get(r["uid"], {}).get("vpc_id")
            v = vs[0] if vs else None
        if not v and r["resource_type"] == "AWS::EC2::InternetGateway":
            att = [a.get("VpcId") for a in c.get("Attachments", []) or [] if a.get("State") in ("available", "attached")]
            v = att[0] if att else None
        if not v and r["resource_type"] == "AWS::EC2::TransitGatewayAttachment" and c.get("ResourceType") == "vpc":
            v = c.get("ResourceId")
        return v

    def subnets_of(self, r) -> list[str]:
        c = self.cfg(r)
        t = r["resource_type"]
        if t == "AWS::EC2::Instance":
            return [c["SubnetId"]] if c.get("SubnetId") else []
        if t == "AWS::ElasticLoadBalancingV2::LoadBalancer":
            return [z["SubnetId"] for z in c.get("AvailabilityZones", []) or [] if z.get("SubnetId")]
        if t == "AWS::RDS::DBInstance":
            return [s["SubnetIdentifier"] for s in (c.get("DBSubnetGroup") or {}).get("Subnets", []) or []]
        if t == "AWS::EC2::VPCEndpoint":
            return list(c.get("SubnetIds", []) or [])
        if t == "AWS::EC2::NatGateway":
            return [c["SubnetId"]] if c.get("SubnetId") else []
        if t == "AWS::NetworkFirewall::Firewall":
            return [m["SubnetId"] for m in c.get("SubnetMappings", []) or []]
        if t == "AWS::EC2::TransitGatewayAttachment":
            v = self.supp(r, "ec2:DescribeTransitGatewayVpcAttachments") or {}
            return list(v.get("SubnetIds", []) or [])
        return []

    def sgs_of(self, r) -> list[str]:
        c = self.cfg(r)
        t = r["resource_type"]
        out = []
        if t == "AWS::EC2::Instance":
            for ni in c.get("NetworkInterfaces", []) or []:
                out += [g["GroupId"] for g in ni.get("Groups", []) or []]
            out += [g["GroupId"] for g in c.get("SecurityGroups", []) or []]
        elif t == "AWS::ElasticLoadBalancingV2::LoadBalancer":
            out = list(c.get("SecurityGroups", []) or [])
        elif t == "AWS::RDS::DBInstance":
            out = [g["VpcSecurityGroupId"] for g in c.get("VpcSecurityGroups", []) or []]
        elif t == "AWS::EC2::VPCEndpoint":
            out = [g["GroupId"] for g in c.get("Groups", []) or []]
        out += [self.res[e["dst_uid"]]["primary_id"] for e in self.out.get(r["uid"], []) if e["rel"] == "uses_sg"
                and e["dst_uid"] in self.res]
        return sorted(set(out))

    def sg_rules(self, sg_id, egress=False) -> list[dict]:
        sg = self.sg.get(sg_id)
        if not sg:
            return []
        v = self.supp(sg, "ec2:DescribeSecurityGroupRules")
        out = []
        if v:
            for r in v.get("SecurityGroupRules", []):
                if bool(r.get("IsEgress")) != egress:
                    continue
                out.append({"proto": r.get("IpProtocol"), "from": r.get("FromPort"), "to": r.get("ToPort"),
                            "cidr": r.get("CidrIpv4") or r.get("CidrIpv6"),
                            "ref": (r.get("ReferencedGroupInfo") or {}).get("GroupId"),
                            "desc": r.get("Description"), "id": r.get("SecurityGroupRuleId"), "sg": sg_id})
        else:
            perms = self.cfg(sg).get("IpPermissionsEgress" if egress else "IpPermissions", []) or []
            for p in perms:
                for rng in p.get("IpRanges", []) or []:
                    out.append({"proto": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort"),
                                "cidr": rng.get("CidrIp"), "ref": None, "desc": rng.get("Description"), "id": None, "sg": sg_id})
                for g in p.get("UserIdGroupPairs", []) or []:
                    out.append({"proto": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort"),
                                "cidr": None, "ref": g.get("GroupId"), "desc": g.get("Description"), "id": None, "sg": sg_id})
        out.sort(key=lambda x: (str(x["cidr"]), str(x["ref"]), x["from"] if x["from"] is not None else -9, str(x["proto"])))
        return out

    def ingress(self, r) -> list[dict]:
        out = []
        for g in self.sgs_of(r):
            out += self.sg_rules(g)
        return out

    @staticmethod
    def port_text(rule) -> str:
        if rule["proto"] in ("-1", -1, "all"):
            return "all"
        f, t = rule["from"], rule["to"]
        return f"{f}/{rule['proto']}" if f == t else f"{f}-{t}/{rule['proto']}"

    def rt_of_subnet(self, subnet_id):
        rt = self.subnet_rt.get(subnet_id)
        if rt:
            return rt
        s = self.subnet.get(subnet_id)
        return self.main_rt.get(self.cfg(s).get("VpcId")) if s else None

    def routes(self, rt_id) -> list[tuple[str, str]]:
        rt = self.rtb.get(rt_id)
        out = []
        for r in self.cfg(rt).get("Routes", []) or []:
            dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or r.get("DestinationPrefixListId")
            tgt = (r.get("GatewayId") or r.get("NatGatewayId") or r.get("TransitGatewayId") or r.get("VpcPeeringConnectionId")
                   or r.get("NetworkInterfaceId") or r.get("VpcEndpointId") or r.get("InstanceId"))
            if r.get("State", "active") != "active" or not dest or not tgt:
                continue
            out.append((dest, tgt))
        return out

    def route_target(self, rt_id, dest_cidr):
        """Longest-prefix match: target id for a destination CIDR or IP, or None."""
        best = None
        for d, tgt in self.routes(rt_id):
            if covers(d, dest_cidr):
                n = net(d)
                if best is None or n.prefixlen > best[0]:
                    best = (n.prefixlen, tgt, d)
        return (best[1], best[2]) if best else (None, None)

    def subnet_public(self, subnet_id) -> bool:
        rt = self.rt_of_subnet(subnet_id)
        if not rt:
            return False
        tgt, _ = self.route_target(rt, "0.0.0.0/0")
        return bool(tgt and tgt.startswith("igw-"))

    def vpc_cidrs(self, vpc_id) -> list[str]:
        v = self.vpc.get(vpc_id)
        c = self.cfg(v)
        out = [a["CidrBlock"] for a in c.get("CidrBlockAssociationSet", []) or []
               if (a.get("CidrBlockState") or {}).get("State", "associated") == "associated"]
        return out or ([c["CidrBlock"]] if c.get("CidrBlock") else [])

    # ------------------------------------------------------------------ transit gateway
    def tgw_routes(self, rt_id) -> list[dict]:
        rt = self.tgw_rt.get(rt_id)
        v = self.supp(rt, "ec2:SearchTransitGatewayRoutes")
        out = []
        if v:
            for r in v.get("Routes", []):
                if r.get("State") not in (None, "active"):
                    continue
                for a in r.get("TransitGatewayAttachments", []) or []:
                    out.append({"dest": r.get("DestinationCidrBlock"), "att": a.get("TransitGatewayAttachmentId"),
                                "type": r.get("Type", "static")})
        elif rt:
            for e in self.out.get(rt["uid"], []):
                if e["rel"] == "routes_to" and e["dst_uid"] in self.res:
                    for d in (e["props"] or {}).get("destinations", []):
                        out.append({"dest": d, "att": self.res[e["dst_uid"]]["primary_id"], "type": "unknown"})
        return out

    def tgw_assoc(self, rt_id) -> list[str]:
        rt = self.tgw_rt.get(rt_id)
        v = self.supp(rt, "ec2:GetTransitGatewayRouteTableAssociations")
        if v:
            return [a["TransitGatewayAttachmentId"] for a in v.get("Associations", []) if a.get("State") == "associated"]
        return [self.res[e["dst_uid"]]["primary_id"] for e in self.out.get(rt["uid"], []) if e["rel"] == "tgw_associates"] if rt else []

    def tgw_prop(self, rt_id) -> list[str]:
        rt = self.tgw_rt.get(rt_id)
        v = self.supp(rt, "ec2:GetTransitGatewayRouteTablePropagations")
        if v:
            return [a["TransitGatewayAttachmentId"] for a in v.get("TransitGatewayRouteTablePropagations", [])
                    if a.get("State") == "enabled"]
        return [self.res[e["dst_uid"]]["primary_id"] for e in self.out.get(rt["uid"], []) if e["rel"] == "tgw_propagates"] if rt else []

    def att_rt(self, att_id):
        for rid in sorted(self.tgw_rt):
            if att_id in self.tgw_assoc(rid):
                return rid
        a = self.tgw_att.get(att_id)
        return (self.cfg(a).get("Association") or {}).get("TransitGatewayRouteTableId") if a else None

    def vpc_att(self, vpc_id, tgw_id=None):
        for aid, a in sorted(self.tgw_att.items()):
            c = self.cfg(a)
            if c.get("ResourceType") == "vpc" and c.get("ResourceId") == vpc_id and (tgw_id is None or c.get("TransitGatewayId") == tgw_id):
                return aid
        return None

    def tgw_forward(self, from_att, dest):
        """Attachment the TGW forwards `dest` to, for traffic entering on `from_att` (longest prefix)."""
        rt = self.att_rt(from_att)
        if not rt:
            return None, None
        best = None
        for r in self.tgw_routes(rt):
            if r["dest"] and covers(r["dest"], dest):
                n = net(r["dest"])
                if best is None or n.prefixlen > best[0]:
                    best = (n.prefixlen, r["att"], r["dest"])
        return (best[1], best[2]) if best else (None, None)

    # ------------------------------------------------------------------ recon
    def classify_ip(self, cidr) -> tuple[str, str]:
        """(recon_class, description) for a public CIDR or address."""
        if cidr in ("0.0.0.0/0", "::/0"):
            return "SPECIAL", "any address"
        if is_doc(cidr):
            return "SPECIAL", "RFC 5737 documentation range"
        for e in self.eip.values():
            if covers(cidr, self.cfg(e).get("PublicIp", "")) and net(cidr).prefixlen >= 32:
                return "OURS", f"Elastic IP {self.name(e)}"
        if self.ip_ranges:
            best = None
            for p, svc, reg in self.ip_ranges["prefixes"]:
                if covers(p, cidr):
                    if best is None or net(p).prefixlen > net(best[0]).prefixlen:
                        best = (p, svc, reg)
            if best:
                return "CLOUD_RANGE", f"AWS {best[1]} {best[2]} (ip-ranges {self.ip_ranges['date']})"
        return "UNIDENTIFIED", "not in any offline dataset"
