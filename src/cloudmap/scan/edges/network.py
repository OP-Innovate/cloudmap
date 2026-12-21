"""Typed network edges for Tier A resources: containment, gateways and attachments, route tables (VPC and TGW),
TGW associations / propagations, VPN, security groups in use, load balancing, firewall, DNS records in zones and
alias targets.

Rels (edge_kind seeds): in_vpc, in_subnet, attached_to, attaches, associated_with, routes_to, tgw_associates,
tgw_propagates, connects_to, uses_sg, listener_of, forwards_to, targets, uses_policy, in_zone, dns_alias.
New kind: sg_ingress_from (security group rule references another security group).
"""
from __future__ import annotations

from ._common import cfg, edge, find, find_any, id_parts_of, supp, supp_ptr, attrs_of

NEW_EDGE_KINDS = [("sg_ingress_from", "network", 1, "security group allows inbound traffic from the referenced security group")]

VPC, SUBNET, SG = "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::SecurityGroup"
TGW, ATT = "AWS::EC2::TransitGateway", "AWS::EC2::TransitGatewayAttachment"
IN_VPC_TYPES = ("AWS::EC2::Subnet", "AWS::EC2::RouteTable", "AWS::EC2::SecurityGroup", "AWS::EC2::NetworkAcl",
                "AWS::EC2::VPCEndpoint", "AWS::ElasticLoadBalancingV2::TargetGroup", "AWS::NetworkFirewall::Firewall")
ROUTE_TARGETS = {  # route field -> candidate target types
    "GatewayId": ("AWS::EC2::InternetGateway", "AWS::EC2::VPNGateway", "AWS::EC2::VPCEndpoint"),
    "NatGatewayId": ("AWS::EC2::NatGateway",),
    "TransitGatewayId": (TGW,),
    "VpcEndpointId": ("AWS::EC2::VPCEndpoint",),
    "EgressOnlyInternetGatewayId": ("AWS::EC2::EgressOnlyInternetGateway",),
    "NetworkInterfaceId": ("AWS::EC2::NetworkInterface",),
    "InstanceId": ("AWS::EC2::Instance",),
    "VpcPeeringConnectionId": ("AWS::EC2::VPCPeeringConnection",),
    "CarrierGatewayId": ("AWS::EC2::CarrierGateway",),
    "LocalGatewayId": ("AWS::EC2::LocalGateway",),
}


class NetworkExtractor:
    name = "network"

    def extract(self, index):
        out = []
        for fn in (self._containment, self._gateways, self._route_tables, self._tgw, self._sg, self._lb, self._dns):
            out.extend(fn(index))
        return out

    # ---------------------------------------------------------- containment
    def _containment(self, ix):
        for t in IN_VPC_TYPES:
            for r in ix.by_type(t):
                v = find(ix, VPC, cfg(r).get("VpcId"), r.account, r.region)
                if v:
                    yield edge(r.uid, "in_vpc", v.uid, "/VpcId")
        subnet_fields = {
            "AWS::EC2::NatGateway": lambda c: [("/SubnetId", c.get("SubnetId"))],
            "AWS::EC2::Instance": lambda c: [("/SubnetId", c.get("SubnetId"))],
            "AWS::ElasticLoadBalancingV2::LoadBalancer": lambda c: [(f"/AvailabilityZones/{i}/SubnetId", z.get("SubnetId"))
                                                                    for i, z in enumerate(c.get("AvailabilityZones") or [])],
            "AWS::RDS::DBInstance": lambda c: [(f"/DBSubnetGroup/Subnets/{i}/SubnetIdentifier", s.get("SubnetIdentifier"))
                                               for i, s in enumerate((c.get("DBSubnetGroup") or {}).get("Subnets") or [])],
            "AWS::EC2::VPCEndpoint": lambda c: [(f"/SubnetIds/{i}", s) for i, s in enumerate(c.get("SubnetIds") or [])],
            "AWS::NetworkFirewall::Firewall": lambda c: [(f"/SubnetMappings/{i}/SubnetId", m.get("SubnetId"))
                                                         for i, m in enumerate(c.get("SubnetMappings") or [])],
        }
        for t, fn in subnet_fields.items():
            for r in ix.by_type(t):
                seen = set()
                for p, sid in fn(cfg(r)):
                    s = find(ix, SUBNET, sid, r.account, r.region)
                    if s and s.uid not in seen:
                        seen.add(s.uid)
                        yield edge(r.uid, "in_subnet", s.uid, p)
        for r in ix.by_type(ATT):
            va = supp(r, "ec2:DescribeTransitGatewayVpcAttachments") or {}
            for i, sid in enumerate(va.get("SubnetIds") or []):
                s = find(ix, SUBNET, sid, va.get("VpcOwnerId"), r.region)
                if s:
                    yield edge(r.uid, "in_subnet", s.uid,
                               [("src", r.uid, supp_ptr("ec2:DescribeTransitGatewayVpcAttachments", f"/SubnetIds/{i}"))])

    # ---------------------------------------------------------- gateways, VPN, EIP
    def _gateways(self, ix):
        for t in ("AWS::EC2::InternetGateway", "AWS::EC2::EgressOnlyInternetGateway", "AWS::EC2::VPNGateway"):
            key = "VpcAttachments" if t == "AWS::EC2::VPNGateway" else "Attachments"
            for r in ix.by_type(t):
                for i, a in enumerate(cfg(r).get(key) or []):
                    if a.get("State") in ("available", "attached", "attaching", None):
                        v = find(ix, VPC, a.get("VpcId"), r.account, r.region)
                        if v:
                            yield edge(r.uid, "attached_to", v.uid, f"/{key}/{i}/VpcId")
        for r in ix.by_type("AWS::EC2::VPNConnection"):
            c = cfg(r)
            cg = find(ix, "AWS::EC2::CustomerGateway", c.get("CustomerGatewayId"), r.account, r.region)
            if cg:
                yield edge(r.uid, "connects_to", cg.uid, "/CustomerGatewayId")
            for f, t in (("TransitGatewayId", TGW), ("VpnGatewayId", "AWS::EC2::VPNGateway")):
                g = find(ix, t, c.get(f), r.account, r.region)
                if g:
                    yield edge(r.uid, "attached_to", g.uid, f"/{f}")
        nats = ix.by_type("AWS::EC2::NatGateway")
        for r in ix.by_type("AWS::EC2::EIP"):
            c = cfg(r)
            hit = None
            for n in nats:
                for j, a in enumerate(cfg(n).get("NatGatewayAddresses") or []):
                    if a.get("AllocationId") == c.get("AllocationId") or (
                            c.get("NetworkInterfaceId") and a.get("NetworkInterfaceId") == c.get("NetworkInterfaceId")):
                        hit = (n, j)
                        break
                if hit:
                    break
            if hit:
                n, j = hit
                yield edge(r.uid, "associated_with", n.uid,
                           [("src", r.uid, "/configuration/NetworkInterfaceId" if c.get("NetworkInterfaceId") else "/configuration/AllocationId"),
                            ("dst", n.uid, f"/configuration/NatGatewayAddresses/{j}/AllocationId")], confirmed_by="both")
            elif c.get("InstanceId"):
                i = find(ix, "AWS::EC2::Instance", c["InstanceId"], r.account, r.region)
                if i:
                    yield edge(r.uid, "associated_with", i.uid, "/InstanceId")

    # ---------------------------------------------------------- VPC route tables, NACLs
    def _route_tables(self, ix):
        for r in ix.by_type("AWS::EC2::RouteTable"):
            c = cfg(r)
            targets: dict = {}
            for i, rt in enumerate(c.get("Routes") or []):
                dest = rt.get("DestinationCidrBlock") or rt.get("DestinationIpv6CidrBlock") or rt.get("DestinationPrefixListId")
                for f, types in ROUTE_TARGETS.items():
                    tid = rt.get(f)
                    if not tid or tid == "local":
                        continue
                    t = find_any(ix, tid, types, r.account)
                    if t is None:
                        continue
                    ent = targets.setdefault(t.uid, {"ptr": f"/Routes/{i}/{f}", "dest": []})
                    if dest not in ent["dest"]:
                        ent["dest"].append(dest)
            for tu, ent in targets.items():
                yield edge(r.uid, "routes_to", tu, ent["ptr"], {"destinations": ent["dest"]})
            for i, a in enumerate(c.get("Associations") or []):
                s = find(ix, SUBNET, a.get("SubnetId"), r.account, r.region) if a.get("SubnetId") else None
                if s:
                    yield edge(r.uid, "associated_with", s.uid, f"/Associations/{i}/SubnetId")
                g = find_any(ix, a.get("GatewayId"), ("AWS::EC2::InternetGateway", "AWS::EC2::VPNGateway"), r.account) \
                    if a.get("GatewayId") else None
                if g:
                    yield edge(r.uid, "associated_with", g.uid, f"/Associations/{i}/GatewayId")
        for r in ix.by_type("AWS::EC2::NetworkAcl"):
            for i, a in enumerate(cfg(r).get("Associations") or []):
                s = find(ix, SUBNET, a.get("SubnetId"), r.account, r.region)
                if s:
                    yield edge(r.uid, "associated_with", s.uid, f"/Associations/{i}/SubnetId")

    # ---------------------------------------------------------- transit gateway
    def _tgw(self, ix):
        for r in ix.by_type(ATT):
            c = cfg(r)
            g = find(ix, TGW, c.get("TransitGatewayId"), c.get("TransitGatewayOwnerId") or r.account, r.region)
            if g:
                yield edge(r.uid, "attached_to", g.uid, "/TransitGatewayId")
            rtype = {"vpc": VPC, "vpn": "AWS::EC2::VPNConnection", "peering": ATT, "direct-connect-gateway": "AWS::DirectConnect::Gateway",
                     "connect": ATT}.get(c.get("ResourceType"))
            if rtype:
                t = find(ix, rtype, c.get("ResourceId"), c.get("ResourceOwnerId") or r.account, r.region)
                if t:
                    yield edge(r.uid, "attaches", t.uid, "/ResourceId")
        for r in ix.by_type("AWS::EC2::TransitGatewayRouteTable"):
            c = cfg(r)
            g = find(ix, TGW, c.get("TransitGatewayId"), r.account, r.region)
            if g:
                yield edge(r.uid, "attached_to", g.uid, "/TransitGatewayId")
            role_a, role_p, role_r = ("ec2:GetTransitGatewayRouteTableAssociations", "ec2:GetTransitGatewayRouteTablePropagations",
                                      "ec2:SearchTransitGatewayRoutes")
            props_ = supp(r, role_p) or {}
            propagating = {p.get("TransitGatewayAttachmentId") for p in props_.get("TransitGatewayRouteTablePropagations") or []
                           if p.get("State") in ("enabled", None)}
            for i, a in enumerate((supp(r, role_a) or {}).get("Associations") or []):
                t = find(ix, ATT, a.get("TransitGatewayAttachmentId"), r.account, r.region)
                if t:
                    yield edge(r.uid, "tgw_associates", t.uid,
                               [("src", r.uid, supp_ptr(role_a, f"/Associations/{i}/TransitGatewayAttachmentId"))],
                               {"propagating": a.get("TransitGatewayAttachmentId") in propagating})
            for i, p in enumerate(props_.get("TransitGatewayRouteTablePropagations") or []):
                t = find(ix, ATT, p.get("TransitGatewayAttachmentId"), r.account, r.region)
                if t and p.get("State") in ("enabled", None):
                    yield edge(r.uid, "tgw_propagates", t.uid,
                               [("src", r.uid, supp_ptr(role_p, f"/TransitGatewayRouteTablePropagations/{i}/TransitGatewayAttachmentId"))])
            targets: dict = {}
            for i, rt in enumerate((supp(r, role_r) or {}).get("Routes") or []):
                for j, a in enumerate(rt.get("TransitGatewayAttachments") or []):
                    t = find(ix, ATT, a.get("TransitGatewayAttachmentId"), r.account, r.region)
                    if t is None:
                        continue
                    ent = targets.setdefault(t.uid, {"ptr": supp_ptr(role_r, f"/Routes/{i}/TransitGatewayAttachments/{j}/TransitGatewayAttachmentId"),
                                                     "dest": []})
                    d = rt.get("DestinationCidrBlock") or rt.get("PrefixListId")
                    if d not in ent["dest"]:
                        ent["dest"].append(d)
            for tu, ent in targets.items():
                yield edge(r.uid, "routes_to", tu, [("src", r.uid, ent["ptr"])], {"destinations": ent["dest"]})

    # ---------------------------------------------------------- security groups
    def _sg(self, ix):
        users = {
            "AWS::EC2::Instance": lambda c: [(f"/SecurityGroups/{i}/GroupId", g.get("GroupId")) for i, g in enumerate(c.get("SecurityGroups") or [])],
            "AWS::ElasticLoadBalancingV2::LoadBalancer": lambda c: [(f"/SecurityGroups/{i}", g) for i, g in enumerate(c.get("SecurityGroups") or [])],
            "AWS::RDS::DBInstance": lambda c: [(f"/VpcSecurityGroups/{i}/VpcSecurityGroupId", g.get("VpcSecurityGroupId"))
                                               for i, g in enumerate(c.get("VpcSecurityGroups") or [])],
            "AWS::EC2::VPCEndpoint": lambda c: [(f"/Groups/{i}/GroupId", g.get("GroupId")) for i, g in enumerate(c.get("Groups") or [])],
        }
        for t, fn in users.items():
            for r in ix.by_type(t):
                for p, gid in fn(cfg(r)):
                    s = find(ix, SG, gid, r.account, r.region)
                    if s:
                        yield edge(r.uid, "uses_sg", s.uid, p)
        for r in ix.by_type(SG):
            done = set()
            for i, perm in enumerate(cfg(r).get("IpPermissions") or []):
                for j, pair in enumerate(perm.get("UserIdGroupPairs") or []):
                    gid = pair.get("GroupId")
                    if not gid or gid == r.provider_id or gid in done:
                        continue
                    s = find(ix, SG, gid, pair.get("UserId") or r.account, r.region)
                    if s:
                        done.add(gid)
                        yield edge(r.uid, "sg_ingress_from", s.uid, f"/IpPermissions/{i}/UserIdGroupPairs/{j}/GroupId",
                                   {"protocol": perm.get("IpProtocol"), "from_port": perm.get("FromPort"), "to_port": perm.get("ToPort"),
                                    "cross_account": (pair.get("UserId") or r.account) != r.account})

    # ---------------------------------------------------------- load balancing, firewall
    def _lb(self, ix):
        rules = "elbv2:DescribeRules"
        for r in ix.by_type("AWS::ElasticLoadBalancingV2::Listener"):
            c = cfg(r)
            lb = ix.by_arn(c.get("LoadBalancerArn")) if c.get("LoadBalancerArn") else None
            if lb:
                yield edge(r.uid, "listener_of", lb.uid, "/LoadBalancerArn")
            seen = set()
            acts = [(f"/configuration/DefaultActions/{i}", a) for i, a in enumerate(c.get("DefaultActions") or [])]
            acts += [(supp_ptr(rules, f"/Rules/{i}/Actions/{j}"), a) for i, x in enumerate((supp(r, rules) or {}).get("Rules") or [])
                     for j, a in enumerate(x.get("Actions") or [])]
            for base, a in acts:
                cands = [(f"{base}/TargetGroupArn", a.get("TargetGroupArn"))]
                cands += [(f"{base}/ForwardConfig/TargetGroups/{j}/TargetGroupArn", tg.get("TargetGroupArn"))
                          for j, tg in enumerate((a.get("ForwardConfig") or {}).get("TargetGroups") or [])]
                for p, ta in cands:
                    tg = ix.by_arn(ta) if ta else None
                    if tg and tg.uid not in seen:
                        seen.add(tg.uid)
                        yield edge(r.uid, "forwards_to", tg.uid, [("src", r.uid, p)])
        # an "ip" target names an address only: the network interface holding it in the target group's VPC
        # shortcut: IPv4 private addresses only (no IPv6, no delegated prefixes); add them when such a target group shows up
        hold = {(cfg(n).get("VpcId"), a.get("PrivateIpAddress")): (n, f"/configuration/PrivateIpAddresses/{k}/PrivateIpAddress")
                for n in ix.by_type("AWS::EC2::NetworkInterface") for k, a in enumerate(cfg(n).get("PrivateIpAddresses") or [])}
        for r in ix.by_type("AWS::ElasticLoadBalancingV2::TargetGroup"):
            role = "elbv2:DescribeTargetHealth"
            for i, d in enumerate((supp(r, role) or {}).get("TargetHealthDescriptions") or []):
                tid = (d.get("Target") or {}).get("Id")
                ev, kw = [("src", r.uid, supp_ptr(role, f"/TargetHealthDescriptions/{i}/Target/Id"))], {}
                t = ix.by_arn(tid) if tid and tid.startswith("arn:") else find(ix, "AWS::EC2::Instance", tid, r.account, r.region)
                if t is None and (cfg(r).get("VpcId"), tid) in hold:
                    n, p = hold[(cfg(r).get("VpcId"), tid)]
                    t = find(ix, "AWS::EC2::Instance", (cfg(n).get("Attachment") or {}).get("InstanceId"), n.account, n.region) or n
                    ev.append(("dst" if t is n else "third", n.uid, p))
                    kw = {"basis": "inferred", "rule_id": "elbv2.ip_target_address"}
                if t:
                    yield edge(r.uid, "targets", t.uid, ev, {"port": (d.get("Target") or {}).get("Port")}, **kw)
        for r in ix.by_type("AWS::NetworkFirewall::Firewall"):
            pa = cfg(r).get("FirewallPolicyArn")
            p = ix.by_arn(pa) if pa else None
            if p:
                yield edge(r.uid, "uses_policy", p.uid, "/FirewallPolicyArn")

    # ---------------------------------------------------------- DNS
    def _dns(self, ix):
        zones = {z.provider_id: z for z in ix.by_type("AWS::Route53::HostedZone")}
        targets = {}
        for lb in ix.by_type("AWS::ElasticLoadBalancingV2::LoadBalancer"):
            if cfg(lb).get("DNSName"):
                targets[cfg(lb)["DNSName"].lower().rstrip(".")] = lb
        for v in ix.by_type("AWS::EC2::VPCEndpoint"):
            for d in cfg(v).get("DnsEntries") or []:
                if d.get("DnsName"):
                    targets[d["DnsName"].lower().rstrip(".")] = v
        for r in ix.by_type("AWS::RDS::DBInstance"):
            a = (cfg(r).get("Endpoint") or {}).get("Address")
            if a:
                targets[a.lower()] = r
        for r in ix.by_type("AWS::Route53::RecordSet"):
            zid = attrs_of(r).get("hosted_zone_id") or id_parts_of(r)[0]
            z = zones.get(zid)
            if z:
                yield edge(r.uid, "in_zone", z.uid, "")
            at = cfg(r).get("AliasTarget") or {}
            name = (at.get("DNSName") or "").lower().rstrip(".")
            if name.startswith("dualstack."):
                name = name[len("dualstack."):]
            t = targets.get(name)
            if t:
                yield edge(r.uid, "dns_alias", t.uid, "/AliasTarget/DNSName", basis="inferred", rule_id="dns.alias_dnsname_match")


EXTRACTORS = [NetworkExtractor()]
