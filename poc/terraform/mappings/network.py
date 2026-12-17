"""EC2 networking: VPC, subnet, route tables, IGW, NAT, EIP, TGW family, VPC endpoint, NACL, CGW, VGW, VPN,
Network Firewall."""
from __future__ import annotations

from .core import A, B, Attr, Block, JsonEncode, mapping, parse_policy, bool_of

F = "network"


def _ids(lst, key):
    out = []
    for x in lst or []:
        if isinstance(x, dict):
            for k, v in x.items():
                if k.lower() == key.lower() and v:
                    out.append(v)
        elif x:
            out.append(x)
    return sorted(set(out))


# ------------------------------------------------------------------ VPC
@mapping("AWS::EC2::VPC")
def vpc(ctx, r):
    ctx.ignore("VpcId", "DhcpOptionsId", "CidrBlockAssociationSet", "BlockPublicAccessStates", "EncryptionControl")
    if ctx.get("IsDefault"):
        ctx.ignore("InstanceTenancy", "CidrBlock")  # fixed by AWS for the default VPC
    vid = ctx.get("VpcId") or r["primary_id"]
    dns_support = bool_of(ctx.deep("EnableDnsSupport"))
    dns_hostnames = bool_of(ctx.deep("EnableDnsHostnames"))
    nau = bool_of(ctx.deep("EnableNetworkAddressUsageMetrics"))
    is_default = bool(ctx.get("IsDefault"))
    tf = "aws_default_vpc" if is_default else "aws_vpc"
    attrs = [
        None if is_default else A("cidr_block", ctx.get("CidrBlock")),
        None if is_default else A("instance_tenancy", ctx.get("InstanceTenancy"), "default"),
        A("enable_dns_support", dns_support, True),
        A("enable_dns_hostnames", dns_hostnames, True if is_default else False),
        A("enable_network_address_usage_metrics", nau, False),
        A("tags", ctx.tags()),
    ]
    if is_default:
        ctx.approx("/configuration/IsDefault", "default VPC adopted as aws_default_vpc (never recreated)")
    extra = [a for a in (ctx.get("CidrBlockAssociationSet") or [])
             if isinstance(a, dict) and a.get("CidrBlock") and a.get("CidrBlock") != ctx.get("CidrBlock")]
    for a in extra:
        ctx.miss("/configuration/CidrBlockAssociationSet", f"secondary CIDR {a.get('CidrBlock')} needs "
                 "aws_vpc_ipv4_cidr_block_association (not generated in the PoC)")
    if ctx.get("Ipv6CidrBlockAssociationSet"):
        ctx.miss("/configuration/Ipv6CidrBlockAssociationSet", "IPv6 CIDR association not generated in the PoC")
    b = ctx.res(tf, ctx.name_hint(), F, attrs, import_id=vid)
    ctx.publish(b, "id", vid)
    ctx.publish(b, "default_route_table_id", "main-rtb-of:" + vid)
    ctx.publish(b, "default_network_acl_id", "default-nacl-of:" + vid)


@mapping("AWS::EC2::Subnet")
def subnet(ctx, r):
    ctx.ignore("SubnetId", "SubnetArn", "AvailableIpAddressCount", "DefaultForAz", "BlockPublicAccessStates", "OutpostArn")
    ctx.fixed("AvailabilityZoneId", reason="same zone expressed by availability_zone (the two are mutually exclusive)")
    if not ctx.get("MapCustomerOwnedIpOnLaunch"):
        ctx.fixed("MapCustomerOwnedIpOnLaunch", reason="Outposts-only setting; false outside Outposts")
    sid = ctx.get("SubnetId") or r["primary_id"]
    default = bool(ctx.get("DefaultForAz"))
    pdns = ctx.get("PrivateDnsNameOptionsOnLaunch") or {}
    attrs = [
        None if default else A("vpc_id", ctx.fk(ctx.get("VpcId"))),
        None if default else A("cidr_block", ctx.get("CidrBlock")),
        A("availability_zone", ctx.get("AvailabilityZone") or r.get("availability_zone")),
        A("map_public_ip_on_launch", ctx.get("MapPublicIpOnLaunch"), True if default else False),
        A("assign_ipv6_address_on_creation", ctx.get("AssignIpv6AddressOnCreation"), False),
        A("enable_dns64", ctx.get("EnableDns64"), False),
        None if default else A("ipv6_native", ctx.get("Ipv6Native"), False),
        A("private_dns_hostname_type_on_launch", pdns.get("HostnameType"), "ip-name"),
        A("enable_resource_name_dns_a_record_on_launch", pdns.get("EnableResourceNameDnsARecord"), False),
        A("enable_resource_name_dns_aaaa_record_on_launch", pdns.get("EnableResourceNameDnsAAAARecord"), False),
        A("tags", ctx.tags()),
    ]
    v6 = [a.get("Ipv6CidrBlock") for a in (ctx.get("Ipv6CidrBlockAssociationSet") or []) if isinstance(a, dict)]
    if v6:
        attrs.append(A("ipv6_cidr_block", v6[0]))
    b = ctx.res("aws_default_subnet" if default else "aws_subnet", ctx.name_hint(), F, attrs, import_id=sid)
    ctx.publish(b, "id", sid)


# ------------------------------------------------------------------ route tables
ROUTE_TARGETS = [  # (API key, prefix test, terraform attr)
    ("NatGatewayId", None, "nat_gateway_id"),
    ("TransitGatewayId", None, "transit_gateway_id"),
    ("VpcPeeringConnectionId", None, "vpc_peering_connection_id"),
    ("EgressOnlyInternetGatewayId", None, "egress_only_gateway_id"),
    ("CarrierGatewayId", None, "carrier_gateway_id"),
    ("LocalGatewayId", None, "local_gateway_id"),
    ("CoreNetworkArn", None, "core_network_arn"),
    ("NetworkInterfaceId", None, "network_interface_id"),
    ("VpcEndpointId", None, "vpc_endpoint_id"),
]


def _route_target(ctx, rt):
    gw = rt.get("GatewayId")
    if gw and gw != "local":
        if gw.startswith("vpce-"):
            return "vpc_endpoint_id", ctx.fk(gw)
        return "gateway_id", ctx.fk(gw)
    for key, _, attr in ROUTE_TARGETS:
        if rt.get(key):
            return attr, ctx.fk(rt[key])
    if rt.get("InstanceId"):
        return "network_interface_id", ctx.fk(rt.get("NetworkInterfaceId") or rt["InstanceId"])
    return None, None


def _route_dest(rt, inline):
    if rt.get("DestinationCidrBlock"):
        return ("cidr_block" if inline else "destination_cidr_block"), rt["DestinationCidrBlock"]
    if rt.get("DestinationIpv6CidrBlock"):
        return ("ipv6_cidr_block" if inline else "destination_ipv6_cidr_block"), rt["DestinationIpv6CidrBlock"]
    if rt.get("DestinationPrefixListId"):
        return "destination_prefix_list_id", rt["DestinationPrefixListId"]
    return None, None


@mapping("AWS::EC2::RouteTable")
def route_table(ctx, r):
    ctx.ignore("RouteTableId", "PropagatingVgws")
    rtb = ctx.get("RouteTableId") or r["primary_id"]
    vpc_id = ctx.get("VpcId")
    assocs = [a for a in (ctx.get("Associations") or []) if isinstance(a, dict)]
    is_main = any(a.get("Main") for a in assocs)
    hint = ctx.name_hint()
    routes = []
    for i, rt in enumerate(ctx.get("Routes") or []):
        if not isinstance(rt, dict):
            continue
        origin = rt.get("Origin", "CreateRoute")
        if rt.get("GatewayId") == "local" or origin == "CreateRouteTable":
            continue
        if origin == "EnableVgwRoutePropagation":
            ctx.approx(f"/configuration/Routes/{i}", "propagated VGW route: expressed by route propagation, not a route")
            continue
        if rt.get("DestinationPrefixListId") and str(rt.get("GatewayId", "")).startswith("vpce-"):
            ctx.approx(f"/configuration/Routes/{i}", "gateway endpoint route: created by the endpoint's route_table_ids")
            continue
        tattr, tval = _route_target(ctx, rt)
        if tattr is None:
            ctx.miss(f"/configuration/Routes/{i}", "route target type not mapped")
            continue
        routes.append((i, rt, tattr, tval))
    for k in ("PropagatingVgws",):
        for v in ctx.get(k) or []:
            ctx.miss(f"/configuration/{k}", f"VGW route propagation {v} needs aws_vpn_gateway_route_propagation "
                     "(not generated in the PoC)")
    if is_main:
        inl = []
        for i, rt, tattr, tval in routes:
            dattr, dval = _route_dest(rt, True)
            inl.append(B("route", A(dattr, dval), A(tattr, tval)))
        b = ctx.res("aws_default_route_table", hint, F,
                    [A("default_route_table_id", ctx.fk("main-rtb-of:" + str(vpc_id), "default_route_table_id")),
                     *inl, A("tags", ctx.tags())], import_id=vpc_id)
        ctx.approx("/configuration/Associations", "main route table adopted as aws_default_route_table "
                   "(inline routes; imported by VPC id)")
        ctx.publish(b, "id", rtb)
    else:
        b = ctx.res("aws_route_table", hint, F, [A("vpc_id", ctx.fk(vpc_id)), A("tags", ctx.tags())], import_id=rtb)
        ctx.publish(b, "id", rtb)
        for i, rt, tattr, tval in routes:
            dattr, dval = _route_dest(rt, False)
            ctx.res("aws_route", f"{hint}_{dval}", F,
                    [A("route_table_id", ctx.fk(rtb)), A(dattr, dval), A(tattr, tval)],
                    part=f"route:{dval}", import_id=f"{rtb}_{dval}")
    for a in assocs:
        if a.get("Main"):
            continue
        if a.get("SubnetId"):
            ctx.res("aws_route_table_association", f"{hint}_{a['SubnetId']}", F,
                    [A("subnet_id", ctx.fk(a["SubnetId"])), A("route_table_id", ctx.fk(rtb))],
                    part="assoc:" + a["SubnetId"], import_id=f"{a['SubnetId']}/{rtb}")
        elif a.get("GatewayId"):
            ctx.res("aws_route_table_association", f"{hint}_{a['GatewayId']}", F,
                    [A("gateway_id", ctx.fk(a["GatewayId"])), A("route_table_id", ctx.fk(rtb))],
                    part="assoc:" + a["GatewayId"], import_id=f"{a['GatewayId']}/{rtb}")


# ------------------------------------------------------------------ gateways
@mapping("AWS::EC2::InternetGateway")
def igw(ctx, r):
    ctx.ignore("InternetGatewayId")
    gid = ctx.get("InternetGatewayId") or r["primary_id"]
    att = [a for a in (ctx.get("Attachments") or []) if isinstance(a, dict) and a.get("VpcId")]
    b = ctx.res("aws_internet_gateway", ctx.name_hint(), F,
                [A("vpc_id", ctx.fk(att[0]["VpcId"]) if att else None), A("tags", ctx.tags())], import_id=gid)
    ctx.publish(b, "id", gid)


@mapping("AWS::EC2::NatGateway")
def nat(ctx, r):
    ctx.fixed("VpcId", reason="derived from subnet_id")
    ctx.ignore("NatGatewayId", "FailureCode", "FailureMessage", "DeleteTime", "ProvisionedBandwidth")
    nid = ctx.get("NatGatewayId") or r["primary_id"]
    addrs = [a for a in (ctx.get("NatGatewayAddresses") or []) if isinstance(a, dict)]
    primary = next((a for a in addrs if a.get("IsPrimary", True)), addrs[0] if addrs else {})
    if len(addrs) > 1:
        ctx.miss("/configuration/NatGatewayAddresses", "secondary NAT addresses not generated in the PoC")
    attrs = [
        A("allocation_id", ctx.fk(primary.get("AllocationId"))),
        A("subnet_id", ctx.fk(ctx.get("SubnetId"))),
        A("connectivity_type", ctx.get("ConnectivityType"), "public"),
        A("tags", ctx.tags()),
    ]
    b = ctx.res("aws_nat_gateway", ctx.name_hint(), F, attrs, import_id=nid)
    ctx.publish(b, "id", nid)


@mapping("AWS::EC2::EIP")
def eip(ctx, r):
    ctx.ignore("AllocationId", "AssociationId", "NetworkInterfaceOwnerId", "PrivateIpAddress", "NetworkBorderGroup",
               "PublicIp", "NetworkInterfaceId", "CarrierIp", "CustomerOwnedIp", "CustomerOwnedIpv4Pool", "ServiceManaged")
    alloc = ctx.get("AllocationId") or r["primary_id"]
    ctx.approx("/configuration/PublicIp", "the public IP is allocated by AWS; import keeps it, a rebuild gets a new one")
    if ctx.get("NetworkInterfaceId") and not ctx.get("InstanceId"):
        ctx.fixed("NetworkInterfaceId", "PrivateIpAddress", reason="association owned by the NAT gateway / ENI owner "
                  "(expressed by aws_nat_gateway.allocation_id)")
    attrs = [
        A("domain", ctx.get("Domain") or "vpc"),
        A("network_border_group", ctx.get("NetworkBorderGroup")),
        A("public_ipv4_pool", ctx.get("PublicIpv4Pool"), "amazon"),
        A("instance", ctx.fk(ctx.get("InstanceId"))),
        A("tags", ctx.tags()),
    ]
    b = ctx.res("aws_eip", ctx.name_hint(), F, attrs, import_id=alloc)
    ctx.publish(b, "id", alloc)
    ctx.publish(b, "public_ip", ctx.get("PublicIp"))


# ------------------------------------------------------------------ transit gateway
@mapping("AWS::EC2::TransitGateway")
def tgw(ctx, r):
    ctx.ignore("TransitGatewayId", "TransitGatewayArn")
    tid = ctx.get("TransitGatewayId") or r["primary_id"]
    o = ctx.get("Options") or {}
    ctx.ignore("Options")
    attrs = [
        A("description", ctx.get("Description")),
        A("amazon_side_asn", o.get("AmazonSideAsn"), 64512),
        A("auto_accept_shared_attachments", o.get("AutoAcceptSharedAttachments"), "disable"),
        A("default_route_table_association", o.get("DefaultRouteTableAssociation"), "enable"),
        A("default_route_table_propagation", o.get("DefaultRouteTablePropagation"), "enable"),
        A("dns_support", o.get("DnsSupport"), "enable"),
        A("vpn_ecmp_support", o.get("VpnEcmpSupport"), "enable"),
        A("multicast_support", o.get("MulticastSupport"), "disable"),
        A("security_group_referencing_support", o.get("SecurityGroupReferencingSupport"), "disable"),
        A("transit_gateway_cidr_blocks", sorted(o.get("TransitGatewayCidrBlocks") or []) or None),
        A("tags", ctx.tags()),
    ]
    b = ctx.res("aws_ec2_transit_gateway", ctx.name_hint(), F, attrs, import_id=tid)
    ctx.publish(b, "id", tid)
    ctx.publish(b, "arn", ctx.get("TransitGatewayArn"))
    owners = sorted({(x.get("configuration") or {}).get("ResourceOwnerId") for x in ctx.gen.rows
                     if x["resource_type"] == "AWS::EC2::TransitGatewayAttachment"
                     and (x.get("configuration") or {}).get("TransitGatewayId") == tid} - {None, r["account_id"]})
    if owners and ctx.gen.mode == "clone":
        h = ctx.name_hint()
        share = ctx.res("aws_ram_resource_share", h, F, [A("name", h), A("allow_external_principals", False)],
                        part="ram:share", comments=("The TGW is shared with the attachment owners (RAM). The share is not "
                                                    "in the inventory (scanner must collect); required for the clone.",))
        ctx.publish(share, "arn", "ram-share-of:" + tid)
        ctx.res("aws_ram_resource_association", h, F, [A("resource_arn", ctx.fk(ctx.get("TransitGatewayArn"), "arn")),
                                                        A("resource_share_arn", ctx.fk("ram-share-of:" + tid, "arn"))],
                part="ram:assoc")
        for o in owners:
            ctx.res("aws_ram_principal_association", f"{h}_{ctx.gen.org_node_name(o) or o}", F,
                    [A("principal", o), A("resource_share_arn", ctx.fk("ram-share-of:" + tid, "arn"))],
                    part="ram:principal:" + o)


def _tgw_of(ctx, tgw_id):
    t = ctx.gen.find("AWS::EC2::TransitGateway", tgw_id)
    return ((t or {}).get("configuration") or {}).get("Options") or {}, t


@mapping("AWS::EC2::TransitGatewayAttachment", "AWS::EC2::TransitGatewayVpcAttachment")
def tgw_attachment(ctx, r):
    ctx.ignore("TransitGatewayAttachmentId", "TransitGatewayOwnerId", "ResourceOwnerId", "Association", "ResourceType",
               "ResourceId", "CreationTime")
    aid = ctx.get("TransitGatewayAttachmentId") or r["primary_id"]
    rtype = (ctx.get("ResourceType") or "vpc").lower()
    tgw_id = ctx.get("TransitGatewayId")
    opts, tgw_row = _tgw_of(ctx, tgw_id)
    owner = ctx.get("ResourceOwnerId") or ctx.get("VpcOwnerId") or r["account_id"]
    if rtype == "vpn":
        ctx.gen.alias(aid, "transit_gateway_attachment_id", ctx.get("ResourceId"))
        ctx.status = "implicit"
        ctx.reason = ("created by aws_vpn_connection (transit_gateway_id); referenced as "
                      "aws_vpn_connection.<name>.transit_gateway_attachment_id")
        return
    if rtype != "vpc":
        ctx.not_expressible(f"TGW {rtype} attachment: not mapped in the PoC")
        return
    vpc_id = ctx.get("VpcId") or ctx.get("ResourceId")
    subnets = ctx.get("SubnetIds") or ctx.deep("SubnetIds") or []
    vo = ctx.get("Options") or ctx.deep("Options") or {}
    in_estate = owner in ctx.gen.account_ids
    place = owner if in_estate else r["account_id"]
    cross = place != (tgw_row or {}).get("account_id", place)
    assoc_rt = (ctx.get("Association") or {}).get("TransitGatewayRouteTableId")
    attrs = [
        A("transit_gateway_id", ctx.fk(tgw_id)),
        A("vpc_id", ctx.fk(vpc_id)),
        A("subnet_ids", ctx.fk(sorted(subnets)) or None),
        A("appliance_mode_support", vo.get("ApplianceModeSupport"), "disable"),
        A("dns_support", vo.get("DnsSupport"), "enable"),
        A("ipv6_support", vo.get("Ipv6Support"), "disable"),
        A("security_group_referencing_support", vo.get("SecurityGroupReferencingSupport"), None),
        A("tags", ctx.tags()),
    ]
    if not subnets:
        ctx.miss("/configuration/SubnetIds", "attachment subnets not captured (DescribeTransitGatewayVpcAttachments); "
                 "subnet_ids is required", "capture_gap")
    if not cross:
        if assoc_rt and assoc_rt != opts.get("AssociationDefaultRouteTableId"):
            attrs.append(A("transit_gateway_default_route_table_association", False))
        if opts.get("DefaultRouteTablePropagation", "enable") == "enable" and not _propagates_default(ctx, aid, opts):
            attrs.append(A("transit_gateway_default_route_table_propagation", False))
    if place != r["account_id"]:
        ctx.approx("/configuration/ResourceOwnerId", f"attachment generated in the VPC owner account {place} "
                   f"(it is created there); the TGW owner {r['account_id']} sees it as a shared attachment")
    b = ctx.res("aws_ec2_transit_gateway_vpc_attachment", ctx.name_hint(), F, attrs, import_id=aid, account=place)
    ctx.publish(b, "id", aid)
    if cross and opts.get("AutoAcceptSharedAttachments", "disable") == "disable" and tgw_row:
        ctx.res("aws_ec2_transit_gateway_vpc_attachment_accepter", ctx.name_hint() + "_accept", F,
                [A("transit_gateway_attachment_id", ctx.fk(aid)), A("tags", ctx.tags())], part="accepter",
                import_id=aid, account=tgw_row["account_id"])


def _propagates_default(ctx, aid, opts):
    prt = opts.get("PropagationDefaultRouteTableId")
    if not prt:
        return True
    row = ctx.gen.find("AWS::EC2::TransitGatewayRouteTable", prt)
    if not row:
        return True
    props = _rt_list(row, "TransitGatewayRouteTablePropagations") or _rt_list(row, "Propagations")
    return any(p.get("TransitGatewayAttachmentId") == aid for p in props) or not props


def _rt_list(row, key):
    cfg = row.get("configuration") or {}
    v = cfg.get(key)
    if v is None:
        for sk, e in sorted((row.get("supplementary") or {}).items()):
            val = e.get("value") if isinstance(e, dict) and "status" in e else e
            if isinstance(val, dict) and key in val:
                v = val[key]
                break
            if isinstance(val, list) and key.lower() in sk.lower():
                v = val
                break
    return [x for x in (v or []) if isinstance(x, dict)]


@mapping("AWS::EC2::TransitGatewayRouteTable")
def tgw_route_table(ctx, r):
    ctx.ignore("TransitGatewayRouteTableId", "DefaultAssociationRouteTable", "DefaultPropagationRouteTable")
    rid = ctx.get("TransitGatewayRouteTableId") or r["primary_id"]
    tgw_id = ctx.get("TransitGatewayId")
    opts, _ = _tgw_of(ctx, tgw_id)
    hint = ctx.name_hint()
    is_def_assoc = rid == opts.get("AssociationDefaultRouteTableId") or bool(ctx.get("DefaultAssociationRouteTable"))
    is_def_prop = rid == opts.get("PropagationDefaultRouteTableId") or bool(ctx.get("DefaultPropagationRouteTable"))
    for key in ("Associations", "Propagations", "Routes"):
        ctx.get(key)
    for op in ("GetTransitGatewayRouteTableAssociations", "GetTransitGatewayRouteTablePropagations",
               "SearchTransitGatewayRoutes"):
        ctx.supp_entry(op)
    assocs = _rt_list(r, "Associations")
    props = _rt_list(r, "TransitGatewayRouteTablePropagations") or _rt_list(r, "Propagations")
    routes = _rt_list(r, "Routes")
    comments = []
    if is_def_assoc or is_def_prop:
        comments.append("TGW default association/propagation route table: every attachment lands here")
    for rt in routes:
        atts = [x.get("TransitGatewayAttachmentId") for x in rt.get("TransitGatewayAttachments") or [] if isinstance(x, dict)]
        res = [x.get("ResourceId") for x in rt.get("TransitGatewayAttachments") or [] if isinstance(x, dict)]
        comments.append(f"{(rt.get('Type') or 'static')} route {rt.get('DestinationCidrBlock') or rt.get('PrefixListId')} -> "
                        f"{', '.join(a for a in atts if a) or 'blackhole'} ({', '.join(x for x in res if x)})")
    b = ctx.res("aws_ec2_transit_gateway_route_table", hint, F,
                [A("transit_gateway_id", ctx.fk(tgw_id)), A("tags", ctx.tags())], import_id=rid,
                comments=tuple(comments))
    ctx.publish(b, "id", rid)
    for a in assocs:
        att = a.get("TransitGatewayAttachmentId")
        ctx.res("aws_ec2_transit_gateway_route_table_association", f"{hint}_{_att_name(ctx, att)}", F,
                [A("transit_gateway_attachment_id", ctx.fk(att)), A("transit_gateway_route_table_id", ctx.fk(rid))],
                part="assoc:" + att, import_id=f"{rid}_{att}")
    for p in props:
        att = p.get("TransitGatewayAttachmentId")
        ctx.res("aws_ec2_transit_gateway_route_table_propagation", f"{hint}_{_att_name(ctx, att)}", F,
                [A("transit_gateway_attachment_id", ctx.fk(att)), A("transit_gateway_route_table_id", ctx.fk(rid))],
                part="prop:" + att, import_id=f"{rid}_{att}")
    if is_def_assoc or is_def_prop:
        ctx.approx("/supplementary", "default association/propagation table: associations and propagations are "
                   "written explicitly (they also follow from the attachments' default_route_table_* = true)")
    for i, rt in enumerate(routes):
        if (rt.get("Type") or "static").lower() == "propagated":
            continue
        dest = rt.get("DestinationCidrBlock")
        if not dest:
            ctx.miss(f"/supplementary/ec2:SearchTransitGatewayRoutes/value/Routes/{i}", "prefix-list TGW route not generated in the PoC")
            continue
        atts = [x.get("TransitGatewayAttachmentId") for x in rt.get("TransitGatewayAttachments") or [] if isinstance(x, dict)]
        blackhole = (rt.get("State") or "").lower() == "blackhole"
        ctx.res("aws_ec2_transit_gateway_route", f"{hint}_{dest}", F,
                [A("destination_cidr_block", dest),
                 A("blackhole", True) if blackhole else A("transit_gateway_attachment_id", ctx.fk(atts[0]) if atts else None),
                 A("transit_gateway_route_table_id", ctx.fk(rid))],
                part="route:" + dest, import_id=f"{rid}_{dest}")
    if any((rt.get("Type") or "").lower() == "propagated" for rt in routes):
        ctx.approx("/supplementary/ec2:SearchTransitGatewayRoutes", "propagated routes are expressed by the "
                   "propagation resources (listed as comments on the route table)")


def _att_name(ctx, att):
    row = ctx.gen.find("AWS::EC2::TransitGatewayAttachment", att)
    return (row or {}).get("name") or att


@mapping("AWS::NetworkFirewall::FirewallPolicy")
def nfw_policy(ctx, r):
    fp = ctx.get("FirewallPolicy") or {}
    resp = ctx.get("FirewallPolicyResponse") or {}
    arn = resp.get("FirewallPolicyArn") or r.get("arn") or r["primary_id"]
    name = resp.get("FirewallPolicyName") or r.get("name")
    eng = fp.get("StatefulEngineOptions") or {}
    body = [
        A("stateless_default_actions", fp.get("StatelessDefaultActions") or []),
        A("stateless_fragment_default_actions", fp.get("StatelessFragmentDefaultActions") or []),
        A("stateful_default_actions", fp.get("StatefulDefaultActions") or None),
        B("stateful_engine_options", A("rule_order", eng.get("RuleOrder")),
          A("stream_exception_policy", eng.get("StreamExceptionPolicy"))) if eng else None,
    ]
    for k in ("StatefulRuleGroupReferences", "StatelessRuleGroupReferences", "StatelessCustomActions", "PolicyVariables",
              "TLSInspectionConfigurationArn"):
        if fp.get(k):
            ctx.miss(f"/configuration/FirewallPolicy/{k}", f"{k} (rule groups) not generated in the PoC")
    attrs = [A("name", name), A("description", resp.get("Description")), B("firewall_policy", *body),
             A("tags", ctx.tags())]
    b = ctx.res("aws_networkfirewall_firewall_policy", name, F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)


# ------------------------------------------------------------------ endpoints
@mapping("AWS::EC2::VPCEndpoint")
def vpce(ctx, r):
    ctx.ignore("VpcEndpointId", "NetworkInterfaceIds", "DnsEntries", "CreationTimestamp", "RequesterManaged",
               "OwnerId", "State", "LastError")
    eid = ctx.get("VpcEndpointId") or r["primary_id"]
    etype = ctx.get("VpcEndpointType") or "Gateway"
    pol = parse_policy(ctx.get("PolicyDocument"))
    dns = ctx.get("DnsOptions") or {}
    attrs = [
        A("vpc_id", ctx.fk(ctx.get("VpcId"))),
        A("service_name", ctx.get("ServiceName")),
        A("vpc_endpoint_type", etype, "Gateway"),
        A("route_table_ids", ctx.fk(sorted(ctx.get("RouteTableIds") or [])) or None),
        A("subnet_ids", ctx.fk(sorted(ctx.get("SubnetIds") or [])) or None),
        A("security_group_ids", ctx.fk(_ids(ctx.get("Groups"), "GroupId")) or None),
        A("private_dns_enabled", ctx.get("PrivateDnsEnabled"), False),
        A("ip_address_type", ctx.get("IpAddressType"), "ipv4" if etype == "Interface" else None),
        A("policy", JsonEncode(pol) if isinstance(pol, dict) else None),
        A("tags", ctx.tags()),
    ]
    if dns:
        ctx.approx("/configuration/DnsOptions", "dns_options left to provider defaults")
    b = ctx.res("aws_vpc_endpoint", ctx.name_hint(ctx.get("ServiceName")), F, attrs, import_id=eid)
    ctx.publish(b, "id", eid)


# ------------------------------------------------------------------ NACL
def _nacl_rule(e):
    pr = e.get("PortRange") or {}
    ic = e.get("IcmpTypeCode") or {}
    proto = str(e.get("Protocol", "-1"))
    allp = proto == "-1"
    return B("egress" if e.get("Egress") else "ingress",
             A("protocol", proto),
             A("rule_no", e.get("RuleNumber")),
             A("action", (e.get("RuleAction") or "").lower()),
             A("cidr_block", e.get("CidrBlock")),
             A("ipv6_cidr_block", e.get("Ipv6CidrBlock")),
             A("from_port", 0 if allp else pr.get("From", 0)),
             A("to_port", 0 if allp else pr.get("To", 0)),
             A("icmp_type", ic.get("Type")) if proto == "1" else None,
             A("icmp_code", ic.get("Code")) if proto == "1" else None)


@mapping("AWS::EC2::NetworkAcl")
def nacl(ctx, r):
    ctx.ignore("NetworkAclId")
    nid = ctx.get("NetworkAclId") or r["primary_id"]
    entries = [e for e in (ctx.get("Entries") or []) if isinstance(e, dict) and e.get("RuleNumber") != 32767]
    entries.sort(key=lambda e: (bool(e.get("Egress")), e.get("RuleNumber", 0)))
    rules = [_nacl_rule(e) for e in entries]
    subnets = sorted({a.get("SubnetId") for a in (ctx.get("Associations") or []) if isinstance(a, dict) and a.get("SubnetId")})
    if ctx.get("IsDefault"):
        b = ctx.res("aws_default_network_acl", ctx.name_hint(), F,
                    [A("default_network_acl_id", ctx.fk("default-nacl-of:" + str(ctx.get("VpcId")), "default_network_acl_id")),
                     *rules, A("tags", ctx.tags())], import_id=nid,
                    ignore_changes=["subnet_ids"])
        ctx.approx("/configuration/Associations", "default NACL: subnet associations are implicit; "
                   "ignore_changes = [subnet_ids]")
    else:
        b = ctx.res("aws_network_acl", ctx.name_hint(), F,
                    [A("vpc_id", ctx.fk(ctx.get("VpcId"))), A("subnet_ids", ctx.fk(subnets) or None), *rules,
                     A("tags", ctx.tags())], import_id=nid)
    ctx.publish(b, "id", nid)


# ------------------------------------------------------------------ VPN
@mapping("AWS::EC2::CustomerGateway")
def cgw(ctx, r):
    ctx.ignore("CustomerGatewayId", "BgpAsnExtended")
    cid = ctx.get("CustomerGatewayId") or r["primary_id"]
    attrs = [
        A("bgp_asn", str(ctx.get("BgpAsn")) if ctx.get("BgpAsn") is not None else None),
        A("ip_address", ctx.get("IpAddress")),
        A("type", ctx.get("Type") or "ipsec.1"),
        A("device_name", ctx.get("DeviceName")),
        A("certificate_arn", ctx.get("CertificateArn")),
        A("tags", ctx.tags()),
    ]
    b = ctx.res("aws_customer_gateway", ctx.name_hint(), F, attrs, import_id=cid)
    ctx.publish(b, "id", cid)


@mapping("AWS::EC2::VPNGateway")
def vgw(ctx, r):
    ctx.ignore("VpnGatewayId", "Type")
    gid = ctx.get("VpnGatewayId") or r["primary_id"]
    att = [a for a in (ctx.get("VpcAttachments") or []) if isinstance(a, dict) and a.get("State") in (None, "attached", "attaching")]
    attrs = [
        A("vpc_id", ctx.fk(att[0]["VpcId"]) if att else None),
        A("amazon_side_asn", str(ctx.get("AmazonSideAsn")) if ctx.get("AmazonSideAsn") else None),
        A("availability_zone", ctx.get("AvailabilityZone")),
        A("tags", ctx.tags()),
    ]
    b = ctx.res("aws_vpn_gateway", ctx.name_hint(), F, attrs, import_id=gid)
    ctx.publish(b, "id", gid)


TUNNEL_KEYS = [  # (API key in TunnelOptions[i], terraform suffix, transform)
    ("TunnelInsideCidr", "inside_cidr", None),
    ("TunnelInsideIpv6Cidr", "inside_ipv6_cidr", None),
    ("PreSharedKey", "preshared_key", None),
    ("DpdTimeoutSeconds", "dpd_timeout_seconds", None),
    ("DpdTimeoutAction", "dpd_timeout_action", None),
    ("IkeVersions", "ike_versions", "values"),
    ("Phase1EncryptionAlgorithms", "phase1_encryption_algorithms", "values"),
    ("Phase2EncryptionAlgorithms", "phase2_encryption_algorithms", "values"),
    ("Phase1IntegrityAlgorithms", "phase1_integrity_algorithms", "values"),
    ("Phase2IntegrityAlgorithms", "phase2_integrity_algorithms", "values"),
    ("Phase1DHGroupNumbers", "phase1_dh_group_numbers", "values"),
    ("Phase2DHGroupNumbers", "phase2_dh_group_numbers", "values"),
    ("Phase1LifetimeSeconds", "phase1_lifetime_seconds", None),
    ("Phase2LifetimeSeconds", "phase2_lifetime_seconds", None),
    ("RekeyMarginTimeSeconds", "rekey_margin_time_seconds", None),
    ("RekeyFuzzPercentage", "rekey_fuzz_percentage", None),
    ("ReplayWindowSize", "replay_window_size", None),
    ("StartupAction", "startup_action", None),
]


@mapping("AWS::EC2::VPNConnection")
def vpn(ctx, r):
    ctx.ignore("VpnConnectionId", "CustomerGatewayConfiguration", "VgwTelemetry", "Category", "GatewayAssociationState",
               "PreSharedKeyArn")
    vid = ctx.get("VpnConnectionId") or r["primary_id"]
    o = ctx.get("Options") or {}
    attrs = [
        A("customer_gateway_id", ctx.fk(ctx.get("CustomerGatewayId"))),
        A("transit_gateway_id", ctx.fk(ctx.get("TransitGatewayId"))),
        A("vpn_gateway_id", ctx.fk(ctx.get("VpnGatewayId"))),
        A("type", ctx.get("Type") or "ipsec.1"),
        A("static_routes_only", o.get("StaticRoutesOnly"), False),
        A("enable_acceleration", o.get("EnableAcceleration"), False),
        A("local_ipv4_network_cidr", o.get("LocalIpv4NetworkCidr"), "0.0.0.0/0"),
        A("remote_ipv4_network_cidr", o.get("RemoteIpv4NetworkCidr"), "0.0.0.0/0"),
        A("tunnel_inside_ip_version", o.get("TunnelInsideIpVersion"), "ipv4"),
        A("outside_ip_address_type", o.get("OutsideIpAddressType"), "PublicIpv4"),
    ]
    tunnels = [t for t in (o.get("TunnelOptions") or []) if isinstance(t, dict)]
    tunnels.sort(key=lambda t: str(t.get("OutsideIpAddress", "")))
    for n, t in enumerate(tunnels[:2], start=1):
        for key, suffix, tr in TUNNEL_KEYS:
            v = t.get(key)
            if v is None or v == []:
                continue
            if tr == "values":
                v = sorted(x.get("Value") if isinstance(x, dict) else x for x in v)
            attrs.append(A(f"tunnel{n}_{suffix}", v))
        if t.get("LogOptions"):
            ctx.approx(f"/configuration/Options/TunnelOptions/{n-1}/LogOptions", "tunnel log options left to defaults")
    ctx.approx("/configuration/Options/TunnelOptions", "tunnel order follows the outside IP; AWS assigns outside IPs")
    attrs.append(A("tags", ctx.tags()))
    routes = [x for x in (ctx.get("Routes") or []) if isinstance(x, dict)]
    b = ctx.res("aws_vpn_connection", ctx.name_hint(), F, attrs, import_id=vid)
    ctx.publish(b, "id", vid)
    for rt in routes:
        if ctx.get("VpnGatewayId") and rt.get("DestinationCidrBlock"):
            ctx.res("aws_vpn_connection_route", f"{ctx.name_hint()}_{rt['DestinationCidrBlock']}", F,
                    [A("destination_cidr_block", rt["DestinationCidrBlock"]), A("vpn_connection_id", ctx.fk(vid))],
                    part="route:" + rt["DestinationCidrBlock"], import_id=None)
            ctx.approx("/configuration/Routes", "aws_vpn_connection_route has no import; the route is re-put")


# ------------------------------------------------------------------ Network Firewall
@mapping("AWS::NetworkFirewall::Firewall")
def nfw(ctx, r):
    fw = ctx.get("Firewall") or ctx.cfg
    ctx.ignore("FirewallStatus", "DescribeFirewall#FirewallStatus", "FirewallArn", "FirewallId", "UpdateToken", "NumberOfAssociations",
               "TransitGatewayOwnerAccountId")
    g = (lambda k: fw.get(k)) if fw is not ctx.cfg else ctx.get
    arn = g("FirewallArn") or r.get("arn") or r["primary_id"]
    pol = g("FirewallPolicyArn")
    attrs = [
        A("name", g("FirewallName") or r.get("name")),
        A("description", g("Description")),
        A("firewall_policy_arn", ctx.fk(pol, "arn")),
        A("vpc_id", ctx.fk(g("VpcId"))),
        A("delete_protection", g("DeleteProtection"), False),
        A("subnet_change_protection", g("SubnetChangeProtection"), False),
        A("firewall_policy_change_protection", g("FirewallPolicyChangeProtection"), False),
    ]
    for sm in sorted(g("SubnetMappings") or [], key=lambda x: str(x.get("SubnetId"))):
        attrs.append(B("subnet_mapping", A("subnet_id", ctx.fk(sm.get("SubnetId"))),
                       A("ip_address_type", sm.get("IPAddressType"), "IPV4")))
    attrs.append(A("tags", ctx.tags()))
    if pol and not ctx.gen.find("AWS::NetworkFirewall::FirewallPolicy", pol):
        ctx.miss("/configuration/Firewall/FirewallPolicyArn", "firewall policy and its rule groups are not in the "
                 "inventory: referenced by literal ARN, not generated (aws_networkfirewall_firewall_policy / "
                 "rule_group)", "capture_gap")
    if g("EncryptionConfiguration"):
        ctx.approx("/configuration/Firewall/EncryptionConfiguration", "encryption configuration left to defaults")
    b = ctx.res("aws_networkfirewall_firewall", ctx.name_hint(g("FirewallName")), F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "id", arn)
