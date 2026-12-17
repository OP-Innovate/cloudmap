"""EC2 / VPC curated collectors (regional). Shapes follow build_sample.py."""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ListThenDetail, arn, ok


class _Ec2(ListThenDetail):
    service = "ec2"
    scope = "regional"
    arn_kind = ""
    default_rule = ""          # rule id of the console-default flag ("is_default" label); is_default() says when it applies

    def is_default(self, item) -> bool:
        return False

    def labels_of(self, item):
        return [("is_default", "definitive", self.default_rule)] if self.default_rule and self.is_default(item) else []

    def arn_of(self, ctx, item):
        return arn(ctx, "ec2", f"{self.arn_kind}/{item[self.id_field]}") if self.arn_kind else None


class Vpc(_Ec2):
    type = "AWS::EC2::VPC"
    list_op, list_key, id_field, arn_kind = "DescribeVpcs", "Vpcs", "VpcId", "vpc"
    ops = ("DescribeVpcs", "DescribeVpcAttribute")
    default_rule = "ec2.vpc.is_default"

    def is_default(self, item):
        return bool(item.get("IsDefault"))

    def details(self, ctx, item, key, res):
        return [self.detail("DescribeVpcAttribute", {"Attribute": a, "VpcId": item["VpcId"]}, key)
                for a in ("enableDnsSupport", "enableDnsHostnames")]

    def role(self, call):
        if call.op == "DescribeVpcAttribute":
            return f"ec2:DescribeVpcAttribute#{call.params['Attribute']}"
        return super().role(call)


class Subnet(_Ec2):
    type = "AWS::EC2::Subnet"
    list_op, list_key, id_field = "DescribeSubnets", "Subnets", "SubnetId"
    ops = ("DescribeSubnets",)
    default_rule = "ec2.subnet.is_default"

    def is_default(self, item):
        return bool(item.get("DefaultForAz"))

    def arn_of(self, ctx, item):
        return item.get("SubnetArn") or arn(ctx, "ec2", f"subnet/{item['SubnetId']}")


class RouteTable(_Ec2):
    type = "AWS::EC2::RouteTable"
    list_op, list_key, id_field, arn_kind = "DescribeRouteTables", "RouteTables", "RouteTableId", "route-table"
    ops = ("DescribeRouteTables",)
    default_rule = "ec2.route_table.is_main"

    def is_default(self, item):
        return any(a.get("Main") for a in item.get("Associations") or [])


class InternetGateway(_Ec2):
    type = "AWS::EC2::InternetGateway"
    list_op, list_key, id_field, arn_kind = "DescribeInternetGateways", "InternetGateways", "InternetGatewayId", "internet-gateway"
    ops = ("DescribeInternetGateways",)


class EgressOnlyInternetGateway(_Ec2):
    type = "AWS::EC2::EgressOnlyInternetGateway"
    list_op, list_key, id_field, arn_kind = ("DescribeEgressOnlyInternetGateways", "EgressOnlyInternetGateways",
                                             "EgressOnlyInternetGatewayId", "egress-only-internet-gateway")
    ops = ("DescribeEgressOnlyInternetGateways",)


class NatGateway(_Ec2):
    type = "AWS::EC2::NatGateway"
    list_op, list_key, id_field, arn_kind = "DescribeNatGateways", "NatGateways", "NatGatewayId", "natgateway"
    ops = ("DescribeNatGateways",)

    def keep(self, ctx, item):
        return item.get("State") not in ("deleted",)


class Eip(_Ec2):
    type = "AWS::EC2::EIP"
    list_op, list_key, id_field, arn_kind = "DescribeAddresses", "Addresses", "AllocationId", "elastic-ip"
    ops = ("DescribeAddresses",)

    def list_calls(self, ctx):
        return [Call("ec2", "DescribeAddresses", {}, paginate=False)]

    def keep(self, ctx, item):
        return "AllocationId" in item


class SecurityGroup(_Ec2):
    type = "AWS::EC2::SecurityGroup"
    list_op, list_key, id_field = "DescribeSecurityGroups", "SecurityGroups", "GroupId"
    ops = ("DescribeSecurityGroups", "DescribeSecurityGroupRules")
    default_rule = "ec2.security_group.is_default"

    def is_default(self, item):
        return item.get("GroupName") == "default"

    def arn_of(self, ctx, item):
        return item.get("SecurityGroupArn") or arn(ctx, "ec2", f"security-group/{item['GroupId']}")

    def details(self, ctx, item, key, res):
        return [self.detail("DescribeSecurityGroupRules", {"Filters": [{"Name": "group-id", "Values": [item["GroupId"]]}]},
                            key, paginate=True)]

    def on_detail(self, ctx, call, res, body):
        rules = sorted(body.get("SecurityGroupRules") or [], key=lambda r: r.get("SecurityGroupRuleId", ""))
        res.supplementary["ec2:DescribeSecurityGroupRules"] = ok({"SecurityGroupRules": rules})


class NetworkAcl(_Ec2):
    type = "AWS::EC2::NetworkAcl"
    list_op, list_key, id_field, arn_kind = "DescribeNetworkAcls", "NetworkAcls", "NetworkAclId", "network-acl"
    ops = ("DescribeNetworkAcls",)
    default_rule = "ec2.network_acl.is_default"

    def is_default(self, item):
        return bool(item.get("IsDefault"))


class VpcEndpoint(_Ec2):
    type = "AWS::EC2::VPCEndpoint"
    list_op, list_key, id_field, arn_kind = "DescribeVpcEndpoints", "VpcEndpoints", "VpcEndpointId", "vpc-endpoint"
    ops = ("DescribeVpcEndpoints",)


class TransitGateway(_Ec2):
    type = "AWS::EC2::TransitGateway"
    list_op, list_key, id_field = "DescribeTransitGateways", "TransitGateways", "TransitGatewayId"
    ops = ("DescribeTransitGateways",)

    def keep(self, ctx, item):   # shared TGWs appear in spokes too; the row lives with the owner
        return item.get("OwnerId") in (None, ctx.account)

    def arn_of(self, ctx, item):
        return item.get("TransitGatewayArn")


class TransitGatewayAttachment(_Ec2):
    type = "AWS::EC2::TransitGatewayAttachment"
    list_op, list_key, id_field, arn_kind = ("DescribeTransitGatewayAttachments", "TransitGatewayAttachments",
                                             "TransitGatewayAttachmentId", "transit-gateway-attachment")
    ops = ("DescribeTransitGatewayAttachments", "DescribeTransitGatewayVpcAttachments")

    def keep(self, ctx, item):   # rows live with the TGW owner (build_sample); spoke-side copies are skipped
        return item.get("TransitGatewayOwnerId") in (None, ctx.account)

    def details(self, ctx, item, key, res):
        if item.get("ResourceType") != "vpc":
            return []
        return [self.detail("DescribeTransitGatewayVpcAttachments",
                            {"TransitGatewayAttachmentIds": [item["TransitGatewayAttachmentId"]]}, key)]

    def on_detail(self, ctx, call, res, body):
        lst = body.get("TransitGatewayVpcAttachments") or []
        if lst:
            res.supplementary["ec2:DescribeTransitGatewayVpcAttachments"] = ok(lst[0])


class TransitGatewayRouteTable(_Ec2):
    type = "AWS::EC2::TransitGatewayRouteTable"
    list_op, list_key, id_field, arn_kind = ("DescribeTransitGatewayRouteTables", "TransitGatewayRouteTables",
                                             "TransitGatewayRouteTableId", "transit-gateway-route-table")
    ops = ("DescribeTransitGatewayRouteTables", "SearchTransitGatewayRoutes",
           "GetTransitGatewayRouteTableAssociations", "GetTransitGatewayRouteTablePropagations")

    def details(self, ctx, item, key, res):
        p = {"TransitGatewayRouteTableId": item["TransitGatewayRouteTableId"]}
        return [self.detail("SearchTransitGatewayRoutes", dict(p, Filters=[{"Name": "state", "Values": ["active", "blackhole"]}]), key),
                self.detail("GetTransitGatewayRouteTableAssociations", dict(p), key, paginate=True),
                self.detail("GetTransitGatewayRouteTablePropagations", dict(p), key, paginate=True)]


class CustomerGateway(_Ec2):
    type = "AWS::EC2::CustomerGateway"
    list_op, list_key, id_field, arn_kind = "DescribeCustomerGateways", "CustomerGateways", "CustomerGatewayId", "customer-gateway"
    ops = ("DescribeCustomerGateways",)

    def list_calls(self, ctx):
        return [Call("ec2", self.list_op, {}, paginate=False)]


class VpnConnection(_Ec2):
    type = "AWS::EC2::VPNConnection"
    list_op, list_key, id_field, arn_kind = "DescribeVpnConnections", "VpnConnections", "VpnConnectionId", "vpn-connection"
    ops = ("DescribeVpnConnections",)

    def list_calls(self, ctx):
        return [Call("ec2", self.list_op, {}, paginate=False)]


class VpnGateway(_Ec2):
    type = "AWS::EC2::VPNGateway"
    list_op, list_key, id_field, arn_kind = "DescribeVpnGateways", "VpnGateways", "VpnGatewayId", "vpn-gateway"
    ops = ("DescribeVpnGateways",)

    def list_calls(self, ctx):
        return [Call("ec2", self.list_op, {}, paginate=False)]


class Instance(_Ec2):
    type = "AWS::EC2::Instance"
    list_op, list_key, id_field, arn_kind = "DescribeInstances", "Reservations", "InstanceId", "instance"
    ops = ("DescribeInstances", "DescribeInstanceAttribute", "DescribeVolumes")

    def items(self, body):
        for r in body.get("Reservations") or []:
            yield from r.get("Instances") or []

    def keep(self, ctx, item):
        return (item.get("State") or {}).get("Name") != "terminated"

    def details(self, ctx, item, key, res):
        out = [self.detail("DescribeInstanceAttribute", {"Attribute": "userData", "InstanceId": item["InstanceId"]}, key)]
        root = item.get("RootDeviceName")
        vol = next((m["Ebs"]["VolumeId"] for m in item.get("BlockDeviceMappings") or []
                    if m.get("DeviceName") == root and (m.get("Ebs") or {}).get("VolumeId")), None)
        if vol:
            out.append(self.detail("DescribeVolumes", {"VolumeIds": [vol]}, key))
        return out

    def role(self, call):
        if call.op == "DescribeInstanceAttribute":
            return f"ec2:DescribeInstanceAttribute#{call.params['Attribute']}"
        if call.op == "DescribeVolumes":
            return "ec2:DescribeVolumes#root"
        return super().role(call)


class RegionalSettings(Curated):
    """cloudmap::EC2::RegionalSettings: one row per (account, Region) composed from the account-level switches."""
    type = "cloudmap::EC2::RegionalSettings"
    service = "ec2"
    scope = "regional"
    ops = ("GetEbsEncryptionByDefault", "GetEbsDefaultKmsKeyId", "GetInstanceMetadataDefaults",
           "GetSerialConsoleAccessStatus", "GetImageBlockPublicAccessState", "GetSnapshotBlockPublicAccessState",
           "DescribeVpcBlockPublicAccessOptions")
    FIELD = {"GetEbsDefaultKmsKeyId": ("EbsDefaultKmsKeyId", "KmsKeyId"),
             "GetInstanceMetadataDefaults": ("InstanceMetadataDefaults", "AccountLevel"),
             "GetSerialConsoleAccessStatus": ("SerialConsoleAccessEnabled", "SerialConsoleAccessEnabled"),
             "GetImageBlockPublicAccessState": ("ImageBlockPublicAccessState", "ImageBlockPublicAccessState"),
             "GetSnapshotBlockPublicAccessState": ("SnapshotBlockPublicAccessState", "State"),
             "DescribeVpcBlockPublicAccessOptions": ("VpcBlockPublicAccessOptions", "VpcBlockPublicAccessOptions")}

    def list_calls(self, ctx):
        return [Call("ec2", "GetEbsEncryptionByDefault", {}, paginate=False)]

    def is_detail(self, call):
        return call.op != "GetEbsEncryptionByDefault"

    def on_list(self, ctx, call, body):
        cfg = {"EbsEncryptionByDefault": body.get("EbsEncryptionByDefault")}
        k, res = self.new(ctx, f"{ctx.account}:{ctx.region}", cfg, name=f"ec2 settings ({ctx.account} {ctx.region})", tags={})
        return Emit(resources=[(k, res)], calls=[self.detail(op, {}, k) for op in self.FIELD])

    def on_detail(self, ctx, call, res, body):
        res.supplementary[self.role(call)] = ok(body)
        f, src = self.FIELD[call.op]
        if src in body:
            res.configuration[f] = body[src]
        elif call.op == "GetInstanceMetadataDefaults":
            res.configuration[f] = {}


COLLECTORS = [Vpc(), Subnet(), RouteTable(), InternetGateway(), EgressOnlyInternetGateway(), NatGateway(), Eip(),
              SecurityGroup(), NetworkAcl(), VpcEndpoint(), TransitGateway(), TransitGatewayAttachment(),
              TransitGatewayRouteTable(), CustomerGateway(), VpnConnection(), VpnGateway(), Instance(), RegionalSettings()]
