"""Curated collector tests: a small moto estate (in-process mock_aws, fake creds), every curated collector run
through the local driver, and each produced configuration / supplementary compared to the shape of the
corresponding rows in POC/inventory/sample.cmap.sqlite.

    SP/motoenv/bin/python -m unittest discover -s POC/scanner/tests -p 'test_cur_*.py' -v

Fields the sample has but moto does not return are recorded as moto gaps (MOTO_GAPS), not failures. A type fails
only when (a) the collector produced nothing, (b) a supplementary key differs from the sample's key set (for the
calls moto implements), or (c) the configuration shape match falls below the per-type floor.
"""
from __future__ import annotations

import json
import unittest

from test_cur__driver import Driver, merged_sample_shape, paths  # noqa: F401  (sets fake creds first)

import boto3  # noqa: E402
from moto import mock_aws  # noqa: E402

from cloudmap.scan.collectors.base import load_collectors  # noqa: E402

ACCT, R = "123456789012", "us-east-1"
REPORT: dict = {}


def pdoc(*s):
    return json.dumps({"Version": "2012-10-17", "Statement": list(s)})


def build_estate():
    """Create one of everything the PoC sample has (as far as moto allows). Fixture clients only."""
    e = {}
    ec2 = boto3.client("ec2", region_name=R)
    vpc = ec2.create_vpc(CidrBlock="10.1.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": "prod-vpc"}]}])["Vpc"]["VpcId"]
    e["vpc"] = vpc
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    sa = ec2.create_subnet(VpcId=vpc, CidrBlock="10.1.0.0/24", AvailabilityZone="us-east-1a")["Subnet"]["SubnetId"]
    sb = ec2.create_subnet(VpcId=vpc, CidrBlock="10.1.1.0/24", AvailabilityZone="us-east-1b")["Subnet"]["SubnetId"]
    ec2.create_tags(Resources=[sa], Tags=[{"Key": "Name", "Value": "prod-a"}])
    igw = ec2.create_internet_gateway()["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    alloc = ec2.allocate_address(Domain="vpc")["AllocationId"]
    nat = ec2.create_nat_gateway(SubnetId=sa, AllocationId=alloc)["NatGateway"]["NatGatewayId"]
    rtb = ec2.create_route_table(VpcId=vpc)["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=rtb, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=rtb, SubnetId=sa)
    alb_sg = ec2.create_security_group(GroupName="web-alb-sg", Description="web tier ALB", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=alb_sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                         "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "https"}]}])
    app_sg = ec2.create_security_group(GroupName="app-sg", Description="app", VpcId=vpc)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=app_sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
                                         "UserIdGroupPairs": [{"GroupId": alb_sg}]}])
    ec2.create_vpc_endpoint(VpcId=vpc, ServiceName=f"com.amazonaws.{R}.s3", VpcEndpointType="Interface", SubnetIds=[sa],
                            SecurityGroupIds=[app_sg], PolicyDocument=pdoc({"Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*"}))
    tgw = ec2.create_transit_gateway(Description="org hub")["TransitGateway"]["TransitGatewayId"]
    att = ec2.create_transit_gateway_vpc_attachment(TransitGatewayId=tgw, VpcId=vpc, SubnetIds=[sa])["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    trt = ec2.create_transit_gateway_route_table(TransitGatewayId=tgw)["TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=trt, TransitGatewayAttachmentId=att)
    ec2.enable_transit_gateway_route_table_propagation(TransitGatewayRouteTableId=trt, TransitGatewayAttachmentId=att)
    ec2.create_transit_gateway_route(DestinationCidrBlock="0.0.0.0/0", TransitGatewayRouteTableId=trt, TransitGatewayAttachmentId=att)
    cgw = ec2.create_customer_gateway(BgpAsn=65000, PublicIp="198.51.100.7", Type="ipsec.1")["CustomerGateway"]["CustomerGatewayId"]
    ec2.create_vpn_connection(CustomerGatewayId=cgw, Type="ipsec.1", TransitGatewayId=tgw)
    vgw = ec2.create_vpn_gateway(Type="ipsec.1")["VpnGateway"]["VpnGatewayId"]
    ec2.attach_vpn_gateway(VpcId=vpc, VpnGatewayId=vgw)
    ec2.create_egress_only_internet_gateway(VpcId=vpc)
    ami = ec2.describe_images(Owners=["amazon"])["Images"][0]["ImageId"]

    iam = boto3.client("iam")
    iam.create_role(RoleName="app-role", AssumeRolePolicyDocument=pdoc({"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}))
    iam.put_role_policy(RoleName="app-role", PolicyName="app-artifacts-read",
                        PolicyDocument=pdoc({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::artifacts/*"}))
    mp = iam.create_policy(PolicyName="app-extra", PolicyDocument=pdoc({"Effect": "Allow", "Action": "ec2:Describe*", "Resource": "*"}))
    iam.attach_role_policy(RoleName="app-role", PolicyArn=mp["Policy"]["Arn"])
    iam.create_instance_profile(InstanceProfileName="app-role")
    iam.add_role_to_instance_profile(InstanceProfileName="app-role", RoleName="app-role")
    iam.create_open_id_connect_provider(Url="https://token.actions.githubusercontent.com", ClientIDList=["sts.amazonaws.com"],
                                        ThumbprintList=["6938fd4d98bab03faadb97b34396831e3780aea1"])
    iam.create_saml_provider(Name="AWSSSO_1a2b_DO_NOT_DELETE", SAMLMetadataDocument="<md:EntityDescriptor xmlns:md='urn:oasis:names:tc:SAML:2.0:metadata' entityID='x'/>" * 20)
    iam.update_account_password_policy(MinimumPasswordLength=14, RequireSymbols=True)

    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.medium", SubnetId=sa, SecurityGroupIds=[app_sg],
                      UserData="#!/bin/bash\necho PLANTED-SECRET-USERDATA", IamInstanceProfile={"Name": "app-role"},
                      TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "app-1"}]}])
    inst = ec2.describe_instances()["Reservations"][0]["Instances"][0]["InstanceId"]

    elb = boto3.client("elbv2", region_name=R)
    lb = elb.create_load_balancer(Name="web-alb", Subnets=[sa, sb], SecurityGroups=[alb_sg], Scheme="internet-facing",
                                  Tags=[{"Key": "Name", "Value": "web-alb"}])["LoadBalancers"][0]["LoadBalancerArn"]
    tg = elb.create_target_group(Name="app-tg", Protocol="HTTP", Port=8080, VpcId=vpc, HealthCheckPath="/health")["TargetGroups"][0]["TargetGroupArn"]
    elb.register_targets(TargetGroupArn=tg, Targets=[{"Id": inst, "Port": 8080}])
    elb.create_listener(LoadBalancerArn=lb, Protocol="HTTP", Port=80, DefaultActions=[{"Type": "forward", "TargetGroupArn": tg}])

    rds = boto3.client("rds", region_name=R)
    rds.create_db_subnet_group(DBSubnetGroupName="orders-db-subnets", DBSubnetGroupDescription="orders", SubnetIds=[sa, sb])
    rds.create_db_instance(DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.medium", Engine="postgres",
                           MasterUsername="ordersadmin", MasterUserPassword="PLANTED-SECRET-PW", AllocatedStorage=100,
                           DBSubnetGroupName="orders-db-subnets", VpcSecurityGroupIds=[app_sg], DBName="orders",
                           Tags=[{"Key": "Name", "Value": "orders-db"}])

    kms = boto3.client("kms", region_name=R)
    kid = kms.create_key(Description="datalake SSE-KMS")["KeyMetadata"]["KeyId"]
    kms.create_alias(AliasName="alias/datalake", TargetKeyId=kid)
    kms.enable_key_rotation(KeyId=kid)
    e["kms"] = kid

    s3 = boto3.client("s3", region_name=R)
    s3.create_bucket(Bucket="artifacts")
    s3.put_bucket_policy(Bucket="artifacts", Policy=pdoc({"Sid": "PartnerDeploy", "Effect": "Allow",
                         "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::artifacts/*"}))
    s3.put_public_access_block(Bucket="artifacts", PublicAccessBlockConfiguration={k: True for k in (
        "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_versioning(Bucket="artifacts", VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_encryption(Bucket="artifacts", ServerSideEncryptionConfiguration={"Rules": [
        {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": kid}, "BucketKeyEnabled": True}]})
    s3.put_bucket_ownership_controls(Bucket="artifacts", OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
    s3.put_bucket_tagging(Bucket="artifacts", Tagging={"TagSet": [{"Key": "class", "Value": "deploy-source"}]})
    s3.create_bucket(Bucket="org-trail-logs", ObjectLockEnabledForBucket=True)
    s3.put_object_lock_configuration(Bucket="org-trail-logs", ObjectLockConfiguration={"ObjectLockEnabled": "Enabled",
                                     "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 365}}})
    boto3.client("s3control", region_name=R).put_public_access_block(AccountId=ACCT, PublicAccessBlockConfiguration={
        k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})

    ct = boto3.client("cloudtrail", region_name=R)
    ct.create_trail(Name="org-trail", S3BucketName="org-trail-logs", IsMultiRegionTrail=True, EnableLogFileValidation=True)
    ct.start_logging(Name="org-trail")
    boto3.client("guardduty", region_name=R).create_detector(Enable=True)

    r53 = boto3.client("route53")
    zid = r53.create_hosted_zone(Name="example.com.", CallerReference="c1")["HostedZone"]["Id"].split("/")[-1]
    r53.change_resource_record_sets(HostedZoneId=zid, ChangeBatch={"Changes": [{"Action": "CREATE", "ResourceRecordSet": {
        "Name": "vpn.example.com.", "Type": "A", "TTL": 300, "ResourceRecords": [{"Value": "198.51.100.7"}]}},
        {"Action": "CREATE", "ResourceRecordSet": {"Name": "app.example.com.", "Type": "A", "AliasTarget": {
            "HostedZoneId": "Z35SXDOTRQ7X7K", "DNSName": "dualstack.web-alb-1.us-east-1.elb.amazonaws.com.", "EvaluateTargetHealth": True}}}]})
    r53.create_hosted_zone(Name="s3.us-east-1.amazonaws.com.", CallerReference="c2", VPC={"VPCRegion": R, "VPCId": vpc},
                           HostedZoneConfig={"Comment": "S3 via vpce", "PrivateZone": True})

    try:
        nfw = boto3.client("network-firewall", region_name=R)
        # moto 5.2.5 does not implement firewall policies: the firewall points at a policy ARN that does not exist
        nfw.create_firewall(FirewallName="inspection-fw", FirewallPolicyArn=f"arn:aws:network-firewall:{R}:{ACCT}:firewall-policy/inspection-policy",
                            VpcId=vpc, SubnetMappings=[{"SubnetId": sa}], Description="central inspection")
    except Exception as ex:  # noqa: BLE001
        e["nfw_error"] = repr(ex)[:200]

    org = boto3.client("organizations")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    org.enable_policy_type(RootId=root, PolicyType="SERVICE_CONTROL_POLICY")
    ou = org.create_organizational_unit(ParentId=root, Name="Workloads")["OrganizationalUnit"]["Id"]
    acc = org.create_account(Email="prod@example.com", AccountName="prod", Tags=[{"Key": "env", "Value": "prod"}])
    new_acct = acc["CreateAccountStatus"]["AccountId"]
    org.move_account(AccountId=new_acct, SourceParentId=root, DestinationParentId=ou)
    p = org.create_policy(Content=pdoc({"Sid": "DenyLeave", "Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"}),
                          Description="Deny LeaveOrganization", Name="deny-leave-org", Type="SERVICE_CONTROL_POLICY")
    org.attach_policy(PolicyId=p["Policy"]["PolicySummary"]["Id"], TargetId=ou)

    try:
        sso = boto3.client("sso-admin", region_name=R)
        inst_arn = sso.list_instances()["Instances"][0]["InstanceArn"]
        ps = sso.create_permission_set(InstanceArn=inst_arn, Name="AdministratorAccess", Description="Full admin",
                                       SessionDuration="PT8H")["PermissionSet"]["PermissionSetArn"]
        sso.attach_managed_policy_to_permission_set(InstanceArn=inst_arn, PermissionSetArn=ps,
                                                    ManagedPolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
        sso.create_account_assignment(InstanceArn=inst_arn, TargetId=new_acct, TargetType="AWS_ACCOUNT", PermissionSetArn=ps,
                                      PrincipalType="GROUP", PrincipalId="90676e5b3c-4f1d2a3b-5c6d-4e7f-8a9b-0c1d2e3f4a5b")
        # (no ProvisionPermissionSet: moto 5.2.5 records the caller's account instead of TargetId, so the
        #  collector's org-account fallback path is what this fixture exercises)
    except Exception as ex:  # noqa: BLE001
        e["sso_error"] = repr(ex)[:200]

    try:
        ram = boto3.client("ram", region_name=R)
        ram.create_resource_share(name="tgw-share", resourceArns=[f"arn:aws:ec2:{R}:{ACCT}:transit-gateway/{tgw}"],
                                  principals=[new_acct])
    except Exception as ex:  # noqa: BLE001
        e["ram_error"] = repr(ex)[:200]
    return e


# per-type configuration shape floor (fraction of the sample's key paths moto returns); lower floors are moto gaps
FLOOR = {"default": 0.5}

# types in the PoC sample whose curated collector exists here; each gets a test
POC_TYPES = [
    "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::RouteTable", "AWS::EC2::InternetGateway", "AWS::EC2::NatGateway",
    "AWS::EC2::EIP", "AWS::EC2::SecurityGroup", "AWS::EC2::NetworkAcl", "AWS::EC2::VPCEndpoint", "AWS::EC2::TransitGateway",
    "AWS::EC2::TransitGatewayAttachment", "AWS::EC2::TransitGatewayRouteTable", "AWS::EC2::CustomerGateway",
    "AWS::EC2::VPNConnection", "AWS::EC2::VPNGateway", "AWS::EC2::Instance", "cloudmap::EC2::RegionalSettings",
    "AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::ElasticLoadBalancingV2::Listener", "AWS::ElasticLoadBalancingV2::TargetGroup",
    "AWS::RDS::DBInstance", "AWS::KMS::Key", "AWS::CloudTrail::Trail", "AWS::GuardDuty::Detector", "AWS::S3::Bucket",
    "cloudmap::S3::AccountPublicAccessBlock", "AWS::IAM::Role", "AWS::IAM::InstanceProfile", "AWS::IAM::OIDCProvider",
    "AWS::IAM::SAMLProvider", "cloudmap::IAM::AccountPasswordPolicy", "AWS::Route53::HostedZone", "AWS::Route53::RecordSet",
    "AWS::NetworkFirewall::Firewall", "AWS::NetworkFirewall::FirewallPolicy", "AWS::SSO::PermissionSet", "AWS::SSO::Assignment",
]
# AWS::Organizations::{OrganizationalUnit,Account,Policy} are produced by the core agent's discovery/org.py
# (org-scope discovery), so there is no curated duplicate; their edges are still covered by test_cur_edges.
EXTRA_TYPES = ["AWS::RAM::ResourceShare", "AWS::EC2::EgressOnlyInternetGateway"]


# supplementary keys the W2 work added on purpose (the frozen PoC sample predates them)
NEW_SUPP = {"cloudmap::EC2::RegionalSettings": {"ec2:DescribeVpcBlockPublicAccessOptions"}, "AWS::KMS::Key": {"kms:ListGrants"},
            "AWS::S3::Bucket": {"s3:GetBucketAcl"}, "AWS::ElasticLoadBalancingV2::Listener": {"elbv2:DescribeRules"},
            "AWS::SSO::PermissionSet": {"sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet",
                                        "sso-admin:GetPermissionsBoundaryForPermissionSet"}}


class CuratedCollectors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mock = mock_aws()
        cls.mock.start()
        cls.estate = build_estate()
        cols = [c for c in load_collectors(("curated",))]
        assert not getattr(load_collectors, "errors", None), load_collectors.errors
        cls.collectors = {c.type: c for c in cols}
        cls.driver = Driver(account=ACCT, region=R)
        cls.out = {}
        for t, c in cls.collectors.items():
            cls.out[t] = list(cls.driver.run([c]).values())

    @classmethod
    def tearDownClass(cls):
        cls.mock.stop()
        lines = ["type | collector | shape match | supp keys | moto gaps (sample fields moto does not return)"]
        for t in POC_TYPES + EXTRA_TYPES:
            r = REPORT.get(t, {})
            lines.append(f"{t} | {r.get('n', 0)} rows | {r.get('match', 'n/a')} | {r.get('supp', '')} | {r.get('gaps', '')}")
        print("\n" + "\n".join(lines))
        failed_calls = sorted({(s, o, x) for s, o, x in cls.driver.log if x != "ok"})
        print("non-ok calls (moto):", failed_calls)

    def check_type(self, rtype):
        self.assertIn(rtype, self.collectors, f"no curated collector for {rtype}")
        rows = self.out.get(rtype) or []
        if rtype in MOTO_CANNOT and not rows:
            REPORT[rtype] = {"n": 0, "match": "n/a", "supp": "", "gaps": MOTO_CANNOT[rtype]}
            self.skipTest(MOTO_CANNOT[rtype])
        self.assertTrue(rows, f"{rtype}: collector produced no resources (estate notes: {self.estate})")
        cfg_paths, supp_keys = merged_sample_shape(rtype)
        ours_cfg, ours_supp = set(), set()
        for r in rows:
            ours_cfg |= paths(r.configuration)
            ours_supp |= set(r.supplementary)
            for v in r.supplementary.values():
                self.assertIn("status", v)
            self.assertIsInstance(r.provider_id, str)
        match = len(cfg_paths & ours_cfg) / len(cfg_paths) if cfg_paths else 1.0
        # supplementary keys must be a subset of the sample's (never invent keys); the missing ones must be
        # explained by a failed (moto-unimplemented) call
        extra = ours_supp - supp_keys - NEW_SUPP.get(rtype, set())
        self.assertFalse(extra if supp_keys else set(), f"{rtype}: supplementary keys not in sample: {extra}")
        failed = {f"{s}:{o}" for s, o, x in self.driver.log if x != "ok"}
        missing_supp = {k for k in supp_keys - ours_supp if k.split("#")[0] not in failed}
        gaps = sorted(cfg_paths - ours_cfg)
        REPORT[rtype] = {"n": len(rows), "match": f"{match:.0%}",
                         "supp": "=" if supp_keys == ours_supp else f"missing {sorted(supp_keys - ours_supp)}",
                         "gaps": ", ".join(gaps[:12]) + (f" (+{len(gaps) - 12})" if len(gaps) > 12 else "")}
        # some supplementary records are filled only when the estate has the setting; tolerate missing ones that
        # the driver recorded as moto failures (see non-ok calls in the report)
        self.assertFalse(missing_supp - TOLERATED_MISSING_SUPP.get(rtype, set()),
                         f"{rtype}: sample supplementary keys never produced: {missing_supp}")
        self.assertGreaterEqual(match, FLOOR.get(rtype, FLOOR["default"]), f"{rtype}: shape {match:.0%}; missing {gaps}")


# supplementary keys the sample has only for a state this estate does not have (password policy absent)
TOLERATED_MISSING_SUPP: dict = {"cloudmap::IAM::AccountPasswordPolicy": {"iam:GetAccountPasswordPolicy"}}
# moto gaps that pull the configuration shape below the default floor (see the report for the missing fields)
FLOOR.update({
    "AWS::EC2::VPNConnection": 0.1,          # moto returns no Options/TunnelOptions/VgwTelemetry/Category
    "cloudmap::EC2::RegionalSettings": 0.1,   # moto: only GetEbsEncryptionByDefault implemented
    "AWS::ElasticLoadBalancingV2::Listener": 0.4,   # moto: no ForwardConfig/Order; estate listener is HTTP (no cert)
    "AWS::NetworkFirewall::Firewall": 0.4,
})
# types moto cannot produce at all (collector exists; test checks only that the collector ran without error)
MOTO_CANNOT = {"AWS::NetworkFirewall::FirewallPolicy": "moto 5.2.5: ListFirewallPolicies/CreateFirewallPolicy not implemented"}


def _mk(t):
    return lambda self: self.check_type(t)


for _t in POC_TYPES + EXTRA_TYPES:
    setattr(CuratedCollectors, "test_" + _t.replace("::", "_").replace("-", "_"), _mk(_t))


class CuratedContract(unittest.TestCase):
    """No AWS at all: declared ops, error paths and stored shapes."""

    def setUp(self):
        from test_cur__driver import Ctx
        self.cols = load_collectors(("curated",))
        self.ctx = Ctx(ACCT, R)

    def test_ops_read_only_and_never_data_plane(self):
        for c in self.cols:
            for op in c.ops:
                op = op[1] if isinstance(op, tuple) else op      # (service, op) when it is not the collector's service
                self.assertTrue(op.startswith(("Describe", "Get", "List", "Search", "BatchGet")), (c.type, op))
                self.assertNotIn(op, ("GetFunction", "GetSecretValue", "GetObject", "GetParameter", "GetParameters"), c.type)
            self.assertIn(c.scope, ("org", "global", "regional"))

    def test_one_collector_per_type(self):
        types = [c.type for c in self.cols]
        self.assertEqual(len(types), len(set(types)))
        missing = set(POC_TYPES) - set(types)
        self.assertFalse(missing)

    def test_password_policy_absent(self):
        from cloudmap.scan.collectors.base import CallError
        from cloudmap.scan.collectors.curated.iam import AccountPasswordPolicy
        c = AccountPasswordPolicy()
        call = c.enumerate(self.ctx)[0]
        em = c.on_result(self.ctx, call, CallError("not_found", "NoSuchEntity", "x"))
        (_k, res), = em.resources
        self.assertEqual(res.configuration, {})
        self.assertEqual(res.supplementary, {"iam:GetAccountPasswordPolicy": {"status": "absent", "error_code": "NoSuchEntity"}})
        self.assertEqual(res.region, "global")

    def test_kms_grants_per_customer_key(self):
        from cloudmap.scan.collectors.base import Call
        from cloudmap.scan.collectors.curated.data import KmsKey
        c = KmsKey()
        md = {"KeyId": "k1", "Arn": f"arn:aws:kms:{R}:{ACCT}:key/k1", "KeyManager": "CUSTOMER", "KeyState": "Enabled"}
        em = c.on_result(self.ctx, Call("kms", "DescribeKey", {"KeyId": "k1"}, paginate=False), {"KeyMetadata": md})
        (k, res), = em.resources
        self.ctx.register(k, res)
        lg = next(x for x in em.calls if x.op == "ListGrants")
        self.assertEqual((lg.params, lg.key, lg.optional, lg.paginate), ({"KeyId": "k1"}, k, True, True))
        grants = {"Grants": [{"GrantId": "g1", "GranteePrincipal": "arn:aws:iam::999988887777:root", "Operations": ["Decrypt"]}]}
        c.on_result(self.ctx, lg, grants)
        self.assertEqual(res.supplementary["kms:ListGrants"], {"status": "ok", "value": grants})
        aws = c.on_result(self.ctx, Call("kms", "DescribeKey", {"KeyId": "k2"}, paginate=False),
                          {"KeyMetadata": {**md, "KeyId": "k2", "KeyManager": "AWS"}})
        self.assertEqual((aws.resources, aws.calls), ([], []), "AWS managed keys: neither the key nor its grants")

    def test_permission_set_customer_policies_and_no_boundary(self):
        from cloudmap.scan.collectors.base import CallError
        from cloudmap.scan.collectors.curated.sso import PermissionSet
        c, ps = PermissionSet(), "arn:aws:sso:::permissionSet/ssoins-1/ps-1"
        call = c.on_result(self.ctx, c.enumerate(self.ctx)[0], {"Instances": [{"InstanceArn": "arn:aws:sso:::instance/ssoins-1"}]}).calls[0]
        call = c.on_result(self.ctx, call, {"PermissionSets": [ps]}).calls[0]
        em = c.on_result(self.ctx, call, {"PermissionSet": {"Name": "Admin", "PermissionSetArn": ps}})
        (k, res), = em.resources
        self.ctx.register(k, res)
        calls = {x.op: x for x in em.calls}
        refs = {"CustomerManagedPolicyReferences": [{"Name": "corp-admin", "Path": "/corp/"}]}
        c.on_result(self.ctx, calls["ListCustomerManagedPolicyReferencesInPermissionSet"], refs)
        c.on_result(self.ctx, calls["GetPermissionsBoundaryForPermissionSet"], CallError("not_found", "ResourceNotFoundException", "x"))
        self.assertEqual(res.supplementary["sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet"], {"status": "ok", "value": refs})
        self.assertEqual(res.supplementary["sso-admin:GetPermissionsBoundaryForPermissionSet"],
                         {"status": "absent", "error_code": "ResourceNotFoundException"})
        self.assertEqual(res.field_status, {})
        self.assertTrue(calls["ListCustomerManagedPolicyReferencesInPermissionSet"].paginate)

    def test_bucket_detail_absent_and_denied(self):
        from cloudmap.scan.collectors.base import CallError
        from cloudmap.scan.collectors.curated.s3 import Bucket
        c = Bucket()
        em = c.on_result(self.ctx, c.enumerate(self.ctx)[0], {"Buckets": [{"Name": "b1", "CreationDate": "2024-01-01T00:00:00Z", "BucketRegion": "eu-west-1"}]})
        (k, res), = em.resources
        self.ctx.register(k, res)          # what the engine does with Emit.resources
        self.assertEqual(res.region, "eu-west-1")
        (loc,) = em.calls                  # GetBucketLocation first; the details follow, routed to the bucket's Region
        self.assertEqual((loc.op, loc.key, loc.optional), ("GetBucketLocation", k, True))
        em = c.on_result(self.ctx, loc, {"LocationConstraint": "eu-west-1"})
        self.assertTrue(em.calls and all(x.key == k and x.optional and x.region == "eu-west-1" for x in em.calls))
        pol = next(x for x in em.calls if x.op == "GetBucketPolicy")
        c.on_result(self.ctx, pol, CallError("not_found", "NoSuchBucketPolicy", "x"))
        enc = next(x for x in em.calls if x.op == "GetBucketEncryption")
        c.on_result(self.ctx, enc, CallError("denied", "AccessDenied", "x"))
        self.assertEqual(res.supplementary["s3:GetBucketPolicy"], {"status": "absent", "error_code": "NoSuchBucketPolicy"})
        self.assertEqual(res.supplementary["s3:GetBucketEncryption"], {"status": "denied", "error_code": "AccessDenied"})
        self.assertEqual(res.field_status, {"s3:GetBucketEncryption": "denied"})

    def test_listener_rules_are_a_detail_of_http_listeners(self):
        from cloudmap.scan.collectors.base import Call, CallError
        from cloudmap.scan.collectors.curated.elbv2 import Listener
        c = Listener()
        lb = f"arn:aws:elasticloadbalancing:{R}:{ACCT}:loadbalancer/app/web/0a1b"
        ls = [{"ListenerArn": f"{lb.replace('loadbalancer', 'listener')}/{p}", "LoadBalancerArn": lb, "Port": p, "Protocol": proto}
              for p, proto in ((443, "HTTPS"), (8443, "TCP"))]
        em = c.on_result(self.ctx, Call("elbv2", "DescribeListeners", {"LoadBalancerArn": lb}), {"Listeners": ls})
        for k, r in em.resources:
            self.ctx.register(k, r)
        (rules,) = em.calls                # a TCP listener has its default action only
        self.assertEqual((rules.op, rules.params, rules.paginate, rules.optional),
                         ("DescribeRules", {"ListenerArn": ls[0]["ListenerArn"]}, True, True))
        got = [{"RuleArn": "r", "Priority": "default", "IsDefault": True, "Conditions": [], "Actions": []}]
        c.on_result(self.ctx, rules, {"Rules": got, "NextMarker": "m"})
        res = self.ctx.resource(rules.key)
        self.assertEqual(res.supplementary["elbv2:DescribeRules"], {"status": "ok", "value": {"Rules": got}})
        c.on_result(self.ctx, rules, CallError("denied", "AccessDenied", "x"))
        self.assertEqual(res.field_status, {"elbv2:DescribeRules": "denied"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
