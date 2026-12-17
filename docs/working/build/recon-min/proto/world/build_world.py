"""Build a small moto world and dump it as Config-item-shaped rows.

Run only with fake credentials (see run.sh). Never talks to real AWS: moto's
mock_aws intercepts every botocore request in-process.
"""
from __future__ import annotations

import json
import os
import sys

assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing", "fake credentials only"
assert os.environ.get("AWS_SHARED_CREDENTIALS_FILE") == "/dev/null"

import boto3
from moto import mock_aws

OUT = sys.argv[1]
ACCT = os.environ.get("MOTO_ACCOUNT_ID", "111100001111")
R = "us-east-1"


def row(uid, rtype, cfg, sup=None, region=R):
    return {"uid": uid, "resource_type": rtype, "account_id": ACCT, "region": region,
            "configuration": json.loads(json.dumps(cfg, default=str)), "supplementary": sup or {}}


@mock_aws
def build():
    ec2 = boto3.client("ec2", region_name=R)
    r53 = boto3.client("route53", region_name=R)
    s3 = boto3.client("s3", region_name=R)
    iam = boto3.client("iam", region_name=R)
    rows = []

    vpc = ec2.create_vpc(CidrBlock="10.20.0.0/16")["Vpc"]
    vid = vpc["VpcId"]
    eip = ec2.allocate_address(Domain="vpc")
    my_ip = eip["PublicIp"]

    pl = ec2.create_managed_prefix_list(PrefixListName="cloudfront-copy", AddressFamily="IPv4", MaxEntries=5,
                                        Entries=[{"Cidr": "130.176.0.0/18", "Description": "copied CloudFront origin-facing"}])["PrefixList"]
    sg = ec2.create_security_group(GroupName="web", Description="web", VpcId=vid)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "52.0.0.0/12"}, {"CidrIp": f"{my_ip}/32"}]},
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "34.64.0.0/16"}],
         "PrefixListIds": [{"PrefixListId": pl["PrefixListId"]}]},
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "52.1.2.3/32"}]},
        {"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "IpRanges": [{"CidrIp": "198.51.100.0/24"}]},
    ])
    nacl = ec2.create_network_acl(VpcId=vid)["NetworkAcl"]["NetworkAclId"]
    ec2.create_network_acl_entry(NetworkAclId=nacl, RuleNumber=90, Protocol="-1", RuleAction="deny", Egress=False, CidrBlock="52.0.0.0/13")
    ec2.create_network_acl_entry(NetworkAclId=nacl, RuleNumber=100, Protocol="-1", RuleAction="allow", Egress=False, CidrBlock="52.0.0.0/11")
    cgw = ec2.create_customer_gateway(Type="ipsec.1", PublicIp="34.65.1.1", BgpAsn=65000)["CustomerGateway"]

    for g in ec2.describe_security_groups(GroupIds=[sg])["SecurityGroups"]:
        # Cross-account reference injected (moto validates group ownership).
        g["IpPermissions"].append({"IpProtocol": "tcp", "FromPort": 8080, "ToPort": 8080,
                                   "UserIdGroupPairs": [{"UserId": "999988887777", "GroupId": "sg-0f00f00f00f00f00f"}]})
        rows.append(row(f"AWS::EC2::SecurityGroup|aws|{ACCT}|{R}|{sg}", "AWS::EC2::SecurityGroup", g))
    for n in ec2.describe_network_acls(NetworkAclIds=[nacl])["NetworkAcls"]:
        rows.append(row(f"AWS::EC2::NetworkAcl|aws|{ACCT}|{R}|{nacl}", "AWS::EC2::NetworkAcl", n))
    for v in ec2.describe_vpcs(VpcIds=[vid])["Vpcs"]:
        rows.append(row(f"AWS::EC2::VPC|aws|{ACCT}|{R}|{vid}", "AWS::EC2::VPC", v))
    for a in ec2.describe_addresses()["Addresses"]:
        rows.append(row(f"AWS::EC2::EIP|aws|{ACCT}|{R}|{a['AllocationId']}", "AWS::EC2::EIP", a))
    entries = ec2.get_managed_prefix_list_entries(PrefixListId=pl["PrefixListId"])["Entries"]
    rows.append(row(f"AWS::EC2::PrefixList|aws|{ACCT}|{R}|{pl['PrefixListId']}", "AWS::EC2::PrefixList",
                    {"PrefixListId": pl["PrefixListId"], "Entries": entries}))
    rows.append(row(f"AWS::EC2::CustomerGateway|aws|{ACCT}|{R}|{cgw['CustomerGatewayId']}", "AWS::EC2::CustomerGateway", cgw))

    # VPC endpoint whose policy allow-lists an outside account as a destination.
    vpce = ec2.create_vpc_endpoint(VpcId=vid, ServiceName=f"com.amazonaws.{R}.s3", VpcEndpointType="Gateway",
                                   PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
                                       "Effect": "Allow", "Principal": "*", "Action": "s3:*", "Resource": "*",
                                       "Condition": {"StringEquals": {"aws:ResourceAccount": [ACCT, "555566667777"]}}}]}))["VpcEndpoint"]
    vpce["PolicyDocument"] = json.loads(vpce["PolicyDocument"])
    rows.append(row(f"AWS::EC2::VPCEndpoint|aws|{ACCT}|{R}|{vpce['VpcEndpointId']}", "AWS::EC2::VPCEndpoint", vpce))

    # S3: one held bucket with a policy mixing allow-by-IP and deny-unless-IP statements.
    s3.create_bucket(Bucket="assets.example.com")
    pol = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::assets.example.com/*",
         "Condition": {"IpAddress": {"aws:SourceIp": ["34.64.0.0/12", "198.51.100.7"]}}},
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "arn:aws:s3:::assets.example.com/*",
         "Condition": {"NotIpAddress": {"aws:SourceIp": ["203.0.113.0/24", "20.36.0.0/14"]}}},
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::127311923021:root"}, "Action": "s3:PutObject",
         "Resource": "arn:aws:s3:::assets.example.com/AWSLogs/*"}]}
    s3.put_bucket_policy(Bucket="assets.example.com", Policy=json.dumps(pol))
    got = json.loads(s3.get_bucket_policy(Bucket="assets.example.com")["Policy"])
    rows.append(row(f"AWS::S3::Bucket|aws|{ACCT}|{R}|assets.example.com", "AWS::S3::Bucket",
                    {"Name": "assets.example.com"}, {"BucketPolicy": {"status": "ok", "Policy": got}}))

    # IAM: trust to an unknown account, a documentation example ID and our own account.
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::999988887777:root", "123456789012", f"arn:aws:iam::{ACCT}:root"]},
         "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName="vendor-access", AssumeRolePolicyDocument=json.dumps(trust))["Role"]
    role["AssumeRolePolicyDocument"] = trust
    rows.append(row(f"AWS::IAM::Role|aws|{ACCT}|global|vendor-access", "AWS::IAM::Role", role, region="global"))

    # Route 53: public zone with good and dangling records, a child zone and a private zone.
    z = r53.create_hosted_zone(Name="example.com", CallerReference="c1")["HostedZone"]
    child = r53.create_hosted_zone(Name="api.example.com", CallerReference="c2")["HostedZone"]
    priv = r53.create_hosted_zone(Name="corp.internal", CallerReference="c3",
                                  VPC={"VPCRegion": R, "VPCId": vid}, HostedZoneConfig={"PrivateZone": True})["HostedZone"]
    def rr(name, typ, vals=None, alias=None):
        rs = {"Name": name, "Type": typ}
        if alias:
            rs["AliasTarget"] = alias
        else:
            rs["TTL"] = 300
            rs["ResourceRecords"] = [{"Value": v} for v in vals]
        return {"Action": "CREATE", "ResourceRecordSet": rs}
    r53.change_resource_record_sets(HostedZoneId=z["Id"], ChangeBatch={"Changes": [
        rr("www.example.com.", "A", [my_ip]),
        rr("legacy.example.com.", "A", ["52.1.2.3"]),
        rr("intranet.example.com.", "A", ["10.20.1.5"]),
        rr("static.example.com.", "A", alias={"HostedZoneId": "Z3AQBSTGFYJSTF", "DNSName": "s3-website-us-east-1.amazonaws.com.", "EvaluateTargetHealth": False}),
        rr("assets.example.com.", "CNAME", ["assets.example.com.s3.us-east-1.amazonaws.com."]),
        rr("old.example.com.", "CNAME", ["oldapp.us-east-1.elasticbeanstalk.com."]),
        rr("live.example.com.", "CNAME", ["liveapp.us-east-1.elasticbeanstalk.com."]),
        rr("cdn.example.com.", "CNAME", ["d111111abcdef8.cloudfront.net."]),
        rr("partner.example.com.", "CNAME", ["app.partnersaas.io."]),
        rr("\\052.preview.example.com.", "CNAME", ["preview-env.us-east-1.elasticbeanstalk.com."]),
        rr("dev.example.com.", "NS", ["ns-1.awsdns-01.com.", "ns-512.awsdns-02.net.", "ns-1024.awsdns-03.org.", "ns-1536.awsdns-04.co.uk."]),
        rr("api.example.com.", "NS", ["ns-100.awsdns-12.com.", "ns-600.awsdns-13.net.", "ns-1100.awsdns-14.org.", "ns-1600.awsdns-15.co.uk."]),
    ]})
    for zz in (z, child, priv):
        full = r53.get_hosted_zone(Id=zz["Id"])
        cfg = full["HostedZone"]
        cfg["DelegationSet"] = full.get("DelegationSet", {"NameServers": []})
        recs = r53.list_resource_record_sets(HostedZoneId=zz["Id"])["ResourceRecordSets"]
        rows.append(row(f"AWS::Route53::HostedZone|aws|{ACCT}|global|{zz['Id'].split('/')[-1]}",
                        "AWS::Route53::HostedZone", cfg, {"ResourceRecordSets": recs}, region="global"))

    # Rows moto cannot produce faithfully, injected as canned shapes (validated by name only here).
    rows.append(row(f"AWS::ElasticBeanstalk::Environment|aws|{ACCT}|{R}|e-live", "AWS::ElasticBeanstalk::Environment",
                    {"EnvironmentName": "live", "CNAME": "liveapp.us-east-1.elasticbeanstalk.com"}))
    rows.append(row(f"AWS::CloudTrail::Trail|aws|{ACCT}|{R}|org-trail", "AWS::CloudTrail::Trail",
                    {"Name": "org-trail", "S3BucketName": "old-trail-bucket-deleted"}))
    zone_ns = [r for r in rows if r["uid"].endswith(z["Id"].split("/")[-1])][0]["configuration"]["DelegationSet"]["NameServers"]
    rows.append(row(f"AWS::Route53Domains::Domain|aws|{ACCT}|global|example.com", "AWS::Route53Domains::Domain",
                    {"DomainName": "example.com", "Nameservers": [{"Name": n, "GlueIps": []} for n in zone_ns]}, region="global"))
    rows.append(row(f"AWS::Route53Domains::Domain|aws|{ACCT}|global|examplecorp.net", "AWS::Route53Domains::Domain",
                    {"DomainName": "examplecorp.net", "Nameservers": [{"Name": f"ns-{n}.awsdns-2{i}.com", "GlueIps": []} for i, n in enumerate((7, 520, 1030, 1540))]}, region="global"))
    return rows, my_ip


if __name__ == "__main__":
    rows, my_ip = build()
    org = {"Id": "o-abc123def4", "accounts": [{"Id": ACCT, "scanned": True}]}
    coverage = [{"account_id": ACCT, "region": R, "service": s, "status": "ok"}
                for s in ("ec2", "s3", "route53", "route53domains", "elasticbeanstalk", "iam", "cloudtrail")]
    json.dump({"rows": rows, "org": org, "coverage": coverage, "my_ip": my_ip}, open(OUT, "w"), indent=1, sort_keys=True)
    print(f"wrote {len(rows)} rows; held EIP {my_ip}")
