"""E2 prototype of `cloudmap terraform`: fake 2-account inventory -> IR -> names -> references ->
import blocks -> per-account root modules split into per-region files -> fmt-canonical HCL,
plus a static gap ledger. Also writes the repro layout (one root, one provider alias per sandbox
account). Deterministic: same inventory in any row order -> byte-identical output.
Usage: python gen_demo.py <out_dir> <schema.json> [--shuffle SEED]
"""
from __future__ import annotations

import hashlib, json, random, re, sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from minihcl import Attr, Block, JsonEncode, Raw, Ref, Tmpl, render_file

OUT = pathlib.Path(sys.argv[1]); SCHEMA = json.load(open(sys.argv[2]))["provider_schemas"]["registry.terraform.io/hashicorp/aws"]
IDS = SCHEMA["resource_identity_schemas"]; RS = SCHEMA["resource_schemas"]
HUB, SPOKE, OUTSIDE = "111122223333", "444455556666", "999988887777"
SCAN = "acme-0193a2f4"

# ---------------------------------------------------------------- fake inventory (Config-item shaped)
def uid(t, acct, region, ident): return f"{t}|aws|{acct}|{region}|{ident}"
INV = [
 {"uid": uid("AWS::EC2::VPC", HUB, "us-east-1", "vpc-0a1"), "account": HUB, "region": "us-east-1", "type": "AWS::EC2::VPC",
  "configuration": {"VpcId": "vpc-0a1", "CidrBlock": "10.0.0.0/16", "InstanceTenancy": "default", "IsDefault": False, "OwnerId": HUB,
                    "State": "available", "DhcpOptionsId": "dopt-1", "Tags": [{"Key": "Name", "Value": "prod"}]},
  "supplementary": {"EnableDnsSupport": {"status": "ok", "value": True}, "EnableDnsHostnames": {"status": "ok", "value": True},
                    "EnableNetworkAddressUsageMetrics": {"status": "denied"}}},
 {"uid": uid("AWS::EC2::VPC", HUB, "us-east-1", "vpc-def"), "account": HUB, "region": "us-east-1", "type": "AWS::EC2::VPC",
  "configuration": {"VpcId": "vpc-def", "CidrBlock": "172.31.0.0/16", "InstanceTenancy": "default", "IsDefault": True, "OwnerId": HUB, "State": "available", "Tags": []},
  "supplementary": {"EnableDnsSupport": {"status": "ok", "value": True}, "EnableDnsHostnames": {"status": "ok", "value": True}}},
 {"uid": uid("AWS::EC2::SecurityGroup", HUB, "us-east-1", "sg-def"), "account": HUB, "region": "us-east-1", "type": "AWS::EC2::SecurityGroup",
  "configuration": {"GroupId": "sg-def", "GroupName": "default", "Description": "default VPC security group", "VpcId": "vpc-def", "OwnerId": HUB,
                    "IpPermissions": [{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": "sg-def", "UserId": HUB}], "IpRanges": [], "Ipv6Ranges": [], "PrefixListIds": []}],
                    "IpPermissionsEgress": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "UserIdGroupPairs": [], "Ipv6Ranges": [], "PrefixListIds": []}]}},
 {"uid": uid("AWS::EC2::SecurityGroup", HUB, "us-east-1", "sg-0b2"), "account": HUB, "region": "us-east-1", "type": "AWS::EC2::SecurityGroup",
  "configuration": {"GroupId": "sg-0b2", "GroupName": "launch-wizard-1", "Description": "launch-wizard-1 created 2025-03-02T10:41:07.000Z", "VpcId": "vpc-0a1", "OwnerId": HUB,
                    "SecurityGroupRules": [
                        {"SecurityGroupRuleId": "sgr-in22", "IsEgress": False, "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIpv4": "0.0.0.0/0", "GroupOwnerId": HUB},
                        {"SecurityGroupRuleId": "sgr-eg", "IsEgress": True, "IpProtocol": "-1", "FromPort": -1, "ToPort": -1, "CidrIpv4": "0.0.0.0/0", "GroupOwnerId": HUB}]}},
 {"uid": uid("AWS::EC2::TransitGateway", HUB, "us-east-1", "tgw-0c3"), "account": HUB, "region": "us-east-1", "type": "AWS::EC2::TransitGateway",
  "configuration": {"TransitGatewayId": "tgw-0c3", "Description": "hub", "Options": {"AmazonSideAsn": 64512, "AutoAcceptSharedAttachments": "disable",
                    "DefaultRouteTableAssociation": "enable", "DefaultRouteTablePropagation": "enable", "DnsSupport": "enable", "VpnEcmpSupport": "enable"}, "State": "available"}},
 {"uid": uid("AWS::IAM::Role", HUB, "global", "AROAEXAMPLE1"), "account": HUB, "region": "global", "type": "AWS::IAM::Role",
  "configuration": {"RoleName": "report-gen-role-x7k2qp", "Path": "/service-role/", "Arn": f"arn:aws:iam::{HUB}:role/service-role/report-gen-role-x7k2qp",
                    "RoleId": "AROAEXAMPLE1", "MaxSessionDuration": 3600, "CreateDate": "2025-03-02T10:40:00Z",
                    "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"},
                                                                                      {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUTSIDE}:root"}, "Action": "sts:AssumeRole"}]},
                    "RolePolicyList": [{"PolicyName": "logs", "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "arn:aws:logs:*:*:log-group:/aws/lambda/${aws:PrincipalTag/app}*"}]}}],
                    "AttachedManagedPolicies": [{"PolicyName": "AWSLambdaBasicExecutionRole", "PolicyArn": "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"}],
                    "RoleLastUsed": {"LastUsedDate": "2026-11-01T00:00:00Z", "Region": "eu-west-1"}}},
 {"uid": uid("AWS::S3::Bucket", HUB, "us-east-1", "acme-reports"), "account": HUB, "region": "us-east-1", "type": "AWS::S3::Bucket",
  "configuration": {"Name": "acme-reports", "CreationDate": "2024-01-01T00:00:00Z"},
  "supplementary": {"BucketVersioning": {"status": "ok", "value": {"Status": "Enabled"}},
                    "PublicAccessBlockConfiguration": {"status": "ok", "value": {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}},
                    "BucketPolicy": {"status": "ok", "value": {"Version": "2012-10-17", "Statement": [{"Sid": "ReportWriter", "Effect": "Allow",
                         "Principal": {"AWS": f"arn:aws:iam::{HUB}:role/service-role/report-gen-role-x7k2qp"}, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::acme-reports/*"}]}},
                    "BucketLogging": {"status": "error", "error": "InternalError"}}},
 {"uid": uid("AWS::Lambda::Function", HUB, "eu-west-1", "report-gen"), "account": HUB, "region": "eu-west-1", "type": "AWS::Lambda::Function",
  "configuration": {"FunctionName": "report-gen", "Runtime": "python3.12", "Handler": "app.handler", "Role": f"arn:aws:iam::{HUB}:role/service-role/report-gen-role-x7k2qp",
                    "MemorySize": 128, "Timeout": 3, "Environment": {"Variables": {"API_TOKEN": {"$redacted": "hmac-sha256:k1:5e0c19aa", "len": "16-31"}, "STAGE": "prod"}},
                    "CodeSha256": "abc=", "LastModified": "2025-03-02T10:41:07.000+0000"}},
 {"uid": uid("AWS::RDS::DBInstance", HUB, "eu-west-1", "orders-db"), "account": HUB, "region": "eu-west-1", "type": "AWS::RDS::DBInstance",
  "configuration": {"DBInstanceIdentifier": "orders-db", "Engine": "postgres", "EngineVersion": "16.4", "DBInstanceClass": "db.t4g.micro", "AllocatedStorage": 20,
                    "MasterUsername": "orders_admin", "StorageEncrypted": True, "PubliclyAccessible": False}},
 # spoke account: a subnet in its own VPC and an attachment to the hub's (RAM-shared) TGW
 {"uid": uid("AWS::EC2::VPC", SPOKE, "eu-west-1", "vpc-1d4"), "account": SPOKE, "region": "eu-west-1", "type": "AWS::EC2::VPC",
  "configuration": {"VpcId": "vpc-1d4", "CidrBlock": "10.1.0.0/16", "InstanceTenancy": "default", "IsDefault": False, "OwnerId": SPOKE, "Tags": [{"Key": "Name", "Value": "spoke-app"}]},
  "supplementary": {"EnableDnsSupport": {"status": "ok", "value": True}, "EnableDnsHostnames": {"status": "ok", "value": False}}},
 {"uid": uid("AWS::EC2::Subnet", SPOKE, "eu-west-1", "subnet-1e5"), "account": SPOKE, "region": "eu-west-1", "type": "AWS::EC2::Subnet",
  "configuration": {"SubnetId": "subnet-1e5", "VpcId": "vpc-1d4", "CidrBlock": "10.1.1.0/24", "AvailabilityZone": "eu-west-1a", "AvailabilityZoneId": "euw1-az3",
                    "MapPublicIpOnLaunch": False, "Tags": [{"Key": "Name", "Value": "app-a"}]}},
 {"uid": uid("AWS::EC2::TransitGatewayAttachment", SPOKE, "eu-west-1", "tgw-attach-1f6"), "account": SPOKE, "region": "eu-west-1", "type": "AWS::EC2::TransitGatewayAttachment",
  "configuration": {"TransitGatewayAttachmentId": "tgw-attach-1f6", "TransitGatewayId": "tgw-0c3", "VpcId": "vpc-1d4", "SubnetIds": ["subnet-1e5"],
                    "Options": {"DnsSupport": "enable", "Ipv6Support": "disable", "ApplianceModeSupport": "disable"}}},
]
# The shared TGW is owned by HUB; it is in us-east-1 in the hub but the attachment is in eu-west-1 here only to
# exercise the cross-account path (a real attachment is same-Region).

if "--shuffle" in sys.argv:
    random.Random(int(sys.argv[sys.argv.index("--shuffle") + 1])).shuffle(INV)
INV.sort(key=lambda r: r["uid"])          # canonical order: everything downstream is a pure function of it

# ---------------------------------------------------------------- naming
def slug(s: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "_", s.lower()).strip("_")[:40] or "r"
    return s if s[0].isalpha() else "r_" + s
def tf_name(u: str, hint: str, part: str = "") -> str:
    return f"{slug(hint)}{'_' + slug(part) if part else ''}_{hashlib.sha256((u + '#' + part).encode()).hexdigest()[:6]}"

# ---------------------------------------------------------------- mapping (curated, per CFN type)
class Gen:
    def __init__(self):
        self.blocks = []        # (account, file, Block, uid, import_spec)
        self.index = {}         # (account, literal) -> (address, attr)
        self.ledger = []
        self.consumed = {}      # uid -> set(json pointers)
        self.variables = {}     # account -> [Block]
    def use(self, r, *ptrs): self.consumed.setdefault(r["uid"], set()).update(ptrs)
    def gap(self, r, ptr, cls, fill, sev, reason, tier="partial"):
        self.ledger.append({"uid": r["uid"], "pointer": ptr, "gap_class": cls, "fill": fill, "severity": sev,
                            "expressibility": tier, "status": "predicted", "evidence": "static", "reason": reason})
    def add(self, r, tftype, name, body, file, import_ident=None, comments=(), lifecycle=True, publish=None):
        addr = f"{tftype}.{name}"
        if lifecycle:
            body = body + [Block("lifecycle", (), [Attr("prevent_destroy", True)], inline=True)]
        b = Block("resource", (tftype, name), body, lead_comments=(f"uid {r['uid']}",) + tuple(comments))
        self.blocks.append((r["account"], file, b, r["uid"], (addr, import_ident, r["region"], tftype)))
        for attr, lit in (publish or {}).items():
            self.index[(r["account"], lit)] = (addr, attr)
        return addr

def tags_map(r, g):
    t = r["configuration"].get("Tags")
    if t is None: return None
    g.use(r, "/configuration/Tags")
    return {x["Key"]: x["Value"] for x in sorted(t, key=lambda x: x["Key"])} or None

def file_for(r, layer): return f"{'global' if r['region'] == 'global' else r['region']}.{layer}.tf"

def m_vpc(r, g):
    c = r["configuration"]; s = r.get("supplementary", {})
    default = c.get("IsDefault")
    g.use(r, "/configuration/VpcId", "/configuration/IsDefault", "/configuration/CidrBlock", "/configuration/InstanceTenancy")
    body = [Attr("region", r["region"])]
    if not default:
        body += [Attr("cidr_block", c["CidrBlock"]), Attr("instance_tenancy", c["InstanceTenancy"])]
    for key_, arg in (("EnableDnsSupport", "enable_dns_support"), ("EnableDnsHostnames", "enable_dns_hostnames"), ("EnableNetworkAddressUsageMetrics", "enable_network_address_usage_metrics")):
        if key_ in s:
            if s[key_]["status"] == "ok":
                body.append(Attr(arg, s[key_]["value"])); g.use(r, f"/supplementary/{key_}")
            else:
                g.gap(r, f"/supplementary/{key_}", "capture_gap", "manual", "functional", f"{key_} read was {s[key_]['status']}: value unknown, provider default would apply")
    t = tags_map(r, g)
    if t: body.append(Attr("tags", t))
    name = (t or {}).get("Name") or ("default" if default else c["VpcId"])
    g.gap(r, "/configuration/DhcpOptionsId", "provider_lag" if False else "separate_object", "terraform", "functional", "aws_vpc_dhcp_options_association not generated in this demo") if c.get("DhcpOptionsId") else None
    return g.add(r, "aws_default_vpc" if default else "aws_vpc", tf_name(r["uid"], name), body, file_for(r, "network"),
                 import_ident={"id": c["VpcId"]}, publish={"id": c["VpcId"]},
                 comments=(("console default: adopted, never created",) if default else ()))

def m_sg(r, g):
    c = r["configuration"]; g.use(r, "/configuration/GroupId", "/configuration/GroupName", "/configuration/Description", "/configuration/VpcId", "/configuration/OwnerId")
    if c["GroupName"] == "default":
        # aws_default_security_group treats inline rules as absolute -> rules must be inline, never separate resources
        def rules(perms, egress):
            out = []
            for p in perms:
                blk = [Attr("protocol", p["IpProtocol"]), Attr("from_port", p.get("FromPort", 0)), Attr("to_port", p.get("ToPort", 0))]
                if p.get("IpRanges"): blk.append(Attr("cidr_blocks", [x["CidrIp"] for x in p["IpRanges"]]))
                if p.get("UserIdGroupPairs") and any(x["GroupId"] == c["GroupId"] for x in p["UserIdGroupPairs"]): blk.append(Attr("self", True))
                out.append(Block("egress" if egress else "ingress", (), blk))
            return out
        g.use(r, "/configuration/IpPermissions", "/configuration/IpPermissionsEgress")
        body = [Attr("region", r["region"]), Attr("vpc_id", c["VpcId"])] + rules(c["IpPermissions"], False) + rules(c["IpPermissionsEgress"], True)
        return g.add(r, "aws_default_security_group", tf_name(r["uid"], "default_" + c["VpcId"]), body, file_for(r, "network"),
                     import_ident={"id": c["GroupId"]}, publish={"id": c["GroupId"]}, comments=("console default: inline rules are authoritative",))
    body = [Attr("region", r["region"]), Attr("name", c["GroupName"]), Attr("description", c["Description"]), Attr("vpc_id", c["VpcId"])]
    sg = g.add(r, "aws_security_group", tf_name(r["uid"], c["GroupName"]), body, file_for(r, "network"),
               import_ident={"id": c["GroupId"]}, publish={"id": c["GroupId"]},
               comments=("clickops:launch-wizard (hint)",) if c["GroupName"].startswith("launch-wizard") else ())
    for i, rule in enumerate(sorted(c.get("SecurityGroupRules", []), key=lambda x: x["SecurityGroupRuleId"])):
        g.use(r, f"/configuration/SecurityGroupRules/{i}")
        t = "aws_vpc_security_group_egress_rule" if rule["IsEgress"] else "aws_vpc_security_group_ingress_rule"
        rb = [Attr("region", r["region"]), Attr("security_group_id", Ref(sg, "id")), Attr("ip_protocol", rule["IpProtocol"])]
        if rule["IpProtocol"] != "-1":
            rb += [Attr("from_port", rule["FromPort"]), Attr("to_port", rule["ToPort"])]
        if "CidrIpv4" in rule:
            rb.append(Attr("cidr_ipv4", rule["CidrIpv4"], comment="finding CM-NET-001" if (not rule["IsEgress"] and rule["CidrIpv4"] == "0.0.0.0/0") else None))
        g.add(r, t, tf_name(rule["SecurityGroupRuleId"], c["GroupName"], ("egress" if rule["IsEgress"] else f"in_{rule.get('FromPort')}")), rb, file_for(r, "network"),
              import_ident={"id": rule["SecurityGroupRuleId"]})
    return sg

def m_tgw(r, g):
    c = r["configuration"]; o = c["Options"]; g.use(r, "/configuration/TransitGatewayId", "/configuration/Description", "/configuration/Options")
    body = [Attr("region", r["region"]), Attr("description", c["Description"]), Attr("amazon_side_asn", o["AmazonSideAsn"]),
            Attr("auto_accept_shared_attachments", o["AutoAcceptSharedAttachments"]), Attr("default_route_table_association", o["DefaultRouteTableAssociation"]),
            Attr("default_route_table_propagation", o["DefaultRouteTablePropagation"]), Attr("dns_support", o["DnsSupport"]), Attr("vpn_ecmp_support", o["VpnEcmpSupport"])]
    return g.add(r, "aws_ec2_transit_gateway", tf_name(r["uid"], "hub"), body, file_for(r, "network"),
                 import_ident={"id": c["TransitGatewayId"]}, publish={"id": c["TransitGatewayId"]})

def m_role(r, g):
    c = r["configuration"]
    g.use(r, "/configuration/RoleName", "/configuration/Path", "/configuration/Arn", "/configuration/RoleId", "/configuration/MaxSessionDuration",
          "/configuration/AssumeRolePolicyDocument", "/configuration/RolePolicyList", "/configuration/AttachedManagedPolicies", "/configuration/CreateDate", "/configuration/RoleLastUsed")
    body = [Attr("name", c["RoleName"]), Attr("path", c["Path"]), Attr("max_session_duration", c["MaxSessionDuration"]),
            Attr("assume_role_policy", JsonEncode(c["AssumeRolePolicyDocument"]))]
    role = g.add(r, "aws_iam_role", tf_name(r["uid"], c["RoleName"]), body, file_for(r, "iam"),
                 import_ident={"name": c["RoleName"]}, publish={"arn": c["Arn"], "name": c["RoleName"]},
                 comments=("console-made Lambda role (<function>-role-<random>)",))
    for p in sorted(c.get("RolePolicyList", []), key=lambda x: x["PolicyName"]):
        g.add(r, "aws_iam_role_policy", tf_name(r["uid"], c["RoleName"], p["PolicyName"]),
              [Attr("role", Ref(role, "name")), Attr("name", p["PolicyName"]), Attr("policy", JsonEncode(p["PolicyDocument"]))], file_for(r, "iam"),
              import_ident={"role": c["RoleName"], "name": p["PolicyName"]})
    for p in sorted(c.get("AttachedManagedPolicies", []), key=lambda x: x["PolicyArn"]):
        g.add(r, "aws_iam_role_policy_attachment", tf_name(r["uid"], c["RoleName"], p["PolicyName"]),
              [Attr("role", Ref(role, "name")), Attr("policy_arn", p["PolicyArn"], comment="AWS managed: referenced, never created")], file_for(r, "iam"),
              import_ident={"role": c["RoleName"], "policy_arn": p["PolicyArn"]})
    return role

def m_bucket(r, g):
    c = r["configuration"]; s = r.get("supplementary", {}); n = c["Name"]; g.use(r, "/configuration/Name", "/configuration/CreationDate")
    b = g.add(r, "aws_s3_bucket", tf_name(r["uid"], n), [Attr("region", r["region"]), Attr("bucket", n)], file_for(r, "storage"),
              import_ident={"bucket": n}, publish={"id": n, "arn": f"arn:aws:s3:::{n}"})
    if s.get("BucketVersioning", {}).get("status") == "ok":
        g.use(r, "/supplementary/BucketVersioning")
        g.add(r, "aws_s3_bucket_versioning", tf_name(r["uid"], n, "versioning"),
              [Attr("region", r["region"]), Attr("bucket", Ref(b, "id")), Block("versioning_configuration", (), [Attr("status", s["BucketVersioning"]["value"]["Status"])])],
              file_for(r, "storage"), import_ident={"bucket": n})
    if s.get("PublicAccessBlockConfiguration", {}).get("status") == "ok":
        v = s["PublicAccessBlockConfiguration"]["value"]; g.use(r, "/supplementary/PublicAccessBlockConfiguration")
        g.add(r, "aws_s3_bucket_public_access_block", tf_name(r["uid"], n, "pab"),
              [Attr("region", r["region"]), Attr("bucket", Ref(b, "id")), Attr("block_public_acls", v["BlockPublicAcls"]), Attr("block_public_policy", v["BlockPublicPolicy"]),
               Attr("ignore_public_acls", v["IgnorePublicAcls"]), Attr("restrict_public_buckets", v["RestrictPublicBuckets"])], file_for(r, "storage"), import_ident={"bucket": n})
    if s.get("BucketPolicy", {}).get("status") == "ok":
        g.use(r, "/supplementary/BucketPolicy")
        g.add(r, "aws_s3_bucket_policy", tf_name(r["uid"], n, "policy"),
              [Attr("region", r["region"]), Attr("bucket", Ref(b, "id")), Attr("policy", JsonEncode(s["BucketPolicy"]["value"]))], file_for(r, "storage"), import_ident={"bucket": n})
    for k, v in s.items():
        if v.get("status") not in ("ok", "absent"):
            g.gap(r, f"/supplementary/{k}", "capture_gap", "manual", "security" if k in ("BucketLogging", "BucketPolicy") else "functional",
                  f"{k} read failed ({v.get('status')}): the setting cannot be reproduced", tier="partial")
    return b

def m_lambda(r, g):
    c = r["configuration"]; fn = c["FunctionName"]
    g.use(r, "/configuration/FunctionName", "/configuration/Runtime", "/configuration/Handler", "/configuration/Role", "/configuration/MemorySize", "/configuration/Timeout",
          "/configuration/Environment", "/configuration/LastModified")
    env = {}
    for k, v in sorted(c.get("Environment", {}).get("Variables", {}).items()):
        if isinstance(v, dict) and "$redacted" in v:
            var = slug(f"{fn}_{k}")
            g.variables.setdefault(r["account"], []).append(Block("variable", (var,), [
                Attr("type", Raw("string")), Attr("sensitive", True, comment=f"redacted at scan time ({v['$redacted']}); supply it to plan")]))
            env[k] = Raw(f"var.{var}")
            g.gap(r, f"/configuration/Environment/Variables/{k}", "secret", "terraform", "security",
                  "redacted at scan time; no write-only argument exists, so the value you supply lands in Terraform state", tier="expressible")
        else:
            env[k] = v
    g.gap(r, "/configuration/CodeSha256", "data", "manual", "functional", "function code is never downloaded; placeholder zip + ignore_changes", tier="partial")
    body = [Attr("region", r["region"]), Attr("function_name", fn), Attr("role", c["Role"]), Attr("runtime", c["Runtime"]), Attr("handler", c["Handler"]),
            Attr("memory_size", c["MemorySize"]), Attr("timeout", c["Timeout"]), Attr("filename", "cloudmap-placeholder.zip", comment="code is never downloaded"),
            Block("environment", (), [Attr("variables", env)])]
    addr = f"aws_lambda_function.{tf_name(r['uid'], fn)}"
    b = Block("resource", ("aws_lambda_function", tf_name(r["uid"], fn)), body + [Block("lifecycle", (), [Attr("prevent_destroy", True), Attr("ignore_changes", [Raw("filename"), Raw("source_code_hash")])])],
              lead_comments=(f"uid {r['uid']}",))
    g.blocks.append((r["account"], file_for(r, "compute"), b, r["uid"], (addr, {"function_name": fn}, r["region"], "aws_lambda_function")))
    return addr

def m_rds(r, g):
    c = r["configuration"]; ident = c["DBInstanceIdentifier"]; var = slug(f"{ident}_master_password")
    g.use(r, "/configuration/DBInstanceIdentifier", "/configuration/Engine", "/configuration/EngineVersion", "/configuration/DBInstanceClass", "/configuration/AllocatedStorage",
          "/configuration/MasterUsername", "/configuration/StorageEncrypted", "/configuration/PubliclyAccessible")
    g.variables.setdefault(r["account"], []).append(Block("variable", (var,), [Attr("type", Raw("string")), Attr("sensitive", True), Attr("ephemeral", True, comment="write-only: never stored in plan or state")]))
    g.gap(r, "/write-only/MasterUserPassword", "write_only", "terraform", "security", "never returned by any read API; password_wo + ephemeral variable", tier="expressible")
    g.gap(r, "/data", "data", "not_reproduced", "functional", "database contents are never copied", tier="not_expressible")
    body = [Attr("region", r["region"]), Attr("identifier", ident), Attr("engine", c["Engine"]), Attr("engine_version", c["EngineVersion"]), Attr("instance_class", c["DBInstanceClass"]),
            Attr("allocated_storage", c["AllocatedStorage"]), Attr("username", c["MasterUsername"]), Attr("password_wo", Raw(f"var.{var}")), Attr("password_wo_version", 1),
            Attr("storage_encrypted", c["StorageEncrypted"]), Attr("publicly_accessible", c["PubliclyAccessible"])]
    return g.add(r, "aws_db_instance", tf_name(r["uid"], ident), body, file_for(r, "data"), import_ident={"identifier": ident}, publish={"id": ident})

def m_subnet(r, g):
    c = r["configuration"]; g.use(r, "/configuration/SubnetId", "/configuration/VpcId", "/configuration/CidrBlock", "/configuration/AvailabilityZone", "/configuration/AvailabilityZoneId", "/configuration/MapPublicIpOnLaunch")
    t = tags_map(r, g)
    body = [Attr("region", r["region"]), Attr("vpc_id", c["VpcId"]), Attr("cidr_block", c["CidrBlock"]), Attr("availability_zone_id", c["AvailabilityZoneId"], comment=f"{c['AvailabilityZone']} in this account"),
            Attr("map_public_ip_on_launch", c["MapPublicIpOnLaunch"])] + ([Attr("tags", t)] if t else [])
    return g.add(r, "aws_subnet", tf_name(r["uid"], (t or {}).get("Name", c["SubnetId"])), body, file_for(r, "network"), import_ident={"id": c["SubnetId"]}, publish={"id": c["SubnetId"]})

def m_tgw_attach(r, g):
    c = r["configuration"]; o = c["Options"]; g.use(r, "/configuration/TransitGatewayAttachmentId", "/configuration/TransitGatewayId", "/configuration/VpcId", "/configuration/SubnetIds", "/configuration/Options")
    body = [Attr("region", r["region"]), Attr("transit_gateway_id", c["TransitGatewayId"]), Attr("vpc_id", c["VpcId"]), Attr("subnet_ids", c["SubnetIds"]),
            Attr("dns_support", o["DnsSupport"]), Attr("ipv6_support", o["Ipv6Support"]), Attr("appliance_mode_support", o["ApplianceModeSupport"])]
    return g.add(r, "aws_ec2_transit_gateway_vpc_attachment", tf_name(r["uid"], "to_hub"), body, file_for(r, "network"), import_ident={"id": c["TransitGatewayAttachmentId"]})

MAPPERS = {"AWS::EC2::VPC": m_vpc, "AWS::EC2::SecurityGroup": m_sg, "AWS::EC2::TransitGateway": m_tgw, "AWS::IAM::Role": m_role, "AWS::S3::Bucket": m_bucket,
           "AWS::Lambda::Function": m_lambda, "AWS::RDS::DBInstance": m_rds, "AWS::EC2::Subnet": m_subnet, "AWS::EC2::TransitGatewayAttachment": m_tgw_attach}

g = Gen()
for r in INV:
    MAPPERS[r["type"]](r, g)

# ---------------------------------------------------------------- reference resolution (literal -> reference, exact & unique only)
REF_ARGS = {"vpc_id", "security_group_id", "subnet_ids", "transit_gateway_id", "role", "bucket"}
data_blocks = {}   # account -> {addr: Block}
def resolve(acct, v, argname, in_policy=False):
    if isinstance(v, str):
        hit = g.index.get((acct, v))
        if hit: return Ref(*hit)
        # inside policy documents: ARN prefix match, e.g. arn:aws:s3:::bucket/* -> "${aws_s3_bucket.x.arn}/*"
        if in_policy:
            for (a2, lit), (addr, attr) in sorted(g.index.items()):
                if a2 == acct and lit.startswith("arn:") and v.startswith(lit + "/") and v != lit:
                    return Tmpl((Ref(addr, attr), v[len(lit):]))
        if argname in REF_ARGS:
            # owned by another account? -> data block in this module (visible through the RAM share), owner recorded
            for (a2, lit), (addr, attr) in sorted(g.index.items()):
                if lit == v and a2 != acct:
                    dname = addr.split(".")[1]; dtype = addr.split(".")[0]
                    data_blocks.setdefault(acct, {})[f"data.{dtype}.{dname}"] = Block("data", (dtype, dname), [Attr("id", v)],
                        lead_comments=(f"owned by {a2} ({addr}); shared to this account, read-only here",))
                    return Ref(f"data.{dtype}.{dname}", "id")
        return v
    if isinstance(v, list): return [resolve(acct, x, argname, in_policy) for x in v]
    if isinstance(v, dict): return {k: resolve(acct, x, k if not in_policy else argname, in_policy) for k, x in v.items()}
    if isinstance(v, JsonEncode): return JsonEncode(resolve(acct, v.value, argname, True))
    return v
def walk_block(acct, b):
    for item in b.body:
        if isinstance(item, Block): walk_block(acct, item)
        elif item.name in REF_ARGS or isinstance(item.value, JsonEncode):
            item.value = resolve(acct, item.value, item.name, False)
for acct, file, b, u, imp in g.blocks:
    walk_block(acct, b)

# ---------------------------------------------------------------- import blocks: identity when the pinned schema has one, else id[@region]
def import_block(acct, addr, ident, region, tftype, home_region):
    ids = IDS.get(tftype)
    if ids:
        attrs = ids["attributes"]
        idv = {k: v for k, v in ident.items() if k in attrs}
        assert all(k in idv for k, a in attrs.items() if a.get("required_for_import")), (tftype, ident)
        full = {}
        if "account_id" in attrs: full["account_id"] = acct
        if "region" in attrs and region != "global": full["region"] = region
        full.update(idv)
        return Block("import", (), [Attr("to", Raw(addr)), Attr("identity", full)])
    v = next(iter(ident.values()))
    if region not in ("global", home_region): v = f"{v}@{region}"     # 6.x: '@<region>' suffix for non-default Regions
    return Block("import", (), [Attr("to", Raw(addr)), Attr("id", v)])

HOME = {HUB: "us-east-1", SPOKE: "eu-west-1"}
files = {}
for acct, file, b, u, (addr, ident, region, tftype) in g.blocks:
    files.setdefault((acct, file), []).append((addr, b, import_block(acct, addr, ident, region, tftype, HOME[acct])))

for acct in (HUB, SPOKE):
    d = OUT / "terraform" / acct; d.mkdir(parents=True, exist_ok=True)
    hdr = (f"Generated by `cloudmap terraform` from {SCAN}.cmap.sqlite - DO NOT APPLY",
           f"Root module for {acct}. Its provider assumes cloudmap-readonly, so apply is denied.")
    (d / "versions.tf").write_text(render_file([Block("terraform", (), [Attr("required_version", ">= 1.12.0"),
        Block("required_providers", (), [Attr("aws", {"source": "hashicorp/aws", "version": "6.73.0"})])])], hdr))
    (d / "providers.tf").write_text(render_file([Block("provider", ("aws",), [Attr("region", HOME[acct]), Attr("allowed_account_ids", [acct]),
        Block("assume_role", (), [Attr("role_arn", f"arn:aws:iam::{acct}:role/cloudmap-readonly"), Attr("session_name", "cloudmap-plan"), Attr("source_identity", "cloudmap-plan-0193a2f4")])])], hdr))
    for (a2, fname), items in sorted(files.items()):
        if a2 != acct: continue
        blocks = []
        for addr, b, imp in sorted(items, key=lambda x: x[0]):
            blocks += [imp, b]
        (d / fname).write_text(render_file(blocks, hdr))
    if acct in data_blocks:
        (d / "xacct.tf").write_text(render_file([data_blocks[acct][k] for k in sorted(data_blocks[acct])], hdr))
    if acct in g.variables:
        (d / "variables.tf").write_text(render_file(sorted(g.variables[acct], key=lambda b: b.labels), hdr))
    if acct == HUB:   # a renamed address from a previous generation -> moved block
        (d / "moved.tf").write_text(render_file([Block("moved", (), [Attr("from", Raw("aws_vpc.prod_old123")), Attr("to", Raw([a for a, *_ in files[(HUB, 'us-east-1.network.tf')] if a.startswith('aws_vpc.prod')][0]))])], hdr))

(OUT / "terraform" / "ledger.jsonl").write_text("".join(json.dumps(e, sort_keys=True, separators=(",", ":")) + "\n" for e in sorted(g.ledger, key=lambda e: (e["uid"], e["pointer"]))))

# ---------------------------------------------------------------- static ledger completeness: every captured leaf is consumed, observed or ledgered
OBSERVED = {"/configuration/OwnerId", "/configuration/State", "/configuration/RoleLastUsed", "/configuration/CreateDate", "/configuration/CodeSha256"}
def leaves(o, p=""):
    if isinstance(o, dict) and o and "$redacted" not in o:
        for k, v in o.items(): yield from leaves(v, f"{p}/{k}")
    elif isinstance(o, list) and o:
        for i, v in enumerate(o): yield from leaves(v, f"{p}/{i}")
    else: yield p
unexplained = []
ledgered = {(e["uid"], e["pointer"]) for e in g.ledger}
for r in INV:
    for p in list(leaves(r["configuration"], "/configuration")) + list(leaves(r.get("supplementary", {}), "/supplementary")):
        if any(p == c or p.startswith(c + "/") for c in g.consumed.get(r["uid"], ())) or any(p == o or p.startswith(o + "/") for o in OBSERVED) \
           or any(u == r["uid"] and (p == lp or p.startswith(lp + "/")) for u, lp in ledgered):
            continue
        unexplained.append((r["uid"], p))
print("blocks", len(g.blocks), "ledger", len(g.ledger), "unexplained leaves", len(unexplained))
for u in unexplained: print("  UNEXPLAINED", u)
