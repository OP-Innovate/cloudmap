"""Tests for the Terraform PoC inventory: POC/inventory/build_sample.py, sample.cmap.sqlite and reader.py.

    python3 POC/tests/tf_inventory_test.py        (also runs under pytest)

Standard library only. Builds into a temp directory for the determinism check; reads the committed sample otherwise.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import zlib
from pathlib import Path

POC = Path(__file__).resolve().parents[1]
INV = POC / "inventory"
SAMPLE = INV / "sample.cmap.sqlite"
SCHEMA = INV / "schema.sql"
os.environ["CMAP_SCHEMA"] = str(SCHEMA)
sys.path.insert(0, str(POC.parent / "build" / "inventory"))
sys.path.insert(0, str(INV))
import proto  # noqa: E402
from reader import find_markers, open_inventory, parse_marker  # noqa: E402

CONTRACT_TYPES = [
    "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::RouteTable", "AWS::EC2::InternetGateway", "AWS::EC2::NatGateway",
    "AWS::EC2::EIP", "AWS::EC2::TransitGateway", "AWS::EC2::TransitGatewayAttachment", "AWS::EC2::TransitGatewayRouteTable",
    "AWS::EC2::VPCEndpoint", "AWS::EC2::SecurityGroup", "AWS::EC2::NetworkAcl", "AWS::EC2::VPNConnection",
    "AWS::EC2::CustomerGateway", "AWS::EC2::VPNGateway", "AWS::EC2::Instance", "AWS::ElasticLoadBalancingV2::LoadBalancer",
    "AWS::ElasticLoadBalancingV2::Listener", "AWS::ElasticLoadBalancingV2::TargetGroup", "AWS::RDS::DBInstance",
    "AWS::S3::Bucket", "AWS::IAM::Role", "AWS::IAM::InstanceProfile", "AWS::IAM::OIDCProvider", "AWS::IAM::SAMLProvider",
    "AWS::SSO::PermissionSet", "AWS::SSO::Assignment", "AWS::Organizations::OrganizationalUnit",
    "AWS::Organizations::Account", "AWS::Organizations::Policy", "AWS::CloudTrail::Trail", "AWS::GuardDuty::Detector",
    "AWS::Route53::HostedZone", "AWS::Route53::RecordSet", "AWS::NetworkFirewall::Firewall", "AWS::KMS::Key"]
MGMT, NET, SHARED, PROD, DEV, SBX = "111100000000", "222200000003", "222200000004", "222200000005", "222200000006", "222200000007"


def _inv():
    if not SAMPLE.exists():
        subprocess.run([sys.executable, str(INV / "build_sample.py")], check=True, capture_output=True)
    return open_inventory(SAMPLE)


def one(it):
    lst = list(it)
    assert len(lst) == 1, f"expected exactly one, got {len(lst)}"
    return lst[0]


def by_name(inv, rtype, name, account=None):
    return one(r for r in inv.resources(type=rtype, account=account) if r["name"] == name)


def stmts(doc):
    s = doc["Statement"]
    return s if isinstance(s, list) else [s]


def as_list(x):
    return x if isinstance(x, list) else [x]


# ------------------------------------------------------------------ 1. schema and constraints
def test_schema_loads_and_constraints_pass():
    # the DDL loads as a script (pragmas + 39 tables + indexes)
    mem = sqlite3.connect(":memory:")
    mem.executescript(SCHEMA.read_text())
    n_tables = mem.execute("SELECT count(*) FROM sqlite_schema WHERE type='table'").fetchone()[0]
    assert n_tables == 39, n_tables
    strict = [r[0] for r in mem.execute("SELECT name FROM sqlite_schema WHERE type='table' AND sql NOT LIKE '%) STRICT'")]
    assert not strict, f"non-STRICT tables: {strict}"
    # every row of the sample re-inserted into a fresh schema: STRICT typing, NOT NULL and every CHECK are re-evaluated
    mem.execute(f"ATTACH 'file:{SAMPLE}?mode=ro' AS s")
    total = 0
    for t in proto.REG:
        cols = ", ".join(t["cols"])
        mem.execute(f"INSERT INTO main.{t['name']} ({cols}) SELECT {cols} FROM s.{t['name']}")
        total += mem.execute(f"SELECT count(*) FROM main.{t['name']}").fetchone()[0]
    mem.commit()
    assert total > 1000, total
    assert mem.execute("PRAGMA main.foreign_key_check").fetchall() == []
    # JSON columns hold canonical cmap-canon/1 text
    import canon
    for t in proto.REG:
        for c in t["json"]:
            for (v,) in mem.execute(f"SELECT {c} FROM main.{t['name']} WHERE {c} IS NOT NULL"):
                assert canon.is_canonical(v), (t["name"], c, v[:80])
                assert v != "null", (t["name"], c)
    # the prototype's sealed-file verifier: header, integrity, schema allowlist, foreign keys, content hash
    res = proto.verify(SAMPLE, full=True)
    assert all(r[1] == "PASS" for r in res), res
    hdr = SAMPLE.read_bytes()[:100]
    assert int.from_bytes(hdr[60:64], "big") == 1000 and hdr[18] == 1 and hdr[19] == 1   # user_version, rollback journal


# ------------------------------------------------------------------ 2. resource types
def test_every_contract_type_present():
    inv = _inv()
    counts = {}
    for r in inv.resources(include_placeholders=False):
        counts[r["resource_type"]] = counts.get(r["resource_type"], 0) + 1
        assert r["configuration"] is not None, r["uid"]
    missing = [t for t in CONTRACT_TYPES if not counts.get(t)]
    assert not missing, missing
    tm = inv.type_map()
    assert all(t in tm for t in counts), set(counts) - set(tm)
    assert all(tm[t]["terraform_type"] for t in CONTRACT_TYPES)
    # sha columns are what the writer rule says: sha256 of canonical {configuration, supplementary, tags}
    import canon
    for r in inv.resources():
        assert r["config_sha256"] == canon.sha256_hex({"configuration": r["configuration"], "supplementary": r["supplementary"],
                                                       "tags": r["tags"]}), r["uid"]


# ------------------------------------------------------------------ 3. planted facts
def test_planted_facts():
    inv = _inv()
    vpc = {r["name"]: r for r in inv.resources(type="AWS::EC2::VPC")}
    prod_vpc, insp_vpc = vpc["prod-vpc"]["configuration"], vpc["inspection-vpc"]["configuration"]
    assert prod_vpc["CidrBlock"] == "10.1.0.0/16" and vpc["dev-vpc"]["configuration"]["CidrBlock"] == "10.2.0.0/16"
    assert vpc["shared-vpc"]["configuration"]["CidrBlock"] == "10.3.0.0/16" and vpc["egress-vpc"]["configuration"]["CidrBlock"] == "10.0.0.0/22"

    # prod's own IGW, and a prod route 0.0.0.0/0 -> it
    igw = by_name(inv, "AWS::EC2::InternetGateway", "igw-prod", PROD)
    assert igw["configuration"]["Attachments"][0]["VpcId"] == prod_vpc["VpcId"]
    prod_rt = by_name(inv, "AWS::EC2::RouteTable", "prod-rt", PROD)["configuration"]
    assert any(r["DestinationCidrBlock"] == "0.0.0.0/0" and r.get("GatewayId") == igw["primary_id"] for r in prod_rt["Routes"])
    assert any(r["DestinationCidrBlock"] == "10.0.0.0/8" and r.get("TransitGatewayId") for r in prod_rt["Routes"])

    # flat TGW route table: per-VPC routes, 10.1.0.0/16 -> att-prod, never 10.0.0.0/8
    rt = one(inv.resources(type="AWS::EC2::TransitGatewayRouteTable"))
    routes = rt["supplementary"]["ec2:SearchTransitGatewayRoutes"]["value"]["Routes"]
    atts = {a["primary_id"]: a for a in inv.resources(type="AWS::EC2::TransitGatewayAttachment")}
    dest = {r["DestinationCidrBlock"]: atts[r["TransitGatewayAttachments"][0]["TransitGatewayAttachmentId"]] for r in routes}
    assert dest["10.1.0.0/16"]["name"] == "att-prod" and dest["10.1.0.0/16"]["configuration"]["ResourceId"] == prod_vpc["VpcId"]
    assert dest["10.2.0.0/16"]["name"] == "att-dev" and dest["10.3.0.0/16"]["name"] == "att-shared"
    assert dest["10.50.0.0/16"]["configuration"]["ResourceType"] == "vpn" and dest["0.0.0.0/0"]["name"] == "att-egress"
    assert "10.0.0.0/8" not in dest
    assert len(inv.edges(src=rt["uid"], rel="tgw_associates")) == 6

    # inspection VPC bypassed: the only route to att-inspection is its own CIDR; a firewall sits there unused
    insp_att = one(a for a in atts.values() if a["name"] == "att-inspection")
    assert [d for d, a in dest.items() if a["uid"] == insp_att["uid"]] == [insp_vpc["CidrBlock"]]
    fw = one(inv.resources(type="AWS::NetworkFirewall::Firewall"))
    assert fw["configuration"]["VpcId"] == insp_vpc["VpcId"]
    fw_ep = fw["supplementary"]["network-firewall:DescribeFirewall#FirewallStatus"]["value"]["SyncStates"]["us-east-1a"]["Attachment"]["EndpointId"]
    for r in inv.resources(type="AWS::EC2::RouteTable"):
        if r["configuration"]["VpcId"] != insp_vpc["VpcId"]:
            assert all(x.get("VpcEndpointId") != fw_ep for x in r["configuration"]["Routes"])

    # NAT EIP 3.120.0.10
    nat = one(inv.resources(type="AWS::EC2::NatGateway"))
    eip = one(inv.resources(type="AWS::EC2::EIP"))
    assert nat["configuration"]["NatGatewayAddresses"][0]["PublicIp"] == "3.120.0.10" == eip["configuration"]["PublicIp"]
    assert nat["configuration"]["NatGatewayAddresses"][0]["AllocationId"] == eip["primary_id"]

    # vpce-0a1b, whose SG admits only 10.1.0.0/16
    vpce = one(inv.resources(type="AWS::EC2::VPCEndpoint"))
    assert vpce["primary_id"].startswith("vpce-0a1b") and vpce["configuration"]["VpcEndpointType"] == "Interface"
    sg = inv.find("AWS::EC2::SecurityGroup", vpce["configuration"]["Groups"][0]["GroupId"])
    perms = sg["configuration"]["IpPermissions"]
    assert {c["CidrIp"] for p in perms for c in p["IpRanges"]} == {"10.1.0.0/16"}
    assert all(not p["UserIdGroupPairs"] and not p["PrefixListIds"] for p in perms)
    assert json.loads(vpce["configuration"]["PolicyDocument"])["Statement"][0]["Condition"]["StringEquals"]["aws:ResourceOrgID"] == "o-a1b2c3d4e5"

    # artifacts bucket policy: grant to 999988887777 + network perimeter Deny (SourceVpce / SourceIp)
    art = by_name(inv, "AWS::S3::Bucket", "artifacts", SHARED)
    pol = json.loads(art["supplementary"]["s3:GetBucketPolicy"]["value"]["Policy"])
    grant = one(s for s in stmts(pol) if "arn:aws:iam::999988887777:root" in as_list((s.get("Principal") or {}).get("AWS", []) if isinstance(s.get("Principal"), dict) else []))
    assert grant["Effect"] == "Allow" and "s3:PutObject" in as_list(grant["Action"])
    deny = one(s for s in stmts(pol) if s["Effect"] == "Deny")
    flat = {k: v for op in deny["Condition"].values() for k, v in op.items()}
    assert flat["aws:SourceVpce"] == vpce["primary_id"] and flat["aws:SourceIp"] == "3.120.0.10/32"
    assert inv.edges(rel="grants_access", dst=art["uid"])[0]["dst_class"] == "in_inventory"
    assert inv.get(inv.edges(rel="grants_access", dst=art["uid"])[0]["src_uid"])["placeholder_reason"] == "outside_org"
    for k in ("s3:GetPublicAccessBlock", "s3:GetBucketEncryption", "s3:GetBucketVersioning", "s3:GetBucketOwnershipControls"):
        assert art["supplementary"][k]["status"] == "ok", k

    # ci-deploy: GitHub OIDC trust with aud only (no sub)
    ci = by_name(inv, "AWS::IAM::Role", "ci-deploy", PROD)["configuration"]
    st = one(stmts(ci["AssumeRolePolicyDocument"]))
    assert st["Principal"]["Federated"].endswith("oidc-provider/token.actions.githubusercontent.com")
    keys = {k for op in st["Condition"].values() for k in op}
    assert keys == {"token.actions.githubusercontent.com:aud"}
    assert any(p["PolicyDocument"]["Statement"][0]["Action"] == "iam:PassRole" for p in ci["RolePolicyList"])

    # msp-support: Northwind 555544443333, no ExternalId
    msp = by_name(inv, "AWS::IAM::Role", "msp-support", DEV)["configuration"]
    st = one(stmts(msp["AssumeRolePolicyDocument"]))
    assert st["Principal"]["AWS"] == "arn:aws:iam::555544443333:root" and "Condition" not in st
    assert msp["AttachedManagedPolicies"][0]["PolicyName"] == "AdministratorAccess"

    # OrganizationAccountAccessRole in sandbox-1 trusts management AND dev
    oaar = by_name(inv, "AWS::IAM::Role", "OrganizationAccountAccessRole", SBX)["configuration"]
    principals = set(as_list(one(stmts(oaar["AssumeRolePolicyDocument"]))["Principal"]["AWS"]))
    assert principals == {f"arn:aws:iam::{MGMT}:root", f"arn:aws:iam::{DEV}:root"}

    # region-deny SCP on the root; no deny-leave-org on Workloads
    org = inv.org()
    pols = {p["name"]: p for p in org["policies"]}
    rd = pols["region-deny"]
    assert rd["kind"] == "scp" and [t["target_id"] for t in rd["targets"]] == [org["root"]["node_id"]]
    st = one(stmts(rd["content"]))
    assert st["Effect"] == "Deny" and set(st["Condition"]["StringNotEquals"]["aws:RequestedRegion"]) == {"us-east-1", "eu-west-1"}
    assert "organizations:*" in st["NotAction"]
    work = one(o for o in org["ous"] if o["name"] == "Workloads")
    assert work["node_id"] not in {t["target_id"] for t in pols["deny-leave-org"]["targets"]}
    chain = {work["node_id"], org["root"]["node_id"], PROD, DEV}
    for p in org["policies"]:
        if chain & {t["target_id"] for t in p["targets"]}:
            assert not any(s["Effect"] == "Deny" and "organizations:LeaveOrganization" in as_list(s.get("Action", []))
                           for s in stmts(p["content"])), p["name"]
    assert {o["name"] for o in org["ous"] if o["node_id"] in {t["target_id"] for t in pols["deny-leave-org"]["targets"]}} == {"Security", "Infrastructure"}

    # orders-db unencrypted
    db = one(inv.resources(type="AWS::RDS::DBInstance"))
    assert db["configuration"]["StorageEncrypted"] is False and "KmsKeyId" not in db["configuration"]

    # dev-app SG 22 from 18.200.0.0/16
    dev_inst = by_name(inv, "AWS::EC2::Instance", "dev-app", DEV)
    dsg = inv.find("AWS::EC2::SecurityGroup", dev_inst["configuration"]["SecurityGroups"][0]["GroupId"])
    assert any(p.get("FromPort") == 22 and p.get("ToPort") == 22 and {"CidrIp": "18.200.0.0/16", "Description": "contractor jump hosts"} in p["IpRanges"]
               for p in dsg["configuration"]["IpPermissions"])
    assert not any(r["account_id"] == DEV for r in inv.resources(type="AWS::EC2::InternetGateway"))

    # Route 53 records, including dangling legacy.example.com
    recs = {(r["configuration"]["Name"], r["configuration"]["Type"]): r for r in inv.resources(type="AWS::Route53::RecordSet")}
    for k in (("app.example.com.", "A"), ("status.example.com.", "CNAME"), ("example.com.", "MX"), ("vpn.example.com.", "A"),
              ("legacy.example.com.", "A"), ("s3.us-east-1.amazonaws.com.", "A")):
        assert k in recs, k
    legacy = recs[("legacy.example.com.", "A")]
    assert legacy["configuration"]["ResourceRecords"][0]["Value"] == "3.120.55.21"
    owned = {r["configuration"].get("PublicIp") for r in inv.resources(type="AWS::EC2::EIP")}
    assert "3.120.55.21" not in owned
    assert one(inv.edges(src=legacy["uid"], rel="dns_points_to"))["dst_class"] == "dangling"
    app = recs[("app.example.com.", "A")]
    assert one(inv.edges(src=app["uid"], rel="dns_alias"))["dst_uid"].startswith("AWS::ElasticLoadBalancingV2::LoadBalancer|")
    priv = one(z for z in inv.resources(type="AWS::Route53::HostedZone") if z["configuration"]["Config"]["PrivateZone"])
    assert priv["supplementary"]["route53:GetHostedZone"]["value"]["VPCs"] == [{"VPCId": prod_vpc["VpcId"], "VPCRegion": "us-east-1"}]

    # Site-to-Site VPN with 2 tunnels on the TGW
    vpn = one(inv.resources(type="AWS::EC2::VPNConnection"))["configuration"]
    assert len(vpn["Options"]["TunnelOptions"]) == 2 and len(vpn["VgwTelemetry"]) == 2 and vpn["TransitGatewayId"]
    cgw = one(inv.resources(type="AWS::EC2::CustomerGateway"))["configuration"]
    assert cgw["IpAddress"] == "198.51.100.7" and vpn["CustomerGatewayId"] == cgw["CustomerGatewayId"]

    # GuardDuty off in prod us-east-1; 8 accounts, management flagged; ids look like AWS ids
    assert not list(inv.resources(type="AWS::GuardDuty::Detector", account=PROD))
    assert any(c["status"] == "not_enabled" for c in inv.coverage(PROD) if c["collector"] == "guardduty")
    accts = inv.accounts()
    assert len(accts) == 8 and [a["name"] for a in accts if a["is_management"]] == ["management"]
    assert one(a for a in accts if a["name"] == "prod")["ou_names"] == "Root/Workloads"
    pref = {"AWS::EC2::VPC": "vpc-", "AWS::EC2::Subnet": "subnet-", "AWS::EC2::SecurityGroup": "sg-", "AWS::EC2::TransitGateway": "tgw-",
            "AWS::EC2::TransitGatewayAttachment": "tgw-attach-", "AWS::EC2::RouteTable": "rtb-", "AWS::EC2::InternetGateway": "igw-",
            "AWS::EC2::NatGateway": "nat-", "AWS::EC2::EIP": "eipalloc-", "AWS::EC2::VPCEndpoint": "vpce-", "AWS::EC2::Instance": "i-"}
    for t, p in pref.items():
        for r in inv.resources(type=t):
            assert r["primary_id"].startswith(p) and len(r["primary_id"]) == len(p) + 17, r["primary_id"]
    # all CIDRs parse
    for r in inv.resources(type="AWS::EC2::Subnet"):
        net = ipaddress.ip_network(r["configuration"]["CidrBlock"])
        vpcc = inv.find("AWS::EC2::VPC", r["configuration"]["VpcId"])["configuration"]["CidrBlock"]
        assert net.subnet_of(ipaddress.ip_network(vpcc)), r["uid"]


# ------------------------------------------------------------------ 4. redaction markers <-> redaction rows
def test_redaction_markers_match_rows():
    con = sqlite3.connect(f"file:{SAMPLE}?mode=ro", uri=True)
    rows = {(c, p, jp): (rule, kind, fp, lb) for c, p, jp, rule, kind, fp, lb in con.execute("SELECT * FROM redaction")}
    seen = set()
    for call_id, codec, data in con.execute("SELECT c.call_id, b.codec, b.data FROM api_call c JOIN body b USING (body_id)"):
        body = json.loads(zlib.decompress(data) if codec == "zlib" else data)
        for ptr, m in find_markers(body):
            key = (call_id, "body", ptr)
            assert key in rows, f"marker without redaction row: {key}"
            assert rows[key] == (m["rule_id"], m["kind"], m["fp"], m["len_bucket"]), (key, rows[key], m)
            seen.add(key)
    assert seen == set(rows), f"redaction rows without marker: {set(rows) - seen}"
    kinds = {(v[0], v[1]) for v in rows.values()}
    assert ("ec2.instance.user_data", "secret") in kinds
    assert ("ec2.vpn.pre_shared_key", "network_secret") in kinds
    assert ("rds.master_username", "pii") in kinds
    # every marker inside a resource row is reachable through reader.redactions_for and has a field_status row
    inv = _inv()
    n = 0
    for r in inv.resources(include_placeholders=False):
        markers = {p for col in ("configuration", "supplementary", "tags") for p, _ in find_markers(r[col], f"/{col}")}
        red = {x["resource_pointer"]: x for x in inv.redactions_for(r["uid"])}
        assert markers == set(red), (r["uid"], markers ^ set(red))
        fs = {f["json_pointer"] for f in inv.field_status(r["uid"]) if f["kind"] == "redacted"}
        assert fs == markers, r["uid"]
        for x in red.values():
            assert parse_marker(x["marker"])["fp"] == x["fp"]
        n += len(markers)
    assert n == len(rows) >= 3
    # no plaintext-looking secrets: every PreSharedKey / UserData / MasterUsername value is a marker
    vpn = one(inv.resources(type="AWS::EC2::VPNConnection"))["configuration"]
    assert all(parse_marker(t["PreSharedKey"]) for t in vpn["Options"]["TunnelOptions"])
    assert parse_marker(vpn["CustomerGatewayConfiguration"])
    for i in inv.resources(type="AWS::EC2::Instance"):
        ud = i["supplementary"]["ec2:DescribeInstanceAttribute#userData"]["value"]["UserData"]
        assert ud == {} or parse_marker(ud["Value"])
    assert parse_marker(one(inv.resources(type="AWS::RDS::DBInstance"))["configuration"]["MasterUsername"])["kind"] == "pii"


# ------------------------------------------------------------------ 5. reader
def test_reader_api():
    inv = _inv()
    s = inv.scan()
    assert s["org_id"] == "o-a1b2c3d4e5" and len(s["scan_id"]) == 36 and s["partition"] == "aws"
    assert s["regions_read"] == ["eu-west-1", "us-east-1"] and s["accounts_scanned"] == 8
    accts = inv.accounts()
    assert {"account_id", "name", "ou_path", "is_management", "access_status"} <= set(accts[0])
    o = inv.org()
    assert o["root"]["node_id"] == "r-a1b2" and len(o["ous"]) == 4 and len(o["policies"]) == 4
    assert all(isinstance(p["content"], dict) and p["targets"] for p in o["policies"])
    vpcs = list(inv.resources(type="AWS::EC2::VPC", account=PROD, region="us-east-1"))
    assert len(vpcs) == 1 and isinstance(vpcs[0]["configuration"], dict) and isinstance(vpcs[0]["tags"], dict)
    assert inv.get(vpcs[0]["uid"])["primary_id"] == vpcs[0]["primary_id"] and inv.get("nope") is None
    e = inv.edges(dst=vpcs[0]["uid"], rel="in_vpc")
    assert e and all(x["rel"] == "in_vpc" for x in e)
    assert inv.edges(src=e[0]["src_uid"])
    assert len(inv.gaps()) >= 3 and {g["kind"] for g in inv.gaps()} >= {"unresolved_reference", "region_unscannable"}
    vpn = one(inv.resources(type="AWS::EC2::VPNConnection"))
    assert len(inv.redactions_for(vpn["uid"])) == 3
    assert set(inv.edge_kinds()) >= {r["rel"] for r in inv.edges()}
    # read-only: any write fails
    try:
        inv.con.execute("INSERT INTO meta VALUES ('x', 'y')")
    except sqlite3.OperationalError as ex:
        assert "readonly" in str(ex) or "read-only" in str(ex) or "query_only" in str(ex) or "attempt to write" in str(ex), ex
    else:
        raise AssertionError("reader connection accepted a write")
    inv.close()


def test_security_group_rules_captured():
    """Every SG carries ec2:DescribeSecurityGroupRules: one rule per IpPermissions source, unique sgr- ids."""
    inv = open_inventory(SAMPLE)
    ids = set()
    for r in inv.resources(type="AWS::EC2::SecurityGroup"):
        e = r["supplementary"]["ec2:DescribeSecurityGroupRules"]
        assert e["status"] == "ok", r["uid"]
        rules = e["value"]["SecurityGroupRules"]
        n = sum(len(p.get("IpRanges") or []) + len(p.get("Ipv6Ranges") or []) + len(p.get("PrefixListIds") or []) +
                len(p.get("UserIdGroupPairs") or [])
                for k in ("IpPermissions", "IpPermissionsEgress") for p in r["configuration"][k])
        assert len(rules) == n, (r["uid"], len(rules), n)
        for x in rules:
            assert x["SecurityGroupRuleId"].startswith("sgr-") and len(x["SecurityGroupRuleId"]) == 21
            assert x["GroupId"] == r["primary_id"] and isinstance(x["IsEgress"], bool)
            assert x["SecurityGroupRuleId"] not in ids
            ids.add(x["SecurityGroupRuleId"])
    inv.close()
    return f"{len(ids)} rules"


# ------------------------------------------------------------------ 6. determinism
def _dump(path):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    content, digests, counts = proto.table_digests(con)
    con.close()
    return content, digests


def test_two_builds_identical():
    with tempfile.TemporaryDirectory() as d:
        a, b = Path(d) / "a.cmap.sqlite", Path(d) / "b.cmap.sqlite"
        for p in (a, b):
            subprocess.run([sys.executable, str(INV / "build_sample.py"), str(p)], check=True, capture_output=True)
        same_bytes = a.read_bytes() == b.read_bytes()
        assert _dump(a) == _dump(b), "row dumps differ between builds"
        assert same_bytes, "row dumps match but file bytes differ"
        # and the committed sample is the same build
        if SAMPLE.exists():
            assert hashlib.sha256(SAMPLE.read_bytes()).hexdigest() == hashlib.sha256(a.read_bytes()).hexdigest(), \
                "sample.cmap.sqlite is stale: re-run build_sample.py"
    return "bytes"


if __name__ == "__main__":
    fails = 0
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                r = fn()
                print(f"PASS {name}" + (f" ({r})" if r else ""))
            except Exception as ex:  # noqa: BLE001
                fails += 1
                import traceback
                traceback.print_exc()
                print(f"FAIL {name}: {ex}")
    sys.exit(1 if fails else 0)
