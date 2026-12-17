"""Synthetic scale run for the recon prototype (no moto, no network).
~200 accounts: 40k SG CIDR occurrences, 5k NACL entries, 50k DNS records,
16k provider ranges. Prints wall time and peak RSS."""
from __future__ import annotations

import ipaddress
import json
import os
import random
import resource
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from cmrecon import pipeline                       # noqa: E402
from cmrecon.datasets import parse_aws_ip_ranges, parse_gcp_cloud_json, parse_azure_service_tags  # noqa: E402

rnd = random.Random(42)
OUT = sys.argv[1]


def rand_net(plen):
    start = (rnd.getrandbits(32) >> (32 - plen)) << (32 - plen)
    return f"{ipaddress.IPv4Address(start)}/{plen}"


def datasets():
    aws = {"syncToken": "1", "createDate": "2026-11-12-00-00-00", "prefixes": [], "ipv6_prefixes": []}
    for i in range(10000):
        svc = rnd.choice(["EC2", "EC2", "EC2", "AMAZON", "S3", "CLOUDFRONT", "ROUTE53_HEALTHCHECKS"])
        aws["prefixes"].append({"ip_prefix": rand_net(rnd.choice([16, 18, 20, 22, 24])), "region": rnd.choice(["us-east-1", "eu-west-1", "ap-southeast-2"]),
                                "network_border_group": "x", "service": svc})
    gcp = {"syncToken": "1", "creationTime": "2026-11-10T00:00:00", "prefixes": [{"ipv4Prefix": rand_net(rnd.choice([14, 16, 18, 20])), "service": "Google Cloud", "scope": "us-central1"} for _ in range(1000)]}
    az = {"changeNumber": 1, "cloud": "Public", "values": [{"name": "AzureCloud.eastus", "properties": {"region": "eastus", "addressPrefixes": [rand_net(rnd.choice([16, 20, 24, 28])) for _ in range(5000)]}}]}
    return [parse_aws_ip_ranges(json.dumps(aws).encode()), parse_gcp_cloud_json(json.dumps(gcp).encode()),
            parse_azure_service_tags(json.dumps(az).encode())]


def world():
    accts = [f"{100000000000 + i}" for i in range(200)]
    rows = []
    for i in range(2000):
        a = accts[i % 200]
        perms = []
        for j in range(10):
            perms.append({"IpProtocol": "tcp", "FromPort": rnd.choice([22, 443, 5432, 8080]), "ToPort": 0,
                          "IpRanges": [{"CidrIp": rand_net(rnd.choice([12, 16, 20, 24, 28, 32]))} for _ in range(2)]})
            perms[-1]["ToPort"] = perms[-1]["FromPort"]
        rows.append({"uid": f"AWS::EC2::SecurityGroup|aws|{a}|us-east-1|sg-{i:017x}", "resource_type": "AWS::EC2::SecurityGroup",
                     "account_id": a, "region": "us-east-1", "configuration": {"IpPermissions": perms, "IpPermissionsEgress": []}, "supplementary": {}})
    for i in range(500):
        a = accts[i % 200]
        entries = [{"RuleNumber": 10 * (k + 1), "Protocol": "-1", "RuleAction": rnd.choice(["allow", "deny"]), "Egress": False,
                    "CidrBlock": rand_net(rnd.choice([8, 12, 16, 24]))} for k in range(10)]
        rows.append({"uid": f"AWS::EC2::NetworkAcl|aws|{a}|us-east-1|acl-{i:017x}", "resource_type": "AWS::EC2::NetworkAcl",
                     "account_id": a, "region": "us-east-1", "configuration": {"Entries": entries}, "supplementary": {}})
    for zi in range(50):
        a = accts[zi]
        name = f"zone{zi}.example.net."
        recs = [{"Name": name, "Type": "NS", "ResourceRecords": [{"Value": f"ns-{zi}.awsdns-0{k}.com"} for k in range(4)]}]
        for k in range(1000):
            if k % 3 == 0:
                recs.append({"Name": f"h{k}.{name}", "Type": "CNAME", "ResourceRecords": [{"Value": f"app{k}-{zi}.us-east-1.elasticbeanstalk.com."}]})
            else:
                recs.append({"Name": f"h{k}.{name}", "Type": "A", "ResourceRecords": [{"Value": str(ipaddress.IPv4Address(rnd.getrandbits(32)))}]})
        rows.append({"uid": f"AWS::Route53::HostedZone|aws|{a}|global|Z{zi:012d}", "resource_type": "AWS::Route53::HostedZone",
                     "account_id": a, "region": "global",
                     "configuration": {"Id": f"/hostedzone/Z{zi:012d}", "Name": name, "Config": {"PrivateZone": False},
                                       "DelegationSet": {"NameServers": [f"ns-{zi}.awsdns-0{k}.com" for k in range(4)]}},
                     "supplementary": {"ResourceRecordSets": recs}})
    org = {"Id": "o-scale00000", "accounts": [{"Id": a, "scanned": True} for a in accts]}
    return rows, org


if __name__ == "__main__":
    t0 = time.perf_counter()
    ds = datasets()
    rows, org = world()
    t1 = time.perf_counter()
    findings = pipeline.run(rows, org, [], {"recon": {}}, ds, "sha256:scale", "2026-11-19T10:00:00+00:00",
                            os.path.join(OUT, "derived-scale.db"))
    t2 = time.perf_counter()
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024
    by = {}
    for f in findings:
        by[f.check_id] = by.get(f.check_id, 0) + 1
    print(f"setup {t1-t0:.1f}s; recon pipeline {t2-t1:.1f}s; peak RSS {rss:.0f} MB; findings {by}")
