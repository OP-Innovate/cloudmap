"""Prototype tests for recon tier 0a (stdlib only; no pytest in the env).

Usage: python tests/run_tests.py <world.json> <outdir>
Everything is offline: the egress guard is installed in 'raise' mode by the
pipeline before any dataset or inventory is read.
"""
from __future__ import annotations

import ast
import hashlib
import json
import os
import random
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from cmrecon import egress, pipeline                      # noqa: E402
from cmrecon.classify import Classifier, Label            # noqa: E402
from cmrecon.datasets import load_dataset, parse_aws_ip_ranges  # noqa: E402
from cmrecon.ipspace import IntervalIndex, parse_net      # noqa: E402
from cmrecon.names import bucket_name_status, canon_host, decode_route53, parse_aws_name  # noqa: E402

WORLD, OUT = sys.argv[1], sys.argv[2]
DS = os.path.join(OUT, "datasets")
os.makedirs(DS, exist_ok=True)
results = []


def check(name, cond, info=""):
    results.append((name, bool(cond), info))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{info}]" if info and not cond else ""))


def write_synthetic_datasets():
    # SYNTHETIC test data in the documented ip-ranges.json shape; not real AWS ranges.
    aws = {"syncToken": "1763500000", "createDate": "2026-11-12-20-13-05",
           "prefixes": [
               {"ip_prefix": "52.0.0.0/11", "region": "us-east-1", "network_border_group": "us-east-1", "service": "AMAZON"},
               {"ip_prefix": "52.0.0.0/11", "region": "us-east-1", "network_border_group": "us-east-1", "service": "EC2"},
               {"ip_prefix": "52.20.0.0/16", "region": "us-east-1", "network_border_group": "us-east-1", "service": "S3"},
               {"ip_prefix": "130.176.0.0/18", "region": "GLOBAL", "network_border_group": "GLOBAL", "service": "CLOUDFRONT_ORIGIN_FACING"},
               {"ip_prefix": "205.251.192.0/19", "region": "GLOBAL", "network_border_group": "GLOBAL", "service": "AMAZON"}],
           "ipv6_prefixes": [
               {"ipv6_prefix": "2600:1f18::/36", "region": "us-east-1", "network_border_group": "us-east-1", "service": "EC2"}]}
    gcp = {"syncToken": "1763400000000", "creationTime": "2026-11-10T09:00:00.000000",
           "prefixes": [{"ipv4Prefix": "34.64.0.0/10", "service": "Google Cloud", "scope": "us-central1"}]}
    az = {"changeNumber": 412, "cloud": "Public", "values": [
        {"name": "AzureCloud.eastus", "id": "AzureCloud.eastus",
         "properties": {"region": "eastus", "addressPrefixes": ["20.36.0.0/14"]}}]}
    paths = {}
    for name, doc in (("ip-ranges.json", aws), ("cloud.json", gcp), ("ServiceTags_Public_20261116.json", az)):
        p = os.path.join(DS, name)
        with open(p, "w") as f:
            json.dump(doc, f, indent=1)
        paths[name] = p
    return paths


def unit_tests():
    # Interval engine
    idx = IntervalIndex()
    idx.add(4, 0, 99, 1)
    idx.add(4, 50, 149, 2)
    idx.freeze()
    check("interval: overlap labels", idx.at(4, 60) == (1, 2) and idx.at(4, 10) == (1,) and idx.at(4, 120) == (2,))
    segs = list(idx.overlap(4, 40, 200))
    check("interval: range query includes gap", segs[-1] == (150, 200, ()) and sum(e - s + 1 for s, e, _ in segs) == 161)
    # Parsing
    n = parse_net("::ffff:10.1.2.3")
    check("parse: IPv4-mapped folds to IPv4", n.family == 4 and n.canonical == "10.1.2.3/32")
    check("parse: host bits flagged", parse_net("10.0.0.5/8").noncanonical)
    # Names
    check("route53 escape", decode_route53("\\052.example.com.") == "*.example.com.")
    check("canon host", canon_host("WWW.Example.COM.") == "www.example.com")
    a = parse_aws_name("static.example.com.s3-website.eu-west-1.amazonaws.com")
    check("aws name: s3 website dot form", a and a.service == "s3-website" and a.key == "static.example.com")
    a = parse_aws_name("oldapp.us-east-1.elasticbeanstalk.com")
    check("aws name: beanstalk claimable", a and a.claimable and a.key == "oldapp")
    check("aws name: cloudfront not claimable", not parse_aws_name("d111111abcdef8.cloudfront.net").claimable)
    check("aws name: awsdns", parse_aws_name("ns-2051.awsdns-67.co.uk").service == "route53-ns")
    check("bucket: account regional", bucket_name_status("logs-111122223333-us-east-1-an") == ("account_regional", "111122223333"))
    check("bucket: ip format invalid", bucket_name_status("192.168.5.4")[0] == "invalid")
    check("bucket: reserved prefix invalid", bucket_name_status("amzn-s3-demo-x")[0] == "invalid")
    check("bucket: normal claimable", bucket_name_status("static.example.com")[0] == "claimable")
    # Precedence
    clf = Classifier()
    clf.add_ip(parse_net("52.0.0.0/11"), Label("provider", "AWS EC2", tenancy="rentable", specificity=2))
    clf.add_ip(parse_net("52.1.2.3/32"), Label("ours", "held EIP", specificity=9))
    clf.add_ip(parse_net("52.1.0.0/16"), Label("declared", "on-prem (toml)", strength="declared"))
    clf.add_ip(parse_net("10.0.0.0/8"), Label("special", "RFC 1918"))
    clf.freeze()
    check("precedence: ours beats declared and provider", clf.classify_ip(parse_net("52.1.2.3"))[0].cls == "ours")
    check("precedence: declared beats provider", clf.classify_ip(parse_net("52.1.9.9"))[0].cls == "declared")
    check("precedence: provider", clf.classify_ip(parse_net("52.9.9.9"))[0].cls == "provider")
    check("precedence: special", clf.classify_ip(parse_net("10.9.9.9"))[0].cls == "special")
    check("precedence: unidentified", clf.classify_ip(parse_net("8.8.4.4"))[0].cls == "unidentified")
    comp = clf.classify_cidr(parse_net("52.0.0.0/10"))
    check("composition sums to CIDR size", comp.total == 2 ** 22)
    # EC2-exclusive
    raw = json.dumps({"syncToken": "1", "createDate": "2026-11-12-00-00-00", "prefixes": [
        {"ip_prefix": "52.0.0.0/11", "region": "us-east-1", "network_border_group": "us-east-1", "service": "EC2"},
        {"ip_prefix": "52.20.0.0/16", "region": "us-east-1", "network_border_group": "us-east-1", "service": "S3"}],
        "ipv6_prefixes": []}).encode()
    ds = parse_aws_ip_ranges(raw)
    rent = [r for r in ds.ranges if r.tenancy == "rentable"]
    check("ec2-exclusive excludes S3 overlap", sum(r.net.size for r in rent) == 2 ** 21 - 2 ** 16)


def egress_tests():
    import socket
    journal = []
    egress.install_egress_guard("raise", journal)
    blocked = False
    try:
        socket.getaddrinfo("cloudmap-selftest.invalid", 443)
    except egress.EgressBlocked:
        blocked = True
    check("egress guard blocks getaddrinfo before resolution", blocked and journal and journal[-1][0] == "socket.getaddrinfo")
    blocked = False
    try:
        import subprocess
        subprocess.run(["true"])
    except egress.EgressBlocked:
        blocked = True
    check("egress guard blocks subprocess", blocked)
    # Static import fence over the recon package.
    banned = {"socket", "ssl", "http", "urllib.request", "urllib3", "requests", "httpx", "aiohttp",
              "ftplib", "smtplib", "subprocess", "boto3", "botocore", "dns", "webbrowser", "xmlrpc"}
    bad = []
    pkg = os.path.join(os.path.dirname(HERE), "cmrecon")
    for fn in sorted(os.listdir(pkg)):
        if not fn.endswith(".py"):
            continue
        tree = ast.parse(open(os.path.join(pkg, fn)).read())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                names = [node.module]
            for nm in names:
                if nm in banned or nm.split(".")[0] in banned - {"urllib"}:
                    if fn == "egress.py" and nm == "socket":
                        continue  # the guard only reads socket.AF_UNIX
                    bad.append((fn, nm))
    check("static import fence (no network/process modules)", not bad, str(bad))


def pipeline_tests(paths):
    w = json.load(open(WORLD))
    toml = {"trusted_cidrs": ["198.51.100.0/24"],
            "parties": [{"name": "Acme SIEM (vendor)", "accounts": ["210987654321"], "domains": ["partnersaas.io"]}],
            "recon": {"owned_domains": ["example.com"], "max_dataset_age_days": 30}}
    datasets = [load_dataset(paths["ip-ranges.json"], "aws-ip-ranges"),
                load_dataset(paths["cloud.json"], "gcp-cloud-json"),
                load_dataset(paths["ServiceTags_Public_20261116.json"], "azure-service-tags")]
    db = os.path.join(OUT, "derived-recon.db")
    t0 = time.perf_counter()
    findings = pipeline.run(w["rows"], w["org"], w["coverage"], toml, datasets, "sha256:demo", "2026-11-19T10:00:00+00:00", db)
    dt = time.perf_counter() - t0
    print(f"\n-- {len(findings)} findings in {dt*1000:.1f} ms")
    for f in findings:
        print(f"   {f.check_id} {f.severity:6} {f.confidence:24} {f.detail[:150]}")
    by = {}
    for f in findings:
        by.setdefault(f.check_id, []).append(f)
    d201 = " ".join(f.detail for f in by.get("CM-RECON-201", []))
    check("201: S3 website alias to missing bucket", "static.example.com" in d201)
    check("201: beanstalk CNAME not held", "oldapp" in d201)
    check("201: wildcard record decoded and checked", "*.preview.example.com" in d201)
    check("201: held beanstalk name not flagged", "liveapp" not in d201)
    check("201: held bucket CNAME not flagged", "assets.example.com ->" not in d201)
    check("201: cloudfront not claimable not flagged", "cloudfront" not in d201)
    d202 = " ".join(f.detail for f in by.get("CM-RECON-202", []))
    check("202: A record to unheld EC2 address", "legacy.example.com" in d202)
    check("202: held EIP not flagged", "www.example.com" not in d202)
    d203 = " ".join(f.detail for f in by.get("CM-RECON-203", []))
    check("203: NS to route53 without zone", "dev.example.com: no_zone_route53" in d203)
    check("203: parent/child NS mismatch", "api.example.com: mismatch" in d203)
    check("203: registrar NS without zone", "examplecorp.net: registrar_mismatch" in d203)
    check("203: matching registrar NS not flagged", "example.com: registrar" not in d203.replace("examplecorp.net", ""))
    d204 = [f for f in by.get("CM-RECON-204", [])]
    sev = {f.detail.split(" ")[0]: f.severity for f in d204}
    check("204: SSH from rentable /12 is high", sev.get("52.0.0.0/12") == "high", str(sev))
    check("204: HTTPS from GCP /16 is medium", sev.get("34.64.0.0/16") == "medium", str(sev))
    check("204: copied CloudFront list is low (multi-tenant)", sev.get("130.176.0.0/18") == "low", str(sev))
    check("204: single rented address left to CM-EXT-001", "52.1.2.3/32" not in sev)
    check("204: NACL effective allow evaluated", "52.0.0.0/11" in sev, str(sev))
    check("204: bucket policy allow and deny-unless allowlist", "34.64.0.0/12" in sev and "20.36.0.0/14" in sev, str(sev))
    check("204: declared trusted CIDR not flagged", "198.51.100.0/24" not in sev)
    d205 = " ".join(f.detail for f in by.get("CM-RECON-205", []))
    check("205: trail to bucket nobody holds", "old-trail-bucket-deleted" in d205)
    check("205: endpoint policy allow-lists unknown account", "555566667777" in d205)
    con = sqlite3.connect(db)
    cls = dict(con.execute("select i.value, c.class||':'||c.label from recon_indicator i join recon_classification c using(indicator_id) where i.kind='account'").fetchall())
    check("account: unknown -> unidentified", cls.get("999988887777", "").startswith("unidentified"), str(cls))
    check("account: doc example -> special", cls.get("123456789012", "").startswith("special"), str(cls))
    check("account: ELB log account -> catalog", cls.get("127311923021", "").startswith("catalog"), str(cls))
    check("account: own account -> ours", cls.get("111100001111", "").startswith("ours"), str(cls))
    comp = con.execute("select class, tenancy, addr_count, share_ppm from recon_composition c join recon_indicator i using(indicator_id) where i.value='52.0.0.0/11'").fetchall()
    check("composition rows for NACL CIDR", len(comp) >= 2, str(comp))
    v = con.execute("select status from recon_dns_target where name='intranet.example.com'").fetchone()
    check("dns: private address in public zone labelled", v and v[0] == "private_in_public")
    con.close()
    return db, findings, toml, datasets, w


def determinism_test(db, toml, datasets, w):
    def dump(path):
        con = sqlite3.connect(path)
        h = hashlib.sha256("\n".join(con.iterdump()).encode()).hexdigest()
        con.close()
        return h
    h1 = dump(db)
    rows = list(w["rows"])
    random.Random(7).shuffle(rows)
    db2 = os.path.join(OUT, "derived-recon-shuffled.db")
    pipeline.run(rows, w["org"], w["coverage"], toml, list(reversed(datasets)), "sha256:demo", "2026-11-19T10:00:00+00:00", db2)
    check("determinism: shuffled rows and dataset order give identical derived tables", dump(db2) == h1)


def coverage_gap_test(toml, datasets, w):
    cov = [dict(c) for c in w["coverage"]]
    cov.append({"account_id": "111100001111", "region": "us-east-1", "service": "s3", "status": "access_denied"})
    db3 = os.path.join(OUT, "derived-recon-gap.db")
    f = pipeline.run(w["rows"], w["org"], cov, toml, datasets, "sha256:demo", "2026-11-19T10:00:00+00:00", db3)
    c201 = {x.confidence for x in f if x.check_id == "CM-RECON-201"}
    check("coverage gap downgrades 201 to possible", c201 == {"possible: coverage gap"}, str(c201))
    org = {"Id": w["org"]["Id"], "accounts": w["org"]["accounts"] + [{"Id": "222200002222", "scanned": False}]}
    f = pipeline.run(w["rows"], org, w["coverage"], toml, datasets, "sha256:demo", "2026-11-19T10:00:00+00:00", db3)
    c201 = {x.confidence for x in f if x.check_id == "CM-RECON-201"}
    check("unscanned account downgrades 201 to 'possible: other account'", c201 == {"possible: other account"}, str(c201))
    f = pipeline.run(w["rows"], w["org"], w["coverage"], toml, [], "sha256:demo", "2026-11-19T10:00:00+00:00", db3)
    c202 = [x for x in f if x.check_id == "CM-RECON-202"]
    con = sqlite3.connect(db3)
    gap = con.execute("select reason from recon_gap where scope='dataset:aws-ip-ranges'").fetchone()
    con.close()
    check("no AWS dataset: 202 cannot fire, gap row recorded", not c202 and gap == ("missing",))


def perf_test():
    rnd = random.Random(1)
    clf = Classifier()
    import ipaddress
    for i in range(60000):
        plen = rnd.choice([16, 18, 20, 22, 24, 26, 28])
        start = (rnd.getrandbits(32) >> (32 - plen)) << (32 - plen)
        clf.add_ip(parse_net(f"{ipaddress.IPv4Address(start)}/{plen}"), Label("provider", f"p{i % 7}", tenancy="rentable", specificity=2))
    t0 = time.perf_counter()
    clf.freeze()
    t1 = time.perf_counter()
    hits = 0
    for _ in range(100000):
        a = rnd.randrange(0, 1 << 32)
        n = parse_net(f"{a >> 24}.{(a >> 16) & 255}.{(a >> 8) & 255}.{a & 255}")
        if clf.classify_ip(n)[0].cls != "unidentified":
            hits += 1
    t2 = time.perf_counter()
    comp_t0 = time.perf_counter()
    for _ in range(2000):
        a = rnd.randrange(0, 1 << 32)
        clf.classify_cidr(parse_net(f"{a >> 24}.0.0.0/8"))
    t3 = time.perf_counter()
    print(f"-- perf: freeze 60k ranges {1000*(t1-t0):.0f} ms ({clf.ip.segment_count()} segments); "
          f"100k point lookups {1000*(t2-t1):.0f} ms; 2k /8 compositions {1000*(t3-comp_t0):.0f} ms")
    check("perf: 60k ranges freeze < 2 s", (t1 - t0) < 2.0)
    check("perf: 100k lookups < 3 s", (t2 - t1) < 3.0)


if __name__ == "__main__":
    unit_tests()
    egress_tests()        # installs the guard for the rest of the process
    paths = write_synthetic_datasets()
    db, findings, toml, datasets, w = pipeline_tests(paths)
    determinism_test(db, toml, datasets, w)
    coverage_gap_test(toml, datasets, w)
    perf_test()
    failed = [r for r in results if not r[1]]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    print("guard:", egress.guard_status())
    sys.exit(1 if failed else 0)
