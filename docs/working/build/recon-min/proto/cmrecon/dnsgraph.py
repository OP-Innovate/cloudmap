"""In-estate DNS resolution and delegation analysis (prototype of
cloudmap/map/recon/dnsgraph.py). Resolution uses only Route 53 data from the
inventory: no resolver, no socket, no WHOIS.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .classify import Classifier
from .held import Held
from .ipspace import parse_net
from .names import AWSDNS_NS, bucket_name_status, canon_host, is_subdomain, parse_aws_name

MAX_CHAIN = 16


@dataclass
class DnsVerdict:
    zone_uid: str
    zone_name: str
    name: str
    rtype: str
    set_id: str
    target_kind: str          # ip | hostname | alias
    target: str
    status: str               # ok | dangling_claimable | unheld_aws_address | stale_unclaimable
                              # external | internal_nxdomain | private_in_public | loop | unknown
    detail: str = ""
    pointer: str = ""
    check: str | None = None  # CM-RECON-201 / 202
    evidence: dict = field(default_factory=dict)


@dataclass
class DelegationVerdict:
    parent_uid: str
    child_name: str
    parent_ns: list[str]
    child_uids: list[str]
    child_ns: list[list[str]]
    verdict: str              # ok | mismatch | no_zone_route53 | reusable_set_without_zone
                              # skips_level | registrar_mismatch | external_provider
    scenario: int | None      # AWS 'dangling delegation' scenario number (1-5)
    pointer: str = ""


def _records(zone: dict):
    return zone.get("supplementary", {}).get("ResourceRecordSets", [])


def analyse_records(held: Held, clf: Classifier) -> list[DnsVerdict]:
    out: list[DnsVerdict] = []
    public = [z for z in held.zones if not z["configuration"]["Config"]["PrivateZone"]]
    # name -> list of (zone, record) for following CNAME/alias inside our zones
    index: dict[str, list[tuple[dict, dict]]] = {}
    for z in public:
        for r in _records(z):
            index.setdefault(canon_host(r["Name"]), []).append((z, r))
    for z in public:
        zname = canon_host(z["configuration"]["Name"])
        zid = z["configuration"]["Id"].split("/")[-1]
        for i, r in enumerate(_records(z)):
            rtype, name = r["Type"], canon_host(r["Name"])
            ptr = f"/supplementary/ResourceRecordSets/{i}"
            base = dict(zone_uid=z["uid"], zone_name=zname, name=name, rtype=rtype,
                        set_id=r.get("SetIdentifier", ""), pointer=ptr)
            if "AliasTarget" in r:
                out.append(_alias(r, base, zid, zname, held, clf, index))
            elif rtype in ("A", "AAAA"):
                for j, rr in enumerate(r.get("ResourceRecords", [])):
                    out.append(_address(rr["Value"], dict(base, pointer=f"{ptr}/ResourceRecords/{j}/Value"), held, clf))
            elif rtype == "CNAME":
                tgt = canon_host(r["ResourceRecords"][0]["Value"])
                out.append(_hostname(tgt, dict(base, pointer=f"{ptr}/ResourceRecords/0/Value"), held, clf, index, 0))
    return out


def _address(value: str, base: dict, held: Held, clf: Classifier) -> DnsVerdict:
    net = parse_net(value)
    lab, also = clf.classify_ip(net)
    v = DnsVerdict(target_kind="ip", target=net.canonical, status="external", **base)
    v.evidence = {"class": lab.cls, "label": lab.label, "dataset": lab.dataset_id}
    if lab.cls == "ours" and lab.tenancy == "private":
        v.status, v.detail = "private_in_public", f"private address of {lab.label} published in public DNS"
    elif lab.cls == "ours":
        v.status = "ok"
    elif lab.cls == "provider" and lab.provider == "AWS":
        v.status, v.check = "unheld_aws_address", "CM-RECON-202"
        v.detail = f"{lab.service} {lab.region} space; no scanned account holds this address"
    elif lab.cls == "special":
        v.status, v.detail = "private_in_public", lab.label
    elif lab.cls == "unidentified":
        v.status = "external"
    return v


def _hostname(tgt: str, base: dict, held: Held, clf: Classifier, index, depth: int) -> DnsVerdict:
    v = DnsVerdict(target_kind="hostname", target=tgt, status="external", **base)
    if depth > MAX_CHAIN:
        v.status = "loop"
        return v
    if tgt in index:                      # follow inside our public zones
        z, r = index[tgt][0]
        if r["Type"] == "CNAME":
            nxt = canon_host(r["ResourceRecords"][0]["Value"])
            inner = _hostname(nxt, base, held, clf, index, depth + 1)
            inner.detail = f"via {tgt}; " + inner.detail
            return inner
        v.status = "ok"
        return v
    lab = clf.classify_host(tgt)
    if lab.cls == "ours" and lab.label.startswith("in hosted zone"):
        v.status, v.detail = "internal_nxdomain", "target is in one of our zones but has no record"
        return v
    if lab.cls == "ours":
        v.status = "ok"
        return v
    aws = parse_aws_name(tgt)
    if aws:
        return _aws_target(aws, tgt, v, held)
    v.evidence = {"class": lab.cls, "label": lab.label}
    return v


def _aws_target(aws, tgt: str, v: DnsVerdict, held: Held) -> DnsVerdict:
    if aws.service.startswith("s3-"):
        bucket = aws.key if aws.key else v.name
        return _bucket(bucket, v, held)
    if aws.service.startswith("elasticbeanstalk"):
        if tgt in held.eb_cnames:
            v.status = "ok"
        else:
            v.status, v.check = "dangling_claimable", "CM-RECON-201"
            v.detail = f"Elastic Beanstalk name {aws.key} is not held by any scanned environment; anyone can create an environment with this CNAME prefix"
        return v
    held_tables = {"cloudfront": held.cf_domains, "elb": held.lb_dns}
    if tgt in held_tables.get(aws.service, {}):
        v.status = "ok"
    else:
        v.status = "stale_unclaimable"
        v.detail = f"points at a {aws.service} name no scanned account holds; the name embeds a random ID and cannot be re-claimed"
    return v


def _bucket(bucket: str, v: DnsVerdict, held: Held) -> DnsVerdict:
    status, owner = bucket_name_status(bucket)
    v.evidence = {"bucket": bucket, "namespace": status}
    if bucket in held.buckets:
        v.status = "ok"
    elif status == "claimable":
        v.status, v.check = "dangling_claimable", "CM-RECON-201"
        v.detail = f"S3 bucket '{bucket}' is not held by any scanned account; anyone can create it and serve content on this name"
    elif status == "account_regional":
        v.status = "stale_unclaimable"
        v.detail = f"bucket is in account {owner}'s account-regional namespace; no other account can create it"
    else:
        v.status, v.detail = "stale_unclaimable", f"bucket name '{bucket}' cannot be created today ({status})"
    return v


def _alias(r: dict, base: dict, zid: str, zname: str, held: Held, clf: Classifier, index) -> DnsVerdict:
    at = r["AliasTarget"]
    dns = canon_host(at["DNSName"])
    hz = at["HostedZoneId"]
    v = DnsVerdict(target_kind="alias", target=dns, status="external", **dict(base, pointer=base["pointer"] + "/AliasTarget/DNSName"))
    if hz == zid:
        return _hostname(dns, dict(base, pointer=v.pointer), held, clf, index, 0) if dns != base["name"] else v
    aws = parse_aws_name(dns)
    if aws and aws.service == "s3-website-alias":
        # Route 53 rule: an alias to an S3 website endpoint serves the bucket named like the record.
        return _bucket(base["name"], v, held)
    if hz == "Z2FDTNDATAQYW2" and not aws:
        aws = parse_aws_name(dns)
    if aws:
        return _aws_target(aws, dns, v, held)
    return v


def analyse_delegations(held: Held) -> list[DelegationVerdict]:
    out: list[DelegationVerdict] = []
    public = [z for z in held.zones if not z["configuration"]["Config"]["PrivateZone"]]
    private_names = {canon_host(z["configuration"]["Name"]) for z in held.zones if z["configuration"]["Config"]["PrivateZone"]}
    by_name: dict[str, list[dict]] = {}
    for z in public:
        by_name.setdefault(canon_host(z["configuration"]["Name"]), []).append(z)
    reusable = {frozenset(canon_host(n) for n in d["configuration"]["NameServers"]): d for d in held.delegation_sets}
    for p in public:
        pname = canon_host(p["configuration"]["Name"])
        for i, r in enumerate(_records(p)):
            if r["Type"] != "NS":
                continue
            child = canon_host(r["Name"])
            if child == pname:
                continue
            pns = sorted(canon_host(x["Value"]) for x in r.get("ResourceRecords", []))
            kids = by_name.get(child, [])
            kid_ns = [sorted(canon_host(n) for n in k["configuration"]["DelegationSet"]["NameServers"]) for k in kids]
            ptr = f"/supplementary/ResourceRecordSets/{i}"
            route53 = all(AWSDNS_NS.match(n) for n in pns)
            # scenario 4: a closer zone exists between parent and child
            between = [n for n in by_name if n != pname and n != child and is_subdomain(child, n) and is_subdomain(n, pname)]
            if between:
                out.append(DelegationVerdict(p["uid"], child, pns, [k["uid"] for k in kids], kid_ns, "skips_level", 4, ptr))
                continue
            if kids:
                if any(set(k) == set(pns) for k in kid_ns):
                    continue
                out.append(DelegationVerdict(p["uid"], child, pns, [k["uid"] for k in kids], kid_ns,
                                             "mismatch" if route53 else "external_provider", 2 if route53 else None, ptr))
            elif route53:
                scen = 3 if frozenset(pns) in reusable else 5
                verdict = "reusable_set_without_zone" if scen == 3 else "no_zone_route53"
                dv = DelegationVerdict(p["uid"], child, pns, [], [], verdict, scen, ptr)
                if child in private_names:
                    dv.verdict += "+private_zone_same_name"
                out.append(dv)
    for d in held.domains:
        dom = canon_host(d["configuration"]["DomainName"])
        dns = sorted(canon_host(n["Name"]) for n in d["configuration"].get("Nameservers", []))
        kids = by_name.get(dom, [])
        kid_ns = [sorted(canon_host(n) for n in k["configuration"]["DelegationSet"]["NameServers"]) for k in kids]
        if all(AWSDNS_NS.match(n) for n in dns) and not any(set(k) == set(dns) for k in kid_ns):
            out.append(DelegationVerdict(d["uid"], dom, dns, [k["uid"] for k in kids], kid_ns,
                                         "registrar_mismatch", 5 if not kids else 2, "/Nameservers"))
    return out
