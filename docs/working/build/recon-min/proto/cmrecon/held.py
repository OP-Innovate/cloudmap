"""'Ours' index: every address, name and account the scanned estate holds
(prototype of cloudmap/map/recon/extract/held.py)."""
from __future__ import annotations

from dataclasses import dataclass, field

from .classify import Classifier, Label
from .ipspace import parse_net
from .names import canon_host


@dataclass
class Held:
    public_ips: dict[str, str] = field(default_factory=dict)     # ip -> uid
    buckets: dict[str, str] = field(default_factory=dict)        # bucket name -> uid
    eb_cnames: dict[str, str] = field(default_factory=dict)      # full cname -> uid
    cf_domains: dict[str, str] = field(default_factory=dict)
    lb_dns: dict[str, str] = field(default_factory=dict)
    zones: list[dict] = field(default_factory=list)              # hosted zones incl. records
    delegation_sets: list[dict] = field(default_factory=list)    # reusable delegation sets
    domains: list[dict] = field(default_factory=list)            # Route 53 Domains registrations
    accounts: dict[str, str] = field(default_factory=dict)       # account id -> org id
    orgs: set[str] = field(default_factory=set)
    prefix_lists: dict[str, list[str]] = field(default_factory=dict)
    gaps: list[dict] = field(default_factory=list)               # coverage gaps that weaken 'not held'


def build_held(rows: list[dict], org: dict, coverage: list[dict]) -> Held:
    h = Held()
    for a in org["accounts"]:
        h.accounts[a["Id"]] = org["Id"]
    h.orgs.add(org["Id"])
    for row in rows:
        rt, cfg, uid = row["resource_type"], row["configuration"], row["uid"]
        if rt == "AWS::EC2::EIP" and cfg.get("PublicIp"):
            h.public_ips[cfg["PublicIp"]] = uid
        elif rt == "AWS::EC2::NetworkInterface":
            assoc = cfg.get("Association") or {}
            if assoc.get("PublicIp"):
                h.public_ips[assoc["PublicIp"]] = uid
            for a6 in cfg.get("Ipv6Addresses", []):
                h.public_ips[a6["Ipv6Address"]] = uid
        elif rt == "AWS::EC2::NatGateway":
            for a in cfg.get("NatGatewayAddresses", []):
                if a.get("PublicIp"):
                    h.public_ips[a["PublicIp"]] = uid
        elif rt == "AWS::S3::Bucket":
            h.buckets[cfg["Name"]] = uid
        elif rt == "AWS::ElasticBeanstalk::Environment" and cfg.get("CNAME"):
            h.eb_cnames[canon_host(cfg["CNAME"])] = uid
        elif rt == "AWS::CloudFront::Distribution":
            h.cf_domains[canon_host(cfg["DomainName"])] = uid
        elif rt == "AWS::ElasticLoadBalancingV2::LoadBalancer":
            h.lb_dns[canon_host(cfg["DNSName"])] = uid
        elif rt == "AWS::Route53::HostedZone":
            h.zones.append(row)
        elif rt == "AWS::Route53::DelegationSet":
            h.delegation_sets.append(row)
        elif rt == "AWS::Route53Domains::Domain":
            h.domains.append(row)
        elif rt == "AWS::EC2::PrefixList":
            h.prefix_lists[cfg["PrefixListId"]] = [e["Cidr"] for e in cfg.get("Entries", [])]
    for c in coverage:
        if c["status"] in ("access_denied", "error", "throttled", "not_scanned"):
            h.gaps.append(c)
    return h


def seed_ours(clf: Classifier, held: Held, rows: list[dict]) -> None:
    for ip, uid in held.public_ips.items():
        clf.add_ip(parse_net(ip), Label("ours", "held public address", tenancy="single", source_ref=uid, specificity=9))
    for row in rows:
        if row["resource_type"] == "AWS::EC2::VPC":
            cfg = row["configuration"]
            for assoc in cfg.get("CidrBlockAssociationSet", []):
                clf.add_ip(parse_net(assoc["CidrBlock"]),
                           Label("ours", f"VPC {cfg['VpcId']} ({row['account_id'][-4:]})", tenancy="private",
                                 source_ref=row["uid"], specificity=5))
            for assoc in cfg.get("Ipv6CidrBlockAssociationSet", []):
                clf.add_ip(parse_net(assoc["Ipv6CidrBlock"]),
                           Label("ours", f"VPC {cfg['VpcId']} IPv6 block", tenancy="single",
                                 source_ref=row["uid"], specificity=5))
    for acct, orgid in held.accounts.items():
        clf.add_account(acct, Label("ours", f"member of {orgid}", source_ref=orgid))
    for z in held.zones:
        if not z["configuration"]["Config"]["PrivateZone"]:
            clf.zones_ours[canon_host(z["configuration"]["Name"])] = z["uid"]
    for table in (held.eb_cnames, held.cf_domains, held.lb_dns):
        clf.names_ours.update(table)
