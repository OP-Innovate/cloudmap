"""The outside world: principals, accounts and addresses that are not in the inventory become outside-party nodes
(build_sample placeholders, capture_status referenced_only):

  AWS::Account|<partition>|<acct>|global|<acct>          reason outside_org (or other_account_unscanned)
  AWS::ServicePrincipal|<partition>|aws|global|<svc>     reason service_principal
  cloudmap::IPAddress|<partition>|aws|<region>|<ip>      reason dangling (an AWS-owned address no scanned resource holds)

`placeholders(index)` returns every such node referenced by the curated extractors (policy edges + DNS), named
from an optional registry ({account id: name}, e.g. from cloudmap.toml). `extract(index)` emits dns_points_to for
DNS A records whose value is an AWS address that no EIP / NAT / instance / CGW / VPN tunnel in the inventory owns
(needs AWS ip-ranges: pass `aws_ranges=[(cidr, region), ...]` or set CMAP_AWS_IP_RANGES to an ip-ranges.json path;
without ranges dangling detection is skipped, since a non-AWS address is not "dangling").
"""
from __future__ import annotations

import ipaddress
import json
import os

from ._common import G, cfg, edge, mkuid, placeholder, scanned_accounts

REASON_CLASS = {"outside_org": "outside_org", "service_principal": "service_principal", "dangling": "dangling",
                "other_account_unscanned": "other_account", "deleted_principal_id": "deleted_principal_id", "aws_managed": "aws_managed", "not_enumerable": "dangling"}


def _load_ranges():
    p = os.environ.get("CMAP_AWS_IP_RANGES")
    if not p or not os.path.isfile(p):
        return []
    with open(p) as f:
        d = json.load(f)
    return [(x["ip_prefix"], x.get("region", "GLOBAL")) for x in d.get("prefixes", []) if x.get("service") in ("AMAZON", "EC2")]


class OutsideExtractor:
    name = "outside"

    def __init__(self, aws_ranges=None, registry=None):
        self.aws_ranges = aws_ranges
        self.registry = registry or {}

    def _ranges(self):
        rs = self.aws_ranges if self.aws_ranges is not None else _load_ranges()
        out = []
        for cidr, region in rs:
            try:
                out.append((ipaddress.ip_network(cidr, strict=False), region, cidr))
            except ValueError:
                pass
        return out

    def _owned_ips(self, ix):
        ips = set()
        for r in ix.by_type("AWS::EC2::EIP"):
            ips.add(cfg(r).get("PublicIp"))
        for r in ix.by_type("AWS::EC2::NatGateway"):
            ips |= {a.get("PublicIp") for a in cfg(r).get("NatGatewayAddresses") or []}
        for r in ix.by_type("AWS::EC2::Instance"):
            ips.add(cfg(r).get("PublicIpAddress"))
        for r in ix.by_type("AWS::EC2::CustomerGateway"):
            ips.add(cfg(r).get("IpAddress"))
        for r in ix.by_type("AWS::EC2::VPNConnection"):
            ips |= {t.get("OutsideIpAddress") for t in (cfg(r).get("Options") or {}).get("TunnelOptions") or []}
        ips.discard(None)
        return ips

    def _dangling(self, ix):
        ranges = self._ranges()
        if not ranges:
            return []
        owned = self._owned_ips(ix)
        n_accts = len(scanned_accounts(ix))
        regions = sorted({r.region for r in ix.all() if r.region not in ("global",)})
        out = []
        for r in ix.by_type("AWS::Route53::RecordSet"):
            c = cfg(r)
            if c.get("Type") not in ("A", "AAAA"):
                continue
            for i, rr in enumerate(c.get("ResourceRecords") or []):
                v = rr.get("Value")
                try:
                    ip = ipaddress.ip_address(v)
                except (TypeError, ValueError):
                    continue
                if v in owned:
                    continue
                hit = next(((net, reg, cidr) for net, reg, cidr in ranges if ip in net), None)
                if not hit:
                    continue
                region = hit[1] if hit[1] not in ("GLOBAL", None) else G
                ph = placeholder("cloudmap::IPAddress", "aws", region, v, "dangling",
                                 name=f"{v} (no EIP/ENI in {n_accts}/{n_accts} accounts)", part=ix.partition)
                out.append((edge(r.uid, "dns_points_to", ph["uid"], f"/ResourceRecords/{i}/Value",
                                 {"ip": v, "range": f"{hit[2]} ({hit[1]})", "searched": f"{n_accts}/{n_accts} accounts, {len(regions)} regions"},
                                 basis="inferred", rule_id="dns.a_record_unowned_cloud_ip", dst_class="dangling"), ph))
        return out

    def extract(self, ix):
        return [e for e, _ in self._dangling(ix)]

    def placeholders(self, ix, edges=None) -> list[dict]:
        """Every outside node referenced by `edges` (default: the policy extractor's + this extractor's edges)."""
        if edges is None:
            from .policy import PolicyExtractor
            edges = list(PolicyExtractor().extract(ix)) + self.extract(ix)
        scanned = scanned_accounts(ix)
        out = {}
        for e in edges:
            for uid in (e.src_uid, e.dst_uid):
                if uid in ix.by_uid or uid in out:
                    continue
                rtype, _p, acct, region, pid = uid.split("|", 4)
                hint = (e.props or {}).get("placeholder_reason")     # set by edges/unresolved.py
                pid = pid.replace("%7C", "|").replace("%25", "%")
                if rtype == "AWS::Account":
                    reason = "other_account_unscanned" if acct in scanned else "outside_org"
                elif rtype == "AWS::ServicePrincipal":
                    reason = "service_principal"
                elif rtype == "cloudmap::IPAddress":
                    reason = "dangling"
                else:
                    reason = "other_account_unscanned"
                reason = hint or reason
                ph = placeholder(rtype, acct, region, pid, reason, name=self.registry.get(pid), part=_p)
                ph["dst_class"] = REASON_CLASS.get(reason, reason)
                assert ph["uid"] == uid or mkuid(rtype, acct, region, pid, part=_p) == uid
                out[uid] = ph
        return [out[k] for k in sorted(out)]


EXTRACTORS = [OutsideExtractor()]
