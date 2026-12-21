"""Network Firewall (regional) and Route 53 (global) curated collectors."""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ok


class Firewall(Curated):
    """ListFirewalls -> DescribeFirewall: body.Firewall is the configuration, body.FirewallStatus a supplementary."""
    type = "AWS::NetworkFirewall::Firewall"
    service = "network-firewall"
    ops = ("ListFirewalls", "DescribeFirewall")

    def list_calls(self, ctx):
        return [Call("network-firewall", "ListFirewalls", {})]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        if call.op == "ListFirewalls":
            return Emit(calls=[Call("network-firewall", "DescribeFirewall", {"FirewallArn": f["FirewallArn"]}, paginate=False)
                               for f in body.get("Firewalls") or []])
        fw = body.get("Firewall") or {}
        a = fw.get("FirewallArn") or call.params["FirewallArn"]
        supp = {"network-firewall:DescribeFirewall#FirewallStatus": ok(body.get("FirewallStatus"))} if "FirewallStatus" in body else {}
        k, res = self.new(ctx, a, fw, arn=a, name=fw.get("FirewallName"), supp=supp)
        return Emit(resources=[(k, res)])


class FirewallPolicy(Curated):
    """ListFirewallPolicies -> DescribeFirewallPolicy: {FirewallPolicy, FirewallPolicyResponse} (no UpdateToken)."""
    type = "AWS::NetworkFirewall::FirewallPolicy"
    service = "network-firewall"
    ops = ("ListFirewallPolicies", "DescribeFirewallPolicy")

    def list_calls(self, ctx):
        return [Call("network-firewall", "ListFirewallPolicies", {})]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        if call.op == "ListFirewallPolicies":
            return Emit(calls=[Call("network-firewall", "DescribeFirewallPolicy", {"FirewallPolicyArn": p["Arn"]}, paginate=False)
                               for p in body.get("FirewallPolicies") or []])
        cfg = {k: v for k, v in body.items() if k != "UpdateToken"}
        a = (cfg.get("FirewallPolicyResponse") or {}).get("FirewallPolicyArn") or call.params["FirewallPolicyArn"]
        name = (cfg.get("FirewallPolicyResponse") or {}).get("FirewallPolicyName")
        tags = {t["Key"]: t["Value"] for t in (cfg.get("FirewallPolicyResponse") or {}).get("Tags") or []}
        k, res = self.new(ctx, a, cfg, arn=a, name=name, tags=tags)
        return Emit(resources=[(k, res)])


def _zid(z):
    return z["Id"].rsplit("/", 1)[-1]


class HostedZone(Curated):
    type = "AWS::Route53::HostedZone"
    service = "route53"
    scope = "global"
    ops = ("ListHostedZones", "GetHostedZone")

    def list_calls(self, ctx):
        return [Call("route53", "ListHostedZones", {})]

    def is_detail(self, call):
        return call.op == "GetHostedZone"

    def on_list(self, ctx, call, body):
        em = Emit()
        for z in body.get("HostedZones") or []:
            zid = _zid(z)
            k, res = self.new(ctx, zid, z, arn=f"arn:{getattr(ctx, 'partition', 'aws') or 'aws'}:route53:::hostedzone/{zid}", name=z["Name"].rstrip("."), tags={})
            em.resources.append((k, res))
            em.calls.append(self.detail("GetHostedZone", {"Id": zid}, k))
        return em


class RecordSet(Curated):
    type = "AWS::Route53::RecordSet"
    service = "route53"
    scope = "global"
    ops = ("ListHostedZones", "ListResourceRecordSets")

    def list_calls(self, ctx):
        return [Call("route53", "ListHostedZones", {})]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        em = Emit()
        if call.op == "ListHostedZones":
            em.calls = [Call("route53", "ListResourceRecordSets", {"HostedZoneId": _zid(z)}) for z in body.get("HostedZones") or []]
            return em
        zid = call.params["HostedZoneId"]
        for rr in body.get("ResourceRecordSets") or []:
            parts = [zid, rr["Name"], rr["Type"]] + ([rr["SetIdentifier"]] if rr.get("SetIdentifier") else [])
            pid = f"{zid}_{rr['Name'].rstrip('.')}_{rr['Type']}" + (f"_{rr['SetIdentifier']}" if rr.get("SetIdentifier") else "")
            k, res = self.new(ctx, pid, rr, name=f"{rr['Name'].rstrip('.')} {rr['Type']}", tags={}, uid_parts=parts)
            res.attrs["hosted_zone_id"] = zid
            em.resources.append((k, res))
        return em


COLLECTORS = [Firewall(), FirewallPolicy(), HostedZone(), RecordSet()]
