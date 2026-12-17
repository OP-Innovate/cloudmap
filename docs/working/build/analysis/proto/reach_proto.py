"""Prototype of map/reach/exposure.py for IPv4: the set of attacker addresses that can open a TCP
connection to (eni, port) from the internet, computed exactly with interval sets:
  S = PUBLIC & route(LPM -> igw) & nacl_in(port) & nacl_out(exists ephemeral 1024-65535) & sg(port)
and VPC BPA on top.  Every hop records evidence; an unreadable hop makes the result conditional."""
from __future__ import annotations

import ipaddress

FULL = [(0, 2**32 - 1)]
NON_GLOBAL = ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
              "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24",
              "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4"]


def iv(cidr: str):
    n = ipaddress.ip_network(cidr, strict=False)
    return (int(n.network_address), int(n.broadcast_address))


def norm(xs):
    xs = sorted(xs)
    out = []
    for a, b in xs:
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def inter(xs, ys):
    out, i, j = [], 0, 0
    while i < len(xs) and j < len(ys):
        a, b = max(xs[i][0], ys[j][0]), min(xs[i][1], ys[j][1])
        if a <= b:
            out.append((a, b))
        if xs[i][1] < ys[j][1]:
            i += 1
        else:
            j += 1
    return out


def minus(xs, ys):
    out = []
    for a, b in xs:
        cur = a
        for c, d in ys:
            if d < cur or c > b:
                continue
            if c > cur:
                out.append((cur, c - 1))
            cur = max(cur, d + 1)
            if cur > b:
                break
        if cur <= b:
            out.append((cur, b))
    return out


PUBLIC = minus(FULL, norm([iv(c) for c in NON_GLOBAL]))


def lpm_igw_space(routes):
    """routes: list of (cidr, target). Addresses whose longest-prefix match targets an igw-*."""
    res, covered = [], []
    for cidr, target in sorted(routes, key=lambda r: -ipaddress.ip_network(r[0]).prefixlen):
        span = minus([iv(cidr)], norm(covered))
        if target.startswith("igw-"):
            res += span
        covered.append(iv(cidr))
    return norm(res)


def nacl_space(entries, port_lo, port_hi, *, egress, need="any"):
    """entries: dicts RuleNumber, Protocol ('-1' or '6'), RuleAction, CidrBlock, PortRange{From,To}, Egress.
    Returns addresses for which, for some port in [port_lo, port_hi], the first matching rule allows TCP."""
    rules = sorted((e for e in entries if e["Egress"] == egress and "CidrBlock" in e), key=lambda e: e["RuleNumber"])
    bounds = {0, 2**32}
    pbounds = {port_lo, port_hi + 1}
    for e in rules:
        a, b = iv(e["CidrBlock"])
        bounds |= {a, b + 1}
        if e["Protocol"] not in ("-1",) and "PortRange" in e:
            pbounds |= {max(port_lo, e["PortRange"]["From"]), min(port_hi, e["PortRange"]["To"]) + 1}
    bounds, pbounds = sorted(bounds), sorted(p for p in pbounds if port_lo <= p <= port_hi + 1)
    out = []
    for ia, ib in zip(bounds, bounds[1:]):
        ok = False
        for pa, pb in zip(pbounds, pbounds[1:]):
            for e in rules:  # first match wins
                a, b = iv(e["CidrBlock"])
                if not (a <= ia and ib - 1 <= b):
                    continue
                if e["Protocol"] not in ("-1", "6"):
                    continue
                if e["Protocol"] == "6" and not (e["PortRange"]["From"] <= pa and pb - 1 <= e["PortRange"]["To"]):
                    continue
                ok = e["RuleAction"] == "allow"
                break
            if ok:
                break
        if ok:
            out.append((ia, ib - 1))
    return norm(out)


def sg_space(perms, port):
    out = []
    for p in perms:
        proto = p.get("IpProtocol")
        if proto in ("-1",) or (proto in ("tcp", "6") and p.get("FromPort", 0) <= port <= p.get("ToPort", 65535)):
            out += [iv(r["CidrIp"]) for r in p.get("IpRanges", [])]
    return norm(out)


def exposure(eni, subnet_routes, nacl_entries, sg_perms, port, bpa_mode="off", bpa_excluded=None):
    hops = []
    if not eni.get("public_ip"):
        return {"exposed": False, "why": "no public IPv4", "hops": hops}
    route = lpm_igw_space(subnet_routes)
    nin = nacl_space(nacl_entries, port, port, egress=False)
    nout = nacl_space(nacl_entries, 1024, 65535, egress=True)
    sg = sg_space(sg_perms, port)
    s = inter(inter(inter(inter(PUBLIC, route), nin), nout), sg)
    hops = [("route", bool(inter(PUBLIC, route))), ("nacl_in", bool(nin)), ("nacl_out_ephemeral", bool(nout)),
            ("sg", bool(sg))]
    blocked = bpa_mode in ("block-bidirectional", "block-ingress") and bpa_excluded != "allow-bidirectional"
    hops.append(("vpc_bpa", not blocked))
    size = sum(b - a + 1 for a, b in s)
    return {"exposed": bool(s) and not blocked, "attacker_addresses": size,
            "from_anywhere": size == sum(b - a + 1 for a, b in PUBLIC), "hops": hops}


if __name__ == "__main__":
    default_nacl = [
        {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0", "Egress": False},
        {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0", "Egress": False},
        {"RuleNumber": 100, "Protocol": "-1", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0", "Egress": True},
        {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0", "Egress": True}]
    routes = [("10.0.0.0/16", "local"), ("0.0.0.0/0", "igw-1")]
    ssh_any = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    eni = {"public_ip": "54.1.2.3"}
    r = exposure(eni, routes, default_nacl, ssh_any, 22)
    assert r["exposed"] and r["from_anywhere"], r
    # outbound NACL that only allows 443: return traffic to the attacker's ephemeral port is dropped
    strict = [e for e in default_nacl if not e["Egress"]] + [
        {"RuleNumber": 100, "Protocol": "6", "RuleAction": "allow", "CidrBlock": "0.0.0.0/0", "Egress": True, "PortRange": {"From": 443, "To": 443}},
        {"RuleNumber": 32767, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "0.0.0.0/0", "Egress": True}]
    assert not exposure(eni, routes, strict, ssh_any, 22)["exposed"]
    # a lower-numbered deny for one /8 shrinks the attacker set but keeps exposure
    deny8 = [{"RuleNumber": 50, "Protocol": "-1", "RuleAction": "deny", "CidrBlock": "54.0.0.0/8", "Egress": False}] + default_nacl
    r = exposure(eni, routes, deny8, ssh_any, 22)
    assert r["exposed"] and not r["from_anywhere"]
    # more-specific route sends part of the public space to a firewall ENI instead of the IGW
    r = exposure(eni, routes + [("0.0.0.0/1", "eni-fw"), ("128.0.0.0/1", "eni-fw")], default_nacl, ssh_any, 22)
    assert not r["exposed"]
    # VPC BPA ingress-only blocks unless the subnet has an allow-bidirectional exclusion
    assert not exposure(eni, routes, default_nacl, ssh_any, 22, "block-ingress")["exposed"]
    assert exposure(eni, routes, default_nacl, ssh_any, 22, "block-ingress", "allow-bidirectional")["exposed"]
    assert not exposure(eni, routes, default_nacl, ssh_any, 22, "block-bidirectional", "allow-egress")["exposed"]
    print("reach prototype: 7 exposure cases behave as documented")
