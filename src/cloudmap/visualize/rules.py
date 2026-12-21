"""Findings for the map: a small rule set evaluated over inventory facts and the built graph.

Each rule returns dicts {rule, severity, title, node, region?, detail?, edges?, meta?}; edges: the ids of the lines it is about. Finding ids are the rule id, with a
"-2", "-3", ... suffix when a rule fires more than once (ordered deterministically).
"""
from __future__ import annotations

import re
from collections import defaultdict

from . import catalog
from . import policy as pol
from .facts import join_list

# most important first, within a severity
ORDER = ["CM-IAM-004", "CM-TGW-001", "CM-XACCT-003", "CM-IAM-002", "CM-EXP-006", "CM-DATA-003", "CM-EXP-001", "CM-EXP-004",
         "CM-XACCT-006", "CM-ORG-001", "CM-XACCT-001", "CM-NET-001", "CM-RECON-003", "CM-RECON-202", "CM-TGW-003", "CM-ORG-003",
         "CM-EXT-001", "CM-XACCT-007", "CM-LOG-003", "CM-EPR-007", "CM-EPR-013"]
# what it is called when a policy lets everyone in, by type of resource
OPEN_TO_ALL = {"iam-role": ("CM-IAM-002", "critical"), "s3-bucket": ("CM-EXP-006", "critical"), "AWS::Lambda::Function": ("CM-EXP-004", "high"),
               "AWS::EC2::Snapshot": ("CM-DATA-003", "critical"), "AWS::RDS::DBSnapshot": ("CM-DATA-003", "critical"),
               "AWS::RDS::DBClusterSnapshot": ("CM-DATA-003", "critical")}
SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1}
WORKLOADS = {"ec2-instance", "rds-instance", "rds-cluster", "AWS::Lambda::Function", "AWS::ECS::Service", "AWS::EKS::Cluster"}


def _f(rule, sev, title, node, region=None, detail=None, edges=(), **meta):
    d = {"rule": rule, "severity": sev, "title": title, "node": node, "detail": detail or title}
    if region:
        d["region"] = region
    if edges:
        d["edges"] = list(edges)
    d["meta"] = meta
    return d


def called(x) -> str:
    """What a token or a globe region is called in a sentence: one that stands for several names them."""
    return join_list([m["name"] for m in x.get("members", ())], 3) or x.get("label") or x["short"]


def unidentified(reg) -> str:
    return f"Unidentified {'organization' if reg['label'].startswith('o-') else 'account'}{'s' * ('members' in reg)} {called(reg)}"


def admin_ports(ports) -> list[str]:
    """SSH and RDP among port texts such as '22/tcp', '0-65535/tcp' or 'all'."""
    out = set()
    for p in ports:
        m = re.fullmatch(r"(\d+)(?:-(\d+))?/(?:tcp|6)", p)
        out |= {name for port, name in catalog.ADMIN_PORTS.items() if p == "all" or m and int(m[1]) <= port <= int(m[2] or m[1])}
    return sorted(out)


def r_oidc_no_sub(B):
    out = []
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in B.R and (e.get("gate") or {}).get("text") in ("no sub claim", "sub claim is a wildcard"):
            reg, role = B.R[e["from"]], B.N[e["to"]]
            pr, why = B.role_priv.get(e["to"], ("unknown", ""))
            v = catalog.vendor_by_name(reg["party"])
            who = "repository" if v and v["party"] == "GitHub" else "token subject"
            esc = ", then admin via iam:PassRole" if "PassRole" in why else (", which is admin-equivalent" if pr == "admin" else "")
            out.append(_f("CM-IAM-004", "critical" if pr == "admin" else "high",
                          f"{reg['label']} OIDC trust checks "
                          f"{'aud only, no sub' if e['gate']['text'] == 'no sub claim' else 'a sub claim that is only a wildcard'}: "
                          f"any {who} assumes {called(role)}{esc}",
                          role["id"], reg["id"], edges=[e["id"]]))
    return out


def r_open_to_all(B):
    """A policy or a sharing setting lets everyone in, with no network in between."""
    out = []
    for e in B.edges:
        if B.emeta[e["id"]].get("public"):
            n = B.N[e["to"]]
            rule, sev = OPEN_TO_ALL.get(n["type"], ("CM-XACCT-007", "high"))
            out.append(_f(rule, sev, f"{n['short']}: {e['gate']['text']} ({e['label']})", n["id"], e["from"], edges=[e["id"]]))
    return out


def r_ext_no_externalid(B):
    out, sure = [], not B.F.unread("members")
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in B.R and (e.get("gate") or {}).get("text") == "no ExternalId":
            reg, role = B.R[e["from"]], B.N[e["to"]]
            pr, _ = B.role_priv.get(e["to"], ("unknown", ""))
            pols = role["attrs"].get("policies", "")
            who = unidentified(reg) if reg["recon_class"] == "UNIDENTIFIED" else reg["party"]
            out.append(_f("CM-XACCT-003", "medium" if not sure else "critical" if pr == "admin" else "high",
                          f"{who} assume{'s' * ('members' not in reg)} {called(role)}{f' ({pols})' * bool(pols)} with no ExternalId" +
                          ("" if sure else "; it can be an account of this organization, the member list was not read"), role["id"], reg["id"],
                          edges=[e["id"]]))
    return out


def r_sso_admin_spread(B):
    """Who becomes admin through Identity Center: one finding, because one list of people is what there is to review."""
    F = B.F
    reach, sets, label = defaultdict(set), set(), {}
    for a in F.t("AWS::SSO::Assignment"):
        ps = B.N[B.home[a["uid"]]]
        if B.role_priv[ps["id"]][0] == "admin":
            c, at = F.cfg(a), F.attr[a["uid"]]
            who = c.get("PrincipalId")
            reach[who].add(F.acct_name(c.get("AccountId")))
            sets.add(ps["attrs"].get("permission set"))
            label[who] = " ".join([(at.get("principal_source") or ["directory"])[0].split()[0], c.get("PrincipalType", "GROUP").lower(),
                                   (at.get("principal_name") or [str(who)[:13]])[0]])
    if not reach:
        return []
    spread = {w: sorted(x) for w, x in reach.items() if len(x) > 1}
    if len(reach) == 1:
        who, accts = next(iter(reach.items()))
        accts = sorted(accts)
        text = f"{label[who]} gets {', '.join(sorted(sets))} in " + \
               (f"{', '.join(accts[:-1])} and {accts[-1]}" if len(accts) > 1 else accts[0])
    else:
        text = f"{len(reach)} users and groups get admin ({', '.join(sorted(sets))}), {len(spread)} of them in more than one account"
    idc = next((n["id"] for n in B.nodes if n["type"] == "identity-center"), B.root)
    admin = [e for e in B.edges if e["kind"] == "sso_assignment" and B.role_priv.get(e["to"], ("",))[0] == "admin"]
    wide = [e["id"] for e in admin if len({B.N[x["to"]].get("account") for x in admin if x["from"] == e["from"]}) > 1]
    return [_f("CM-XACCT-006", "high" if spread else "medium", f"Identity Center: {text}", idc,
               edges=spread and wide or [e["id"] for e in admin])]


def r_workload_in_mgmt(B):
    mg = B.F.mgmt_account()
    on = {n["id"]: [m["name"] for m in n.get("members", [n]) if m["attrs"].get("state") not in ("stopped", "terminated")]
          for n in B.nodes if n.get("account") == mg and n["type"] in WORKLOADS}
    work, names = [n for n in B.nodes if on.get(n["id"])], sum(on.values(), [])
    if not work:
        return []
    if len(names) == 1:
        text = f"A workload ({work[0]['short']}) runs"
    else:
        text = f"{len(names)} workloads ({', '.join(names[:3])}{', …' if len(names) > 3 else ''}) run"
    return [_f("CM-ORG-001", "high", f"{text} in the management account, where no SCP applies", work[0]["id"] if len(work) == 1 else mg)]


def r_member_root_trust(B):
    out = []
    F = B.F
    mg = F.mgmt_account()
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in F.accounts and e["from"] != mg and (e.get("gate") or {}).get("text") == "no condition":
            role = B.N[e["to"]]
            out.append(_f("CM-XACCT-001", "high" if B.role_priv.get(role["id"], ("",))[0] == "admin" else "medium",
                          f"{F.acct_name(role['account'])} {role['name'].split(' · ')[0]} trusts the {F.acct_name(e['from'])} "
                          f"account with no condition", role["id"],
                          edges=[e["id"]] + [x["id"] for x in B.edges if x["kind"] == "trust" and x["to"] == e["to"] and x is not e
                                             and B.N.get(x["from"], {}).get("account") == e["from"]
                                             and (x.get("gate") or {}).get("text") == "no condition"]))
    return out


def r_exposed(B):
    """Reachable from any address now: public address, route and security group rule all exist."""
    out = []
    for e in B.edges:
        if B.emeta[e["id"]].get("open") and (e.get("gate") or {}).get("text") == "exposed now":
            n, ports = B.N[e["to"]], B.emeta[e["id"]]["open"]
            adm = admin_ports(ports)
            out.append(_f("CM-EXP-001", "medium" if ports <= catalog.WEB else "high",
                          f"{n['short']}: {', '.join(sorted(ports))} reachable from any internet address now"
                          + (f", {' and '.join(adm)} included" if adm else ""), n["id"], "x-any",
                          detail="A public address, a route to the internet and a security group rule all exist. Network ACLs and what "
                                 "listens on the host were not checked.",
                          edges=[e["id"]] + [x["id"] for x in B.edges if x["kind"] == "internet" and (x["from"], x["to"]) == ("x-any", e["from"])]))
    return out


def r_wide_rules(B):
    """A security group that opens more than it should: to any address while nothing comes in yet, or to a wide range."""
    out = []
    for e in B.edges:
        if not B.emeta[e["id"]].get("open") or e["from"] not in B.R:
            continue
        reg, n, adm = B.R[e["from"]], B.N[e["to"]], admin_ports(B.emeta[e["id"]]["open"])
        ports, _, why = e["label"].partition(" allow rule; ")
        if reg["id"] == "x-any":
            if adm and why:
                out.append(_f("CM-NET-001", "medium", f"{n['short']}: the security group opens {' and '.join(adm)} to any address; {why}",
                              n["id"], reg["id"], edges=[e["id"]]))
        elif reg["recon_class"] == "CLOUD_RANGE" or reg["_what"] == "wide address range":
            cls = "cloud range" if reg["recon_class"] == "CLOUD_RANGE" else "unidentified range"
            out.append(_f("CM-RECON-003", "high" if adm else "medium",
                          f"SG admits {ports} from {cls} {called(reg)}{'' if 'members' in reg else ' (' + reg['party'] + ')'}; {why or 'reachable now'}",
                          n["id"], reg["id"], edges=[e["id"]]))
    return out


def r_dangling_dns(B):
    out = []
    F = B.F
    for e in B.edges:
        for text in e.get("labels", [e.get("label", "")]):      # "A name → address (dangling)"
            if e["kind"] == "dns" and text.endswith(" (dangling)"):
                out.append(_f("CM-RECON-202", "high", f"{text.split(' ', 1)[1][:-11]} is dangling: no EIP/ENI in "
                                                     f"{F.scan['accounts_scanned']}/{len(F.accounts)} accounts (Regions read: "
                                                     f"{', '.join(F.scan['regions_read'])})", e["from"], e["to"], edges=[e["id"]]))
    return out


def tgw_flat(B, tid):
    """(attachments on its fullest route table, bypassed_attachments, vpn_attached) for a transit gateway."""
    F = B.F
    # flat: three or more attachments use one route table that leads to all of them
    shared = max((set(F.tgw_assoc(r)) & {x["att"] for x in F.tgw_routes(r)} & F.tgw_att.keys()
                  for r, x in F.tgw_rt.items() if F.cfg(x).get("TransitGatewayId") == tid), key=len, default=set())
    bypassed = sorted(e["from"] for e in B.edges if e["kind"] == "tgw_attachment" and e.get("unused") and e["to"] == tid)
    vpn = any(F.cfg(F.tgw_att[a]).get("ResourceType") == "vpn" for a in shared)
    return shared, bypassed, vpn


def r_flat_tgw(B):
    out = []
    F = B.F
    for tid in sorted(F.tgw):
        if tid not in B.N:
            continue
        shared, byp, vpn = tgw_flat(B, tid)
        if len(shared) < 3:
            continue
        on = shared | {F.cfg(F.tgw_att[a]).get("ResourceId") for a in shared} | set(byp)
        who = "every VPC and on-prem reach each other" if vpn else "every VPC reaches every other"
        tail = "; the inspection VPC is bypassed" if byp else ""
        out.append(_f("CM-TGW-001", "critical" if (byp or vpn) else "high", f"One flat TGW route table: {who}{tail}", tid,
                      edges=[e["id"] for e in B.edges if e["kind"] in ("tgw_attachment", "vpn") and tid in (e["from"], e["to"])
                             and on & {e["from"], e["to"]}], bypassed=byp))
    return out


def r_spoke_own_igw(B):
    out = []
    F = B.F
    central = defaultdict(set)              # transit gateway -> the VPCs that its default route leads to
    for e in B.edges:
        if e["kind"] == "tgw_attachment" and e["from"] in F.tgw and str(e.get("label", "")).startswith("0.0.0.0/0"):
            central[e["from"]].add(F.cfg(F.tgw_att[e["to"]]).get("ResourceId"))
    walls = {F.vpc_of(f) for f in F.t("AWS::NetworkFirewall::Firewall")}
    for e in B.edges:
        if e["kind"] in ("internet", "nat_egress") and e["to"] in F.igw and e["from"] in B.N:     # itself, or through its NAT gateway
            vid = B.N[e["from"]].get("vpc", e["from"])
            tgws = [t for t in central if F.vpc_att(vid, t)]
            if not tgws or vid in set().union(*(central[t] for t in tgws)) or any(f["node"] == e["to"] for f in out):
                continue
            fw = any(F.vpc_att(w, t) for w in walls for t in tgws)       # a firewall on the same transit gateway
            out.append(_f("CM-TGW-003", "high", f"{B.N[vid]['short']} has its own IGW: it bypasses central egress"
                                                + (" and inspection" if fw else ""), e["to"],
                          edges=[x["id"] for x in B.edges if x["kind"] in ("internet", "nat_egress") and x["to"] == e["to"]
                                 and B.N.get(x["from"], {}).get("vpc", x["from"]) == vid]
                                + [x["id"] for x in B.edges if (x["from"], x["to"]) == (e["to"], "www")]))
    return out


def r_ou_guardrails(B):
    """Accounts with workloads that no policy on the root, on their OUs or on themselves protects; one finding per OU."""
    work, lack = {n.get("account") for n in B.nodes if n["type"] in WORKLOADS}, defaultdict(list)
    for a in B.org["accounts"]:
        if a["id"] in work and not a["is_management"]:
            lack[a["ou"]] += [(a["id"], g) for g in B.missing_guardrails(a["id"]) or () if g != "region-deny"]
    names, out = {ou["id"]: ou["name"] for ou in B.org["ous"]}, []
    for ou, miss in lack.items():
        if miss:
            labels = [g["label"] for g in catalog.GUARDRAILS if g["name"] in {x for _, x in miss}]
            k = len({a for a, _ in miss})
            who = f"{names[ou]} OU lacks" if ou in names else f"{k} account{'s' * (k > 1)} right under the root lack{'s' * (k == 1)}"
            out.append(_f("CM-ORG-003", "high", f"{who} the baseline guardrails ({', '.join(labels)})", ou))
    return out


def r_unidentified_grant(B):
    out = []
    F = B.F
    for e in B.edges:
        if e["kind"] == "grant" and B.R.get(e["from"], {}).get("recon_class") == "UNIDENTIFIED" and (e.get("gate") or {}).get("state") != "pass":
            b, write = B.N[e["to"]], B.emeta[e["id"]]["write"]
            cls = b["attrs"].get("class")
            out.append(_f("CM-EXT-001", "high" if write and not F.unread("members") else "medium",
                          f"{unidentified(B.R[e['from']])} can {'write' if write else 'read'} "
                                                f"{('the ' + cls.replace('-', ' ') + ' ') if cls else ''}{b['short']} "
                                                f"({e['label'].replace('resource policy: ', '')})", b["id"], e["from"], edges=[e["id"]]))
    return out


def r_no_rcp(B):
    F = B.F
    if not F.org["organization"] or F.unread("rcp"):
        return []
    keys = ("aws:principalorgid", "aws:principalorgpaths", "aws:principalaccount")       # a perimeter denies who is not ours
    ext = [e for e in B.edges if e["kind"] == "grant" and e["from"] in B.R and not B.emeta[e["id"]].get("public")
           and not any(st.get("Effect") == "Deny" and any(k.lower() in keys for k in pol.cond_keys(st.get("Condition")))
                       for _, ps in F.chain_docs(B.N[e["to"]].get("account"), "rcp") for p in ps if p["content"]
                       for st in pol.parse_doc(p["content"])["Statement"])]
    if not ext:
        return []
    rcps = sorted({p["name"] for p in F.org["policies"] if p["kind"] == "rcp"})
    return [_f("CM-XACCT-007", "high", f"No RCP perimeter: {', '.join(rcps) + ' only' if rcps else 'there is no RCP'}, so outside principals are not "
                                       "fenced", B.root)]


def r_guardduty_off(B):
    """No detector, or a suspended one: the service says it is not enabled, or the list of detectors came back empty."""
    F = B.F
    off = sorted({(a["account_id"], a["region"]) for a in F.attempts if a["collector"] == "guardduty" and (
        a["status"] == "not_enabled" or a["status"] == "ok_empty" and a["resource_type"] == "AWS::GuardDuty::Detector")}
                 | {(r["account_id"], r["region"]) for r in F.t("AWS::GuardDuty::Detector") if F.cfg(r).get("Status") == "DISABLED"})
    if not off:
        return []
    accts, regions = sorted({a for a, _ in off}), sorted({r for _, r in off})
    where = f"{F.acct_name(accts[0])} {regions[0]}" if len(off) == 1 else f"{len(accts)} accounts ({', '.join(regions)})"
    return [_f("CM-LOG-003", "medium", f"GuardDuty is not enabled in {where}", accts[0] if len(accts) == 1 else B.root)]


def hub_spokes(B, nat_vpc):
    """VPCs whose default route leaves through the TGW and lands in nat_vpc."""
    F = B.F
    att_n = F.vpc_att(nat_vpc)
    out = []
    if not att_n:
        return out
    for vid in sorted(B.vpc_node):
        if vid == nat_vpc:
            continue
        for rt in F.rts_in(vid):
            tgt, _ = F.route_target(rt, "0.0.0.0/0")
            if tgt and tgt.startswith("tgw-"):
                att = F.vpc_att(vid, tgt)
                if att and F.tgw_forward(att, "0.0.0.0/0")[0] == att_n:
                    out.append(vid)
                    break
    return out


def r_shared_nat_perimeter(B):
    F, found = B.F, {}
    for e in F.edges:
        if e["rel"] != "perimeter_allows" or F.res.get(e["src_uid"], {}).get("resource_type") != "AWS::EC2::NatGateway":
            continue
        nat = F.res[e["src_uid"]]
        spokes = hub_spokes(B, F.cfg(nat).get("VpcId"))
        if not spokes or nat["primary_id"] not in B.N:
            continue
        ips, to, _, lines = found.setdefault(nat["primary_id"], (set(), set(), spokes, set()))
        new = {str(v).split("/")[0] for v in pol.as_list((e["props"] or {}).get("value", ""))}
        ips.update(new)
        to.add(F.name(F.res[e["dst_uid"]]))
        lines.update((B.eip_region.get(ip), B.n_of(e["dst_uid"])) for ip in new)
    return [_f("CM-EPR-007", "medium",
               f"Network condition cannot tell spokes apart: SourceIp {join_list(sorted(ips))} is the shared hub NAT, so every hub-routed "
               f"spoke ({join_list([B.N[v]['short'] for v in spokes])}) passes {f'the {min(to)} perimeter' if len(to) == 1 else f'the perimeters of {join_list(sorted(to), 3)}'}", nat,
               edges=[x["id"] for x in B.edges if x["kind"] == "nat_egress" and (x["from"], x["to"]) in lines])
            for nat, (ips, to, spokes, lines) in found.items()]


def r_dormant_grant(B):
    out = []
    F = B.F
    for e in F.edges:
        if e["rel"] != "grants_access" or not (e["props"] or {}).get("constrained_by"):
            continue
        reg = B.ext_region.get(e["src_uid"])
        b = B.n_of(e["dst_uid"])
        if not reg or not b:
            continue
        # satisfiers of the constraining statement: perimeter_allows sources; all of them inside the org?
        sats = [x for x in F.inn.get(e["dst_uid"], []) if x["rel"] == "perimeter_allows"]
        if not sats or not all(F.res.get(x["src_uid"], {}).get("account_id") in F.accounts for x in sats):
            continue
        # an endpoint, VPC or address in the Deny that is not in the inventory can be the party's own
        net_keys = ("aws:sourcevpce", "aws:sourcevpc", "aws:sourceip")
        walls = [st for st in F.statements(F.res[e["dst_uid"]]) if st.get("Effect") == "Deny" and "*" in pol.principals(st)
                 and all(pol.denies_all(st, a) for a in B.granted(e))
                 and all(k.lower() in net_keys + ("aws:principalisawsservice", "aws:viaawsservice") for k in pol.cond_keys(st.get("Condition")))]
        fence = [str(v) for st in walls for kv in (st.get("Condition") or {}).values() for k, vs in kv.items() if k.lower() in net_keys
                 for v in pol.as_list(vs)]
        if not walls or not all(("*", v) in F.pid or v.split("/")[0] in F.ip_at or F.inside(v) for v in fence):
            continue
        acts = " + ".join(a.split(":")[-1].replace("Object", "") for a in B.granted(e))
        out.append(_f("CM-EPR-013", "medium", f"Conditioned grant with no satisfier: {called(B.R[reg])} {acts} is dormant "
                                              "behind the perimeter, one policy edit from live", B.bucket_pol.get(b, b), reg,
                          edges=[x["id"] for x in B.edges if x["kind"] == "grant" and (x["from"], x["to"]) == (reg, b)]))
    return out


RULES = [r_oidc_no_sub, r_flat_tgw, r_ext_no_externalid, r_open_to_all, r_exposed, r_sso_admin_spread, r_workload_in_mgmt, r_member_root_trust,
         r_wide_rules, r_dangling_dns, r_spoke_own_igw, r_ou_guardrails, r_unidentified_grant, r_no_rcp, r_guardduty_off,
         r_shared_nat_perimeter, r_dormant_grant]


def evaluate(B) -> list[dict]:
    raw = []
    for rule in RULES:
        raw.extend(rule(B))
    raw.sort(key=lambda f: (-SEV[f["severity"]], ORDER.index(f["rule"]) if f["rule"] in ORDER else 99, f["node"], f.get("region", "")))
    count = defaultdict(int)
    out = []
    for f in raw:
        count[f["rule"]] += 1
        fid = f["rule"] if count[f["rule"]] == 1 else f"{f['rule']}-{count[f['rule']]}"
        d = {"id": fid, "check": "-".join(f["rule"].split("-")[:2]), "severity": f["severity"], "title": f["title"],
             "node": f["node"], "detail": f["detail"]}
        if f.get("region"):
            d["region"] = f["region"]
        if f.get("edges"):
            d["edges"] = f["edges"]
        d["_meta"] = f["meta"]
        out.append(d)
    return out
