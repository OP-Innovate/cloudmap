"""Findings for the view model: a small rule set evaluated over inventory facts and the built graph.

Each rule returns dicts {rule, severity, title, node, region?, detail?, meta?}. Finding ids are the rule id, with a
"-2", "-3", ... suffix when a rule fires more than once (ordered deterministically).
"""
from __future__ import annotations

from collections import defaultdict

import catalog
from facts import covers

ORDER = ["CM-IAM-004", "CM-TGW-001", "CM-XACCT-003", "CM-XACCT-006", "CM-ORG-001", "CM-XACCT-001", "CM-RECON-003",
         "CM-RECON-202", "CM-TGW-003", "CM-ORG-003", "CM-EXT-001", "CM-XACCT-007", "CM-LOG-002", "CM-EPR-007", "CM-EPR-013"]
SEV = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _f(rule, sev, title, node, region=None, detail=None, **meta):
    d = {"rule": rule, "severity": sev, "title": title, "node": node, "detail": detail or title}
    if region:
        d["region"] = region
    d["meta"] = meta
    return d


def r_oidc_no_sub(B):
    out = []
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in B.R and (e.get("gate") or {}).get("text") == "no sub claim":
            reg, role = B.R[e["from"]], B.N[e["to"]]
            pr, why = B.role_priv.get(e["to"], ("unknown", ""))
            v = catalog.vendor_by_name(reg["party"])
            who = "repository" if v and v["party"] == "GitHub" else "token subject"
            esc = ", then admin via iam:PassRole" if "PassRole" in why else (", which is admin-equivalent" if pr == "admin" else "")
            out.append(_f("CM-IAM-004", "critical" if pr == "admin" else "high",
                          f"{reg['label']} OIDC trust checks aud only, no sub: any {who} assumes {role['short']}{esc}",
                          role["id"], reg["id"]))
    return out


def r_ext_no_externalid(B):
    out = []
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in B.R and (e.get("gate") or {}).get("text") == "no ExternalId":
            reg, role = B.R[e["from"]], B.N[e["to"]]
            pr, _ = B.role_priv.get(e["to"], ("unknown", ""))
            pols = role["attrs"].get("policies", "")
            out.append(_f("CM-XACCT-003", "critical" if pr == "admin" else "high",
                          f"{reg['party'] if reg['party'] != 'unidentified' else 'Unidentified account ' + reg['label']} assumes {role['short']} ({pols}) with no ExternalId", role["id"], reg["id"]))
    return out


def r_sso_admin_spread(B):
    out = []
    F = B.F
    by_group = defaultdict(list)
    for e in B.edges:
        if e["kind"] == "sso_assignment" and B.role_priv.get(e["to"], ("",))[0] == "admin":
            by_group[e["from"]].append(e["to"])
    for g, pss in sorted(by_group.items()):
        idc = next((e["from"] for e in B.edges if e["kind"] == "hierarchy" and e["to"] == g), g)
        gn = B.N[g]
        src = gn["attrs"].get("source") or "directory"
        accts = sorted({F.acct_name(B.N[p]["account"]) for p in pss})
        psn = sorted({B.N[p]["attrs"].get("permission set") for p in pss})
        out.append(_f("CM-XACCT-006", "high" if len(accts) > 1 else "medium",
                      f"Identity Center: {src.split()[0]} group {gn['short']} gets {', '.join(psn)} in "
                      f"{', '.join(accts[:-1]) + ' and ' + accts[-1] if len(accts) > 1 else accts[0]}", idc))
    return out


def r_workload_in_mgmt(B):
    out = []
    mg = B.F.mgmt_account()
    for n in B.nodes:
        if n.get("account") == mg and n["type"] in ("ec2-instance", "rds-instance", "lambda-function"):
            out.append(_f("CM-ORG-001", "high", f"A workload ({n['short']}) runs in the management account, where no SCP applies",
                          n["id"]))
    return out


def r_member_root_trust(B):
    out = []
    F = B.F
    mg = F.mgmt_account()
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in F.accounts and e["from"] != mg and (e.get("gate") or {}).get("text") == "no condition":
            role = B.N[e["to"]]
            out.append(_f("CM-XACCT-001", "high" if B.role_priv.get(role["id"], ("",))[0] == "admin" else "medium",
                          f"{F.acct_name(role['account'])} {role['name'].split(' · ')[0]} trusts the {F.acct_name(e['from'])} "
                          f"account with no condition", role["id"]))
    return out


def r_latent_public(B):
    out = []
    for e in B.edges:
        if e["kind"] != "latent":
            continue
        reg, n = B.R[e["from"]], B.N[e["to"]]
        admin = any(e["label"].startswith(f"{p}/tcp") for p in catalog.ADMIN_PORTS)
        cls = {"CLOUD_RANGE": "cloud range", "UNIDENTIFIED": "unidentified range", "SPECIAL": "range"}.get(reg["recon_class"], "range")
        out.append(_f("CM-RECON-003", "high" if admin else "medium",
                      f"SG admits {e['label'].split(' allow')[0]} from {cls} {reg['label']} ({reg['party']}); latent, no route in",
                      n["id"], reg["id"]))
    return out


def r_dangling_dns(B):
    out = []
    F = B.F
    for e in B.edges:
        if e["kind"] == "dns" and e["to"] in B.R and "(dangling)" in e.get("label", ""):
            reg = B.R[e["to"]]
            searched = len(F.accounts)
            out.append(_f("CM-RECON-202", "high", f"{reg['label'].replace(' (dangling)', '')} is dangling: no EIP/ENI in "
                                                 f"{F.scan['accounts_scanned']}/{searched} accounts", e["from"], reg["id"]))
    return out


def tgw_flat(B, tid):
    """(flat, bypassed_attachments, vpn_attached) for a transit gateway."""
    F = B.F
    atts = [a for a, r in F.tgw_att.items() if F.cfg(r).get("TransitGatewayId") == tid]
    rts = [r for r, x in F.tgw_rt.items() if F.cfg(x).get("TransitGatewayId") == tid]
    assoc = {r: set(F.tgw_assoc(r)) for r in rts}
    flat = len(atts) >= 3 and any(set(atts) <= s for s in assoc.values())
    bypassed = sorted(e["from"] for e in B.edges if e["kind"] == "tgw_attachment" and e.get("unused"))
    vpn = any(F.cfg(F.tgw_att[a]).get("ResourceType") == "vpn" for a in atts)
    return flat, bypassed, vpn


def r_flat_tgw(B):
    out = []
    F = B.F
    for tid in sorted(F.tgw):
        if tid not in B.N:
            continue
        flat, byp, vpn = tgw_flat(B, tid)
        if not flat:
            continue
        who = "every VPC and on-prem reach each other" if vpn else "every VPC reaches every other"
        tail = "; the inspection VPC is bypassed" if byp else ""
        out.append(_f("CM-TGW-001", "critical" if (byp or vpn) else "high", f"One flat TGW route table: {who}{tail}", tid,
                      bypassed=byp))
    return out


def r_spoke_own_igw(B):
    out = []
    F = B.F
    central = set()
    for e in B.edges:
        if e["kind"] == "tgw_attachment" and e["from"] in F.tgw and str(e.get("label", "")).startswith("0.0.0.0/0"):
            central.add(F.cfg(F.tgw_att[e["to"]]).get("ResourceId"))
    if not central:
        return out
    fw = any(True for _ in F.t("AWS::NetworkFirewall::Firewall"))
    for e in B.edges:
        if e["kind"] == "internet" and e["to"] in F.igw and e["from"] in B.vpc_node:
            vid = e["from"]
            if vid in central or not F.vpc_att(vid):
                continue
            out.append(_f("CM-TGW-003", "high", f"{B.N[vid]['short']} has its own IGW: it bypasses central egress"
                                                + (" and inspection" if fw else ""), e["to"]))
    return out


def r_ou_guardrails(B):
    out = []
    F = B.F
    for ou in B.org["ous"]:
        miss = [g for g in ou["missing"] if g != "region-deny"]
        if not miss:
            continue
        accts = [a["id"] for a in B.org["accounts"] if a["ou"] == ou["id"]]
        work = [n for n in B.nodes if n.get("account") in accts and n["type"] in ("ec2-instance", "rds-instance", "lambda-function")]
        if not work:
            continue
        labels = [g["label"] for g in catalog.GUARDRAILS if g["name"] in miss]
        out.append(_f("CM-ORG-003", "high", f"{ou['name']} OU lacks the baseline guardrails ({', '.join(labels)})", ou["id"]))
    return out


def r_unidentified_write(B):
    out = []
    F = B.F
    for e in B.edges:
        if e["kind"] == "grant" and e["from"] in B.R and B.R[e["from"]]["recon_class"] == "UNIDENTIFIED" and \
                B.emeta.get(e["id"], {}).get("write"):
            b = B.N[e["to"]]
            cls = b["attrs"].get("class")
            out.append(_f("CM-EXT-001", "high", f"Unidentified account {B.R[e['from']]['label']} can write "
                                                f"{('the ' + cls.replace('-', ' ') + ' ') if cls else ''}{b['short']} "
                                                f"({e['label'].replace('bucket policy ', '')})", b["id"], e["from"]))
    return out


def r_no_rcp(B):
    F = B.F
    if any(p["kind"] == "rcp" and not p["aws_managed"] for p in F.org["policies"]):
        return []
    ext = [e for e in B.edges if e["kind"] == "grant" and e["from"] in B.R]
    if not ext:
        return []
    names = sorted({p["name"] for p in F.org["policies"] if p["kind"] == "rcp"})
    return [_f("CM-XACCT-007", "high", f"No RCP perimeter: {', '.join(names) or 'no RCP'} only, so outside principals are not fenced",
               ext[0]["to"])]


def r_guardduty_off(B):
    out = []
    F = B.F
    for a in F.attempts:
        if a["collector"] == "guardduty" and a["status"] == "not_enabled":
            out.append(_f("CM-LOG-002", "medium", f"GuardDuty is not enabled in {F.acct_name(a['account_id'])} {a['region']}",
                          a["account_id"]))
    return out


def hub_spokes(B, nat_vpc):
    """VPCs whose default route leaves through the TGW and lands in nat_vpc."""
    F = B.F
    att_n = F.vpc_att(nat_vpc)
    out = []
    for vid in sorted(B.vpc_node):
        if vid == nat_vpc:
            continue
        rts = {F.rt_of_subnet(s) for s, r in F.subnet.items() if F.cfg(r).get("VpcId") == vid} - {None}
        for rt in sorted(rts):
            tgt, _ = F.route_target(rt, "0.0.0.0/0")
            if tgt and tgt.startswith("tgw-"):
                att = F.vpc_att(vid, tgt)
                if att and F.tgw_forward(att, "0.0.0.0/0")[0] == att_n:
                    out.append(vid)
                    break
    return out


def r_shared_nat_perimeter(B):
    out = []
    F = B.F
    for e in F.edges:
        if e["rel"] != "perimeter_allows" or F.res.get(e["src_uid"], {}).get("resource_type") != "AWS::EC2::NatGateway":
            continue
        nat = F.res[e["src_uid"]]
        spokes = hub_spokes(B, F.cfg(nat).get("VpcId"))
        if not spokes or nat["primary_id"] not in B.N:
            continue
        ip = str((e["props"] or {}).get("value", "")).split("/")[0]
        b = B.n_of(e["dst_uid"])
        out.append(_f("CM-EPR-007", "medium",
                      f"Network condition cannot tell spokes apart: SourceIp {ip} is the shared hub NAT, so every hub-routed "
                      f"spoke ({', '.join(B.N[v]['short'] for v in spokes)}) passes the {B.N[b]['short']} perimeter",
                      nat["primary_id"], bucket=b))
    return out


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
        acts = " + ".join(a.split(":")[-1].replace("Object", "") for a in (e["props"] or {}).get("actions", []))
        bp = f"bpol-{b[3:]}" if f"bpol-{b[3:]}" in B.N else b
        out.append(_f("CM-EPR-013", "medium", f"Conditioned grant with no satisfier: {B.R[reg]['label']} {acts} is dormant "
                                              "behind the perimeter, one policy edit from live", bp, reg, bucket=b))
    return out


RULES = [r_oidc_no_sub, r_flat_tgw, r_ext_no_externalid, r_sso_admin_spread, r_workload_in_mgmt, r_member_root_trust,
         r_latent_public, r_dangling_dns, r_spoke_own_igw, r_ou_guardrails, r_unidentified_write, r_no_rcp, r_guardduty_off,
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
        d["_meta"] = f["meta"]
        out.append(d)
    return out
