"""Policy resolver for the view model: picks decision scenarios generically from inventory policies and evaluates them
layer by layer with policy.py (explicit-deny sweep, RCP chain, SCP chain, VPC endpoint policy, resource policy,
identity policy, permissions boundary, session policy).

Scenario kinds (each emitted only when the inventory supports it):
  guardrail  an OU misses deny-leave-org: can an admin principal assigned in one of its accounts call
             organizations:LeaveOrganization?
  region     an SCP denies by aws:RequestedRegion: can an outside-trusted role launch an instance in a region the
             SCP does not allow?
  perimeter  a bucket policy Deny conditioned on the network (aws:SourceVpce / aws:SourceIp / aws:SourceVpc) and a role
             with data access that runs on a workload: can that workload read the bucket? Channel synthesis decides,
             per source on the map, which condition values its requests would carry.
Limits (documented, not faked): managed policies outside catalog.MANAGED_POLICIES are 'unknown'; session policies of
federated sessions are not visible; IPv6 and peering paths are not followed.
"""
from __future__ import annotations

import catalog
import policy as pol
from facts import covers, net

NOTES = ["resolver: evaluates SCP/RCP/identity/resource/endpoint layers from inventory policy documents; session policies "
         "of federated sessions are not visible at rest; managed policies outside the built-in catalog evaluate as unknown"]
NET_KEYS = ("aws:SourceVpce", "aws:SourceIp", "aws:SourceVpc")


def _layer(order, name, level, statement, effect, detail):
    return {"order": order, "name": name, "level": level, "statement": statement, "effect": effect, "detail": detail}


def _scp_chain_layers(B, acct, action, arn, ctx, start):
    F = B.F
    layers, deny, allow_all = [], [], True
    if acct == F.mgmt_account():
        return [_layer(start, "SCP", "management account", "", "not-applicable",
                       "The management account is exempt from SCPs.")], [], True
    for lvl, ps in F.chain_docs(acct, "scp"):
        eff, hits = pol.evaluate([p["content"] for p in ps if p["content"]], action, arn, None, ctx)
        names = ", ".join(p["name"] for p in ps)
        lvlname = "root" if lvl == B.root else (f"OU {B.N[lvl]['name'].replace(' OU', '')}" if lvl in B.N and B.N[lvl]["type"] == "ou"
                                                else f"account {F.acct_name(lvl)}")
        stm = "; ".join(f"{h[3].get('Sid') or h[0]}: {pol.summarize_statement(h[3])}" for h in hits) or f"{names}: no statement matches"
        if eff == "deny":
            deny.append((lvlname, stm))
        if eff not in ("allow",):
            allow_all = allow_all and eff == "conditional"
        detail = {"allow": "An Allow is present at this level.", "deny": "An explicit Deny here reaches everything below.",
                  "conditional": "A statement here depends on request context.",
                  "no-match": "No Allow at this level: the SCP chain is broken (implicit deny)."}[eff]
        layers.append(_layer(start + len(layers), "SCP", lvlname, stm, eff, detail))
    return layers, deny, allow_all and not deny


def _rcp_layer(B, owner, action, arn, ctx, order):
    F = B.F
    svc = action.split(":")[0]
    if svc not in catalog.RCP_SERVICES:
        return _layer(order, "RCP chain", "", "", "not-applicable", f"{svc} is not an RCP-covered service, so no RCP is evaluated."), None
    if owner == F.mgmt_account():
        return _layer(order, "RCP chain", "management account", "", "not-applicable", "RCPs do not apply to the management account."), None
    docs, names = [], []
    for lvl, ps in F.chain_docs(owner, "rcp"):
        docs += [p["content"] for p in ps if p["content"]]
        names += [p["name"] for p in ps]
    eff, hits = pol.evaluate(docs, action, arn, {"arn": "*", "account": "*"}, ctx)
    custom = any(not p["aws_managed"] for lvl, ps in F.chain_docs(owner, "rcp") for p in ps)
    chain = " › ".join(("root" if l == B.root else B.N[l]["short"] if l in B.N else l) for l, _ in F.chain_docs(owner, "rcp"))
    return _layer(order, "RCP chain", f"{chain} (resource owner)", ", ".join(sorted(set(names))) + " at every level",
                  eff if eff != "no-match" else "deny",
                  f"{svc} is RCP-covered" + ("" if custom else ", but no customer RCP is attached, so nothing restricts the resource here") + "."), eff


def _verdict(effects):
    if "deny" in effects:
        return "DENY"
    if "conditional" in effects:
        return "CONDITIONAL"
    return "ALLOW"


def _edges_between(B, ids, kinds=None):
    s = set(ids)
    return [e["id"] for e in B.edges if e["from"] in s and e["to"] in s and (kinds is None or e["kind"] in kinds)]


# ---------------------------------------------------------------------------------------------------- guardrail
def scenario_guardrail(B):
    F = B.F
    for ou in B.org["ous"]:
        if "deny-leave-org" not in ou["missing"]:
            continue
        for a in [x for x in B.org["accounts"] if x["ou"] == ou["id"]]:
            ps = [n for n in B.nodes if n["type"] == "permission-set" and n.get("account") == a["id"] and B.role_priv.get(n["id"], ("",))[0] == "admin"]
            if not ps:
                continue
            p = ps[0]
            grp = next((e["from"] for e in B.edges if e["kind"] == "sso_assignment" and e["to"] == p["id"]), None)
            idc = next((e["from"] for e in B.edges if e["kind"] == "hierarchy" and e["to"] == grp), None)
            idp = next((e["from"] for e in B.edges if e["kind"] == "trust" and e["to"] == idc and e["from"] in B.R), None)
            action, arn = "organizations:LeaveOrganization", "*"
            ctx = {"aws:RequestedRegion": pol.UNKNOWN}
            psr = F.pid.get(("AWS::SSO::PermissionSet", next((r["primary_id"] for r in F.t("AWS::SSO::PermissionSet")
                                                               if F.name(r) == p["attrs"].get("permission set")), "")))
            idocs = F.ps_docs(psr) if psr else []
            ieff, ihits = pol.evaluate([d for _, d in idocs if d], action, arn, None, ctx)
            scp, sdeny, _ = _scp_chain_layers(B, a["id"], action, arn, ctx, 3)
            rcp, _ = _rcp_layer(B, a["id"], action, arn, ctx, 2)
            denies = [h for lv in scp for h in [lv] if lv["effect"] == "deny"]
            sweep_stmt = "; ".join(f"{lv['level']}: {lv['statement']}" for lv in denies) or \
                "every Deny on the chain: " + (", ".join(sorted({x['name'] for lvl, ps2 in F.chain_docs(a['id'], 'scp') for x in ps2
                                                                 if x['content'] and 'Deny' in str(x['content'])})) or "none")
            n = 4 + len(scp) - 1
            layers = [_layer(1, "Explicit-deny sweep", "all applicable policies", sweep_stmt, "deny" if denies else "no-match",
                             "An explicit Deny decides it." if denies else "No Deny on the chain matches this action.")]
            layers.append(rcp)
            layers += scp
            layers += [_layer(n, "VPC endpoint policy", "", "", "not-applicable", "Applies only on endpoint paths."),
                       _layer(n + 1, "Resource policy", "", "", "not-applicable", "No resource policy governs this action."),
                       _layer(n + 2, "Identity policy", f"permission set {p['attrs'].get('permission set')}",
                              "; ".join(f"{nm}: {pol.summarize_statement(st)}" for nm, d in idocs if d for st in pol.parse_doc(d)["Statement"]),
                              ieff if ieff != "no-match" else "deny", "Provisioned role policies from the permission set."),
                       _layer(n + 3, "Permissions boundary", "permission set", "", "not-applicable", "No boundary in the inventory."),
                       _layer(n + 4, "Session policy", "Identity Center session", "", "not-applicable",
                              "Identity Center sessions carry no session policy.")]
            verdict = _verdict([l["effect"] for l in layers if l["effect"] != "not-applicable" and l["name"] != "Explicit-deny sweep"]
                               + (["deny"] if denies else []))
            chain = F.ou_chain(a["id"])
            inv = [x for x in [idp, idc, grp, p["id"]] if x] + [x for x in chain if x in B.N] + ([F.mgmt_account()] if F.mgmt_account() else [])
            eids = _edges_between(B, inv, ("trust", "hierarchy", "sso_assignment"))
            return {"id": None, "kind": "guardrail",
                    "question": f"Can a member of {B.N[grp]['short'] if grp else 'an admin principal'} take {a['name']} out of the organization?",
                    "principal": f"Any member of the {B.N[grp]['short']} group" if grp else p["name"], "action": action,
                    "resource": f"Resource \"*\" (organization {F.org_id()})", "verdict": verdict, "layers": layers,
                    "explanation": (f"{ou['name']} does not inherit an explicit Deny of {action}; with Allow at every SCP level and "
                                    f"{p['attrs'].get('permission set')} on the identity side, the request is allowed." if verdict == "ALLOW"
                                    else f"The verdict is {verdict}: see the layers."),
                    "via": " → ".join(x for x in [B.R[idp]["label"] if idp else None, "IAM Identity Center",
                                                  f"permission set {p['attrs'].get('permission set')}", f"role in {a['name']}"] if x),
                    "account": f"{a['name']} · {a['id']}", "ou_path": ["Root"] + [B.N[x]["name"].replace(" OU", "") for x in chain[1:-1]] + [a["name"]],
                    "condition_context": "No condition key decides this request: the only conditioned statements on the chain do not match the action.",
                    "edge_sets": {"involved": eids},
                    "sets": {"satisfies": [], "does_not": [], "unknown": [], "not_bound": [], "involved": inv}}
    return None


# ---------------------------------------------------------------------------------------------------- region
def scenario_region(B):
    F = B.F
    scp = None
    for p in F.org["policies"]:
        if p["kind"] != "scp" or not p["content"]:
            continue
        for st in pol.parse_doc(p["content"])["Statement"]:
            if st.get("Effect") == "Deny" and "aws:RequestedRegion" in pol.cond_keys(st.get("Condition")):
                scp = (p, st)
                break
        if scp:
            break
    if not scp:
        return None
    targets = {t["target_id"] for t in scp[0]["targets"]}
    cands = []
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in B.R and e["to"] in B.N and B.N[e["to"]]["type"] == "iam-role":
            acct = B.N[e["to"]].get("account")
            if acct == F.mgmt_account() or not (set(F.ou_chain(acct)) & targets):
                continue
            g = (e.get("gate") or {}).get("state")
            cands.append(((0 if e.get("label") == "OIDC" else 1), (0 if g == "fail" else 1), e["to"], e))
    if not cands:
        return None
    _, _, rid, te = sorted(cands)[0]
    role = B.N[rid]
    acct = role["account"]
    rres = F.res[next(u for u, v in B.uid2n.items() if v == rid)]
    action = "ec2:RunInstances"
    region = None
    for rs in F.region_status:
        if rs["account_id"] == acct and rs["opt_status"] in ("ENABLED", "ENABLED_BY_DEFAULT", "OPT_IN_NOT_REQUIRED", "OPTED_IN"):
            ctx = {"aws:RequestedRegion": rs["region"]}
            if pol.stmt_applies(scp[1], action, "*", None, ctx) is True:
                region = rs["region"]
                break
    if not region:
        return None
    arn = f"arn:aws:ec2:{region}:{acct}:instance/*"
    ctx = {"aws:RequestedRegion": region}
    scpl, sdeny, _ = _scp_chain_layers(B, acct, action, arn, ctx, 3)
    rcp, _ = _rcp_layer(B, acct, action, arn, ctx, 2)
    idocs = F.role_docs(rres)
    ieff, _ = pol.evaluate([d for _, d in idocs if d], action, arn, None, ctx)
    n = 3 + len(scpl)
    sweep = "; ".join(f"{l['level']}: {l['statement']}" for l in scpl if l["effect"] == "deny")
    layers = [_layer(1, "Explicit-deny sweep", "all applicable policies", sweep or "none", "deny" if sdeny else "no-match",
                     f"{action} in {region} matches an explicit Deny: final DENY." if sdeny else "No Deny matches."), rcp] + scpl + [
        _layer(n, "VPC endpoint policy", "", "", "not-applicable", "The caller uses the public service endpoint."),
        _layer(n + 1, "Resource policy", "", "", "not-applicable", "EC2 instances have no resource policies."),
        _layer(n + 2, "Identity policy", f"role {role['short']}", "; ".join(nm for nm, _ in idocs), ieff if ieff != "no-match" else "deny",
               "On its own, this decides whether the role may call the action."),
        _layer(n + 3, "Permissions boundary", f"role {role['short']}", "", "not-applicable", "No boundary in the inventory."),
        _layer(n + 4, "Session policy", "web-identity / assumed-role session", "", "not-applicable",
               "Unknown at rest, but a session policy can only narrow, so it cannot turn a DENY into an ALLOW.")]
    verdict = "DENY" if sdeny else _verdict([l["effect"] for l in layers[1:] if l["effect"] != "not-applicable"])
    chain = F.ou_chain(acct)
    inv = [te["from"], rid] + [x for x in chain if x in B.N] + ([F.mgmt_account()] if F.mgmt_account() else [])
    party = B.R[te["from"]]["label"]
    return {"id": None, "kind": "region",
            "question": f"Can {party}, as {role['short']}, launch an instance in {region}?",
            "principal": f"{role['short']} role session ({party})", "action": action,
            "resource": f"{arn}, plus the image, subnet, interface and security group it authorizes", "verdict": verdict,
            "layers": layers,
            "explanation": (f"An explicit deny in a service control policy ({scp[0]['name']}) decides it: {region} is outside the "
                            f"allowed Regions, and an explicit Deny beats any Allow on {role['short']}. The SCP does not stop the outside "
                            f"party from getting the session; it bounds what the session can do." if verdict == "DENY" else f"Verdict {verdict}."),
            "via": f"{party} → {te.get('label', 'trust')} → {role['short']} in {F.acct_name(acct)}",
            "account": f"{F.acct_name(acct)} · {acct}", "ou_path": ["Root"] + [B.N[x]["name"].replace(" OU", "") for x in chain[1:-1]] + [F.acct_name(acct)],
            "condition_context": f"The deciding key is aws:RequestedRegion = {region}. It comes from the request, not from where the caller "
                                 "sits, so the verdict is the same from every place on the map.",
            "edge_sets": {"involved": [te["id"]] + _edges_between(B, inv, ("hierarchy",))},
            "sets": {"satisfies": [], "does_not": [], "unknown": [], "not_bound": [], "involved": inv}}


# ---------------------------------------------------------------------------------------------------- perimeter
def _perimeter_stmt(doc):
    for st in (doc or {}).get("Statement", []):
        if st.get("Effect") == "Deny" and any(k in pol.cond_keys(st.get("Condition")) for k in NET_KEYS):
            return st
    return None


def _cond_values(st, key):
    out = []
    for op, kv in sorted((st.get("Condition") or {}).items()):
        if key in kv:
            out += [str(v).replace("/32", "") for v in pol.as_list(kv[key])]
    return out


def _find_edge(B, a, b):
    for e in B.edges:
        if (e["from"], e["to"]) in ((a, b), (b, a)):
            return e["id"]
    return None


def _channel(B, inst_id, bucket_res):
    """Synthesize the network channel from a workload node to S3 in the bucket's region.
    Returns (ctx, nodes, edges, note) or None when the workload has no path to S3."""
    F = B.F
    n = B.N[inst_id]
    sub, vid = n.get("subnet"), n.get("vpc")
    if not sub or not vid:
        return None
    region = bucket_res["region"]
    src_cidr = F.cfg(F.subnet[sub]).get("CidrBlock")
    rt = F.rt_of_subnet(sub)
    nodes, edges = [inst_id, sub, vid], []
    # 1) private hosted zone for the regional S3 name, associated with this VPC, aliasing an interface endpoint
    s3name = f"s3.{region}.amazonaws.com"
    for z in F.t("AWS::Route53::HostedZone"):
        if (F.cfg(z).get("Name") or "").rstrip(".") != s3name:
            continue
        vpcs = [v.get("VPCId") for v in (F.supp(z, "route53:GetHostedZone") or {}).get("VPCs", [])]
        if vid not in vpcs:
            continue
        for rec_e in F.inn.get(z["uid"], []):
            if rec_e["rel"] != "in_zone":
                continue
            for ae in F.out.get(rec_e["src_uid"], []):
                if ae["rel"] != "dns_alias" or F.res[ae["dst_uid"]]["resource_type"] != "AWS::EC2::VPCEndpoint":
                    continue
                ve = F.res[ae["dst_uid"]]
                vpce, evpc = ve["primary_id"], F.cfg(ve).get("VpcId")
                sg_ok = any(x["cidr"] and covers(x["cidr"], src_cidr) and (x["proto"] in ("-1", -1) or (x["from"] or 0) <= 443 <= (x["to"] or 0))
                            for x in F.ingress(ve))
                if evpc == vid:
                    reach = True
                    path = [vpce]
                else:
                    tgt, _ = F.route_target(rt, (F.vpc_cidrs(evpc) or ["0.0.0.0/32"])[0]) if rt else (None, None)
                    att = F.vpc_att(vid, tgt) if tgt and tgt.startswith("tgw-") else None
                    fwd = F.tgw_forward(att, (F.vpc_cidrs(evpc) or [""])[0])[0] if att else None
                    reach = bool(att and fwd and F.cfg(F.tgw_att[fwd]).get("ResourceId") == evpc)
                    path = [att, tgt, fwd, evpc, vpce] if reach else []
                if reach and sg_ok:
                    nodes += [p for p in path if p in B.N]
                    chain = [vid] + [p for p in path if p in B.N]
                    edges += [x for x in (_find_edge(B, a, b) for a, b in zip(chain, chain[1:])) if x]
                    edges += [x for x in [_find_edge(B, vpce, B.n_of(bucket_res["uid"]))] if x]
                    zn = B.n_of(z["uid"])
                    return ({"aws:SourceVpce": vpce, "aws:SourceIp": pol.ABSENT, "aws:SourceVpc": evpc}, nodes, edges,
                            f"S3 → {vpce} via the private zone" + (" over the TGW" if evpc != vid else ""), zn)
    # 2) interface endpoint with private DNS in the same VPC
    for vpce, ve in sorted(F.vpce.items()):
        c = F.cfg(ve)
        if c.get("VpcId") == vid and c.get("PrivateDnsEnabled") and c.get("ServiceName", "").endswith(f"{region}.s3"):
            nodes.append(vpce)
            return ({"aws:SourceVpce": vpce, "aws:SourceIp": pol.ABSENT, "aws:SourceVpc": vid}, nodes, edges, f"S3 → {vpce} (private DNS)", None)
    # 3) public path: follow the default route
    if not rt:
        return None
    tgt, _ = F.route_target(rt, "0.0.0.0/0")
    inst = F.res[next(u for u, v in B.uid2n.items() if v == inst_id)]
    if not tgt:
        return None
    if tgt.startswith("igw-"):
        ip = F.cfg(inst).get("PublicIpAddress")
        nodes.append(tgt)
        edges += [x for x in [_find_edge(B, vid, tgt)] if x]
        if not ip:
            return None          # IGW route but no public address: no path to the public S3 endpoint
        return ({"aws:SourceVpce": pol.ABSENT, "aws:SourceIp": ip}, nodes, edges, f"leaves as {ip} through its own IGW", None)
    nat = None
    if tgt.startswith("nat-"):
        nat = tgt
    elif tgt.startswith("tgw-"):
        att = F.vpc_att(vid, tgt)
        fwd = F.tgw_forward(att, "0.0.0.0/0")[0] if att else None
        if fwd and fwd in F.tgw_att:
            evpc = F.cfg(F.tgw_att[fwd]).get("ResourceId")
            for s in F.subnets_of(F.tgw_att[fwd]):
                t2, _ = F.route_target(F.rt_of_subnet(s), "0.0.0.0/0")
                if t2 and t2.startswith("nat-"):
                    nat = t2
            chain = [vid, att, tgt, fwd]
            nodes += [p for p in [att, tgt, fwd, evpc] if p in B.N]
            edges += [x for x in (_find_edge(B, a, b) for a, b in zip(chain, chain[1:])) if x]
            if nat:
                edges += [x for x in [_find_edge(B, fwd, nat)] if x]
    if nat and nat in F.nat:
        ips = [x.get("PublicIp") for x in F.cfg(F.nat[nat]).get("NatGatewayAddresses", []) or [] if x.get("PublicIp")]
        igw, _ = F.route_target(F.rt_of_subnet(F.cfg(F.nat[nat]).get("SubnetId")), "0.0.0.0/0")
        rid = B.eip_region.get(ips[0]) if ips else None
        nodes += [p for p in [nat, igw, rid] if p and (p in B.N or p in B.R)]
        edges += [x for x in [_find_edge(B, nat, igw), _find_edge(B, igw, rid) if rid else None] if x]
        return ({"aws:SourceVpce": pol.ABSENT, "aws:SourceIp": ips[0] if ips else pol.UNKNOWN}, nodes, edges,
                f"via NAT {ips[0] if ips else nat}", rid)
    return ({"aws:SourceVpce": pol.ABSENT, "aws:SourceIp": pol.UNKNOWN}, nodes, edges, "egress path not resolved", None)


def scenario_perimeter(B):
    F = B.F
    for e in B.edges:
        if e["kind"] != "data_access" or e["from"] not in B.role_priv or e["to"] not in B.N or B.N[e["to"]]["type"] != "s3-bucket":
            continue
        bres = F.res[next(u for u, v in B.uid2n.items() if v == e["to"])]
        doc = F.bucket_policy(bres)
        pst = _perimeter_stmt(doc)
        if not pst:
            continue
        wl = sorted(x["to"] for x in B.edges if x["kind"] == "pin" and x["from"] == e["from"] and B.N[x["to"]]["type"] == "ec2-instance")
        if not wl:
            continue
        role, bucket, inst = B.N[e["from"]], B.N[e["to"]], wl[0]
        rres = F.res[next(u for u, v in B.uid2n.items() if v == role["id"])]
        action = (e.get("label") or "s3:GetObject").split(",")[0].strip()
        arn = f"arn:aws:s3:::{bres['primary_id']}/*"
        caller, owner = role["account"], bres["account_id"]
        principal = {"arn": F.cfg(rres).get("Arn"), "account": caller}
        base = {"aws:PrincipalOrgID": F.org_id(), "aws:PrincipalIsAWSService": "false", "aws:ViaAWSService": "false",
                "aws:RequestedRegion": bres["region"], "aws:ResourceOrgID": F.org_id(), "aws:PrincipalAccount": caller}
        reff, rhits = pol.evaluate([doc], action, arn, principal, base)
        rcp, _ = _rcp_layer(B, owner, action, arn, base, 2)
        scpl, sdeny, _ = _scp_chain_layers(B, caller, action, arn, base, 3)
        scp_eff = "deny" if sdeny else ("allow" if all(l["effect"] in ("allow", "not-applicable") for l in scpl) else "conditional")
        idocs = F.role_docs(rres)
        ieff, _ = pol.evaluate([d for _, d in idocs if d], action, arn, None, base)
        vpces = _cond_values(pst, "aws:SourceVpce")
        ips = _cond_values(pst, "aws:SourceIp")
        cond_txt = " OR ".join([f"aws:SourceVpce = {v}" for v in vpces] + [f"aws:SourceIp = {i}" for i in ips] +
                               [f"aws:SourceVpc = {v}" for v in _cond_values(pst, "aws:SourceVpc")])
        vpce_layer = _layer(4, "VPC endpoint policy", "", "", "not-applicable", "No endpoint is named by the perimeter.")
        for v in vpces:
            ve = F.vpce.get(v)
            if ve:
                veff, _ = pol.evaluate([F.cfg(ve).get("PolicyDocument")], action, arn, principal, base)
                vpce_layer = _layer(4, "VPC endpoint policy", f"{v} ({F.acct_name(ve['account_id'])})",
                                    "; ".join(pol.summarize_statement(s) for s in pol.parse_doc(F.cfg(ve).get("PolicyDocument"))["Statement"]),
                                    veff if veff != "no-match" else "deny",
                                    f"Applies only to requests through {v}; the inventory fixes aws:ResourceOrgID.")
        cross = caller != owner
        layers = [
            _layer(1, "Explicit-deny sweep", "all applicable policies", f"{bucket['short']}: {pol.summarize_statement(pst)}",
                   "conditional", "The bucket's network perimeter is the only Deny that can match; it depends on the network path."),
            rcp,
            _layer(3, "SCP chain", " › ".join(l["level"] for l in scpl) + " (caller)", "; ".join(l["statement"] for l in scpl), scp_eff,
                   f"{action} in {bres['region']}: " + ("allowed at every level." if scp_eff == "allow" else "see the chain.")),
            vpce_layer,
            _layer(5, "Resource policy", f"{bucket['short']} bucket policy",
                   "; ".join(f"{h[0]}: {pol.summarize_statement(h[3])}" for h in rhits), "conditional" if reff in ("conditional", "deny") else reff,
                   "Allows resolve from the inventory; the perimeter Deny ties the answer to the network path."),
            _layer(6, "Identity policy", f"role {role['short']} ({F.acct_name(caller)})", "; ".join(nm for nm, _ in idocs),
                   ieff if ieff != "no-match" else ("deny" if cross else "no-match"),
                   "Required because the bucket is in another account." if cross else "Same-account access."),
            _layer(7, "Permissions boundary", f"role {role['short']}", "", "not-applicable", "No boundary in the inventory."),
            _layer(8, "Session policy", "instance-profile session", "", "not-applicable", "EC2 instance-profile sessions carry no session policy.")]
        # channel synthesis
        sat, dno, unk, nb, notes, sat_by, not_by = [], [], [], [], {}, [], []
        esat, edno, eunk, enb = [], [], [], []
        for wid in sorted(n["id"] for n in B.nodes if n["type"] == "ec2-instance"):
            ch = _channel(B, wid, bres)
            if not ch:
                continue
            ctx, nds, eds, how, extra = ch
            ctx = dict(base, **ctx)
            applies = pol.eval_condition(pst.get("Condition"), ctx)
            if applies is False:
                sat += nds + ([extra] if extra else [])
                esat += eds
                notes[wid] = how + " ✓"
                sat_by.append(f"{B.N[wid]['short']} ({F.acct_name(B.N[wid]['account'])}): {how}")
            elif applies is True:
                dno.append(wid)
                notes[wid] = how + " ✗"
                not_by.append(f"{B.N[wid]['short']} ({F.acct_name(B.N[wid]['account'])}): {how}")
            else:
                unk.append(wid)
                notes[wid] = how + " ?"
        if sat:
            sat += [role["id"], bucket["id"]] + ([f"bpol-{bucket['id'][3:]}"] if f"bpol-{bucket['id'][3:]}" in B.N else [])
            esat.append(e["id"])
            notes[role["id"]] = f"principal · {role['short']}"
            notes[bucket["id"]] = f"resource · {action} /*"
        for r in B.regions:
            if r["recon_class"] == "OURS":
                if any(r["label"].startswith(f"EIP {i}") for i in ips):
                    sat.append(r["id"])
                continue
            if r["kind"] in ("network", "identity"):
                rng = r["attrs"].get("range")
                if rng and any(covers(i, rng) for i in ips):
                    sat.append(r["id"])
                    continue
                dno.append(r["id"])
                notes[r["id"]] = "IP not listed"
                if r["kind"] == "network" or r["attrs"].get("type") == "OIDC issuer":
                    not_by.append(f"{r['label']}: public addresses the policy does not list")
        dno.append("www")
        notes["www"] = "any other public address: IP not listed"
        if B.onprem and B.onprem["vpn"]:
            unk += [B.onprem["id"]] + [v["to_node"] for v in B.onprem["vpn"]]
            eunk += [x["id"] for x in B.edges if x["kind"] == "vpn" and x.get("tunnel") == 1] + \
                    [x["id"] for x in B.edges if x["kind"] == "vpn" and x["from"] in [v["to_node"] for v in B.onprem["vpn"]]]
            notes[B.onprem["id"]] = "own egress not visible to the scanner"
        for g in B.edges:
            if g["kind"] == "grant" and g["to"] == bucket["id"] and B.emeta[g["id"]].get("constrained"):
                nb.append(g["from"])
                enb.append(g["id"])
                notes[g["from"]] = "not bound · grant dormant"
        def uniq(xs):
            return list(dict.fromkeys(x for x in xs if x))
        chain_c, chain_o = F.ou_chain(caller), F.ou_chain(owner)
        involved = uniq([x for x in chain_c + chain_o if x in B.N])
        return {"id": None, "kind": "perimeter", "_bucket": bucket["id"],
                "question": f"Can {B.N[inst]['attrs'].get('instances', B.N[inst]['short'])} ({F.acct_name(caller)}) read from the {bucket['short']} bucket?",
                "principal": f"{role['short']} session on {B.N[inst]['attrs'].get('instances', B.N[inst]['short'])}", "action": action,
                "resource": f"{arn} ({F.acct_name(owner)} · {owner})", "verdict": "CONDITIONAL", "layers": layers,
                "condition": cond_txt,
                "explanation": (f"Both accounts allow the read, but the bucket denies any request that matches none of: {cond_txt}. "
                                f"The request alone does not fix its network path, so the answer depends on where it comes from. "
                                f"Satisfied by: {'; '.join(sat_by) or 'nothing on the map'}. Not satisfied by: {'; '.join(not_by) or 'nothing'}."),
                "via": f"instance profile {role['short']} in {F.acct_name(caller)}; the bucket lives in {F.acct_name(owner)}",
                "account": f"{F.acct_name(caller)} · {caller} (caller) → {F.acct_name(owner)} · {owner} (bucket owner)",
                "ou_path": ["Root"] + [B.N[x]["name"].replace(" OU", "") for x in chain_c[1:-1]] + [F.acct_name(caller)],
                "condition_context": (f"Residual after applying the inventory: {cond_txt}. The organization tree fixes aws:PrincipalOrgID "
                                      f"({F.org_id()}); aws:PrincipalIsAWSService is false for a direct call by a role session. "
                                      "Each workload's channel (private hosted zone → endpoint, or default route → NAT/IGW) decides the rest."),
                "edge_sets": {"satisfies": uniq(esat), "does_not": [], "unknown": uniq(eunk), "not_bound": uniq(enb), "involved": []},
                "sets": {"satisfies": uniq(sat), "does_not": uniq(x for x in dno if x not in sat), "unknown": uniq(unk),
                         "not_bound": uniq(nb), "involved": involved},
                "notes": {k: notes[k] for k in sorted(notes)}, "satisfied_by": sat_by, "not_satisfied_by": not_by}
    return None


def decisions(B):
    out = []
    for fn in (scenario_guardrail, scenario_region, scenario_perimeter):
        d = fn(B)
        if d:
            d["id"] = f"d{len(out) + 1}"
            d.pop("kind", None)
            out.append(d)
    return out
