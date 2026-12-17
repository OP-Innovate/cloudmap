#!/usr/bin/env python3
"""cloudmap view-model builder (PoC): inventory -> cmap-view/1.

    python3 POC/viewmodel/build_view.py --inventory X.cmap.sqlite -o view.json [--ip-ranges ip-ranges.json]

Standard library only. Reads the inventory exclusively through POC/inventory/reader.py (read-only sqlite URI).
Every node, edge, region, finding, path, decision, matrix cell and coverage row is derived from inventory rows
(plus the org-independent reference data in catalog.py and, optionally, an offline AWS ip-ranges.json).
Deterministic: the same inventory (and the same optional dataset) produce byte-identical output.
"""
from __future__ import annotations

import argparse
import heapq
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import catalog  # noqa: E402
import policy as pol  # noqa: E402
from facts import Facts, slug, covers, overlaps, is_private, net  # noqa: E402

ICONS_JSON = HERE.parent.parent / "design" / "icons" / "icons.json"
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
PRIV_W = {"admin": 3, "write": 2, "read": 1, "unknown": 1}
PLANES = [{"id": "identity", "name": "Identity", "order": 1}, {"id": "network", "name": "Network", "order": 2},
          {"id": "accounts", "name": "Accounts", "order": 3}, {"id": "data", "name": "Data", "order": 4}]
DATA_TYPES = {"AWS::S3::Bucket": "s3-bucket", "AWS::RDS::DBInstance": "rds-instance",
              "AWS::DynamoDB::Table": "dynamodb-table", "AWS::RDS::DBCluster": "rds-cluster"}
WWW = "www"


def _icons():
    try:
        return set(json.loads(ICONS_JSON.read_text()))
    except (OSError, ValueError):
        return set(catalog.TYPE_ICON.values())


def join_list(xs, n=4):
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" +{len(xs) - n}" if len(xs) > n else "")


class Builder:
    def __init__(self, F: Facts):
        self.F = F
        self.icons = _icons()
        self.nodes, self.N, self.uid2n = [], {}, {}
        self.edges, self.E, self.emeta = [], {}, {}
        self.regions, self.R = [], {}
        self.fp = defaultdict(list)         # region id -> [(weight, why)]
        self.onprem = None
        self.findings, self.paths, self.decisions = [], [], []
        self.notes = []                     # build notes (what could not be derived)
        self.ps_alias = {}                  # reserved SSO role uid -> permission-set node id
        self.role_priv = {}                 # node id -> (privilege, why)
        self.instance_group = {}            # instance uid -> node id
        self.vpc_node = {}                  # vpc id -> node id
        self.att_node = {}                  # tgw attachment id -> node id
        self.eip_region = {}                # public ip -> region id

    # ------------------------------------------------------------------ primitives
    def icon(self, key, fb="generic-app"):
        k = catalog.TYPE_ICON.get(key, key)
        return k if k in self.icons else fb

    def add_node(self, nid, ntype, name, plane, res=None, **kw):
        if nid in self.N:
            return self.N[nid]
        n = {"id": nid, "type": ntype, "icon": kw.pop("icon", None) or self.icon(ntype), "name": name, "plane": plane}
        for k in ("account", "region", "vpc", "subnet", "cidr"):
            v = kw.pop(k, None)
            if v:
                n[k] = v
        n["short"] = kw.pop("short", None) or name
        n["layers"] = kw.pop("layers", None) or [plane]
        n["attrs"] = {k: v for k, v in (kw.pop("attrs", None) or {}).items() if v not in (None, "", [])}
        det = kw.pop("detail", None)
        if det:
            n["detail"] = det
        ev = kw.pop("evidence", None)
        if ev is None and res is not None:
            ev = {"table": "resource", "rowid": self.F.rowid.get(res["uid"])}
        if ev:
            n["evidence"] = ev
        self.nodes.append(n)
        self.N[nid] = n
        if res is not None:
            self.uid2n.setdefault(res["uid"], nid)
        return n

    def add_region(self, rid, party, label, kind, recon, icon, connector="none", attrs=None, layers=None):
        if rid in self.R:
            return self.R[rid]
        r = {"id": rid, "party": party, "label": label, "kind": kind, "recon_class": recon, "footprint": 0,
             "icon": icon if icon in self.icons else ("globe" if kind == "network" else "generic-app"),
             "connector": connector, "layers": layers or ["outside", {"identity": "identity", "data": "data",
                                                                       "recon": "recon"}.get(kind, "network")],
             "footprint_why": "", "attrs": {k: v for k, v in (attrs or {}).items() if v not in (None, "", [])}}
        self.regions.append(r)
        self.R[rid] = r
        return r

    def is_outside(self, x):
        return x in self.R or x == WWW or (self.onprem and x == self.onprem["id"])

    def add_edge(self, kind, a, b, label=None, layers=None, eid=None, **kw):
        if a is None or b is None or a == b:
            return None
        eid = eid or f"{kind}--{a}--{b}"
        if eid in self.E:
            return self.E[eid]
        if layers is None:
            base = {"tgw_attachment": ["network"], "internet": ["network"], "vpn": ["network"], "endpoint": ["network"],
                    "nat_egress": ["network"], "trust": ["identity"], "sso_assignment": ["identity"],
                    "data_access": ["identity", "data"], "grant": ["data"], "latent": ["network"],
                    "route_assoc": ["network"], "hierarchy": ["accounts"], "dns": ["recon"], "pin": []}[kind]
            layers = (["outside"] if (self.is_outside(a) or self.is_outside(b)) else []) + base
        e = {"id": eid, "kind": kind, "from": a, "to": b, "directed": kw.pop("directed", kind not in ("route_assoc", "pin", "dns")),
             "layers": layers}
        if label:
            e["label"] = label
        for k in ("routes", "gate", "tunnel", "unused"):
            v = kw.pop(k, None)
            if v not in (None, [], False):
                e[k] = v
        self.edges.append(e)
        self.E[eid] = e
        self.emeta[eid] = kw            # traversal metadata (priv, write, consume, ...)
        return e

    def n_of(self, uid):
        if uid in self.ps_alias:
            return self.ps_alias[uid]
        if uid in self.instance_group:
            return self.instance_group[uid]
        return self.uid2n.get(uid)

    # ------------------------------------------------------------------ org + accounts plane
    def build_org(self):
        F = self.F
        o = F.org
        root = o["root"]["node_id"] if o.get("root") else "root"
        aws_managed_only_rcp = True
        pol_by_target = defaultdict(list)
        for p in o["policies"]:
            if p["kind"] == "rcp" and not p["aws_managed"]:
                aws_managed_only_rcp = False
            for t in p["targets"]:
                pol_by_target[t["target_id"]].append(p)

        def psum(p):
            sts = pol.parse_doc(p["content"])["Statement"] if p["content"] else []
            eff = "deny" if any(s.get("Effect") == "Deny" for s in sts) else "allow"
            if p["content"] is None:
                summ = f"content not read ({p['read_status']})"
            else:
                summ = "; ".join(pol.summarize_statement(s) for s in sts) or "empty"
            if p["kind"] == "rcp" and p["aws_managed"] and aws_managed_only_rcp:
                summ += " (no customer RCP: no data perimeter)"
            return {"name": p["name"], "kind": p["kind"], "effect": eff, "summary": summ}

        def plist(target):
            ps = sorted(pol_by_target.get(target, []), key=lambda p: (p["kind"], not p["aws_managed"], p["name"]))
            return [psum(p) for p in ps]

        ous = sorted(o["ous"], key=lambda n: (self._ou_rank(n["node_id"]), n["node_id"]))
        self.ou_order = [n["node_id"] for n in ous]
        self.missing = {}
        out_ous = []
        for n in ous:
            miss = self.missing_guardrails(n["node_id"])
            self.missing[n["node_id"]] = miss
            out_ous.append({"id": n["node_id"], "name": n["name"], "parent": n["parent_id"], "policies": plist(n["node_id"]),
                            "missing": miss})
        delegated = defaultdict(list)
        for d in o["delegated_admins"]:
            delegated[d["account_id"]].append(d["service_principal"])
        accts = []
        for aid in self.account_order():
            a = F.accounts[aid]
            accts.append({"id": aid, "name": a["name"], "ou": a["parent_id"] or root, "email_fp": a.get("email_fp") or "",
                          "is_management": a["is_management"], "delegated_admin": sorted(delegated.get(aid, [])),
                          "tags": a.get("tags") or {}})
        self.org = {"root": {"id": root, "policies": plist(root)}, "ous": out_ous, "accounts": accts}
        self.root = root

    def _ou_rank(self, ou):
        row = self.F.inv._q("SELECT json_pointer FROM org_node WHERE node_id = ?", (ou,))
        m = re.search(r"/(\d+)$", (row[0]["json_pointer"] or "") if row else "")
        return int(m.group(1)) if m else 999

    def account_order(self):
        F = self.F
        ou_rank = {ou: i for i, ou in enumerate(getattr(self, "ou_order", []))}
        return sorted(F.accounts, key=lambda a: (not F.accounts[a]["is_management"], ou_rank.get(F.accounts[a]["parent_id"], -1), a))

    def missing_guardrails(self, target):
        """Baseline guardrails (catalog.GUARDRAILS) not enforced by an explicit SCP Deny on target's chain."""
        F = self.F
        docs = [p["content"] for lvl, ps in F.chain_docs(target, "scp") for p in ps if p["content"]]
        out = []
        for g in catalog.GUARDRAILS:
            ok = True
            for act in g["actions"]:
                hit = False
                for d in docs:
                    for st in pol.parse_doc(d)["Statement"]:
                        if st.get("Effect") != "Deny" or not pol.action_matches(st, act):
                            continue
                        keys = pol.cond_keys(st.get("Condition"))
                        if (g["condition_key"] is None and not keys) or (g["condition_key"] and g["condition_key"] in keys):
                            hit = True
                ok = ok and hit
            if not ok:
                out.append(g["name"])
        return out

    def build_accounts_plane(self):
        F = self.F
        o = F.org
        root = self.root
        scps = [p["name"] for p in self.org["root"]["policies"] if p["kind"] == "scp"]
        rcps = [p["name"] for p in self.org["root"]["policies"] if p["kind"] == "rcp"]
        mg = F.mgmt_account()
        self.add_node(root, "org-root", f"Root · {F.org_id()}", "accounts", account=mg, short="ROOT",
                      attrs={"organization": F.org_id(), "SCPs": ", ".join(scps), "RCPs": ", ".join(rcps),
                             "note": f"management account {mg} is SCP-exempt" if mg else None},
                      detail=["SCP: " + " + ".join(scps), "RCP: " + " + ".join(rcps)],
                      evidence={"table": "org_node", "rowid": F.org_rowid.get(root)})
        for ou in self.org["ous"]:
            have = [g["label"] for g in catalog.GUARDRAILS if g["name"] not in ou["missing"]]
            miss = [g["label"] for g in catalog.GUARDRAILS if g["name"] in ou["missing"]]
            members = [F.acct_name(a["id"]) for a in self.org["accounts"] if a["ou"] == ou["id"]]
            self.add_node(ou["id"], "ou", f"{ou['name']} OU", "accounts", short=ou["name"].upper(),
                          attrs={"baseline": " · ".join(["✓ " + h for h in have] + ["✗ " + m for m in miss]),
                                 "accounts": ", ".join(members),
                                 "policies": ", ".join(p["name"] for p in ou["policies"])},
                          detail=[f"guardrails {len(have)}/{len(catalog.GUARDRAILS)}"],
                          evidence={"table": "org_node", "rowid": F.org_rowid.get(ou["id"])})
        nread = len(F.scan["regions_read"])
        ntot = nread + len(F.scan["regions_not_read"])
        for a in self.org["accounts"]:
            acc = F.accounts[a["id"]]
            holds = self._holdings(a["id"])
            self.add_node(a["id"], "account", a["name"], "accounts", account=a["id"],
                          icon=self.icon("management-account" if a["is_management"] else "account"),
                          short=a["name"],
                          attrs={"account ID": a["id"], "OU": a["ou"],
                                 "access": f"{acc.get('access_method')} · {acc.get('access_status')}",
                                 "regions read": f"{len(acc.get('regions_read', []))} of {ntot}",
                                 "SCP-exempt": "yes (management account)" if a["is_management"] else None,
                                 "delegated admin": ", ".join(a["delegated_admin"]), "holds": holds},
                          evidence={"table": "account", "rowid": F.acct_rowid.get(a["id"])})
        # hierarchy edges
        for ou in self.org["ous"]:
            self.add_edge("hierarchy", ou["parent"], ou["id"], "OU", eid=f"h-{ou['id']}")
        for a in self.org["accounts"]:
            self.add_edge("hierarchy", a["ou"], a["id"], "management account" if a["is_management"] else "account",
                          eid=f"h-{a['id']}")

    def _holdings(self, acct):
        F = self.F
        names = []
        for t, word in (("AWS::EC2::VPC", "VPC"), ("AWS::EC2::TransitGateway", "TGW"), ("AWS::S3::Bucket", "S3"),
                        ("AWS::RDS::DBInstance", "RDS"), ("AWS::EC2::Instance", "EC2"), ("AWS::IAM::Role", "role"),
                        ("AWS::EC2::VPNConnection", "VPN"), ("AWS::Route53::HostedZone", "zone"),
                        ("AWS::CloudTrail::Trail", "trail")):
            rs = [r for r in F.t(t) if r["account_id"] == acct and r["capture_status"] == "recorded"
                  and not (t == "AWS::IAM::Role" and (F.label_of(r["uid"], "managed_by") or r["name"] == "cloudmap-reader"))]
            if rs:
                names.append(f"{word}: " + join_list(sorted(F.name(r) for r in rs), 3))
        return " · ".join(names)

    # ------------------------------------------------------------------ identity plane
    def build_identity(self):
        F = self.F
        hub_roles = set(F.access_roles)       # the scanner's own deployed read-only roles
        ps_by_arn = {F.cfg(p).get("PermissionSetArn"): p for p in F.t("AWS::SSO::PermissionSet")}
        assigns = sorted(F.t("AWS::SSO::Assignment"), key=lambda r: r["uid"])
        self.idps = {}
        if assigns or ps_by_arn:
            # Identity Center instance(s), evidenced by permission sets / assignments
            insts = defaultdict(list)
            for r in list(ps_by_arn.values()) + assigns:
                m = re.search(r"(ssoins-[0-9a-f]+)", json.dumps(F.cfg(r)) + r["primary_id"])
                if m:
                    insts[m.group(1)].append(r)
            for inst, rs in sorted(insts.items()):
                anchor = sorted(rs, key=lambda r: (r["resource_type"] != "AWS::SSO::PermissionSet", r["uid"]))[0]
                srcs = sorted({v for r in rs for v in F.attr[r["uid"]].get("principal_source", [])})
                nid = f"idc-{inst}"
                n_as = len([r for r in rs if r["resource_type"] == "AWS::SSO::Assignment"])
                self.add_node(nid, "identity-center", "Identity Center", "identity", anchor, account=anchor["account_id"],
                              region=anchor["region"] if anchor["region"] != "global" else None, short="Identity Center",
                              attrs={"account": f"{F.acct_name(anchor['account_id'])} {anchor['account_id']}",
                                     "instance": inst, "identity source": ", ".join(srcs) or "not visible",
                                     "assignments": str(n_as),
                                     "gate": "? MFA at the identity source: not visible to the scanner" if srcs else None},
                              detail=[f"{n_as} account assignments"] + ([f"source: {', '.join(srcs)}"] if srcs else []))
                for s in srcs:
                    self.idps.setdefault(s, set()).add(nid)
            # groups / users and permission-set-in-account nodes
            for a in assigns:
                c = F.cfg(a)
                inst = re.search(r"(ssoins-[0-9a-f]+)", json.dumps(c) + a["primary_id"])
                idc = f"idc-{inst.group(1)}" if inst else None
                pname = (F.attr[a["uid"]].get("principal_name") or [c.get("PrincipalId", "?")[:12]])[0]
                psrc = (F.attr[a["uid"]].get("principal_source") or [None])[0]
                ptype = c.get("PrincipalType", "GROUP")
                gid = f"{'grp' if ptype == 'GROUP' else 'user'}-{slug(c.get('PrincipalId', pname))[:24]}"
                self.add_node(gid, "sso-group" if ptype == "GROUP" else "sso-user",
                              f"{pname} (Identity Center {'group' if ptype == 'GROUP' else 'user'})", "identity", a,
                              account=a["account_id"], region=a["region"] if a["region"] != "global" else None,
                              icon=self.icon("sso-group"), short=pname,
                              attrs={"account": F.acct_name(a["account_id"]), "source": psrc})
                ps = ps_by_arn.get(c.get("PermissionSetArn"))
                psname = F.name(ps) if ps else c.get("PermissionSetArn", "?").split("/")[-1]
                acct = c.get("AccountId")
                pid = f"ps-{acct}-{slug(psname)}"
                priv = F.privilege(F.ps_docs(ps)) if ps else ("unknown", "permission set not read")
                n = self.add_node(pid, "permission-set", f"SSO {psname} · {F.acct_name(acct)}", "identity", a, account=acct,
                                  short=f"SSO {F.acct_name(acct)}",
                                  attrs={"account": F.acct_name(acct), "permission set": psname,
                                         "policies": ", ".join(n for n, _ in F.ps_docs(ps)) if ps else None,
                                         "privilege": f"{priv[0]} ({priv[1]})"},
                                  detail=[psname])
                n["attrs"]["assigned to"] = join_list(sorted(set(filter(None, (n["attrs"].get("assigned to", "").split(", ") +
                                                                               [pname])))))
                self.role_priv[pid] = priv
                if idc:
                    self.add_edge("hierarchy", idc, gid, f"{ptype.lower()} in Identity Center", layers=["identity"],
                                  eid=f"h-{idc}-{gid}", trav=True)
                self.add_edge("sso_assignment", gid, pid, f"{pname} → {psname} · {F.acct_name(acct)}", trav=True,
                              priv=priv[0])
                for e in F.out.get(a["uid"], []):
                    if e["rel"] == "provisions":
                        self.ps_alias[e["dst_uid"]] = pid
        # IAM roles
        for r in sorted(F.t("AWS::IAM::Role"), key=lambda r: r["uid"]):
            c = F.cfg(r)
            arn = c.get("Arn") or r.get("arn")
            if arn in hub_roles or r["uid"] in self.ps_alias or "/aws-service-role/" in (c.get("Path") or ""):
                continue
            if F.label_of(r["uid"], "managed_by:identity_center"):
                continue
            priv = F.role_privilege(r)
            docs = F.role_docs(r)
            trust = self._trust_summary(r)
            nid = f"role-{r['account_id']}-{slug(r['name'])}"
            used_by = sorted({F.name(F.res[e['src_uid']]) for e in F.inn.get(r["uid"], []) if e["rel"] == "has_role"
                              for _ in [0]})
            is_hub = arn == F.scan.get("hub_role_arn")
            self.add_node(nid, "iam-role", ("cloudmap scanner" if is_hub else F.name(r)), "identity", r, account=r["account_id"],
                          short=("scanner" if is_hub else F.name(r)),
                          attrs={"account": f"{F.acct_name(r['account_id'])} {r['account_id']}",
                                 "policies": ", ".join(n for n, _ in docs) or "none",
                                 "privilege": f"{priv[0]} ({priv[1]})", "trust": trust,
                                 "instance profile": ", ".join(used_by) or None,
                                 "boundary": (c.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", "none"),
                                 "what": "cloudmap hub role (assumes the read-only roles)" if is_hub else None,
                                 "labels": ", ".join(sorted(F.labels.get(r["uid"], ()))) or None},
                          detail=[f"IAM role · {F.acct_name(r['account_id'])}", join_list([n for n, _ in docs], 3) or "no policies"])
            self.role_priv[nid] = priv
        # bucket policies with non-service principals become their own identity node
        for b in sorted(F.t("AWS::S3::Bucket"), key=lambda r: r["uid"]):
            doc = F.bucket_policy(b)
            if not doc:
                continue
            sts = doc["Statement"]
            interesting = [s for s in sts if not (isinstance(s.get("Principal"), dict) and set(s["Principal"]) == {"Service"})]
            if not interesting:
                continue
            nid = f"bpol-{slug(b['name'])}"
            attrs = {"account": F.acct_name(b["account_id"])}
            for s in interesting:
                attrs[s.get("Sid") or "statement"] = pol.summarize_statement(s) + self._principal_text(s)
            self.add_node(nid, "bucket-policy", f"{F.name(b)} bucket policy", "identity", None, account=b["account_id"],
                          region=b["region"], short="bucket policy", attrs=attrs,
                          detail=[" · ".join(s.get("Sid") or s.get("Effect") for s in interesting)],
                          evidence={"table": "resource", "rowid": F.rowid.get(b["uid"])})

    def _principal_text(self, st):
        p = st.get("Principal")
        if p in ("*", {"AWS": "*"}):
            return " (any principal)"
        if isinstance(p, dict):
            vals = pol.as_list(p.get("AWS")) + pol.as_list(p.get("Service")) + pol.as_list(p.get("Federated"))
            return " for " + join_list(vals, 3)
        return ""

    def _trust_summary(self, r):
        F = self.F
        out = []
        for st in F.trust_statements(r):
            p = st.get("Principal") or {}
            who = pol.as_list(p.get("AWS")) + pol.as_list(p.get("Federated")) + pol.as_list(p.get("Service"))
            keys = pol.cond_keys(st.get("Condition"))
            who_t = join_list([w.split("/")[-1] if w.startswith("arn:") and ":oidc-provider/" in w else w for w in who], 3)
            out.append(f"{who_t}" + (f" if {', '.join(keys)}" if keys else " (no condition)"))
        return "; ".join(out)

    # ------------------------------------------------------------------ network plane
    def _vpc_has_content(self, vpc_id):
        F = self.F
        for t in ("AWS::EC2::Instance", "AWS::RDS::DBInstance", "AWS::ElasticLoadBalancingV2::LoadBalancer",
                  "AWS::EC2::VPCEndpoint", "AWS::EC2::NatGateway", "AWS::NetworkFirewall::Firewall"):
            if any(F.vpc_of(r) == vpc_id for r in F.t(t)):
                return True
        return any(F.cfg(a).get("ResourceId") == vpc_id for a in F.tgw_att.values())

    def build_network(self):
        F = self.F
        # hosted zones
        for z in sorted(F.t("AWS::Route53::HostedZone"), key=lambda r: r["uid"]):
            c = F.cfg(z)
            priv = (c.get("Config") or {}).get("PrivateZone")
            recs = [F.res[e["src_uid"]] for e in F.inn.get(z["uid"], []) if e["rel"] == "in_zone"]
            recs = [x for x in recs if "aws_managed" not in F.labels.get(x["uid"], ())]
            vpcs = [v.get("VPCId") for v in (F.supp(z, "route53:GetHostedZone") or {}).get("VPCs", [])]
            name = c.get("Name", F.name(z)).rstrip(".")
            self.add_node(f"zone-{slug(z['primary_id'])}", "route53-zone", f"Route 53 · {name}", "network", z,
                          account=z["account_id"], short=name if priv else "Route 53",
                          attrs={"account": F.acct_name(z["account_id"]), "zone": f"{'private' if priv else 'public'} · {name}",
                                 "records": join_list(sorted(F.name(x) for x in recs), 6),
                                 "associated VPCs": ", ".join(F.name(F.vpc.get(v)) if F.vpc.get(v) else v for v in vpcs) or None},
                          detail=[f"{len(recs)} records" + (" · private" if priv else "")])
        # VPCs (empty default VPCs are left out)
        for vid, v in sorted(F.vpc.items()):
            c = F.cfg(v)
            if c.get("IsDefault") and not self._vpc_has_content(vid):
                continue
            cid = F.vpc_cidrs(vid)
            rts = sorted({F.rt_of_subnet(s) for s, sr in F.subnet.items() if F.cfg(sr).get("VpcId") == vid} - {None})
            rtxt = [f"{d} → {self._tgt_word(t)}" for rt in rts for d, t in F.routes(rt) if t != "local"]
            nid = vid
            self.vpc_node[vid] = nid
            self.add_node(nid, "vpc", f"{F.name(v)} VPC" if not F.name(v).endswith("vpc") else F.name(v), "network", v,
                          account=v["account_id"], region=v["region"], cidr=cid[0] if cid else None,
                          short=F.name(v), attrs={"account": f"{F.acct_name(v['account_id'])} {v['account_id']}",
                                                  "CIDR": ", ".join(cid), "default VPC": "yes" if c.get("IsDefault") else None,
                                                  "routes": " · ".join(sorted(set(rtxt)))},
                          detail=sorted(set(f"rt: {x}" for x in rtxt))[:4])
        # subnets
        for sid, s in sorted(F.subnet.items()):
            vid = F.cfg(s).get("VpcId")
            if vid not in self.vpc_node:
                continue
            pub = F.subnet_public(sid)
            rt = F.rt_of_subnet(sid)
            self.add_node(sid, "subnet", f"{F.name(F.vpc[vid])} · {F.name(s)}", "network", s, account=s["account_id"],
                          region=s["region"], vpc=vid, cidr=F.cfg(s).get("CidrBlock"), short="public" if pub else "private",
                          icon=self.icon("subnet-public" if pub else "subnet"),
                          attrs={"VPC": vid, "CIDR": F.cfg(s).get("CidrBlock"), "public": "yes" if pub else "no",
                                 "route table": F.name(F.rtb.get(rt)) if rt else None, "AZ": F.cfg(s).get("AvailabilityZone")})
        # transit gateways, route tables, attachments
        for tid, t in sorted(F.tgw.items()):
            rts = [rid for rid, rt in sorted(F.tgw_rt.items()) if F.cfg(rt).get("TransitGatewayId") == tid]
            atts = [aid for aid, a in sorted(F.tgw_att.items()) if F.cfg(a).get("TransitGatewayId") == tid]
            self.add_node(tid, "transit-gateway", "Transit Gateway", "network", t, account=t["account_id"], region=t["region"],
                          short="TGW", attrs={"account": F.acct_name(t["account_id"]), "name": F.name(t),
                                              "route tables": ", ".join(F.name(F.tgw_rt[r]) for r in rts),
                                              "attachments": str(len(atts)),
                                              "auto-accept": (F.cfg(t).get("Options") or {}).get("AutoAcceptSharedAttachments")},
                          detail=[f"{len(atts)} attachments", f"{len(rts)} route table(s)"])
        for rid, rt in sorted(F.tgw_rt.items()):
            routes = F.tgw_routes(rid)
            rl = [{"dest": r["dest"], "target": F.name(F.tgw_att.get(r["att"])) if F.tgw_att.get(r["att"]) else r["att"],
                   "type": r["type"]} for r in routes]
            self.add_node(rid, "tgw-route-table", f"{F.name(rt)} · TGW route table", "network", rt, account=rt["account_id"],
                          region=rt["region"], short=F.name(rt),
                          attrs={"account": f"{F.acct_name(rt['account_id'])} {rt['account_id']}",
                                 "associations": join_list([F.name(F.tgw_att[a]) for a in F.tgw_assoc(rid) if a in F.tgw_att], 8),
                                 "propagations": str(len(F.tgw_prop(rid))), "routes": rl},
                          detail=[f"{r['dest']} → {r['target']}" + (" (static)" if r["type"] == "static" else "") for r in rl])
        for aid, a in sorted(F.tgw_att.items()):
            c = F.cfg(a)
            if c.get("ResourceType") != "vpc":
                continue
            vid = c.get("ResourceId")
            rt = F.att_rt(aid)
            subs = F.subnets_of(a)
            self.att_node[aid] = aid
            self.add_node(aid, "tgw-attachment", f"{F.name(a)} · {F.name(F.vpc.get(vid)) if F.vpc.get(vid) else vid}", "network",
                          a, account=a["account_id"], region=a["region"], vpc=vid if vid in self.vpc_node else None,
                          subnet=subs[0] if subs and subs[0] in self.N else None, short=F.name(a),
                          attrs={"account": f"{F.acct_name(a['account_id'])} (TGW owner)", "VPC owner": c.get("ResourceOwnerId"),
                                 "route table": (F.name(F.tgw_rt[rt]) + (" (associated, propagating)" if aid in F.tgw_prop(rt) else
                                                                        " (associated)")) if rt in F.tgw_rt else "none"})
        # VPN, VGW
        for vid, v in sorted(F.vpn.items()):
            c = F.cfg(v)
            cg = F.cgw.get(c.get("CustomerGatewayId"))
            tun = (c.get("Options") or {}).get("TunnelOptions", []) or c.get("VgwTelemetry", [])
            self.add_node(vid, "vpn-connection", "Site-to-Site VPN", "network", v, account=v["account_id"], region=v["region"],
                          short="VPN", attrs={"account": F.acct_name(v["account_id"]),
                                              "remote": f"{F.name(cg)} {F.cfg(cg).get('IpAddress')}" if cg else None,
                                              "attached to": c.get("TransitGatewayId") or c.get("VpnGatewayId"),
                                              "tunnels": f"{len(tun)} (IPsec)", "secrets": "PSKs and CGW config redacted in the inventory"},
                          detail=[f"→ {F.name(cg)}" if cg else "VPN", f"{len(tun)} IPsec tunnels"])
        for gid, g in sorted((r["primary_id"], r) for r in F.t("AWS::EC2::VPNGateway")):
            atts = [x for x in F.cfg(g).get("VpcAttachments", []) or [] if x.get("State") == "attached"]
            self.add_node(gid, "vpn-gateway", f"VGW · {F.name(g)}", "network", g, account=g["account_id"], region=g["region"],
                          vpc=atts[0]["VpcId"] if atts and atts[0]["VpcId"] in self.vpc_node else None, short=F.name(g),
                          attrs={"account": F.acct_name(g["account_id"]), "attached": "no (detached)" if not atts else "yes",
                                 "labels": ", ".join(sorted(F.labels.get(g["uid"], ()))) or None})
        # IGW, NAT, endpoints, firewalls, load balancers
        for iid, i in sorted(F.igw.items()):
            vid = F.vpc_of(i)
            if vid not in self.vpc_node:
                continue
            self.add_node(iid, "internet-gateway", f"IGW · {F.name(F.vpc[vid])}", "network", i, account=i["account_id"],
                          region=i["region"], vpc=vid, short=f"IGW {F.name(F.vpc[vid])}",
                          attrs={"account": F.acct_name(i["account_id"]), "VPC": F.name(F.vpc[vid])})
        for nid, n in sorted(F.nat.items()):
            c = F.cfg(n)
            ips = [x.get("PublicIp") for x in c.get("NatGatewayAddresses", []) or [] if x.get("PublicIp")]
            self.add_node(nid, "nat-gateway", f"NAT · {', '.join(ips) or F.name(n)}", "network", n, account=n["account_id"],
                          region=n["region"], vpc=c.get("VpcId"), subnet=c.get("SubnetId"), short="NAT",
                          attrs={"account": F.acct_name(n["account_id"]), "EIP": ", ".join(ips), "type": c.get("ConnectivityType")})
        for eid, e in sorted(F.vpce.items()):
            c = F.cfg(e)
            subs = c.get("SubnetIds") or []
            self.add_node(eid, "vpc-endpoint", f"{eid} · {c.get('ServiceName', '').split('.')[-1]}", "network", e,
                          account=e["account_id"], region=e["region"], vpc=c.get("VpcId"),
                          subnet=subs[0] if subs and subs[0] in self.N else None, short=eid[:9],
                          attrs={"account": F.acct_name(e["account_id"]), "type": c.get("VpcEndpointType"),
                                 "service": c.get("ServiceName"), "private DNS": "on" if c.get("PrivateDnsEnabled") else "off",
                                 "security group": "; ".join(f"{F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in F.ingress(e)),
                                 "policy": "; ".join(pol.summarize_statement(s) for s in pol.parse_doc(c.get("PolicyDocument"))["Statement"])})
        for f in sorted(F.t("AWS::NetworkFirewall::Firewall"), key=lambda r: r["uid"]):
            subs = F.subnets_of(f)
            self.add_node(f"fw-{slug(f['name'])}", "network-firewall", f"Network Firewall · {F.name(f)}", "network", f,
                          account=f["account_id"], region=f["region"], vpc=F.vpc_of(f),
                          subnet=subs[0] if subs and subs[0] in self.N else None, short="firewall",
                          attrs={"account": F.acct_name(f["account_id"]), "policy": F.cfg(f).get("FirewallPolicyArn", "").split("/")[-1]})
        for lb in sorted(F.t("AWS::ElasticLoadBalancingV2::LoadBalancer"), key=lambda r: r["uid"]):
            c = F.cfg(lb)
            subs = F.subnets_of(lb)
            lis = [F.res[e["src_uid"]] for e in F.inn.get(lb["uid"], []) if e["rel"] == "listener_of"]
            self.add_node(f"lb-{lb['account_id']}-{slug(F.name(lb))}", "load-balancer", f"{c.get('Type', 'load').upper()[:3]} · {F.name(lb)}",
                          "network", lb, account=lb["account_id"], region=lb["region"], vpc=c.get("VpcId"),
                          subnet=subs[0] if subs and subs[0] in self.N else None, short=F.name(lb),
                          attrs={"account": F.acct_name(lb["account_id"]), "scheme": c.get("Scheme"),
                                 "listeners": ", ".join(f"{F.cfg(x).get('Port')}/{F.cfg(x).get('Protocol')}" for x in lis),
                                 "inbound": "; ".join(f"{F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in F.ingress(lb))},
                          detail=["; ".join(f"{F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in F.ingress(lb))])
        # EC2 instances, grouped when they share subnet, security groups, instance profile and target groups
        groups = defaultdict(list)
        for i in sorted(F.t("AWS::EC2::Instance"), key=lambda r: r["uid"]):
            c = F.cfg(i)
            prof = (c.get("IamInstanceProfile") or {}).get("Arn")
            tgs = tuple(sorted(e["src_uid"] for e in F.inn.get(i["uid"], []) if e["rel"] == "targets"))
            groups[(i["account_id"], c.get("SubnetId"), tuple(F.sgs_of(i)), prof, tgs)].append(i)
        for key, members in sorted(groups.items(), key=lambda kv: kv[1][0]["uid"]):
            first = members[0]
            c = F.cfg(first)
            names = [F.name(m) for m in members]
            prof = key[3]
            label = names[0] if len(names) == 1 else f"{join_list(names, 3)}"
            ips = [F.attr[m["uid"]].get("private_ip", [None])[0] for m in members]
            nid = first["primary_id"]
            ingress = F.ingress(first)
            self.add_node(nid, "ec2-instance", f"{label} · EC2", "network", first, account=first["account_id"],
                          region=first["region"], vpc=c.get("VpcId") if c.get("VpcId") in self.vpc_node else None,
                          subnet=c.get("SubnetId") if c.get("SubnetId") in self.N else None, short=names[0] if len(names) == 1 else f"{names[0]} +{len(names) - 1}",
                          attrs={"account": F.acct_name(first["account_id"]), "instances": ", ".join(names),
                                 "private IPs": ", ".join(filter(None, ips)), "type": c.get("InstanceType"),
                                 "public IP": c.get("PublicIpAddress"),
                                 "instance profile": prof.split("/")[-1] if prof else None,
                                 "SG": "; ".join(f"{F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in ingress),
                                 "IMDS": (c.get("MetadataOptions") or {}).get("HttpTokens"),
                                 "user data": "redacted in the inventory" if any(F.inv.redactions_for(m["uid"]) for m in members) else None},
                          detail=[join_list(names, 3), *(["instance profile: " + prof.split("/")[-1]] if prof else [])])
            for m in members:
                self.instance_group[m["uid"]] = nid

    def _tgt_word(self, t):
        F = self.F
        for p, w in (("igw-", "igw"), ("nat-", "nat"), ("tgw-", "tgw"), ("vpce-", "vpce"), ("pcx-", "peering"), ("eni-", "eni"),
                     ("vgw-", "vgw")):
            if t.startswith(p):
                r = F.pid.get(("*", t))
                return f"{w} {F.name(r)}" if r and F.name(r) != t else w
        return t

    # ------------------------------------------------------------------ data plane
    def build_data(self):
        F = self.F
        for rtype, ntype in sorted(DATA_TYPES.items()):
            for r in sorted(F.t(rtype), key=lambda x: x["uid"]):
                if r["capture_status"] != "recorded":
                    continue
                c = F.cfg(r)
                if rtype == "AWS::S3::Bucket":
                    tags = F.bucket_tags(r)
                    ol = F.supp(r, "s3:GetObjectLockConfiguration")
                    trails = [F.name(F.res[e["src_uid"]]) for e in F.inn.get(r["uid"], []) if e["rel"] == "delivers_to"]
                    attrs = {"account": F.acct_name(r["account_id"]), "class": tags.get("class") or tags.get("data-class"),
                             "encryption": F.bucket_encryption(r),
                             "protection": "Object Lock" if ol and (ol.get("ObjectLockConfiguration") or {}).get("ObjectLockEnabled") == "Enabled" else None,
                             "source": ", ".join(trails) or None,
                             "readers": join_list(sorted({F.name(F.res[e['src_uid']]) for e in F.inn.get(r['uid'], [])
                                                          if e['rel'] == 'data_access'})),
                             "outside": join_list(sorted({F.name(F.res[e['src_uid']]) + ': ' + ' + '.join(
                                 a.split(':')[-1] for a in (e['props'] or {}).get('actions', []))
                                 for e in F.inn.get(r['uid'], []) if e['rel'] == 'grants_access'}))}
                    det = [" · ".join(filter(None, [tags.get("class"), F.acct_name(r["account_id"]), attrs["protection"]]))]
                    nid = f"s3-{slug(r['name'])}"
                    self.add_node(nid, ntype, F.name(r), "data", r, account=r["account_id"], region=r["region"],
                                  short=F.name(r), attrs=attrs, detail=det)
                else:
                    subs = F.subnets_of(r)
                    enc = c.get("StorageEncrypted")
                    ing = F.ingress(r)
                    nid = f"{ntype.split('-')[0]}-{r['account_id']}-{slug(F.name(r))}"
                    self.add_node(nid, ntype, F.name(r), "data", r, account=r["account_id"], region=r["region"],
                                  vpc=F.vpc_of(r) if F.vpc_of(r) in self.vpc_node else None,
                                  subnet=subs[0] if subs and subs[0] in self.N else None, short=F.name(r),
                                  attrs={"account": F.acct_name(r["account_id"]), "engine": c.get("Engine"),
                                         "encryption": "none" if enc is False else ("on" if enc else None),
                                         "public": "yes" if c.get("PubliclyAccessible") else "no",
                                         "reach": "; ".join(f"{F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in ing)},
                                  detail=["; ".join(filter(None, ["unencrypted" if enc is False else None] +
                                                           [f"{F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in ing]))])

    # ------------------------------------------------------------------ outside parties (globe regions)
    RECON = {"OURS", "NAMED", "VENDOR", "CLOUD_RANGE", "SPECIAL", "UNIDENTIFIED"}

    def build_outside(self):
        F = self.F
        self.ext_region = {}                 # external principal uid -> region id
        # identity sources behind Identity Center (from the assignments' principal_source)
        for src, idcs in sorted(self.idps.items()):
            v = catalog.vendor_by_name(src)
            party = v["party"] if v else src.split()[0]
            rid = f"p-{slug(party)}"
            self.add_region(rid, party, v["label"] if v else party, "identity", "VENDOR" if v else "NAMED",
                            v["icon"] if v else "generic-app", v["connector"] if v else "none",
                            attrs={"type": "identity source of IAM Identity Center", "identifier": src,
                                   "gate": "? MFA at the identity source: not visible to the scanner"})
            for idc in sorted(idcs):
                self.add_edge("trust", rid, idc, "identity source (groups synced into Identity Center)",
                              gate={"state": "unknown", "text": f"MFA at {party}"}, trav=True, w=1.5)
                self.fp[rid].append((1, "identity source of Identity Center"))
            for a in sorted(F.t("AWS::SSO::Assignment"), key=lambda r: r["uid"]):
                if src in F.attr[a["uid"]].get("principal_source", []):
                    acct = F.cfg(a).get("AccountId")
                    pid = next((p for p in self.N if p.startswith(f"ps-{acct}-")), None)
                    pr = self.role_priv.get(pid, ("unknown", ""))[0]
                    self.fp[rid].append((PRIV_W[pr], f"{pr} assignment in {F.acct_name(acct)}"))
        # external AWS accounts referenced by trusts and grants
        ext = {}
        for e in F.edges:
            if e["rel"] in ("can_assume", "grants_access"):
                s = F.res.get(e["src_uid"])
                if s and s["resource_type"] == "AWS::Account" and s["primary_id"] not in F.accounts:
                    ext[s["uid"]] = s
        for uid, s in sorted(ext.items()):
            acct = s["primary_id"]
            nm = re.sub(r"\s*\(.*\)$", "", F.name(s)).strip()
            gap = next((g for g in F.gaps if g["kind"] == "foreign_reference" and g["subject"] == uid), None)
            rtxt = ((gap or {}).get("detail") or {}).get("recon")
            v = catalog.vendor_by_name(nm)
            if rtxt:
                rc = rtxt.split(":")[0].strip().upper().replace(" ", "_")
            elif v:
                rc = "VENDOR"
            elif nm and nm != acct:
                rc = "NAMED"
            else:
                rc = "UNIDENTIFIED"
            rc = rc if rc in self.RECON else "UNIDENTIFIED"
            rels = {e["rel"] for e in F.out.get(uid, [])}
            kind = "identity" if "can_assume" in rels else "data"
            named = nm and nm != acct
            party = v["party"] if v else (nm if named else "unidentified")
            label = v["label"] if v else (f"{nm} · {acct}" if named else acct)
            rid = f"p-{slug(v['party'] if v else (nm if named else acct))}"
            self.add_region(rid, party, label, kind, rc, v["icon"] if v else ("generic-app" if kind == "identity" else "account"),
                            v["connector"] if v else "none",
                            attrs={"type": "AWS account (outside the organization)", "identifier": acct,
                                   "recon": rtxt or ("vendor catalog" if v else None)})
            self.ext_region[uid] = rid
        # OIDC and non-Identity-Center SAML providers
        for p in sorted(F.t("AWS::IAM::OIDCProvider") + F.t("AWS::IAM::SAMLProvider"), key=lambda r: r["uid"]):
            if F.label_of(p["uid"], "managed_by:identity_center"):
                continue
            oidc = p["resource_type"] == "AWS::IAM::OIDCProvider"
            ident = F.cfg(p).get("Url") if oidc else F.name(p)
            v = catalog.vendor_by_oidc(ident) if oidc else catalog.vendor_by_name(ident)
            party = v["party"] if v else ident
            rid = f"p-{slug(party)}"
            self.add_region(rid, party, v["label"] if v else ident, "identity", "VENDOR" if v else "NAMED",
                            v["icon"] if v else "generic-app", v["connector"] if v else "none",
                            attrs={"type": "OIDC issuer" if oidc else "SAML IdP", "identifier": ident,
                                   "audiences": ", ".join(F.cfg(p).get("ClientIDList", []) or []) if oidc else None})
            self.fp[rid].append((1, "OIDC provider" if oidc else "SAML provider"))
            self.ext_region[p["uid"]] = rid
        # EIPs: where egress meets the internet (ours)
        for aid, e in sorted(F.eip.items()):
            ip = F.cfg(e).get("PublicIp")
            if not ip:
                continue
            rid = f"x-eip-{slug(ip)}"
            nat = next((n for n in F.nat.values() if ip in [x.get("PublicIp") for x in F.cfg(n).get("NatGatewayAddresses", []) or []]), None)
            self.add_region(rid, "this organization", f"EIP {ip}" + (" · egress NAT" if nat else ""), "network", "OURS", "eip",
                            attrs={"what": f"Elastic IP {F.name(e)}" + (f" of NAT {F.name(nat)}" if nat else ""),
                                   "account": F.acct_name(e["account_id"])})
            self.R[rid]["footprint_why"] = "where egress meets the internet"
            self.eip_region[ip] = rid

    def src_entity(self, s):
        """View id for the source of an inventory identity edge (region, node or account), or None."""
        if s is None:
            return None
        t = s["resource_type"]
        if s["uid"] in self.ext_region:
            return self.ext_region[s["uid"]]
        if t == "AWS::Organizations::Account":
            return s["primary_id"]
        if t in ("AWS::ServicePrincipal",) or F_is_idc_saml(self.F, s):
            return None
        return self.n_of(s["uid"])

    # ------------------------------------------------------------------ identity + data edges (from inventory edges)
    def build_identity_edges(self):
        F = self.F
        pins = defaultdict(set)
        for e in F.edges:
            rel, props = e["rel"], e["props"] or {}
            s, d = F.res.get(e["src_uid"]), F.res.get(e["dst_uid"])
            if rel == "can_assume" and d:
                dn = self.n_of(d["uid"])
                if not dn or dn.startswith("ps-"):
                    continue
                sn = self.src_entity(s)
                if not sn:
                    continue
                priv = self.role_priv.get(dn, ("unknown", ""))[0]
                gate, label, w = None, "can assume", 1.0
                st_keys = self._trust_keys(d, s)
                if sn in self.R and s["resource_type"] == "AWS::Account":
                    ext_id = props.get("external_id") if "external_id" in props else ("sts:ExternalId" in st_keys)
                    gate = {"state": "pass", "text": "ExternalId"} if ext_id else {"state": "fail", "text": "no ExternalId"}
                    label = "role trust"
                    w = 3.0 if ext_id else 1.0
                    self.fp[sn].append((PRIV_W[priv], f"trust to {F.name(d)} ({priv})"))
                    for de in F.out.get(d["uid"], []):
                        if de["rel"] == "data_access":
                            dp = F.actions_privilege((de["props"] or {}).get("actions", []))
                            self.fp[sn].append((PRIV_W[dp], f"{dp} of {F.name(F.res[de['dst_uid']])} via {F.name(d)}"))
                elif sn in self.R:     # OIDC / SAML provider
                    sub = any(k.endswith(":sub") for k in st_keys)
                    gate = {"state": "pass", "text": "sub claim pinned"} if sub else {"state": "fail", "text": "no sub claim"}
                    label = "OIDC" if s["resource_type"] == "AWS::IAM::OIDCProvider" else "SAML"
                    w = 3.0 if sub else 1.0
                    self.fp[sn].append((PRIV_W[priv], f"trust to {F.name(d)} ({priv})"))
                elif s["resource_type"] == "AWS::Organizations::Account":
                    default = s["primary_id"] == F.mgmt_account() and F.name(d) == "OrganizationAccountAccessRole"
                    label = f"{F.acct_name(s['primary_id'])} account trusted" + (" (Organizations default)" if default else "")
                    if not default and not props.get("conditions") and not st_keys:
                        gate = {"state": "fail", "text": "no condition"}
                elif props.get("fallback"):
                    label = "scanner fallback (read-only session policies)"
                    gate = {"state": "pass", "text": "session policies"}
                    w = 5.0
                else:
                    label = "can assume" + (f" ({props['via']})" if props.get("via") else "")
                    if props.get("via") and not st_keys:
                        gate = {"state": "fail", "text": "no condition"}
                layers = None if sn in self.R else (["identity", "accounts"] if sn in F.accounts else ["identity"])
                self.add_edge("trust", sn, dn, label, layers=layers, gate=gate, trav=True, w=w, priv=priv)
            elif rel == "can_pass_role":
                a, b = self.n_of(e["src_uid"]), self.n_of(e["dst_uid"])
                if a and b:
                    self.add_edge("trust", a, b, "iam:PassRole", trav=True, w=1.0, priv=self.role_priv.get(b, ("unknown",))[0])
            elif rel == "data_access":
                a, b = self.n_of(e["src_uid"]), self.n_of(e["dst_uid"])
                if a and b:
                    acts = props.get("actions", [])
                    pr = F.actions_privilege(acts)
                    self.add_edge("data_access", a, b, join_list(acts, 3), trav=True, w=1.0, priv=pr, write=pr != "read",
                                  consume=True)
            elif rel == "grants_access":
                a, b = self.src_entity(s), self.n_of(e["dst_uid"])
                if a and b:
                    acts = props.get("actions", [])
                    pr = F.actions_privilege(acts)
                    verbs = " + ".join(x.split(":")[-1].replace("Object", "") for x in acts)
                    self.add_edge("grant", a, b, f"bucket policy {verbs}", trav=True, w=1.0, priv=pr, write=pr != "read",
                                  gate={"state": "fail", "text": "write access"} if pr != "read" else None,
                                  constrained=props.get("constrained_by"))
                    if a in self.R:
                        self.fp[a].append((PRIV_W[pr], f"{pr} grant on {F.name(d)}"))
            elif rel == "uses_profile":
                inst = self.n_of(e["src_uid"])
                for pe in F.out.get(e["dst_uid"], []):
                    if pe["rel"] == "has_role":
                        rn = self.n_of(pe["dst_uid"])
                        if inst and rn:
                            pins[(rn, inst)].add(F.name(s))
            elif rel == "perimeter_allows" and s and d:
                b = self.n_of(d["uid"])
                if s["resource_type"] == "AWS::EC2::VPCEndpoint" and s["primary_id"] in self.N and b:
                    self.add_edge("endpoint", s["primary_id"], b, f"via {s['primary_id']} (perimeter {props.get('sid')})",
                                  layers=["network", "data", "resolver"])
                elif s["resource_type"] == "AWS::EC2::NatGateway" and b:
                    ip = str(props.get("value", "")).split("/")[0]
                    rid = self.eip_region.get(ip)
                    if rid:
                        self.add_edge("nat_egress", rid, b, f"SourceIp {ip} passes the perimeter",
                                      layers=["outside", "network", "data", "resolver"])
        for (rn, inst), names in sorted(pins.items()):
            self.add_edge("pin", rn, inst, f"{self.N[rn]['short']} is the instance profile of {join_list(sorted(names))}",
                          layers=["identity", "network"])
        for n in list(self.nodes):
            if n["type"] == "bucket-policy":
                b = f"s3-{n['id'][5:]}"
                if b in self.N:
                    self.add_edge("pin", n["id"], b, f"the {self.N[b]['name']} bucket and its bucket policy", layers=["data", "identity"])

    def _trust_keys(self, role, src):
        """Condition keys on the trust statements that name `src` (or any statement when it cannot be matched)."""
        F = self.F
        keys = []
        ident = []
        if src is not None:
            if src["resource_type"] in ("AWS::Account", "AWS::Organizations::Account"):
                ident = [src["primary_id"], f"arn:aws:iam::{src['primary_id']}:root"]
            else:
                ident = [src.get("arn") or "", src["primary_id"]]
        for st in F.trust_statements(role):
            p = st.get("Principal") or {}
            vals = pol.as_list(p.get("AWS")) + pol.as_list(p.get("Federated"))
            if not ident or any(v in ident or any(i and i in v for i in ident) for v in vals):
                keys += pol.cond_keys(st.get("Condition"))
        return keys

    # ------------------------------------------------------------------ on-prem
    def build_onprem(self):
        F = self.F
        cg = sorted(F.cgw.items())
        if not cg:
            self.onprem = {"id": "onprem", "name": "no on-prem link in the inventory", "cidrs": [], "icon": "datacenter-group",
                           "vpn": [], "future": True, "layers": ["outside", "network"], "recon_class": "NAMED", "attrs": {}}
            return
        if len(cg) > 1:
            self.notes.append(f"{len(cg)} customer gateways: only the first becomes `onprem`; the schema has one on-prem anchor")
        cid, c = cg[0]
        cc = F.cfg(c)
        vpns = sorted(v for v, r in F.vpn.items() if F.cfg(r).get("CustomerGatewayId") == cid)
        cidrs = set()
        for v in vpns:
            for r in F.cfg(F.vpn[v]).get("Routes", []) or []:
                if r.get("DestinationCidrBlock"):
                    cidrs.add(r["DestinationCidrBlock"])
            for aid, a in F.tgw_att.items():
                if F.cfg(a).get("ResourceType") == "vpn" and F.cfg(a).get("ResourceId") == v:
                    for rid in F.tgw_rt:
                        cidrs |= {x["dest"] for x in F.tgw_routes(rid) if x["att"] == aid and x["dest"] != "0.0.0.0/0"}
        ip = cc.get("IpAddress")
        dns = sorted(F.cfg(r).get("Name", "").rstrip(".") for r in F.t("AWS::Route53::RecordSet")
                     if ip and ip in [x.get("Value") for x in F.cfg(r).get("ResourceRecords", []) or []])
        oid = f"onprem-{slug(F.name(c))}"
        vl = []
        for v in vpns:
            tun = (F.cfg(F.vpn[v]).get("Options") or {}).get("TunnelOptions", []) or [None]
            vl.append({"id": f"{v}-link", "tunnels": len(tun), "to_node": v})
        self.onprem = {"id": oid, "name": F.name(c), "cidrs": sorted(cidrs), "icon": "datacenter-group", "vpn": vl,
                       "future": True, "layers": ["outside", "network"], "recon_class": "NAMED",
                       "attrs": {"type": "on-prem over Site-to-Site VPN", "range": ", ".join(sorted(cidrs)),
                                 "customer gateway": f"{cid} · {ip} · ASN {cc.get('BgpAsn')}", "device": cc.get("DeviceName"),
                                 "dns": ", ".join(f"{d} → {ip}" for d in dns) or None,
                                 "egress": "own internet egress not visible to the scanner"}}
        for v in vl:
            for t in range(v["tunnels"]):
                self.add_edge("vpn", oid, v["to_node"], f"Site-to-Site VPN · tunnel {t + 1} (IPsec)",
                              layers=["outside", "network"] + (["detail"] if t else []), eid=f"vpn--{oid}--{v['to_node']}--t{t + 1}",
                              tunnel=t + 1, trav=t == 0, w=1.0)

    # ------------------------------------------------------------------ network edges
    def build_network_edges(self):
        F = self.F
        for aid, a in sorted(F.tgw_att.items()):
            c = F.cfg(a)
            tid = c.get("TransitGatewayId")
            if tid not in self.N:
                continue
            to_att = [r for rid in sorted(F.tgw_rt) for r in F.tgw_routes(rid) if r["att"] == aid]
            if c.get("ResourceType") == "vpn":
                if c.get("ResourceId") in self.N:
                    self.add_edge("vpn", c["ResourceId"], tid, f"VPN attachment ({F.name(a)})", trav=True, both=True, w=1.0)
                continue
            if aid not in self.N:
                continue
            vid = c.get("ResourceId")
            own = F.vpc_cidrs(vid)
            fw = any(F.vpc_of(f) == vid for f in F.t("AWS::NetworkFirewall::Firewall"))
            unused = fw and all(any(covers(o, r["dest"]) for o in own) for r in to_att)
            vname = F.name(F.vpc.get(vid)) if F.vpc.get(vid) else vid
            if any(r["dest"] == "0.0.0.0/0" for r in to_att):
                self.add_edge("tgw_attachment", tid, aid, f"0.0.0.0/0 → {F.name(a)}", trav=True, both=True, w=1.0)
            else:
                self.add_edge("tgw_attachment", aid, tid, f"attachment · {vname}" + (": no route uses it" if unused else ""),
                              unused=unused, trav=True, both=True, w=1.0)
        for rid, rt in sorted(F.tgw_rt.items()):
            tid = F.cfg(rt).get("TransitGatewayId")
            rl = [{"dest": r["dest"], "target": F.name(F.tgw_att[r["att"]]) if r["att"] in F.tgw_att else r["att"]}
                  for r in F.tgw_routes(rid)]
            if tid in self.N:
                self.add_edge("route_assoc", rid, tid, "route table of the TGW", routes=rl)
            for aid in F.tgw_assoc(rid):
                a = F.tgw_att.get(aid)
                if not a:
                    continue
                tgt = aid if aid in self.N else (F.cfg(a).get("ResourceId") if F.cfg(a).get("ResourceId") in self.N else None)
                if tgt:
                    self.add_edge("route_assoc", rid, tgt, f"association · {F.name(a)}",
                                  routes=[x for x in rl if x["target"] == F.name(a)])
        for vid in sorted(self.vpc_node):
            vname = F.name(F.vpc[vid])
            subs_by_rt = defaultdict(list)
            for s in sorted(F.subnet):
                if F.cfg(F.subnet[s]).get("VpcId") == vid:
                    subs_by_rt[F.rt_of_subnet(s)].append(s)
            merged = defaultdict(list)
            for rt, subs in sorted(subs_by_rt.items(), key=lambda kv: str(kv[0])):
                if not rt:
                    continue
                hosts_att = [x for x, a in sorted(F.tgw_att.items()) if set(F.subnets_of(a)) & set(subs) and x in self.N]
                hosts_nat = [x for x, n in sorted(F.nat.items()) if F.cfg(n).get("SubnetId") in subs and x in self.N]
                for dest, tgt in F.routes(rt):
                    if tgt == "local" or tgt not in self.N:
                        continue
                    if tgt.startswith("tgw-"):
                        att = F.vpc_att(vid, tgt)
                        if att in self.N:
                            merged[(vid, att, "tgw_attachment", "")].append(dest)
                    elif tgt.startswith("igw-"):
                        for x in hosts_nat or [vid]:
                            merged[(x, tgt, "nat_egress" if hosts_nat else "internet", "")].append(dest)
                    elif tgt.startswith("nat-"):
                        for x in hosts_att or [vid]:
                            merged[(x, tgt, "nat_egress", "att" if hosts_att else "")].append(dest)
                    elif tgt.startswith("vpce-"):
                        merged[(vid, tgt, "endpoint", "")].append(dest)
            for (s, t, k, how), dests in sorted(merged.items()):
                ds = ", ".join(sorted(set(dests), key=lambda d: (net(d).prefixlen if net(d) else 99, d)))
                if k == "tgw_attachment":
                    lab = f"{vname} {ds} → tgw"
                elif k == "internet":
                    lab = f"{vname} {ds} → its own IGW"
                elif k == "nat_egress" and t.startswith("igw-"):
                    lab = "NAT → IGW"
                elif k == "nat_egress":
                    lab = f"{ds}: egress subnet → NAT" if how == "att" else f"{vname} {ds} → NAT"
                else:
                    lab = f"{vname} {ds} → {t}"
                self.add_edge(k, s, t, lab, trav=k in ("tgw_attachment",), both=True, w=1.0)
        for iid in sorted(x for x in F.igw if x in self.N):
            if any(t == iid for rt in F.rtb for _, t in F.routes(rt)):
                self.add_edge("internet", iid, WWW, f"{F.name(F.vpc[F.vpc_of(F.igw[iid])])} egress through its IGW")
        for nid, n in sorted(F.nat.items()):
            if nid not in self.N:
                continue
            igw, _ = F.route_target(F.rt_of_subnet(F.cfg(n).get("SubnetId")), "0.0.0.0/0")
            for x in F.cfg(n).get("NatGatewayAddresses", []) or []:
                rid = self.eip_region.get(x.get("PublicIp"))
                if igw in self.N and rid:
                    self.add_edge("nat_egress", igw, rid, f"egress IGW → internet as EIP {x.get('PublicIp')}")
        for eid, e in sorted(F.vpce.items()):
            if eid in self.N and F.cfg(e).get("VpcEndpointType") == "Interface":
                att = F.vpc_att(F.cfg(e).get("VpcId"))
                if att in self.N:
                    self.add_edge("endpoint", att, eid, f"endpoint path → {eid}", trav=False)
        # internal reach into data stores (security group admits private ranges that route here over the TGW)
        for n in [x for x in self.nodes if x["plane"] == "data" and x.get("vpc")]:
            r = F.res[next(u for u, v in self.uid2n.items() if v == n["id"])]
            vid = n["vpc"]
            att = F.vpc_att(vid)
            if att not in self.N:
                continue
            dst = (F.vpc_cidrs(vid) or [None])[0]
            for rule in F.ingress(r):
                if not rule["cidr"] or not is_private(rule["cidr"]):
                    continue
                srcs = []
                for oid, oa in sorted(F.tgw_att.items()):
                    if oid == att:
                        continue
                    oc = F.cfg(oa)
                    cids = F.vpc_cidrs(oc.get("ResourceId")) if oc.get("ResourceType") == "vpc" else \
                        (self.onprem["cidrs"] if oc.get("ResourceType") == "vpn" else [])
                    if any(covers(rule["cidr"], c) for c in cids) and F.tgw_forward(oid, dst)[0] == att:
                        srcs.append("on-prem" if oc.get("ResourceType") == "vpn" else
                                    (F.name(F.vpc.get(oc.get("ResourceId"))) if F.vpc.get(oc.get("ResourceId")) else oid))
                if srcs:
                    self.add_edge("data_access", att, n["id"], f"{F.port_text(rule)} ← {rule['cidr']} ({join_list(srcs, 5)} via the TGW)",
                                  layers=["network", "data"], trav=True, w=1.0, priv="network")

    # ------------------------------------------------------------------ internet exposure and latent rules
    def build_exposure(self):
        F = self.F
        igw_counted = set()
        for n in list(self.nodes):
            if n["type"] not in ("ec2-instance", "load-balancer", "rds-instance"):
                continue
            uid = next((u for u, v in sorted(self.uid2n.items()) if v == n["id"]), None)
            if not uid:
                continue
            r = F.res[uid]
            c = F.cfg(r)
            rules = [x for x in F.ingress(r) if x["cidr"] and not is_private(x["cidr"])]
            if not rules:
                continue
            subs = F.subnets_of(r)
            pub = [s for s in subs if F.subnet_public(s)]
            facing = (c.get("Scheme") == "internet-facing") or bool(c.get("PublicIpAddress")) or bool(c.get("PubliclyAccessible"))
            reachable = bool(pub) and facing
            igw = F.route_target(F.rt_of_subnet(pub[0]), "0.0.0.0/0")[0] if pub else None
            by_cidr = defaultdict(list)
            for x in rules:
                by_cidr[x["cidr"]].append(F.port_text(x))
            for cidr, ports in sorted(by_cidr.items()):
                pt = ", ".join(sorted(set(ports)))
                if cidr in ("0.0.0.0/0", "::/0"):
                    rid = "x-any"
                    self.add_region(rid, "Internet", "any address · 0.0.0.0/0 inbound", "network", "SPECIAL", "internet",
                                    attrs={"what": "any public address"})
                else:
                    rc, desc = F.classify_ip(cidr)
                    rid = f"x-{slug(cidr)}"
                    party = desc.split(" (")[0] if rc == "CLOUD_RANGE" else ("documentation range" if rc == "SPECIAL" else "unidentified range")
                    self.add_region(rid, party, cidr, "network", rc, "globe", attrs={"range": cidr, "recon": desc})
                if reachable:
                    if rid == "x-any" and igw in self.N:
                        self.add_edge("internet", rid, igw, f"internet → {self.N[igw]['short']} (0.0.0.0/0 inbound)",
                                      gate={"state": "fail", "text": "exposed now"}, trav=True, w=1.0)
                        self.add_edge("internet", igw, n["id"], f"internet → {n['short']} ({pt})",
                                      gate={"state": "fail", "text": "exposed now"}, trav=True, w=1.0)
                        if igw not in igw_counted:
                            igw_counted.add(igw)
                            self.fp[rid].append((1, f"route 0.0.0.0/0 → {self.N[igw]['short']}"))
                    else:
                        web = all(re.match(r"^(443|80)/tcp$", p) for p in ports)
                        self.add_edge("internet", rid, n["id"], pt, gate={"state": "pass" if web else "fail",
                                                                          "text": f"{pt} only" if web else f"{pt} exposed"},
                                      trav=True, w=1.0)
                    self.fp[rid].append((1, f"SG rule {pt} on {n['short']}"))
                    n["attrs"]["exposure"] = "exposed now: a route and a rule both exist"
                else:
                    self.add_edge("latent", rid, n["id"], f"{pt} allow rule, no route in")
                    self.fp[rid].append((1, f"latent SG rule {pt} on {n['short']}"))
                    n["attrs"]["exposure"] = "latent: an allow rule exists but no route brings traffic in"

    # ------------------------------------------------------------------ DNS
    def build_dns(self):
        F = self.F
        cgw_ips = {F.cfg(c).get("IpAddress") for c in F.cgw.values()}
        for rec in sorted(F.t("AWS::Route53::RecordSet"), key=lambda r: r["uid"]):
            if "aws_managed" in F.labels.get(rec["uid"], ()):
                continue
            c = F.cfg(rec)
            zone = next((self.n_of(e["dst_uid"]) for e in F.out.get(rec["uid"], []) if e["rel"] == "in_zone"), None)
            if not zone:
                continue
            name = c.get("Name", "").rstrip(".").replace("\\052", "*")
            typ = c.get("Type")
            for e in F.out.get(rec["uid"], []):
                if e["rel"] == "dns_alias":
                    tn = self.n_of(e["dst_uid"])
                    if tn:
                        self.add_edge("dns", zone, tn, f"{typ} {name} → {self.N[tn]['short']}", layers=["network", "detail"])
                elif e["rel"] == "dns_points_to":
                    p = e["props"] or {}
                    ip = p.get("ip") or F.name(F.res.get(e["dst_uid"]))
                    dangling = e.get("dst_class") == "dangling"
                    rng = p.get("range")
                    rc, desc = ("CLOUD_RANGE", rng) if rng else F.classify_ip(ip)
                    party = ("AWS " + rng.split(" (")[0]) if rng else desc
                    rid = f"d-{slug(name)}"
                    self.add_region(rid, party, f"{name} → {ip}" + (" (dangling)" if dangling else ""), "recon", rc, "hosted-zone",
                                    attrs={"record": f"{name} {typ} → {ip}", "recon": desc,
                                           "evidence": f"dangling: searched {p.get('searched')}" if dangling else None})
                    self.add_edge("dns", zone, rid, f"{typ} {name} → {ip}" + (" (dangling)" if dangling else ""))
                    self.fp[rid].append((1, "dangling DNS record" if dangling else f"{typ} record"))
            for v in [x.get("Value", "") for x in c.get("ResourceRecords", []) or []]:
                if typ in ("CNAME", "MX"):
                    vend = catalog.vendor_by_dns(v)
                    host = v.split()[-1].rstrip(".")
                    if vend:
                        rid = f"d-{slug(vend['party'])}"
                        self.add_region(rid, vend["party"], f"{vend['label']} ({name} {typ})", "recon", "VENDOR", vend["icon"],
                                        vend["connector"], attrs={"record": f"{name} {typ} → {host}", "evidence": "vendor catalog"})
                    else:
                        rid = f"d-{slug(host)}"
                        self.add_region(rid, host, f"{host} ({name} {typ})", "recon", "UNIDENTIFIED", "hosted-zone",
                                        attrs={"record": f"{name} {typ} → {host}"})
                    self.add_edge("dns", zone, rid, f"{typ} {name} → {host}")
                    self.fp[rid].append((1, f"{typ} record"))
                elif typ == "A" and v in cgw_ips and self.onprem:
                    self.add_edge("dns", zone, self.onprem["id"], f"A {name} → {v} (customer gateway)", layers=["outside", "recon"])
                elif typ == "A" and v in self.eip_region:
                    self.add_edge("dns", zone, self.eip_region[v], f"A {name} → {v}", layers=["outside", "recon"])
        for z in F.t("AWS::Route53::HostedZone"):
            zn = self.n_of(z["uid"])
            for e in F.out.get(z["uid"], []):
                if e["rel"] == "associated_with" and self.n_of(e["dst_uid"]) and zn:
                    self.add_edge("dns", zn, self.n_of(e["dst_uid"]), f"private zone {F.name(z)} associated", layers=["network", "detail"])

    def finalize_regions(self):
        for r in self.regions:
            items = self.fp.get(r["id"], [])
            r["footprint"] = sum(w for w, _ in items)
            if items:
                r["footprint_why"] = " + ".join(f"{why} ({w})" for w, why in items)
            elif not r["footprint_why"]:
                r["footprint_why"] = "no scanned relationship"

    # ------------------------------------------------------------------ scan block + coverage
    def build_scan(self):
        F = self.F
        s = F.scan
        fb = []
        for p in F.fallback_paths:
            if True:
                g = next((g for g in F.gaps if g["kind"] == "partial_capture" and g["account_id"] == p["account_id"]
                          and g["subject"].endswith("|*|*")), None)
                det = (g or {}).get("detail") or {}
                fb.append({"account_id": p["account_id"], "role": p["role_arn"].split("/")[-1],
                           "session_policy": " + ".join(det.get("session_policies", [])) or (p["session_policy_sha256"] or "none"),
                           "reason": f"{det.get('reason', p['method'])}: read through {p['role_arn'].split('/')[-1]}"
                                     + (" downscoped by session policies" if det.get("session_policies") else "")})
        ds = [{"name": "cloudmap vendor catalog (built in)", "date": catalog.CATALOG_VERSION}]
        if F.ip_ranges:
            ds.insert(0, {"name": "ip-ranges.json", "date": F.ip_ranges["date"]})
        ts = re.sub(r"[^0-9]", "", s.get("finished_at") or s.get("started_at") or "")
        disp = F.meta.get("view_scan_id") or (f"scan-{ts[:8]}-{ts[8:12]}" if len(ts) >= 12 else s["scan_id"])
        self.scan = {"org_id": F.org_id(), "scan_id": disp, "inventory_scan_id": s["scan_id"],
                     "scanned_at": s.get("finished_at") or s.get("started_at") or "",
                     "inventory_sha256": s.get("content_sha256") or "", "partition": s.get("partition") or "aws",
                     "regions_read": s["regions_read"], "regions_unknown": s["regions_not_read"],
                     "accounts_scanned": s["accounts_scanned"], "accounts_total": s["accounts_total"],
                     "recon": {"tier": "0a", "non_aws_requests": F.egress_events, "datasets": ds},
                     "fallback_roles": fb, "edge_ops": F.edge_ops}

    def build_coverage(self):
        F = self.F
        cov = []
        s = F.scan
        cov.append({"scope": "organization", "status": "ok" if s["accounts_scanned"] == s["accounts_total"] else "partial",
                    "reason": "accounts reached", "detail": f"{s['accounts_scanned']} of {s['accounts_total']} accounts scanned",
                    "ref": self.root})
        groups = defaultdict(list)
        for a in self.account_order():
            acc = F.accounts[a]
            groups[tuple(acc.get("regions_read", []))].append(a)
        total = len(s["regions_read"]) + len(s["regions_not_read"])
        for rr, accts in sorted(groups.items(), key=lambda kv: kv[1][0]):
            nmiss = total - len(rr)
            mg = [a for a in accts if F.accounts[a]["is_management"]]
            for part, label, ref in ((mg, "management", mg[0] if mg else None), ([a for a in accts if a not in mg], "member accounts", None)):
                if not part:
                    continue
                scope = f"regions · {F.acct_name(part[0])} {part[0]}" if len(part) == 1 else f"regions · {len(part)} {label}"
                c = {"scope": scope, "status": "ok" if nmiss == 0 else "partial", "reason": "regions_read",
                     "detail": f"{len(rr)} of {total} enabled regions read ({', '.join(rr)})" +
                               (f"; the other {nmiss} are unknown, not assumed empty" if nmiss else "")}
                if len(part) == 1:
                    c["ref"] = part[0]
                cov.append(c)
        for a in F.attempts:
            if a["status"] in ("not_enabled", "access_denied", "error", "throttled", "opted_out"):
                st = {"not_enabled": "not_enabled", "access_denied": "denied"}.get(a["status"], "unknown")
                svc = a["collector"]
                cov.append({"scope": f"{svc} · {F.acct_name(a['account_id'])} {a['region']}", "status": st,
                            "reason": (a.get("error_code") or a["status"]) + f" ({a['resource_type']})",
                            "detail": f"{a['resource_type']} in {F.acct_name(a['account_id'])} ({a['account_id']}) {a['region']}: "
                                      + {"not_enabled": "the service returned nothing: not enabled",
                                         "denied": "the scanner role was denied; data not imported"}.get(st, a["status"]),
                            "ref": a["account_id"]})
        for g in F.gaps:
            d = g.get("detail") or {}
            if g["kind"] == "partial_capture" and g["subject"].endswith("|*|*"):
                cov.append({"scope": f"{F.acct_name(g['account_id'])} {g['account_id']}", "status": "partial",
                            "reason": d.get("reason", "partial capture"),
                            "detail": f"read through {str(d.get('role', '')).split('/')[-1]}" +
                                      (f" with session policies {' + '.join(p.split('/')[-1] for p in d.get('session_policies', []))}"
                                       if d.get("session_policies") else ""), "ref": g["account_id"]})
            elif g["kind"] == "unresolved_reference":
                cov.append({"scope": f"reference · {g['resource_type']}", "status": "unknown",
                            "reason": d.get("reason", "unresolved reference"),
                            "detail": f"{g['subject'].split('|')[-1][:80]}: {d.get('reason', '')}", "ref": g["account_id"]})
        part = defaultdict(list)
        for g in F.gaps:
            if g["kind"] == "partial_capture" and not g["subject"].endswith("|*|*"):
                part[g["account_id"]].append(g["subject"].split("|")[0])
        for acct, types in sorted(part.items()):
            cov.append({"scope": f"partial capture · {F.acct_name(acct)} {acct}", "status": "partial", "reason": "partial_capture",
                        "detail": f"{len(types)} resources captured without every detail call: " +
                                  ", ".join(f"{t} ×{types.count(t)}" for t in sorted(set(types))), "ref": acct})
        for a in F.access_path:
            if a["status"] not in ("ok", None):
                cov.append({"scope": f"{F.acct_name(a['account_id'])} {a['account_id']}", "status": "denied",
                            "reason": a.get("gap_kind") or a["status"],
                            "detail": f"access role {str(a['role_arn']).split('/')[-1]}: {a.get('error_code') or a['status']}",
                            "ref": a["account_id"]})
        for r in self.regions:
            if r["kind"] == "identity" and "identity source" in str(r["attrs"].get("type", "")):
                cov.append({"scope": f"{r['party']} MFA policy", "status": "unknown", "reason": "outside AWS",
                            "detail": f"MFA enforcement at {r['party']} is not visible to the scanner", "ref": r["id"]})
        if self.onprem and self.onprem["vpn"]:
            cov.append({"scope": f"{self.onprem['name']} egress", "status": "unknown", "reason": "outside AWS",
                        "detail": f"{self.onprem['name']}'s own internet egress is not visible to the scanner", "ref": self.onprem["id"]})
        cov.append({"scope": "recon", "status": "ok", "reason": "offline datasets",
                    "detail": f"tier 0a · {F.egress_events} non-AWS requests · " +
                              ", ".join(f"{d['name']} {d['date']}" for d in self.scan["recon"]["datasets"])})
        self.coverage = cov


def F_is_idc_saml(F, s):
    return s["resource_type"] == "AWS::IAM::SAMLProvider" and bool(F.label_of(s["uid"], "managed_by:identity_center"))


# ====================================================================== paths
def build_paths(B):
    adj = defaultdict(list)
    for e in B.edges:
        m = B.emeta.get(e["id"], {})
        if not m.get("trav"):
            continue
        w = m.get("w", 1.0)
        adj[e["from"]].append((e["to"], e["id"], w, "fwd", bool(m.get("write"))))
        if m.get("both"):
            adj[e["to"]].append((e["from"], e["id"], w, "rev", False))
        if m.get("consume"):
            adj[e["to"]].append((e["from"], e["id"], 2.0, "consume", False))
    outside = set(B.R) | {WWW} | ({B.onprem["id"]} if B.onprem else set())
    sources = [r["id"] for r in B.regions if r["kind"] != "recon" and r["recon_class"] != "OURS"]
    if B.onprem and B.onprem["vpn"]:
        sources.append(B.onprem["id"])
    admin = {n for n, p in B.role_priv.items() if p[0] == "admin"}
    jewels = {n["id"] for n in B.nodes if n["plane"] == "data"}
    fby = defaultdict(list)
    for f in B.findings:
        fby[f["node"]].append(f)
    cands = []
    for src in sorted(sources):
        dist = {(src, False): 0.0}
        prev = {}
        pq = [(0.0, src, False)]
        targets = {}
        while pq:
            d, u, wr = heapq.heappop(pq)
            if d > dist.get((u, wr), 1e9):
                continue
            for v, eid, w, mode, wflag in sorted(adj.get(u, [])):
                if v in outside:
                    continue
                if mode == "consume" and not wr:
                    continue
                nwr = wflag if mode == "fwd" else False
                nd = d + w
                if nd < dist.get((v, nwr), 1e9):
                    dist[(v, nwr)] = nd
                    prev[(v, nwr)] = ((u, wr), eid, mode)
                    heapq.heappush(pq, (nd, v, nwr))
                    kind = "admin" if v in admin else ("jewel" if v in jewels else ("consumer" if mode == "consume" else None))
                    if kind and (v not in targets or nd < targets[v][0]):
                        targets[v] = (nd, (v, nwr), kind)
        for t, (d, st, kind) in sorted(targets.items()):
            steps, eids = [], []
            cur = st
            while cur in prev:
                p, eid, _ = prev[cur]
                steps.append(cur[0])
                eids.append(eid)
                cur = p
            steps.append(src)
            steps.reverse()
            eids.reverse()
            cands.append({"src": src, "target": t, "kind": kind, "steps": steps, "edges": eids, "cost": d})
    rank = {"admin": 3, "consumer": 2.5, "jewel": 2}
    keep = []
    for c in cands:
        if c["kind"] != "admin" and any(s in admin for s in c["steps"][1:-1]):
            continue
        if any(o is not c and o["src"] == c["src"] and len(o["steps"]) > len(c["steps"]) and o["steps"][:len(c["steps"])] == c["steps"]
               and rank[o["kind"]] >= rank[c["kind"]] for o in cands):
            continue
        gates = [B.E[e].get("gate", {}).get("state") for e in c["edges"]]
        fs = [f for s in c["steps"] for f in fby.get(s, [])]
        if not fs and not any(g in ("fail", "unknown") for g in gates):
            continue
        c["findings"] = fs
        keep.append(c)
    # merge fan-outs: same source and same steps up to the last one
    groups = defaultdict(list)
    for c in keep:
        groups[(c["src"], tuple(c["steps"][:-1]), c["kind"])].append(c)
    out = []
    used_ids = set()
    for (src, pre, kind), cs in sorted(groups.items()):
        cs.sort(key=lambda c: c["target"])
        steps = list(pre) + [c["target"] for c in cs]
        eids = []
        for c in cs:
            for e in c["edges"]:
                if e not in eids:
                    eids.append(e)
        fs = {f["id"]: f for c in cs for f in c["findings"]}
        sev = max((f["severity"] for f in fs.values()), key=lambda s: SEV_RANK[s], default="medium")
        sl = B.R[src]["label"] if src in B.R else B.onprem["name"]
        sparty = B.R[src]["party"] if src in B.R else B.onprem["name"]
        if sparty in ("unidentified",):
            sparty = sl
        tnodes = [B.N[c["target"]] for c in cs]
        if kind == "admin":
            accts = sorted({B.F.acct_name(n.get("account")) for n in tnodes})
            what = f"admin in {len(accts)} accounts" if len(accts) > 1 else f"admin over {accts[0]}"
            if len(tnodes) == 1 and tnodes[0]["type"] == "iam-role":
                what += f" ({tnodes[0]['short']})"
        elif kind == "consumer":
            what = f"writes data {tnodes[0]['short']} consumes"
        else:
            what = join_list([n["short"] for n in tnodes], 3)
        title = f"{sl if src in B.R and B.R[src]['recon_class'] in ('UNIDENTIFIED', 'NAMED') else sparty} → {what}"
        pid = "P-" + slug(sparty).upper() + "-" + ("ADMIN" if kind == "admin" else slug(tnodes[0]["short"]).upper())
        base, k = pid, 2
        while pid in used_ids:
            pid, k = f"{base}-{k}", k + 1
        used_ids.add(pid)
        hops = [B.E[e].get("label", B.E[e]["kind"]) for e in eids]
        story = f"{sl}: " + " → ".join(hops) + "."
        if fs:
            story += " (" + ", ".join(sorted(fs)) + ")"
        out.append({"id": pid, "severity": sev, "title": title, "steps": steps, "edges": eids, "story": story})
    out.sort(key=lambda p: (-SEV_RANK[p["severity"]], p["id"]))
    return out


# ====================================================================== matrix
def build_matrix(B):
    F = B.F
    rows, cols, cells = [], [], {}
    for r in sorted([r for r in B.regions if r["kind"] != "recon" and r["recon_class"] != "OURS" and r["footprint"] > 0],
                    key=lambda r: (-r["footprint"], r["label"])):
        rows.append({"id": f"m-{r['id']}", "label": r["label"].split(" · ")[0], "kind": "party", "ref": r["id"],
                     "recon_class": r["recon_class"]})
    if B.onprem and B.onprem["vpn"]:
        rows.append({"id": f"m-{B.onprem['id']}", "label": B.onprem["name"], "kind": "party", "ref": B.onprem["id"],
                     "recon_class": B.onprem.get("recon_class", "NAMED")})
    for n in B.nodes:
        if n["type"] in ("sso-group", "sso-user"):
            rows.append({"id": f"m-{n['id']}", "label": n["short"], "kind": "principal", "ref": n["id"]})
    for e in B.edges:
        if e["kind"] == "trust" and e["from"] in B.R and (e.get("gate") or {}).get("state") == "fail" and \
                not any(r["ref"] == e["to"] for r in rows):
            n = B.N[e["to"]]
            rows.append({"id": f"m-{n['id']}", "label": f"{n['short']} · {F.acct_name(n['account'])}", "kind": "principal", "ref": n["id"]})
    for n in B.nodes:
        if n["type"] in ("ec2-instance", "lambda-function"):
            rows.append({"id": f"m-{n['id']}", "label": f"{n['short']} · {F.acct_name(n['account'])}", "kind": "workload", "ref": n["id"]})
    for a in B.org["accounts"]:
        cols.append({"id": f"c-{a['id']}", "label": a["name"], "kind": "account", "ref": a["id"], "ou": a["ou"]})
    jew = sorted([n for n in B.nodes if n["plane"] == "data"], key=lambda n: (n["type"] != "rds-instance", n["short"]))
    for n in jew:
        cols.append({"id": f"c-{n['id']}", "label": n["short"], "kind": "jewel", "ref": n["id"]})
    colid = {c["ref"]: c["id"] for c in cols}
    jew_by_acct = defaultdict(list)
    for n in jew:
        jew_by_acct[n.get("account")].append(n["id"])
    perim_dec = {}
    for d in B.decisions:
        if d.get("_bucket"):
            perim_dec[d["_bucket"]] = d
    org_read = _org_read_buckets(B)
    TAG = {"admin": ("ADM", "admin"), "write": ("WRT", "write"), "read": ("RD", "read"), "unknown": ("RD", "read (policy not read)"),
           "network": ("NET", "network reach"), "code": ("CODE", "code execution (writes what a workload consumes)")}
    PRI = {"ADM": 5, "CODE": 4, "WRT": 3, "RD": 2, "NET": 1}
    VPRI = {"allow": 3, "conditional": 2, "deny": 1, "none": 0}

    def put(row, ref, verdict, tag=None, glyph=None, note=None, decision=None, severity=None):
        if ref not in colid:
            return
        key = (row["id"], colid[ref])
        c = {"row": row["id"], "col": colid[ref], "verdict": verdict, "paths": []}
        if tag:
            c["tag"], c["note"] = TAG[tag][0], note or TAG[tag][1]
        if glyph:
            c["glyph"] = glyph
            if note:
                c["note"] = note
        if decision:
            c["decision"] = decision
        if severity:
            c["severity"] = severity
        old = cells.get(key)
        if old:
            better = (VPRI[c["verdict"]], PRI.get(c.get("tag"), 0)) > (VPRI[old["verdict"]], PRI.get(old.get("tag"), 0))
            if not better:
                return
        cells[key] = c

    for row in rows:
        ref = row["ref"]
        # identity reach
        seen, stack = {ref}, [ref]
        while stack:
            u = stack.pop()
            for e in B.edges:
                if e["from"] == u and e["kind"] in ("trust", "sso_assignment", "hierarchy") and B.emeta.get(e["id"], {}).get("trav") \
                        and e["to"] not in seen and e["to"] in B.N:
                    seen.add(e["to"])
                    stack.append(e["to"])
        prin = [x for x in seen if x in B.role_priv]
        if row["kind"] == "workload":
            prin += [e["from"] for e in B.edges if e["kind"] == "pin" and e["to"] == ref and e["from"] in B.role_priv]
        for p in sorted(set(prin)):
            pr = B.role_priv[p][0]
            acct = B.N[p].get("account")
            put(row, acct, "allow", pr if pr in TAG else "read")
            if pr == "admin":
                for j in jew_by_acct.get(acct, []):
                    put(row, j, "allow", "admin")
            for e in B.edges:
                if e["from"] == p and e["kind"] == "data_access" and e["to"] in colid:
                    _data_cell(B, put, row, e["to"], B.emeta[e["id"]].get("priv", "read"), perim_dec)
            if pr in ("admin", "write") and acct in F.accounts:
                for b in org_read:
                    if B.N[b].get("account") != acct:
                        _data_cell(B, put, row, b, "read", perim_dec)
        for x in sorted(seen - set(prin) - {ref}):
            a = B.N[x].get("account")
            if a and a in colid:
                put(row, a, "none", glyph="transit", note=f"via {B.N[x]['short']}")
        # grants (resource policies) and what consumes the written data
        for e in B.edges:
            if e["from"] == ref and e["kind"] == "grant":
                pr = B.emeta[e["id"]].get("priv", "read")
                cons = B.emeta[e["id"]].get("constrained")
                v = "conditional" if cons else "allow"
                note = (TAG[pr if pr in TAG else "read"][1]) + (" · dormant behind the perimeter" if cons else "")
                put(row, e["to"], v, pr if pr in TAG else "read", note=note)
                put(row, B.N[e["to"]].get("account"), v, pr if pr in TAG else "read", note=note)
                if pr != "read":
                    for de in B.edges:
                        if de["kind"] == "data_access" and de["to"] == e["to"] and de["from"] in B.role_priv:
                            for pe in B.edges:
                                if pe["kind"] == "pin" and pe["from"] == de["from"]:
                                    put(row, B.N[pe["to"]].get("account"), v, "code")
        # network reach
        if row["kind"] == "workload":
            put(row, B.N[ref].get("account"), "none", glyph="home",
                severity="high" if B.N[ref].get("account") == F.mgmt_account() else None)
        for e in B.edges:
            if e["from"] == ref and e["kind"] == "internet":
                tgt = e["to"]
                nxt = [x["to"] for x in B.edges if x["from"] == tgt and x["kind"] == "internet" and x["to"] != WWW] if tgt in F.igw else [tgt]
                for t in nxt:
                    put(row, B.N[t].get("account"), "allow", "network")
            if e["from"] == ref and e["kind"] == "latent":
                sev = max((f["severity"] for f in B.findings if f["node"] == e["to"] and f.get("region") == ref),
                          key=lambda s: SEV_RANK[s], default=None)
                put(row, B.N[e["to"]].get("account"), "none", glyph="latent", severity=sev)
        for acct, how, jl in _network_reach(B, ref):
            if how == "transit":
                put(row, acct, "none", glyph="transit", note="via TGW")
            else:
                put(row, acct, "allow", "network")
            for j in jl:
                put(row, j, "allow", "network")
        if ref == (B.onprem or {}).get("id") or row["kind"] == "party":
            for b, d in sorted(perim_dec.items()):
                if ref in d["sets"].get("unknown", []):
                    put(row, b, "none", glyph="unknown", note="egress undeclared", decision=d["id"])
    # paths, severities, findings and lenses
    for c in cells.values():
        row = next(r for r in rows if r["id"] == c["row"])
        col = next(x for x in cols if x["id"] == c["col"])
        for p in B.paths:
            if p["steps"][0] != row["ref"]:
                continue
            hit = col["ref"] in p["steps"] or (col["kind"] == "account" and
                                               any(B.N.get(s, {}).get("account") == col["ref"] and s in B.role_priv | {n["id"]: 0 for n in jew}
                                                   for s in p["steps"][1:]))
            if hit and c["verdict"] != "none":
                c["paths"].append(p["id"])
                if SEV_RANK[p["severity"]] > SEV_RANK.get(c.get("severity"), 0):
                    c["severity"] = p["severity"]
    for row in rows:
        fs = [f["id"] for f in B.findings if f["node"] == row["ref"] or f.get("region") == row["ref"]]
        for p in B.paths:
            if p["steps"][0] == row["ref"]:
                fs += [f["id"] for f in B.findings if f["node"] in p["steps"]]
        row["findings"] = list(dict.fromkeys(fs))
        lens = {}
        for d in B.decisions:
            for k in ("satisfies", "does_not", "unknown", "not_bound"):
                if row["ref"] in d["sets"].get(k, []):
                    lens[d["id"]] = k
        if lens:
            row["decision_lens"] = lens
    order = {c["id"]: i for i, c in enumerate(cols)}
    rorder = {r["id"]: i for i, r in enumerate(rows)}
    return {"rows": rows, "cols": cols,
            "cells": sorted(cells.values(), key=lambda c: (rorder[c["row"]], order[c["col"]]))}


def _data_cell(B, put, row, b, pr, perim_dec):
    d = perim_dec.get(b)
    tag = pr if pr in ("admin", "write", "read") else "read"
    if d:
        put(row, b, "conditional", tag, note=f"{tag} · network-conditioned", decision=d["id"])
    else:
        put(row, b, "allow", tag)
        put(row, B.N[b].get("account"), "allow", tag)


def _org_read_buckets(B):
    F = B.F
    out = []
    for n in B.nodes:
        if n["type"] != "s3-bucket":
            continue
        r = F.res[next(u for u, v in B.uid2n.items() if v == n["id"])]
        doc = F.bucket_policy(r)
        for st in (doc or {}).get("Statement", []):
            cond = st.get("Condition") or {}
            if st.get("Effect") == "Allow" and st.get("Principal") in ("*", {"AWS": "*"}) and \
                    any(F.org_id() in pol.as_list(v.get("aws:PrincipalOrgID")) for v in cond.values()):
                out.append(n["id"])
                break
    return sorted(set(out))


def _network_reach(B, ref):
    """[(account, 'net'|'transit', [jewel ids])] reached over the transit gateway from a workload node or on-prem."""
    F = B.F
    out = []
    entry = []
    if B.onprem and ref == B.onprem["id"]:
        for v in B.onprem["vpn"]:
            for aid, a in F.tgw_att.items():
                if F.cfg(a).get("ResourceType") == "vpn" and F.cfg(a).get("ResourceId") == v["to_node"]:
                    entry.append((aid, B.onprem["cidrs"], None))
    elif ref in B.N and B.N[ref]["type"] in ("ec2-instance",) and B.N[ref].get("subnet"):
        sub = B.N[ref]["subnet"]
        rt = F.rt_of_subnet(sub)
        vid = B.N[ref].get("vpc")
        for vv in sorted(F.vpc):
            if vv == vid:
                continue
            for c in F.vpc_cidrs(vv):
                tgt, _ = F.route_target(rt, c) if rt else (None, None)
                if tgt and tgt.startswith("tgw-") and F.vpc_att(vid, tgt):
                    entry.append((F.vpc_att(vid, tgt), [F.cfg(F.subnet[sub]).get("CidrBlock")], vv))
        # same-VPC data stores
        for e in B.edges:
            pass
        for n in B.nodes:
            if n["plane"] == "data" and n.get("vpc") == vid:
                r = F.res[next(u for u, v in B.uid2n.items() if v == n["id"])]
                src = F.cfg(F.subnet[sub]).get("CidrBlock")
                if any(x["cidr"] and covers(x["cidr"], src) for x in F.ingress(r)):
                    out.append((n.get("account"), "net", [n["id"]]))
    seen = set()
    for att, srcs, only in entry:
        for vv in sorted(F.vpc):
            if only and vv != only:
                continue
            for c in F.vpc_cidrs(vv):
                fwd, _ = F.tgw_forward(att, c)
                if not fwd or fwd == att or (fwd, vv) in seen:
                    continue
                if F.cfg(F.tgw_att.get(fwd, {})).get("ResourceId") != vv:
                    continue
                seen.add((fwd, vv))
                owner = F.vpc[vv]["account_id"]
                jl = []
                for e in B.edges:
                    if e["kind"] == "data_access" and e["from"] == fwd:
                        r = F.res[next(u for u, v in B.uid2n.items() if v == e["to"])]
                        if any(x["cidr"] and any(covers(x["cidr"], s) for s in srcs if s) for x in F.ingress(r)):
                            jl.append(e["to"])
                out.append((owner, "net", jl))
                tgw_owner = F.tgw_att[fwd]["account_id"]
                if tgw_owner != owner:
                    out.append((tgw_owner, "transit", []))
    return out


# ====================================================================== main
def build(inventory, ip_ranges=None) -> dict:
    import resolver
    import rules
    F = Facts(inventory, ip_ranges)
    B = Builder(F)
    B.build_org()
    B.build_accounts_plane()
    B.build_identity()
    B.build_network()
    B.build_data()
    B.build_outside()
    B.build_onprem()
    B.build_identity_edges()
    B.build_network_edges()
    B.build_exposure()
    B.build_dns()
    B.finalize_regions()
    B.findings = rules.evaluate(B)
    for f in B.findings:                      # gate on the on-prem tunnel when the TGW is flat and inspection is bypassed
        if f["id"].startswith("CM-TGW-001") and f["_meta"].get("bypassed") and B.onprem:
            for e in B.edges:
                if e["kind"] == "vpn" and e["from"] == B.onprem["id"] and e.get("tunnel") == 1:
                    e["gate"] = {"state": "fail", "text": "no inspection"}
    B.paths = build_paths(B)
    B.decisions = resolver.decisions(B)
    for f in B.findings:
        b = f["_meta"].get("bucket")
        d = next((d for d in B.decisions if d.get("_bucket") == b), None) if b else None
        if d:
            f["decision"] = d["id"]
            d.setdefault("findings", []).append(f["id"])
    B.matrix = build_matrix(B)
    B.build_scan()
    B.build_coverage()
    for f in B.findings:
        f.pop("_meta", None)
    for d in B.decisions:
        d.pop("_bucket", None)
    globe = {"id": WWW, "label": "Internet (WWW)", "icon": "internet", "layers": ["outside", "network"],
             "size_rule": "area ∝ scanned footprint (radius ∝ sqrt); admin ×3, write ×2, read or network ×1",
             "regions": B.regions}
    return {
        "schema": "cmap-view/1",
        "scan": B.scan,
        "org": B.org,
        "planes": PLANES,
        "nodes": B.nodes,
        "edges": B.edges,
        "globe": globe,
        "onprem": B.onprem,
        "findings": B.findings,
        "paths": B.paths,
        "decisions": B.decisions,
        "matrix": B.matrix,
        "coverage": B.coverage,
        "layout_hints": {"globe_side": "right", "onprem_side": "left", "ou_order": [B.root] + B.ou_order,
                         "plane_order": [p["id"] for p in PLANES],
                         "build_notes": B.notes + resolver.NOTES},
    }


def main(argv=None):
    ap = argparse.ArgumentParser(prog="build_view.py", description="Build a cmap-view/1 file from a cloudmap inventory.")
    ap.add_argument("--inventory", required=True, help="path to a sealed .cmap.sqlite inventory")
    ap.add_argument("-o", "--out", required=True, help="output view.json")
    ap.add_argument("--ip-ranges", help="optional offline AWS ip-ranges.json used to classify cloud ranges")
    a = ap.parse_args(argv)
    view = build(a.inventory, a.ip_ranges)
    text = json.dumps(view, indent=1, ensure_ascii=False) + "\n"
    Path(a.out).write_text(text, encoding="utf-8")
    print(f"wrote {a.out}: {len(view['nodes'])} nodes, {len(view['edges'])} edges, {len(view['globe']['regions'])} regions, "
          f"{len(view['findings'])} findings, {len(view['paths'])} paths, {len(view['decisions'])} decisions, "
          f"{len(view['matrix']['cells'])} cells")
    return 0


if __name__ == "__main__":
    sys.exit(main())
