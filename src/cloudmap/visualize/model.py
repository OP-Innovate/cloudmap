"""The map model: a sealed inventory becomes one dict (planes, nodes, edges, globe, findings, paths, coverage), which
page.py embeds in the page. Everything in it comes from inventory rows plus the org-independent reference data in
catalog.py, and the same inventory always gives the same model.

Every inventory row has one home, so the map can say where the whole scan went: a token of its own, a ×N token shared
by look-alikes, or an owner (VPC, load balancer, role, account...) that lists it. A large scan is drawn coarser, until one
view holds about BUDGET tokens (see shrink).
"""
from __future__ import annotations

import functools
import heapq
import json
import os.path
import re
from collections import Counter, defaultdict
from pathlib import Path

from ..inventory.reader import is_marker
from . import catalog, rules
from . import policy as pol
from .catalog import PRIV_W
from .facts import Facts, covers, is_private, join_list, net, slug

ICONS_JSON = Path(__file__).with_name("web") / "icons.json"
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
GATE_RANK = {"fail": 3, "unknown": 2, "pass": 1}
PLANES = [{"id": "identity", "name": "Identity", "order": 1}, {"id": "network", "name": "Network", "order": 2},
          {"id": "accounts", "name": "Accounts", "order": 3}, {"id": "data", "name": "Data", "order": 4}]
WWW = "www"
MAX_NAMES = 200         # names listed per type under one token; the page says when there are more
MAX_PRINCIPALS = 12     # more Identity Center principals than this share one token
BUDGET = 400            # tokens in one view
MAX_STRIPS = 24         # accounts side by side
MAX_REGIONS = 24        # outside parties on the globe, plus one per group of the others
FRAME = {"org-root", "ou", "account"}
MIXED = "several types"
PARTY = {"VENDOR": "vendor", "NAMED": "named party", "UNIDENTIFIED": "unidentified party"}
# settings that tell tokens apart although they have the same lines: the risky one is not folded among the others
RISK = ("privilege", "encryption", "public", "exposure", "zone", "KeyState", "console password", "MFA devices", "owner")
ASSUME = ("sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity")
VIA = {"kms_grant": "KMS grant", "bucket_acl": "access list"}    # how a grant gives access, when it is no resource policy
UNASKED = (("AWS::S3::Bucket", "s3:GetBucketAcl", "bucket access lists (ACL)"),     # type, answer key, what an older scanner did not ask
           ("AWS::KMS::Key", "kms:ListGrants", "KMS grants"),
           ("AWS::SSO::PermissionSet", "sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet",
            "the customer managed policies of permission sets"))
NOT_FOLDED = FRAME | {"vpc", "subnet", "tgw-attachment", "identity-center"}
# parts of a VPC or of an account: listed by their owner, not drawn
VPC_PARTS = {"AWS::EC2::" + t for t in ("SecurityGroup", "RouteTable", "NetworkAcl", "NetworkInterface", "Subnet", "FlowLog",
                                        "InternetGateway", "EgressOnlyInternetGateway")} | {"AWS::ElasticLoadBalancingV2::TargetGroup"}
ACCOUNT_PARTS = {"AWS::Account::Region", "AWS::EC2::DHCPOptions", "AWS::EC2::EIP", "AWS::GuardDuty::Detector",
                 "AWS::IAM::AccountSettings", "AWS::IAM::InstanceProfile", "AWS::IAM::Role", "AWS::IAM::ServiceLinkedRole",
                 "AWS::IAM::SAMLProvider"}
PART_OF = ("has_role", "associated_with", "listener_of", "in_zone", "attaches", "attached_to")   # a part -> what lists it
PART_IN = ("forwards_to", "uses_policy")                                                        # what lists it -> a part
# relations that a builder below draws, or that the position of a token shows; any other becomes a thin line (build_other_edges)
SHOWN = {*PART_OF, *PART_IN, "in_vpc", "in_subnet", "connects_to", "uses_sg", "uses_profile", "assigns", "provisions", "sso_target",
         "can_assume", "can_pass_role", "data_access", "grants_access", "perimeter_allows", "dns_alias", "dns_points_to", "routes_to",
         "tgw_associates", "tgw_propagates", "member_of", "policy_attached", "has_managed_policy", "ram_shares", "ram_shared_with"}
SSO_INSTANCE = re.compile(r"/((?:sso)?ins-[\w.-]+)")
# the two ways in from the internet, IPv4 and IPv6: (every address, what says that a row can be reached from there)
WAYS_IN = (("0.0.0.0/0", re.compile(r'"(?:Scheme": "internet-facing"|PubliclyAccessible": true|AssignPublicIp": "ENABLED"|PublicIp(?:Address)?": "\d)', re.I)),
           ("::/0", re.compile(r'"(?:Ipv6Address": "[23]|IpAddressType": "dualstack.*"Scheme": "internet-facing")', re.I)))
# what the kinds of gap that the scanner records mean; a kind that is not here is shown with its own name
GAPS = {"blind_access_denied": ("denied", "calls denied to the scanner role"),
        "capture_gap": ("unknown", "calls that failed"),
        "budget_exhausted": ("unknown", "calls not made, because the scan reached its time or call limit"),
        "source_over_budget": ("partial", "second sources read only up to their limit"),
        "partial_capture": ("partial", "resources read without every detail call"),
        "collector_missing_items": ("partial", "lists where another source names more than the scan collected"),
        "scp_denied_region": ("denied", "Regions where an organization policy denies calls"),
        "summarized": ("partial", "resources counted but not stored"),
        "unresolved_reference": ("unknown", "references to something not in the inventory")}
LEFT_OUT = {"not_in_scope": "left out of this scan on purpose", "skipped_suspended": "not scanned: the account is suspended",
            "skipped_closed": "not scanned: the account is closed", "skipped_pending_closure": "not scanned: the account is being closed"}


def count_of(n, word):
    return f"{n} {word}" if n == 1 else f"{n} " + (word[:-1] + "ies" if re.search("[^aeiou]y$", word) else
                                                  word + ("es" if word.endswith(("s", "x")) else "s"))


def noun(rtype):
    """'AWS::EC2::LaunchTemplate' -> 'launch template', 'iam-role' -> 'IAM role'."""
    words = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])|-", " ", rtype.split("::")[-1]).split()
    return " ".join(w.upper() if w in catalog.ACRONYMS else w if w.isupper() else w.lower() for w in words)


class Builder:
    def __init__(self, F: Facts):
        self.F = F
        self.icons = set(json.loads(ICONS_JSON.read_text(encoding="utf-8")))
        self.nodes, self.N, self.uid2n, self.row = [], {}, {}, {}      # row: node id -> its inventory row
        self.edges, self.E, self.emeta = [], {}, {}
        self.regions, self.R = [], {}
        self.fp = defaultdict(list)         # region id -> [(weight, why)]
        self.onprem = None
        self.findings, self.paths = [], []
        self.ps_alias = {}                  # reserved SSO role uid -> permission-set node id
        self.role_priv = {}                 # node id -> (privilege, why)
        self.docs = {}                      # node id of a principal -> its policies, as (name, document)
        self.vpc_node = {}                  # vpc id -> id of its box
        self.att_node = {}                  # tgw attachment id -> node id
        self.ext_region = {}                # uid of an outside party -> region id
        self.eip_region = {}                # public ip -> region id
        self.bucket_pol = {}                # bucket node id -> bucket-policy node id
        self.acl_owner = {}                 # canonical user id of a scanned account (its buckets' access lists name it owner) -> its name
        self.home = {}                      # uid of a row without a token of its own -> the node or region that lists it
        self.gone = {}                      # id of a merged token or region -> the one that took it over
        self.listed = defaultdict(lambda: defaultdict(list))    # node id -> type -> names, for the detail layer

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
            if v and v != "global" and (k != "vpc" or v in self.vpc_node) and (k != "subnet" or v in self.N):
                n[k] = v
        n["short"] = kw.pop("short", None) or name
        n["layers"] = kw.pop("layers", None) or [plane]
        n["_alike"] = kw.pop("alike", ())       # words for what must match before two tokens fold into one
        attrs = kw.pop("attrs", None) or {}
        if res is not None:
            tags = ", ".join("=".join("(redacted)" if is_marker(x) else x for x in kv) for kv in sorted((res["tags"] or {}).items()))
            attrs = {**attrs, "tags": tags, "ARN": res["arn"],
                     "not read": join_list(self.F.not_read(res), 8),
                     "capture": {"partial": "partial: some detail calls failed",
                                 "referenced_only": "named by another resource, not collected"}.get(res["capture_status"])}
            self.uid2n.setdefault(res["uid"], nid)
            self.row[nid] = res
            n["_alike"] += (res["capture_status"], *self.F.not_read(res))
            if state := self.F.dead(res):
                attrs["state"] = state
                n["_alike"] += (state,)
                kw["detail"] = [state, *(kw.get("detail") or ())]
        n["attrs"] = {k: v for k, v in attrs.items() if v not in (None, "", [])}
        n["detail"] = [d for d in kw.pop("detail", None) or [] if d]
        self.nodes.append(n)
        self.N[nid] = n
        return n

    def facts_of(self, r):
        """The plain settings of a row, then those in the answers of its detail calls, as collected. Redacted values stay redacted."""
        out, todo = {}, [self.F.cfg(r)]
        for key, a in (r["supplementary"] or {}).items():
            if a.get("status") == "ok" and isinstance(a.get("value"), dict) and key != "kms:ListGrants":     # grants are lines, no settings
                todo += [a["value"], *(v for k, v in a["value"].items() if not k.startswith("Tag"))]
        for d in todo:
            d = d[0] if isinstance(d, list) and len(d) == 1 else d
            for k, v in d.items() if isinstance(d, dict) else ():
                if isinstance(v, (str, int, float)) and v != r["arn"] and '"Statement"' not in str(v):
                    out.setdefault(k, "(redacted)" if is_marker(v) else v if len(str(v)) <= 160 else str(v)[:159] + "…")
        return out

    def add_region(self, rid, party, label, kind, recon, icon, connector="none", attrs=None, what="outside party"):
        """`what`: the word for one of these when look-alikes fold into "N ..."."""
        if rid in self.R:
            return self.R[rid]
        r = {"id": rid, "_what": what, "party": party, "label": label, "kind": kind, "recon_class": recon, "footprint": 0,
             "icon": icon if icon in self.icons else ("globe" if kind == "network" else "generic-app"),
             "connector": connector, "layers": ["outside", kind],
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
            e = self.E[eid]                 # one line between two ends, with everything that it stands for
            if label and label not in e.get("labels", [e.get("label")]):
                e.setdefault("labels", [e.get("label", kind)]).append(label)
            self._join(e, {k: kw.pop(k) for k in ("routes", "gate", "unused") if kw.get(k)}, kw)
            return e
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

    def _join(self, first, e, m):
        """The line `e` (traversal metadata `m`) becomes part of `first`, which keeps the worst gate and the most access of both."""
        if e.get("routes"):
            first["routes"] = [*first.get("routes", ()), *e["routes"]]
        if GATE_RANK.get((e.get("gate") or {}).get("state"), 0) > GATE_RANK.get((first.get("gate") or {}).get("state"), 0):
            first["gate"] = e["gate"]
        if "unused" not in e:
            first.pop("unused", None)
        fm = self.emeta[first["id"]]
        for k in ("trav", "write", "consume", "public", "both"):
            if m.get(k):
                fm[k] = m[k]
        if m.get("open"):
            fm["open"] = fm.get("open", set()) | m["open"]
        if PRIV_W.get(m.get("priv"), -1) > PRIV_W.get(fm.get("priv"), -1):
            fm["priv"] = m["priv"]
        if "w" in m:
            fm["w"] = min(fm.get("w", m["w"]), m["w"])

    def n_of(self, uid):
        return self.ps_alias.get(uid) or self.uid2n.get(uid)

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
            eff = "none" if p["kind"] not in ("scp", "rcp") else "deny" if any(s.get("Effect") == "Deny" for s in sts) else "allow"
            if p["content"] is None:
                summ = "content redacted in the inventory" if p["read_status"] == "ok" else f"content not read ({p['read_status']})"
            else:
                summ = "; ".join(pol.summarize_statement(s) for s in sts) or ("empty" if eff != "none" else "settings; allows and denies nothing")
            if p["kind"] == "rcp" and p["aws_managed"] and aws_managed_only_rcp:
                summ += " (no customer RCP: no data perimeter)"
            return {"name": p["name"] or p["id"], "kind": p["kind"], "effect": eff, "summary": summ}

        def plist(target):
            ps = sorted(pol_by_target.get(target, []), key=lambda p: (p["kind"], not p["aws_managed"], p["name"]))
            return [psum(p) for p in ps]

        ous = sorted(o["ous"], key=lambda n: (self._ou_rank(n["node_id"]), n["node_id"]))
        self.ou_order = [n["node_id"] for n in ous]
        out_ous = [{"id": n["node_id"], "name": n["name"], "parent": n["parent_id"], "policies": plist(n["node_id"]),
                    "missing": self.missing_guardrails(n["node_id"])} for n in ous]
        delegated = defaultdict(list)
        for d in o["delegated_admins"]:
            delegated[d["account_id"]].append(d["service_principal"])
        accts = []
        for aid in self.account_order():
            a = F.accounts[aid]
            accts.append({"id": aid, "name": a["name"], "ou": a["parent_id"] or root, "unread": a["reachability"] != "ok",
                          "is_management": a["is_management"], "delegated_admin": sorted(delegated.get(aid, [])),
                          "policies": plist(aid),
                          "tags": a.get("tags") or {}})
        self.org = {"root": {"id": root, "policies": plist(root), "unread": [k for k in ("scp", "rcp") if F.unread(k)]},
                    "ous": out_ous, "accounts": accts}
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
        """Baseline guardrails (catalog.GUARDRAILS) not enforced by an explicit SCP Deny on target's chain; None when the
        policies were not read, because then it is not known."""
        F = self.F
        if F.unread("scp"):
            return None
        chain = [[p["content"] for p in ps if p["content"]] for lvl, ps in F.chain_docs(target, "scp")]
        docs = sum(chain, [])
        out = []
        for g in catalog.GUARDRAILS:
            ok = True
            for act in g["actions"]:
                hit = any(level and not any(st.get("Effect") == "Allow" and pol.action_matches(st, act)
                                            for d in level for st in pol.parse_doc(d)["Statement"]) for level in chain)
                for d in docs:
                    for st in pol.parse_doc(d)["Statement"]:
                        if st.get("Effect") != "Deny" or not pol.action_matches(st, act):
                            continue
                        keys = pol.cond_keys(st.get("Condition"))       # Control Tower exempts its own role, for example
                        ops = [(op, k.lower()) for op, kv in (st.get("Condition") or {}).items() for k in kv]
                        if g["condition_key"] in keys if g["condition_key"] else all(k.startswith("aws:principal") and "Not" in op for op, k in ops):
                            hit = True
                ok = ok and hit
            if not ok:
                out.append(g["name"])
        return out

    def build_accounts_plane(self):
        F = self.F
        o = F.org
        root = self.root

        def named(kind):
            names = [p["name"] for p in self.org["root"]["policies"] if p["kind"] == kind]
            return " + ".join(names + ["not read in full" if names else "not read"] * F.unread(kind)) or "none"
        scps, rcps, blind = named("scp"), named("rcp"), F.unread("scp")
        users = {r["account_id"]: F.cfg(r).get("SummaryMap") or {} for r in F.t("AWS::IAM::AccountSettings")}
        mg = F.mgmt_account()
        self.add_node(root, "org-root", f"Root · {F.org_id()}", "accounts", account=mg, short="ROOT",
                      attrs={"organization": F.org_id(), "SCPs": scps, "RCPs": rcps,
                             "note": f"management account {mg} is SCP-exempt" if mg else None},
                      detail=["SCP: " + scps, "RCP: " + rcps])
        for ou in self.org["ous"]:
            have = [g["label"] for g in catalog.GUARDRAILS if g["name"] not in (ou["missing"] or ())]
            miss = [g["label"] for g in catalog.GUARDRAILS if g["name"] in (ou["missing"] or ())]
            members = [F.acct_name(a["id"]) for a in self.org["accounts"] if a["ou"] == ou["id"]]
            self.add_node(ou["id"], "ou", f"{ou['name']} OU", "accounts", short=ou["name"].upper(),
                          attrs={"baseline": "not known: the policies were not read" if blind else
                                 " · ".join(["✓ " + h for h in have] + ["✗ " + m for m in miss]),
                                 "accounts": ", ".join(members),
                                 "policies": ", ".join(p["name"] for p in ou["policies"])},
                          detail=["guardrails: not read" if blind else f"guardrails {len(have)}/{len(catalog.GUARDRAILS)}"])
        nread = len(F.scan["regions_read"])
        ntot = nread + len(F.scan["regions_not_read"])
        for a in self.org["accounts"]:
            acc = F.accounts[a["id"]]
            nr, u = len(acc.get("regions_read", [])), users.get(a["id"], {})
            self.add_node(a["id"], "account", a["name"], "accounts", account=a["id"],
                          icon=self.icon("management-account" if a["is_management"] else "account"),
                          short=a["name"],
                          attrs={"account ID": a["id"], "OU": a["ou"] if acc["parent_id"] or not F.org["organization"] else "not read",
                                 "access": " · ".join(filter(None, [acc.get("access_method"), acc.get("access_status")])),
                                 "regions read": f"{nr} of {ntot}",
                                 "root user": " · ".join(filter(None, [
                                     {0: "no password"}.get(u.get("AccountPasswordPresent")), {0: "no MFA", 1: "MFA on"}.get(u.get("AccountMFAEnabled")),
                                     {1: "has access keys"}.get(u.get("AccountAccessKeysPresent"))])) or "not read",
                                 "SCP-exempt": "yes (management account)" if a["is_management"] else None,
                                 "policies": ", ".join(p["name"] for p in a["policies"]),
                                 "delegated admin": ", ".join(a["delegated_admin"])},
                          detail=[f"{nr} of {ntot} Regions read" + ("; the others are unknown, not assumed empty" if nr < ntot else "")])
        # hierarchy edges
        for ou in self.org["ous"]:
            self.add_edge("hierarchy", ou["parent"], ou["id"], "OU")
        for a in self.org["accounts"]:
            self.add_edge("hierarchy", a["ou"], a["id"], "management account" if a["is_management"] else
                          "account" if F.accounts[a["id"]]["parent_id"] or not F.org["organization"] else "account, its OU was not read")

    # ------------------------------------------------------------------ identity plane
    def build_identity(self):
        F = self.F
        ps_by_arn = {F.cfg(p).get("PermissionSetArn"): p for p in F.t("AWS::SSO::PermissionSet")}
        assigns = sorted(F.t("AWS::SSO::Assignment"), key=lambda r: r["uid"])
        self.idps = {}
        # Identity Center instance(s), evidenced by permission sets / assignments
        insts = defaultdict(list)
        for r in list(ps_by_arn.values()) + assigns:
            m = SSO_INSTANCE.search(json.dumps(F.cfg(r)) + r["primary_id"])
            if m:
                insts[m.group(1)].append(r)
        for inst, rs in sorted(insts.items()):
            anchor = sorted(rs, key=lambda r: (r["resource_type"] != "AWS::SSO::PermissionSet", r["uid"]))[0]
            srcs = sorted({v for r in rs for v in F.attr[r["uid"]].get("principal_source", [])})
            nid = f"idc-{inst}"
            n_as = len([r for r in rs if r["resource_type"] == "AWS::SSO::Assignment"])
            gap = any(a["resource_type"] == "AWS::SSO::Assignment" and a["status"] != "not_enabled" for a in F.attempts)
            self.add_node(nid, "identity-center", "Identity Center", "identity", account=anchor["account_id"],
                          region=anchor["region"], short="Identity Center",
                          attrs={"account": f"{F.acct_name(anchor['account_id'])} {anchor['account_id']}",
                                 "instance": inst, "identity source": ", ".join(srcs) or "not visible",
                                 "assignments": f"{n_as}; some lists were not read, so there can be more" if gap else str(n_as),
                                 "gate": "? MFA at the identity source: not visible to the scanner" if srcs else None},
                          detail=[f"{n_as} account assignments" + " (not all read)" * gap] + ([f"source: {', '.join(srcs)}"] if srcs else []))
            for r in rs:
                self.home[r["uid"]] = nid
            for x in srcs:
                self.idps.setdefault(x, set()).add(nid)
        # groups / users, and one permission-set node per account it is assigned in
        who, gets = defaultdict(set), defaultdict(lambda: defaultdict(set))
        for a in assigns:
            c = F.cfg(a)
            inst = SSO_INSTANCE.search(json.dumps(c) + a["primary_id"])
            ptype, principal = c.get("PrincipalType", "GROUP"), c.get("PrincipalId", "?")
            pname = (F.attr[a["uid"]].get("principal_name") or [f"{ptype.lower()} {principal[:13]}"])[0]
            gid = f"sso-{principal}"
            self.add_node(gid, "sso-group" if ptype == "GROUP" else "sso-user",
                          f"{pname} (Identity Center {'group' if ptype == 'GROUP' else 'user'})", "identity",
                          account=a["account_id"], region=a["region"], icon=self.icon("sso-group"), short=pname,
                          attrs={"account": F.acct_name(a["account_id"]), "principal id": principal,
                                 "source": (F.attr[a["uid"]].get("principal_source") or [None])[0]})
            ps = ps_by_arn.get(c.get("PermissionSetArn"))
            psname = F.name(ps) if ps else c.get("PermissionSetArn", "?").split("/")[-1]
            acct = c.get("AccountId")
            pid = f"ps|{acct}|{c.get('PermissionSetArn')}"
            # the role that it made in the account says what it allows; the exact name, because Admin_* can be another set
            made = [F.res[e["dst_uid"]] for e in F.out.get(a["uid"], []) if e["rel"] == "provisions"]
            made = [r for r in made if re.fullmatch(f"AWSReservedSSO_{re.escape(psname)}_[0-9a-f]+", F.name(r)) or not ps]
            role = next((r for r in made if F.cfg(r)), None)
            self.docs[pid] = F.role_docs(role) if role else F.ps_docs(ps, acct) if ps else [("permission set not read", None)]
            priv = F.role_privilege(role) if role else F.privilege(self.docs[pid], ps and F.ps_boundary(ps, acct))
            self.add_node(pid, "permission-set", f"SSO {psname} · {F.acct_name(acct)}", "identity", account=acct,
                          short=f"SSO {psname}", alike=(psname,),
                          attrs={"account": F.acct_name(acct), "permission set": psname,
                                 "policies": ", ".join(n for n, _ in self.docs[pid]),
                                 "privilege": f"{priv[0]} ({priv[1]})"},
                          detail=[psname])
            who[pid].add(pname)
            gets[gid][psname].add(F.acct_name(acct))
            self.home[a["uid"]] = pid
            self.role_priv[pid] = priv
            if inst:
                self.add_edge("hierarchy", f"idc-{inst.group(1)}", gid, f"{ptype.lower()} in Identity Center", layers=["identity"],
                              trav=True)
            self.add_edge("sso_assignment", gid, pid, f"{pname} → {psname} · {F.acct_name(acct)}", trav=True, priv=priv[0],
                          who={gid})
            for r in made:
                self.ps_alias[r["uid"]] = self.home[r["uid"]] = pid
        for pid, names in who.items():
            self.N[pid]["attrs"]["assigned to"] = f"{len(names)}: {join_list(sorted(names), 8)}"
        for gid, sets in gets.items():
            self.N[gid]["attrs"]["gets"] = "; ".join(f"{p} in {', '.join(sorted(x))}" for p, x in sorted(sets.items()))
        # IAM principals. Roles of Identity Center and of AWS services are listed by their owner.
        for r in sorted(F.t("AWS::IAM::Role") + F.t("AWS::IAM::User") + F.t("AWS::IAM::Group"), key=lambda r: r["uid"]):
            c = F.cfg(r)
            if r["uid"] in self.ps_alias or "/aws-service-role/" in (c.get("Path") or "") \
                    or F.label_of(r["uid"], "managed_by:identity_center") or r["capture_status"] == "referenced_only":
                continue
            kind = noun(r["resource_type"])         # role, user or group
            role = kind == "role"
            docs = self.docs[r["uid"]] = F.role_docs(r)
            priv = F.role_privilege(r)
            is_hub = role and r["arn"] == F.scan.get("hub_role_arn")
            attrs = {"account": f"{F.acct_name(r['account_id'])} {r['account_id']}",
                     "policies": ", ".join(n for n, _ in docs) or "none", "privilege": f"{priv[0]} ({priv[1]})",
                     "boundary": (c.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", "none") if kind != "group" else None}
            if role:
                attrs |= {"trust": self._trust_summary(r), "labels": ", ".join(sorted(F.labels[r["uid"]])),
                          "instance profile": ", ".join(sorted({F.name(F.res[e["src_uid"]]) for e in F.inn.get(r["uid"], [])
                                                                if e["rel"] == "has_role"})),
                          "what": "cloudmap hub role (assumes the read-only roles)" if is_hub else None}
            elif kind == "group":
                attrs["members"] = ", ".join(sorted(F.name(u) for u in F.t("AWS::IAM::User") if u["account_id"] == r["account_id"]
                                                    and F.name(r) in (F.cfg(u).get("GroupList") or []))) or "none"
            else:
                login = ((r["supplementary"] or {}).get("iam:GetLoginProfile") or {}).get("status")
                keys = (F.supp(r, "iam:ListAccessKeys") or {}).get("AccessKeyMetadata")
                live = sorted(str(k.get("CreateDate"))[:10] for k in keys or [] if k.get("Status") == "Active")
                mfa = F.supp(r, "iam:ListMFADevices")
                attrs |= {"groups": ", ".join(c.get("GroupList") or []),
                          "console password": {"ok": "yes", "absent": "no"}.get(login, "not read"),
                          "last console sign-in": str(c.get("PasswordLastUsed") or "")[:10],
                          "access keys": "not read" if keys is None else f"{len(live)} active of {len(keys)}"
                                                                         + (f", oldest from {live[0]}" if live else ""),
                          "MFA devices": "not read" if mfa is None else str(len(mfa.get("MFADevices") or []))}
            name = "cloudmap scanner" if is_hub else F.name(r)
            self.add_node(r["uid"], f"iam-{kind}", name, "identity", r, account=r["account_id"],
                          short="scanner" if is_hub else name, attrs=attrs, alike=("admin",) if priv[0] == "admin" else (),
                          detail=[f"IAM {kind} · {F.acct_name(r['account_id'])}",
                                  join_list([n for n, _ in docs], 3) or "no policies"])
            self.role_priv[r["uid"]] = priv
        # a bucket policy that lets in more than AWS services gets its own identity node
        for b in sorted(F.t("AWS::S3::Bucket"), key=lambda r: r["uid"]):
            sts = [x for x in (F.bucket_policy(b) or {"Statement": []})["Statement"]
                   if not (isinstance(x.get("Principal"), dict) and set(x["Principal"]) == {"Service"})]
            if not any(x.get("Effect") == "Allow" for x in sts):
                continue
            nid = self.bucket_pol[b["uid"]] = f"policy|{b['uid']}"
            attrs = {"account": F.acct_name(b["account_id"])}
            for i, x in enumerate(sts):
                attrs[x.get("Sid") or f"statement {i + 1}"] = pol.summarize_statement(x) + self._principal_text(x)
            self.add_node(nid, "bucket-policy", f"{F.name(b)} bucket policy", "identity", account=b["account_id"],
                          region=b["region"], short="bucket policy", attrs=attrs,
                          detail=[" · ".join(x.get("Sid") or x.get("Effect") for x in sts)])

    def _principal_text(self, st):
        p = st.get("Principal")
        if p in ("*", {"AWS": "*"}):
            return " (any principal)"
        if isinstance(p, dict):
            return " for " + join_list(pol.principals(st), 3)
        if "NotPrincipal" in st:
            return " for everyone except " + join_list(pol.principals({"Principal": st["NotPrincipal"]}), 3)
        return ""

    def _trust_summary(self, r):
        F = self.F
        out = []
        for st in F.trust_statements(r):
            keys = pol.cond_keys(st.get("Condition"))
            who_t = join_list([w.split("/")[-1] if ":oidc-provider/" in w else w for w in pol.principals(st)], 3)
            out.append("denied: " * (st.get("Effect") == "Deny") + who_t + (f" if {', '.join(keys)}" if keys else " (no condition)"))
        return "; ".join(out)

    # ------------------------------------------------------------------ network plane
    def _sg_text(self, r):
        blind = [f"{g} was not read" for g in self.F.sgs_of(r) if g not in self.F.sg]
        return join_list([f"{self.F.port_text(x)} ← {x['cidr'] or x['ref']}" for x in self.F.ingress(r)] + blind, 8)

    def build_network(self):
        F = self.F
        # hosted zones
        for z in sorted(F.t("AWS::Route53::HostedZone"), key=lambda r: r["uid"]):
            c = F.cfg(z)
            priv = (c.get("Config") or {}).get("PrivateZone")
            listed = [F.res[e["src_uid"]] for e in F.inn.get(z["uid"], []) if e["rel"] == "in_zone"]
            recs = [x for x in listed if "aws_managed" not in F.labels.get(x["uid"], ())]
            vpcs = [v.get("VPCId") for v in (F.supp(z, "route53:GetHostedZone") or {}).get("VPCs", [])]
            name = c.get("Name", F.name(z)).rstrip(".")
            self.add_node(z["uid"], "route53-zone", f"Route 53 · {name}", "network", z,
                          account=z["account_id"], short=name if priv else "Route 53",
                          attrs={"account": F.acct_name(z["account_id"]), "zone": f"{'private' if priv else 'public'} · {name}",
                                 "records": join_list(sorted(F.name(x) for x in recs), 6),
                                 "associated VPCs": ", ".join(F.name(F.vpc.get(v)) if F.vpc.get(v) else v for v in vpcs) or None},
                          detail=[(f"{c['ResourceRecordSetCount']} records, not read" if c.get("ResourceRecordSetCount") and not listed else
                                   f"{len(recs)} records") + (" · private" if priv else "")])
        # VPCs; an empty default VPC is one token, not a box
        used = {F.vpc_of(r) for r in F.res.values() if r["resource_type"] not in VPC_PARTS - {"AWS::EC2::NetworkInterface"}
                and r["resource_type"] not in ("AWS::EC2::VPC", "AWS::EC2::DHCPOptions")}
        unread = {(a["account_id"], a["region"]) for a in F.attempts if a["resource_type"] in ("AWS::EC2::Instance", "AWS::EC2::NetworkInterface")}
        for vid, v in sorted(F.vpc.items()):
            c = F.cfg(v)
            cid = F.vpc_cidrs(vid)
            if c.get("IsDefault") and vid not in used:
                empty = (v["account_id"], v["region"]) not in unread
                # every Region of every account has one: the Region is a setting here, so that they fold into one token
                self.add_node(vid, "default-vpc", F.name(v), "network", v, account=v["account_id"],
                              attrs={"account": F.acct_name(v["account_id"]), "Region": v["region"], "CIDR": ", ".join(cid)},
                              detail=["default VPC with nothing in it" if empty else "default VPC: what runs in it was not read"], alike=(empty,))
                continue
            rtxt = [f"{d} → {self._tgt_word(t)}" for rt in F.rts_in(vid) for d, t in F.routes(rt) if t != "local"]
            self.vpc_node[vid] = vid
            self.add_node(vid, "vpc", f"{F.name(v)} VPC" if not F.name(v).endswith("vpc") else F.name(v), "network", v,
                          account=v["account_id"], region=v["region"], cidr=cid[0] if cid else None,
                          short=F.name(v), attrs={"account": f"{F.acct_name(v['account_id'])} {v['account_id']}",
                                                  "owner": c.get("OwnerId") if c.get("OwnerId") != v["account_id"] else None,
                                                  "CIDR": ", ".join(cid), "default VPC": "yes" if c.get("IsDefault") else None,
                                                  "routes": " · ".join(sorted(set(rtxt)))},
                          detail=sorted(set(f"rt: {x}" for x in rtxt))[:4])
        # subnets
        for sid, s in sorted(F.subnet.items()):
            vid = F.cfg(s).get("VpcId")
            if vid not in self.vpc_node:
                continue
            ways = [F.way_out(sid, every) for every, _ in WAYS_IN]
            pub = any(w and w.startswith("igw-") for w in ways)
            rt = F.rt_of_subnet(sid)
            self.add_node(sid, "subnet", f"{F.name(F.vpc[vid])} · {F.name(s)}", "network", s, account=s["account_id"],
                          region=s["region"], vpc=vid, cidr=F.cfg(s).get("CidrBlock"),
                          short="public" if pub else "private" if rt else "public or private",
                          icon=self.icon("subnet-public" if pub else "subnet"),
                          attrs={"VPC": vid, "CIDR": F.cfg(s).get("CidrBlock"),
                                 "public": "yes" if pub else "no" if rt else "not known: its route table was not read",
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
                          detail=[f"{len(atts)} attachments", f"{len(rts)} route table(s)" if F.tgw_read(tid) else "its routes were not read"])
        for rid, rt in sorted(F.tgw_rt.items()):
            routes = F.tgw_routes(rid)
            rl = [{"dest": r["dest"], "target": F.name(F.tgw_att.get(r["att"])) if F.tgw_att.get(r["att"]) else r["att"],
                   "type": r["type"]} for r in routes]
            self.add_node(rid, "tgw-route-table", f"{F.name(rt)} · TGW route table", "network", rt, account=rt["account_id"],
                          region=rt["region"], short=F.name(rt),
                          attrs={"account": f"{F.acct_name(rt['account_id'])} {rt['account_id']}",
                                 "associations": join_list([F.name(F.tgw_att[a]) for a in F.tgw_assoc(rid) if a in F.tgw_att], 8),
                                 "propagations": len(F.tgw_prop(rid)) or None, "routes": rl},
                          detail=[f"{r['dest']} → {r['target']}" + (" (static)" if r["type"] == "static" else "") for r in rl])
        for aid, a in sorted(F.tgw_att.items()):
            c = F.cfg(a)
            if c.get("ResourceType") == "vpn":
                continue                    # the VPN has a token
            vid = c.get("ResourceId")
            rt = F.att_rt(aid)
            subs = F.subnets_of(a)
            self.att_node[aid] = aid
            self.add_node(aid, "tgw-attachment", f"{F.name(a)} · {F.name(F.vpc.get(vid)) if F.vpc.get(vid) else vid}", "network",
                          a, account=a["account_id"], region=a["region"], vpc=vid, subnet=next(iter(subs), None), short=F.name(a),
                          attrs={"account": f"{F.acct_name(a['account_id'])} (TGW owner)",
                                 "VPC owner" if c.get("ResourceType") == "vpc" else "owner of the other end": c.get("ResourceOwnerId"),
                                 "route table": (F.name(F.tgw_rt[rt]) + (" (associated, propagating)" if aid in F.tgw_prop(rt) else
                                                                        " (associated)")) if rt in F.tgw_rt else rt or "none"})
        # VPN, VGW
        for vid, v in sorted(F.vpn.items()):
            c = F.cfg(v)
            cg = F.cgw.get(c.get("CustomerGatewayId"))
            tun = (c.get("Options") or {}).get("TunnelOptions", []) or c.get("VgwTelemetry", [])
            self.add_node(vid, "vpn-connection", "Site-to-Site VPN", "network", v, account=v["account_id"], region=v["region"],
                          short="VPN", attrs={"account": F.acct_name(v["account_id"]),
                                              "remote": f"{F.name(cg)} {F.cfg(cg).get('IpAddress') or ''}".strip() if cg else None,
                                              "attached to": c.get("TransitGatewayId") or c.get("VpnGatewayId"),
                                              "tunnels": f"{len(tun)} (IPsec)", "secrets": "PSKs and CGW config redacted in the inventory"},
                          detail=[f"→ {F.name(cg)}" if cg else "VPN", f"{len(tun)} IPsec tunnels"])
        for gid, g in sorted((r["primary_id"], r) for r in F.t("AWS::EC2::VPNGateway")):
            atts = [x for x in F.cfg(g).get("VpcAttachments", []) or [] if x.get("State") == "attached"]
            self.add_node(gid, "vpn-gateway", f"VGW · {F.name(g)}", "network", g, account=g["account_id"], region=g["region"],
                          vpc=atts[0].get("VpcId") if atts else None, short=F.name(g),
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
                          subnet=next(iter(subs), None), short=eid[:9],
                          attrs={"account": F.acct_name(e["account_id"]), "type": c.get("VpcEndpointType"),
                                 "service": c.get("ServiceName"), "private DNS": "on" if c.get("PrivateDnsEnabled") else "off",
                                 "security group": self._sg_text(e),
                                 "policy": "; ".join(pol.summarize_statement(s) + self._principal_text(s).replace(" (any principal)", "")
                                                     for s in pol.parse_doc(c.get("PolicyDocument"))["Statement"])})
        for f in sorted(F.t("AWS::NetworkFirewall::Firewall"), key=lambda r: r["uid"]):
            subs = F.subnets_of(f)
            self.add_node(f["uid"], "network-firewall", f"Network Firewall · {F.name(f)}", "network", f,
                          account=f["account_id"], region=f["region"], vpc=F.vpc_of(f),
                          subnet=next(iter(subs), None), short="firewall",
                          attrs={"account": F.acct_name(f["account_id"]), "policy": F.cfg(f).get("FirewallPolicyArn", "").split("/")[-1]})
        for lb in sorted(F.t("AWS::ElasticLoadBalancingV2::LoadBalancer"), key=lambda r: r["uid"]):
            c = F.cfg(lb)
            subs = F.subnets_of(lb)
            self.add_node(lb["uid"], "load-balancer", f"{catalog.LB.get(c.get('Type'), 'Load balancer')} · {F.name(lb)}",
                          "network", lb, account=lb["account_id"], region=lb["region"], vpc=c.get("VpcId"),
                          subnet=next(iter(subs), None), short=F.name(lb),
                          attrs={"account": F.acct_name(lb["account_id"]), "scheme": c.get("Scheme"),
                                 "listeners": ", ".join(f"{n}/{p}" for n, p in F.listeners(lb)),
                                 "DNS name": c.get("DNSName"), "inbound": self._sg_text(lb)},
                          detail=[self._sg_text(lb)])
        for i in sorted(F.t("AWS::EC2::Instance"), key=lambda r: r["uid"]):
            c = F.cfg(i)
            state = (c.get("State") or {}).get("Name") or "unknown"
            prof = (c.get("IamInstanceProfile") or {}).get("Arn", "").split("/")[-1]
            self.add_node(i["primary_id"], "ec2-instance", F.name(i), "network", i, account=i["account_id"], region=i["region"],
                          vpc=c.get("VpcId"), subnet=c.get("SubnetId"),
                          attrs={"account": F.acct_name(i["account_id"]), "state": state, "type": c.get("InstanceType"),
                                 "private IP": c.get("PrivateIpAddress") or ", ".join(F.attr[i["uid"]].get("private_ip", [])),
                                 "public IP": c.get("PublicIpAddress"), "instance profile": prof, "SG": self._sg_text(i),
                                 "IMDS": (c.get("MetadataOptions") or {}).get("HttpTokens")},
                          detail=[f"instance profile: {prof}" if prof else None])
        # a public address that no token above stands for, such as that of a classic load balancer or a Fargate task
        drawn = {x.get("PublicIp") for n in F.nat.values() for x in F.cfg(n).get("NatGatewayAddresses") or []} | \
            {"ELB " + str(lb["arn"]).split("loadbalancer/")[-1] for lb in F.t("AWS::ElasticLoadBalancingV2::LoadBalancer")}
        db_vpcs = {F.vpc_of(r) for r in F.t("AWS::RDS::DBInstance") if F.cfg(r).get("PubliclyAccessible")}      # said by the database
        for i in sorted(F.t("AWS::EC2::NetworkInterface"), key=lambda r: r["uid"]):
            c = F.cfg(i)
            ip, what = (c.get("Association") or {}).get("PublicIp"), c.get("Description") or F.name(i)
            if ip and not {ip, what} & drawn and (c.get("Attachment") or {}).get("InstanceId") not in self.N \
                    and not (c.get("RequesterId") == "amazon-rds" and c.get("VpcId") in db_vpcs):
                self.add_node(i["primary_id"], "AWS::EC2::NetworkInterface", what, "network", i, account=i["account_id"],
                              region=i["region"], vpc=c.get("VpcId"), subnet=c.get("SubnetId"),
                              icon=self.icon(catalog.place("AWS::ELB::" if what.startswith("ELB ") else "AWS::EC2::")[1]),
                              attrs={"account": F.acct_name(i["account_id"]), "public IP": ip, "held by": c.get("RequesterId"),
                                     "SG": self._sg_text(i)}, detail=[f"network interface with the public address {ip}"])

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
        self.acl_owner = {((F.supp(b, "s3:GetBucketAcl") or {}).get("Owner") or {}).get("ID"): F.acct_name(b["account_id"]) for b in F.t("AWS::S3::Bucket")}
        for r in sorted(F.t("AWS::S3::Bucket"), key=lambda x: x["uid"]):
            if r["capture_status"] == "referenced_only":
                continue
            tags = F.bucket_tags(r)
            ol = F.supp(r, "s3:GetObjectLockConfiguration")
            block, acl = F.bucket_block(r), F.bucket_grants(r)
            off = [k for k, v in block.items() if v is False]
            inn = F.inn.get(r["uid"], [])
            attrs = {"account": F.acct_name(r["account_id"]), "class": tags.get("class") or tags.get("data-class"),
                     "encryption": F.bucket_encryption(r) + " (AWS default)" * ("is_default:s3_encryption" in F.labels[r["uid"]]),
                     "public access block": "not read" if None in block.values() else "on" if not off else
                     "none" if len(off) == len(block) else f"off: {', '.join(off)}",
                     # an access list can open a bucket; older scans did not ask for it
                     "access list": join_list(f"{self.acl_owner.get(k) or (k[:12] + '…' if re.fullmatch('[0-9a-f]{64}', k) else k)}: "
                                              f"{' + '.join(v)}" for k, v in sorted(acl.items())) if acl
                     else None if acl == {} or block["IgnorePublicAcls"] and "s3:GetBucketAcl" not in (r["supplementary"] or {})
                     else "in use, not read",
                     "protection": "Object Lock" if ol and (ol.get("ObjectLockConfiguration") or {}).get("ObjectLockEnabled") == "Enabled" else None,
                     "source": ", ".join(F.name(F.res[e["src_uid"]]) for e in inn if e["rel"] == "delivers_to"),
                     "outside": join_list(sorted({F.name(F.res[e["src_uid"]]) + ": " + " + ".join(
                         a.split(":")[-1] for a in self.granted(e)) for e in inn
                         if e["rel"] == "grants_access" and F.res[e["src_uid"]]["account_id"] not in F.accounts}))}
            self.add_node(r["uid"], "s3-bucket", F.name(r), "data", r, account=r["account_id"], region=r["region"], attrs=attrs,
                          alike=(attrs["public access block"], attrs["encryption"], attrs["access list"]),
                          detail=[" · ".join(filter(None, [tags.get("class"), F.acct_name(r["account_id"]), attrs["protection"]]))])
        for r in sorted(F.t("AWS::RDS::DBInstance") + F.t("AWS::RDS::DBCluster"), key=lambda x: x["uid"]):
            c = F.cfg(r)
            subs = F.subnets_of(r)
            enc = c.get("StorageEncrypted")
            self.add_node(r["uid"], "rds-instance" if r["resource_type"].endswith("Instance") else "rds-cluster", F.name(r), "data", r,
                          account=r["account_id"], region=r["region"], vpc=F.vpc_of(r), subnet=next(iter(subs), None),
                          attrs={"account": F.acct_name(r["account_id"]), "engine": c.get("Engine"),
                                 "encryption": "none" if enc is False else ("on" if enc else None),
                                 "public": {True: "yes", False: "no"}.get(c.get("PubliclyAccessible")),     # Aurora says it per instance
                                 "cluster": c.get("DBClusterIdentifier") if r["resource_type"].endswith("Instance") else None,
                                 "reach": self._sg_text(r)},
                          detail=["unencrypted" if enc is False else None, self._sg_text(r)])

    # ------------------------------------------------------------------ outside parties (globe regions)
    RECON = {"OURS", "NAMED", "VENDOR", "CLOUD_RANGE", "SPECIAL", "UNIDENTIFIED"}

    def build_outside(self):
        F = self.F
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
                    pr = self.role_priv[self.home[a["uid"]]][0]
                    self.fp[rid].append((PRIV_W[pr], f"{pr} assignment in {F.acct_name(F.cfg(a).get('AccountId'))}"))
        # external AWS accounts referenced by trusts and grants
        ext = {}
        for e in F.edges:
            if e["rel"] in ("can_assume", "grants_access"):
                s = F.res.get(e["src_uid"])
                if s and s["resource_type"] == "AWS::Account" and s["primary_id"] not in F.accounts:
                    ext[s["uid"]] = s
        gaps = {g["subject"]: g for g in F.gaps if g["kind"] == "foreign_reference"}
        for uid, s in sorted(ext.items()):
            self.ext_region[uid] = self.home[uid] = self.outside_account(
                s["primary_id"], "identity" if any(e["rel"] == "can_assume" for e in F.out.get(uid, [])) else "data", F.name(s),
                (gaps.get(uid, {}).get("detail") or {}).get("recon"))
        # OIDC and non-Identity-Center SAML providers
        for p in sorted(F.t("AWS::IAM::OIDCProvider") + F.t("AWS::IAM::SAMLProvider"), key=lambda r: r["uid"]):
            if is_idc_saml(F, p):
                continue
            oidc = p["resource_type"] == "AWS::IAM::OIDCProvider"
            ident = (F.cfg(p).get("Url") or F.name(p)).removeprefix("https://") if oidc else F.name(p)
            v = catalog.vendor_by_oidc(ident) if oidc else catalog.vendor_by_name(ident)
            party = v["party"] if v else ident
            rid = f"p-{slug(v['label'] if v else ident)}"
            self.add_region(rid, party, v["label"] if v else ident, "identity", "VENDOR" if v else "NAMED",
                            v["icon"] if v else "generic-app", v["connector"] if v else "none",
                            attrs={"type": "OIDC issuer" if oidc else "SAML IdP", "identifier": ident,
                                   "audiences": ", ".join(F.cfg(p).get("ClientIDList", []) or []) if oidc else None})
            self.fp[rid].append((1, "OIDC provider" if oidc else "SAML provider"))
            self.ext_region[p["uid"]] = self.home[p["uid"]] = rid
        # Elastic IPs: our own addresses on the internet. An instance lists its own.
        nat_at = {x.get("PublicIp"): n for n in F.nat.values() for x in F.cfg(n).get("NatGatewayAddresses", []) or []}
        for e in sorted(F.eip.values(), key=lambda r: r["uid"]):
            c = F.cfg(e)
            ip = c.get("PublicIp")
            if not ip or c.get("InstanceId") in self.N:
                continue
            rid = f"x-eip-{slug(ip)}"
            nat = nat_at.get(ip)
            idle = not nat and not c.get("AssociationId")
            self.add_region(rid, "this organization", f"EIP {ip}" + (" · egress NAT" if nat else ""), "network", "OURS", "eip",
                            attrs={"what": f"Elastic IP {F.name(e)}" + (f" of NAT {F.name(nat)}" if nat else ""),
                                   "account": F.acct_name(e["account_id"]),
                                   "in use": "no: attached to nothing" if idle else "yes"}, what="idle Elastic IP" if idle else "Elastic IP")
            self.R[rid]["footprint_why"] = "where egress meets the internet" if nat else "attached to nothing" if idle else \
                f"an address of {c.get('ServiceManaged') or c.get('NetworkInterfaceId') or 'this organization'}"
            self.eip_region[ip] = self.home[e["uid"]] = rid

    def outside_account(self, acct, kind="network", name=None, recon=None):
        """The globe region of an AWS account that is not one of ours."""
        nm = re.sub(r"\s*\(.*\)$", "", name or "").strip()
        v = catalog.vendor_by_account(acct) or catalog.vendor_by_name(nm)
        named = nm and nm != acct
        rc = recon.split(":")[0].strip().upper().replace(" ", "_") if recon else v.get("recon", "VENDOR") if v else \
            "NAMED" if named else "UNIDENTIFIED"
        rid = f"p-{slug(v['party'] if v else (nm if named else acct))}"
        if rid in self.gone:
            return self.here(rid)
        self.add_region(rid, v["party"] if v else (nm if named else "unidentified"),
                        v["label"] if v else (f"{nm} · {acct}" if named else acct), kind, rc if rc in self.RECON else "UNIDENTIFIED",
                        v["icon"] if v else ("generic-app" if kind == "identity" else "account"), v["connector"] if v else "none",
                        attrs={"type": "AWS account, inside or outside the organization: the member list was not read"
                               if self.F.unread("members") else "AWS account (outside the organization)", "identifier": acct,
                               "recon": recon or ("vendor catalog" if v else None)})
        return rid

    def src_entity(self, s):
        """View id for the source of an inventory identity edge (region, node or account), or None."""
        if s is None:
            return None
        t = s["resource_type"]
        if s["uid"] in self.ext_region:
            return self.ext_region[s["uid"]]
        if t in ("AWS::Organizations::Account", "AWS::Account"):
            return s["primary_id"]
        if t == "AWS::ServicePrincipal" or is_idc_saml(self.F, s):
            return None
        return self.n_of(s["uid"])

    def unrecorded(self) -> list[dict]:
        """Relations that a policy states and the scanner does not record: with the users of an app (Cognito, Google...), with a
        principal of ours whose IAM was not read, with an outside account in the policy of a queue or a repository (older scans did not
        record it), and with everyone who meets a condition (an account, an organization, the resource that a service acts for)."""
        F, out = self.F, {}
        named = {s["primary_id"]: s for s in F.t("AWS::ServicePrincipal")}
        for nid, r in list(self.row.items()):
            role, kind = r["resource_type"] == "AWS::IAM::Role", "identity" if r["resource_type"] == "AWS::IAM::Role" else "data"
            known = {F.res[e["src_uid"]]["primary_id"] for e in F.inn.get(r["uid"], []) if e["rel"] in ("can_assume", "grants_access")}
            for st in () if self.N[nid]["type"] == "vpc-endpoint" else F.trust_statements(r) if role else F.statements(r):
                if role and not any(pol.action_matches(st, a) for a in ASSUME):
                    continue
                for v in sorted(pol.lets_in(st) - {"*"}):
                    x, m, says = F.arn.get(v), pol.ACCOUNT.match(v), v in pol.principals(st)
                    to, what = None, "unread"
                    if x:
                        if not says and self.n_of(x["uid"]) in self.N:
                            self._pin(self.n_of(x["uid"]), nid, "may call", f"{F.name(x)} → {F.name(r)}: a service may call it for this source", ["detail"])
                    elif role and says and re.fullmatch(r"[\w-]+(\.(?!amazonaws)[\w-]+)+|cognito-identity\.amazonaws\.com", v):
                        to = self.add_region(f"p-{slug(v)}", "app users", f"App users from {'Cognito identity pools' if 'cognito' in v else v}",
                                             "identity", "NAMED", "users", attrs={"type": "users of apps, signed in by", "identifier": v})["id"]
                        if v in named:      # Cognito has a row, and a relation to the role
                            self.ext_region[named[v]["uid"]] = self.home[named[v]["uid"]] = to
                            continue
                    elif F.is_stranger(v):
                        v, what = m[1] if m else v, "AWS::Account"
                        if v not in known:
                            to = self.outside_account(v, kind) if m else self.add_region(
                                f"p-{v}", "unidentified", v, kind, "UNIDENTIFIED", "account", attrs={"type": "another AWS organization", "identifier": v})["id"]
                    elif v == F.org_id():
                        to = self.root
                    elif m and m[1] in self.N and (re.match(r"arn:[^:]*:(iam|sts)::\d+:(?!root$|saml-provider/AWSSSO_)", v) if says else m[1] != r["account_id"]):
                        to = m[1]
                    if to:
                        self.ext_region[v] = to
                        e = out.setdefault((v, r["uid"]), {
                            "rel": "can_assume" if role else "grants_access", "src_uid": v, "dst_uid": r["uid"], "props": {"actions": [], **(
                                {} if says else {"conditions": st.get("Condition")})},
                            "src": {"uid": v, "resource_type": what, "primary_id": v, "arn": None}})
                        e["props"]["actions"] += [a for a in pol.as_list(st.get("Action", "*")) if a not in e["props"]["actions"]]
            # an access list names another account by its canonical user id; the scanner names the accounts of the scan
            for cid, perms in sorted((F.bucket_grants(r) or {}).items()) if self.N[nid]["type"] == "s3-bucket" else ():
                if cid in (*catalog.ACL_GROUPS.values(), *catalog.AWS_CANONICAL_IDS.values()) or cid in self.acl_owner:
                    continue
                self.ext_region[cid] = self.add_region(f"p-{slug(cid[:12])}", "unidentified", f"{cid[:12]}…", kind, "UNIDENTIFIED",
                                                       "account", attrs={"type": "an AWS account, named by the canonical user id in a bucket access list",
                                                                         "identifier": cid})["id"]
                out[(cid, r["uid"])] = {"rel": "grants_access", "src_uid": cid, "dst_uid": r["uid"],
                                        "props": {"via": "bucket_acl", "actions": sorted({a for p in perms for a in catalog.ACL_ACTIONS.get(p, [])})},
                                        "src": {"uid": cid, "resource_type": "AWS::Account", "primary_id": cid, "arn": None}}
        return list(out.values())

    # ------------------------------------------------------------------ identity + data edges (from inventory edges)
    def build_identity_edges(self):
        F = self.F
        pins, callers = defaultdict(set), defaultdict(list)
        for nid, docs in self.docs.items():
            if self.N[nid]["type"] != "iam-group":
                callers[self.N[nid]["account"]].append((nid, docs))
        for e in F.edges + self.unrecorded():
            rel, props = e["rel"], e["props"] or {}
            s, d = e.get("src") or F.res.get(e["src_uid"]), F.res.get(e["dst_uid"])
            if rel == "can_assume" and d:
                dn = self.n_of(d["uid"])
                if not dn or self.N[dn]["type"] == "permission-set":
                    continue
                sn = self.src_entity(s)
                if not sn:
                    continue
                priv = self.role_priv.get(dn, ("unknown", ""))[0]
                gate, label, w = None, "can assume", 1.0
                conds = self._conditions([st for st in F.trust_statements(d) if any(pol.action_matches(st, a) for a in ASSUME)], s, props)
                if sn in self.R and s["resource_type"] == "AWS::Account":
                    ext_id = "sts:externalid" in conds
                    gate = {"state": "pass", "text": "ExternalId"} if ext_id else {"state": "fail", "text": "no ExternalId"}
                    label = "role trust"
                    w = 3.0 if ext_id else 1.0
                    self.fp[sn].append((PRIV_W[priv], f"trust to {F.name(d)} ({priv})"))
                    for uid, acts in F.named_in(self.docs.get(dn, ())).items():
                        if F.res[uid]["resource_type"] != "AWS::IAM::Role":
                            dp = F.actions_privilege(sorted(acts))
                            self.fp[sn].append((PRIV_W[dp], f"{dp} of {F.name(F.res[uid])} via {F.name(d)}"))
                elif sn in self.R and self.R[sn]["party"] == "app users":
                    guests = any("unauthenticated" in v for k, v in conds.items() if k.endswith(":amr"))
                    app = any(k.endswith((":aud", ":app_id")) for k in conds)
                    gate = {"state": "pass", "text": "signed-in users of one app"} if app and not guests else \
                        {"state": "fail", "text": "guests get it without signing in" if app else "users of any app, anywhere"}
                    label = "app users"
                    self.fp[sn].append((PRIV_W[priv], f"trust to {F.name(d)} ({priv})"))
                elif sn in self.R:     # OIDC / SAML provider
                    label = "SAML"
                    if s["resource_type"] == "AWS::IAM::OIDCProvider":
                        claims = {k.split(":")[-1]: vs for k, vs in sorted(conds.items()) if not k.startswith("aws:") and ":" in k
                                  and k.split(":")[-1] not in ("aud", "amr", "azp")}
                        claim = "sub" if "sub" in claims else next(iter(claims), None)
                        sub = claims.get(claim, [])
                        wide = claim == "sub" and any(re.match(r"(system:)?([\w-]+:)?\*", v) for v in sub)     # repo:*, project_path:*...
                        gate = {"state": "fail", "text": "sub claim is a wildcard" if wide else "no sub claim"} if wide or not sub \
                            else {"state": "pass", "text": f"{claim} claim pinned"}
                        label, w = "OIDC", 1.0 if wide or not sub else 3.0
                    self.fp[sn].append((PRIV_W[priv], f"trust to {F.name(d)} ({priv})"))
                elif s["resource_type"] == "unread" and sn == self.root:
                    label = "can assume: everyone in the organization"
                elif s["resource_type"] == "unread" and not s["primary_id"].isdigit():
                    label = f"can assume: {s['primary_id'].split(':')[-1]} of this account, not in the inventory"
                    gate = {"state": "unknown", "text": "principal not read"}
                elif sn in F.accounts:
                    default = sn == F.mgmt_account() and F.name(d) == "OrganizationAccountAccessRole"
                    label = f"{F.acct_name(sn)} account trusted" + (" (Organizations default)" if default else "")
                    if not default and not conds:
                        gate = {"state": "fail", "text": "no condition"}
                    # trusting an account means trusting everyone in it who may call sts:AssumeRole
                    for nid, docs in callers[sn]:
                        if F.may_assume(docs, d["arn"]):
                            self.add_edge("trust", nid, dn, f"can assume ({F.acct_name(sn)} account root trust)", trav=True, w=w, priv=priv,
                                          gate=None if conds else {"state": "fail", "text": "no condition"})
                elif props.get("fallback"):
                    label = "scanner fallback (read-only session policies)"
                    gate = {"state": "pass", "text": "session policies"}
                    w = 5.0
                else:
                    label = "can assume" + (f" ({props['via']})" if props.get("via") else "")
                    if props.get("via") and not conds:
                        gate = {"state": "fail", "text": "no condition"}
                layers = None if sn in self.R else (["identity", "accounts"] if sn in F.accounts else ["identity"])
                self.add_edge("trust", sn, dn, label, layers=layers, gate=gate, trav=True, w=w, priv=priv,
                              public=label == "app users" and gate["state"] == "fail")
            elif rel == "can_pass_role":
                a, b = self.n_of(e["src_uid"]), self.n_of(e["dst_uid"])
                if a and b:
                    self.add_edge("trust", a, b, "iam:PassRole", trav=True, w=1.0, priv=self.role_priv.get(b, ("unknown",))[0])
            elif rel == "grants_access" and props.get("via") != "endpoint_policy":      # that one filters, it gives nothing
                a, b = self.src_entity(s), self.n_of(e["dst_uid"])
                if a and b:
                    acts = self.granted(e)
                    pr = F.actions_privilege(acts)
                    # a condition shows when every way in asks one; an access list asks none
                    verbs, asks = " + ".join(x.split(":")[-1].replace("Object", "") for x in acts), [] if props.get("permissions") else \
                        [pol.cond_keys(st.get("Condition")) for st in F.naming([*F.statements(d), *F.grant_statements(d)], s) or [{"Condition": props.get("conditions")}]]
                    shut = a in self.R and any(pol.shuts_out(st, s["primary_id"], acts) for st in F.statements(d))
                    self.add_edge("grant", a, b, f"{VIA.get(props.get('via'), 'resource policy')}: {verbs}" + (f" if {', '.join(sorted({*sum(asks, [])}))}" if asks and all(asks) else ""),
                                  trav=not shut, w=1.0, priv=pr, write=pr != "read",
                                  gate={"state": "pass", "text": "a Deny for outsiders stops it"} if shut else
                                  {"state": "fail", "text": "write access"} if pr != "read" and a in self.R else None,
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
                    # a merged relation holds a list of Sids; a single one, None for a Deny without a Sid, prints as it is
                    self.add_edge("endpoint", s["primary_id"], b, f"via {s['primary_id']} (perimeter "
                                  f"{', '.join(map(str, sid if isinstance(sid := props.get('sid'), list) else [sid]))})",
                                  layers=["network", "data"])
                elif s["resource_type"] == "AWS::EC2::NatGateway" and b:
                    for ip in (str(v).split("/")[0] for v in pol.as_list(props.get("value", ""))):    # a merged relation holds a list
                        if rid := self.eip_region.get(ip):
                            self.add_edge("nat_egress", rid, b, f"SourceIp {ip} passes the perimeter",
                                          layers=["outside", "network", "data"])
        # who reaches which data: every policy that names a store (the scanner's data_access covers inline role policies only)
        readers = defaultdict(set)
        for nid, docs in self.docs.items():
            for uid, acts in sorted(F.named_in(docs).items()):
                b, pr = self.n_of(uid), F.actions_privilege(sorted(acts))
                if b and F.res[uid]["resource_type"] == "AWS::IAM::Role":
                    if any(pol.wild(a, "iam:PassRole") for a in acts):
                        self.add_edge("trust", nid, b, "iam:PassRole", trav=True, w=1.0, priv=self.role_priv.get(b, ("unknown",))[0])
                elif b:
                    readers[b].add(self.N[nid]["short"])
                    self.add_edge("data_access", nid, b, join_list(sorted(acts), 3), trav=True, w=1.0, priv=pr, write=pr != "read",
                                  consume=True)
        for b, who in readers.items():
            self.N[b]["attrs"]["named in the policies of"] = join_list(sorted(who))
        # what a setting names: the role that a function runs as, a key, a queue... The scanner records this for most types only
        known = {(e["src_uid"], e["dst_uid"]) for e in F.edges}
        for nid, r in self.row.items():
            for k, v in [*F.cfg(r).items(), *((k, a.get("value")) for k, a in (r["supplementary"] or {}).items() if a.get("status") == "ok")]:
                for arn in () if "Polic" in k or k == "kms:ListGrants" else re.findall('arn:[^"]+', v if isinstance(v, str) else json.dumps(v)):
                    x = F.arn.get(arn) or F.arn.get(arn.split("/stream/")[0])
                    to = x and self.n_of(x["uid"])
                    if to in self.N and k in ("Role", "RoleArn"):
                        pins[(to, nid)].add(F.name(r))
                    elif to in self.N and (r["uid"], x["uid"]) not in known:
                        self._pin(nid, to, k, f"{F.name(r)} → {F.name(x)}: {k}", ["detail"])
        for (rn, inst), names in sorted(pins.items()):
            # back: whoever controls the workload holds its role, not the other way round
            self.add_edge("pin", rn, inst, f"{join_list(sorted(names))} runs as {self.N[rn]['short']}",
                          layers=[self.N[rn]["plane"], self.N[inst]["plane"]], trav=True, back=True, w=1.0)
        for b, nid in sorted(self.bucket_pol.items()):
            self.add_edge("pin", nid, b, f"the {self.N[b]['name']} bucket and its bucket policy", layers=["data", "identity"])

    def _conditions(self, sts, src, props):
        """{condition key: values} that the statements `sts` of a policy ask of `src`. With several statements for it, only what
        all of them ask for counts: one open way in is enough. A conditional Deny asks it of every way."""
        ways, sts = [], list(sts)
        acct = src.get("account_id") if re.fullmatch(r"\d{12}", str(src.get("account_id"))) else src["primary_id"]
        deny = {k.lower(): [] for st in sts if st.get("Effect") == "Deny" and ({"*", src["arn"], src["primary_id"]} & {*pol.principals(st)} or
                                                                            any(re.fullmatch(rf"arn:[^:]+:iam::{acct}:root", p) for p in pol.principals(st)))
                for k in pol.cond_keys(st.get("Condition"))}
        for st in self.F.naming(sts, src) or [{"Condition": props.get("conditions")}]:
            ways.append(defaultdict(list))
            for op, kv in (st.get("Condition") or {}).items():
                for k, v in kv.items():
                    ways[-1][k.lower()] += ["*"] if "Not" in op else [str(x) for x in pol.as_list(v)]
        return deny | {k: [v for way in ways for v in way[k]] for k in set.intersection(*map(set, ways))}

    def granted(self, e):
        """What a resource policy, and the KMS grants of a key, allow to the source of a grant, read from the statements themselves (an
        older scanner kept the first statement only), then what else the scanner merged into the relation (an access list)."""
        F = self.F
        d = F.res[e["dst_uid"]]
        sts = F.naming([*F.statements(d), *F.grant_statements(d)], e.get("src") or F.res[e["src_uid"]])
        acts = sorted({a for st in sts for a in pol.as_list(st.get("Action", "*"))})
        # [] is a NotAction grant from a scanner older than not_actions: everything, never a read
        return acts + [a for a in (e["props"] or {}).get("actions") or [] if not any(pol.wild(x, a) for x in acts)] or ["*"]

    # ------------------------------------------------------------------ on-prem
    def build_onprem(self):
        F = self.F
        live = {F.cfg(v).get("CustomerGatewayId") for v in F.vpn.values()}
        cg = sorted(F.cgw.items(), key=lambda kv: (kv[0] not in live, kv[0]))       # first one that a VPN uses
        if not cg:
            return
        # shortcut: one on-prem block. With several customer gateways only the first is drawn there and the others are
        # ordinary tokens; give the page a list of blocks when an estate with several sites shows up
        cid, c = cg[0]
        cc = F.cfg(c)
        vpns = sorted(v for v, r in F.vpn.items() if F.cfg(r).get("CustomerGatewayId") == cid)
        cidrs = set()
        for v in vpns:
            vgw = F.cfg(F.vpn[v]).get("VpnGatewayId")
            cidrs |= {d for rt in F.rtb for d, t in F.routes(rt) if vgw and t == vgw and d not in ("0.0.0.0/0", "::/0")}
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
        self.home[c["uid"]] = oid
        self.onprem = {"id": oid, "name": F.name(c), "cidrs": sorted(cidrs), "icon": "datacenter-group", "vpn": vl,
                       "future": True, "layers": ["outside", "network"], "recon_class": "NAMED",
                       "attrs": {"type": "on-prem over Site-to-Site VPN", "range": ", ".join(sorted(cidrs)),
                                 "customer gateway": f"{cid} · {ip or 'no fixed address'} · ASN {cc.get('BgpAsn')}", "device": cc.get("DeviceName"),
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
        to_att, att_in, nat_in = defaultdict(list), defaultdict(list), defaultdict(list)    # by attachment; by subnet
        for rid in sorted(F.tgw_rt):
            for r in F.tgw_routes(rid):
                to_att[r["att"]].append(r)
        for x, a in sorted(F.tgw_att.items()):
            for s in F.subnets_of(a):
                att_in[s].append(x)
        for x, n in sorted(F.nat.items()):
            nat_in[F.cfg(n).get("SubnetId")].append(x)
        inspected = {F.cfg(a).get("ResourceId") for a in F.tgw_att.values()
                     if any(t.startswith("vpce-") for s in F.subnets_of(a) for _, t in F.routes(F.rt_of_subnet(s)))}
        for aid, a in sorted(F.tgw_att.items()):
            c = F.cfg(a)
            tid = c.get("TransitGatewayId")
            if tid not in self.N:
                continue
            if c.get("ResourceType") == "vpn":
                if c.get("ResourceId") in self.N:
                    self.add_edge("vpn", c["ResourceId"], tid, f"VPN attachment ({F.name(a)})", trav=True, both=True, w=1.0)
                continue
            if aid not in self.N:
                continue
            vid = c.get("ResourceId")
            if c.get("ResourceOwnerId") and c["ResourceOwnerId"] not in F.accounts:
                self.add_edge("tgw_attachment", self.outside_account(c["ResourceOwnerId"]), aid, f"{c.get('ResourceType')} {vid} of another organization",
                              trav=True, w=1.0)
            elif vid in F.tgw:
                self.add_edge("tgw_attachment", aid, vid, "transit gateway peering")
            own = F.vpc_cidrs(vid)
            unused = vid in inspected and F.tgw_read(tid) and all(any(covers(o, r["dest"]) for o in own) for r in to_att[aid])
            vname = F.name(F.vpc.get(vid)) if F.vpc.get(vid) else vid
            if any(r["dest"] == "0.0.0.0/0" for r in to_att[aid]):
                self.add_edge("tgw_attachment", tid, aid, f"0.0.0.0/0 → {F.name(a)}", trav=True, both=True, w=1.0)
            else:
                self.add_edge("tgw_attachment", aid, tid, f"attachment · {vname}" + (": no route uses it" if unused else ""),
                              unused=unused, trav=True, both=True, w=1.0)
        for x, v in sorted(F.vpn.items()):
            if F.cfg(v).get("VpnGatewayId") in self.N:
                self.add_edge("vpn", x, F.cfg(v)["VpnGatewayId"], "VPN to a virtual private gateway", trav=True, both=True, w=1.0)
        for rid, rt in sorted(F.tgw_rt.items()):
            tid = F.cfg(rt).get("TransitGatewayId")
            rl = [{"dest": r["dest"], "target": F.name(F.tgw_att[r["att"]]) if r["att"] in F.tgw_att else r["att"]}
                  for r in F.tgw_routes(rid)]
            towards = defaultdict(list)
            for x in rl:
                towards[x["target"]].append(x)
            if tid in self.N:
                self.add_edge("route_assoc", rid, tid, "route table of the TGW", routes=rl)
            for aid in F.tgw_assoc(rid):
                a = F.tgw_att.get(aid)
                if not a:
                    continue
                tgt = aid if aid in self.N else (F.cfg(a).get("ResourceId") if F.cfg(a).get("ResourceId") in self.N else None)
                if tgt:
                    self.add_edge("route_assoc", rid, tgt, f"association · {F.name(a)}", routes=towards[F.name(a)])
        egress = {r["att"] for rt in F.tgw_rt for r in F.tgw_routes(rt) if r["dest"] == "0.0.0.0/0"}
        for vid in sorted(self.vpc_node):
            vname = F.name(F.vpc[vid])
            subs_by_rt = defaultdict(list)
            for s in F.subnets_in.get(vid, ()):
                subs_by_rt[F.rt_of_subnet(s)].append(s)
            merged = defaultdict(list)
            for rt, subs in sorted(subs_by_rt.items(), key=lambda kv: str(kv[0])):
                if not rt:
                    continue
                hosts_att, hosts_nat = (sorted({x for s in subs for x in here[s] if x in self.N and (here is nat_in or x in egress)})
                                        for here in (att_in, nat_in))
                for dest, tgt in F.routes(rt):
                    if tgt == "local" or tgt not in self.N:
                        hop = F.pid.get(("*", tgt))
                        if hop and self.at(hop["uid"]) in self.N:
                            merged[(vid, self.at(hop["uid"]), "route_assoc", "")].append(dest)
                        elif not hop and not tgt.startswith(("local", "vpce-", "eni-", "i-", "igw-", "eigw-", "nat-")):     # a hub, Cloud WAN...
                            rid = self.add_region(f"v-{slug(tgt)}", "not read", f"{tgt.split('/')[-1]}", "network", "UNIDENTIFIED", "router",
                                                  attrs={"what": "VPCs route to it, and it is not in the inventory"}, what="unread route target")["id"]
                            self.add_edge("route_assoc", vid, rid, f"{vname} {dest} → {tgt}")
                            self.fp[rid].append((1, f"route of {vname}"))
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
                    else:
                        merged[(vid, tgt, "route_assoc", "")].append(dest)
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
                    lab = f"{vname} {ds} → {self.N[t]['short']}"
                self.add_edge(k, s, t, lab, trav=k in ("tgw_attachment",), both=True, w=1.0)
        for iid in sorted({t for rt in F.rtb for _, t in F.routes(rt) if t in F.igw and t in self.N}):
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
                att, dst = F.vpc_att(F.cfg(e).get("VpcId")), (F.vpc_cidrs(F.cfg(e).get("VpcId")) or [None])[0]
                if att in self.N and dst and any(x != att and F.tgw_forward(x, dst)[0] == att for x in F.tgw_att):     # other VPCs use it
                    self.add_edge("endpoint", att, eid, f"endpoint path → {eid}", trav=False)
        for p in sorted((r for r in F.t("AWS::EC2::VPCPeeringConnection") if not F.dead(r)), key=lambda r: r["uid"]):
            c, ends = F.cfg(p), []
            for side in ("RequesterVpcInfo", "AccepterVpcInfo"):
                i = c.get(side) or {}
                vid, own = i.get("VpcId"), i.get("OwnerId")
                if vid and vid not in self.N:
                    self.add_region(f"v-{slug(vid)}", "this organization" if own in F.accounts else "unidentified",
                                    f"{vid} · {F.acct_name(own)} {i.get('Region') or ''}".strip(), "network",
                                    "OURS" if own in F.accounts else "UNIDENTIFIED", "vpc-group",
                                    attrs={"what": "the far side of a VPC peering connection, not read", "CIDR": i.get("CidrBlock")},
                                    what="peered VPC")
                    self.fp[f"v-{slug(vid)}"].append((1, "VPC peering"))
                ends.append(vid if vid in self.N else f"v-{slug(vid)}" if vid else None)
            if all(ends):                   # traffic does not travel on from one peering into a third network
                self.add_edge("tgw_attachment", *ends, f"VPC peering {F.name(p)} ({(c.get('Status') or {}).get('Code', 'status not read')})")
        @functools.cache
        def senders(cidr, vid, att):
            """The networks in `cidr` whose traffic to this VPC the transit gateway delivers."""
            out, dst = [], (F.vpc_cidrs(vid) or [None])[0]
            for oid, oa in sorted(F.tgw_att.items()):
                oc = F.cfg(oa)
                cids = F.vpc_cidrs(oc.get("ResourceId")) if oc.get("ResourceType") == "vpc" else \
                    (self.onprem["cidrs"] if oc.get("ResourceType") == "vpn" and self.onprem else [])
                if oid != att and any(covers(cidr, c) or covers(c, cidr) for c in cids) and F.tgw_forward(oid, dst)[0] == att:
                    out.append("on-prem" if oc.get("ResourceType") == "vpn" else
                               (F.name(F.vpc.get(oc.get("ResourceId"))) if F.vpc.get(oc.get("ResourceId")) else oid))
            return out
        # internal reach into data stores: a security group rule admits a private range that routes here over the TGW, a VPN
        # gateway or a peering, or it admits the security group of a workload.
        # shortcut: a range inside the store's own VPC draws no line; draw one from the subnets it covers when that is wanted
        carriers = defaultdict(set)
        for nid, r in self.row.items():
            for g in F.sgs_of(r):
                carriers[g].add(nid)
        peer = {pcx: [i.get("VpcId") for i in (F.cfg(p).get("RequesterVpcInfo") or {}, F.cfg(p).get("AccepterVpcInfo") or {})]
                for pcx, p in ((p["primary_id"], p) for p in F.t("AWS::EC2::VPCPeeringConnection")) if not F.dead(p)}
        for n in [x for x in self.nodes if x["plane"] == "data" and x.get("vpc") and x["id"] in self.row]:
            att, rt = F.vpc_att(n["vpc"]), F.rt_of_subnet(n.get("subnet"))
            for rule in F.ingress(self.row[n["id"]]):
                pt, cidr = F.port_text(rule), rule["cidr"]
                srcs = att in self.N and cidr and F.inside(cidr) and senders(cidr, n["vpc"], att)
                if srcs:            # walkable only for on-prem: the other senders are VPCs, which no path enters through the TGW
                    self.add_edge("data_access", att, n["id"], f"{pt} ← {cidr} ({join_list(srcs, 5)} via the TGW)",
                                  layers=["network", "data"], trav="on-prem" in srcs, w=1.0, priv="network")
                hop = cidr and rt and F.route_target(rt, cidr)[0] or ""
                far = [v if v in self.N else f"v-{slug(v)}" for v in peer.get(hop, ()) if v and v != n["vpc"]]
                for src in [hop] * (hop.startswith("vgw-") and hop in self.N) + [v for v in far if v in self.N or v in self.R]:
                    self.add_edge("data_access", src, n["id"], f"{pt} ← {cidr} (via {hop})", layers=["network", "data"], trav=True, w=1.0,
                                  priv="network")
                for src in sorted(carriers.get(rule["ref"], ())) if str(rule["ref"]).startswith("sg-") else ():
                    if src != n["id"]:
                        self.add_edge("data_access", src, n["id"], f"{pt} ← {F.name(F.sg[rule['ref']]) if rule['ref'] in F.sg else rule['ref']}",
                                      layers=["network", "data"],
                                      trav=True, w=1.0, priv="network")

    # ------------------------------------------------------------------ internet exposure and latent rules
    def _range_region(self, cidr):
        """The globe region of an address range that a security group admits."""
        n = net(cidr)
        if n and n.prefixlen < (8 if n.version == 4 else 16):       # everything, or half of it
            return self.add_region("x-any", "Internet", "any address · 0.0.0.0/0 inbound", "network", "SPECIAL", "internet",
                                   attrs={"what": "any public address"})["id"]
        v = catalog.vendor_by_range(cidr)
        if v:
            return self.add_region(f"x-{slug(v['party'])}", v["party"], f"{v['label']} address ranges", "network", "VENDOR", v["icon"],
                                   v["connector"], attrs={"evidence": "published ranges in the vendor catalog"})["id"]
        rc, desc = self.F.classify_ip(cidr)
        wide = n and n.prefixlen < (24 if n.version == 4 else 48)
        return self.add_region(f"x-{slug(cidr)}", {"SPECIAL": "documentation range", "OURS": "this organization"}.get(rc, "unidentified range"),
                               cidr, "network", rc, "globe", attrs={"range": cidr, "recon": desc},
                               what="wide address range" if wide else "allowed address")["id"]

    def way_in(self, r, text, subnets, every, public):
        """(internet gateway, None, None) when the internet reaches a network interface, else (None, why not, the control that
        decides it as (state, text))."""
        F = self.F
        if F.dead(r) or not public.search(text):
            return None, f"it is {F.dead(r)}" if F.dead(r) else "no public address", None
        rule = F.cfg(F.pid.get(("cloudmap::EC2::RegionalSettings", f"{r['account_id']}:{r['region']}"))).get("VpcBlockPublicAccessOptions") or {}
        held = None
        for s in subnets or [None]:
            mode = F.cfg(F.subnet.get(s)).get("BlockPublicAccessStates") or rule
            way = F.way_out(s, every)
            if way is not None and not way.startswith("igw-"):
                way = next((t for d, t in F.routes(F.rt_of_subnet(s)) if t.startswith("igw-") and covers(every, d)), way)
            if mode.get("InternetGatewayBlockMode", "off") != "off":
                sure = rule.get("InternetGatewayExclusionsAllowed") == "not-allowed"
                held = None, "VPC Block Public Access is on", ("pass", "VPC Block Public Access") if sure else \
                    ("unknown", "VPC Block Public Access, its exclusions were not read")
            elif way and way.startswith("igw-"):
                return way, None, None
            elif way is None:
                held = None, "its route table was not read", ("unknown", "route table not read")
            elif way.startswith(("vpce-", "eni-", "i-")):
                held = None, f"its route goes through {way}", ("unknown", "a firewall or appliance, not evaluated")
        return held or (None, "no route in", None)

    def build_exposure(self):
        """Who can come in: public address + route + security group rule = exposed now; a rule alone is latent.
        shortcut: network ACLs are not evaluated, so "exposed now" can be wrong where an ACL blocks the port; add them
        when an estate uses custom ACLs."""
        F = self.F
        igw_counted = set()
        for n in list(self.nodes):
            r = self.row.get(n["id"])
            if not r or n["type"] in {"vpc", "default-vpc", "subnet", "vpc-endpoint", "AWS::EC2::VPCPeeringConnection"} | catalog.NO_SERVER \
                    or n["type"] == "rds-cluster" and "PubliclyAccessible" not in F.cfg(r):        # its instances are the ones to reach
                continue
            now, held = defaultdict(set), defaultdict(set)      # region -> {(how it gets in or why not, port)}
            for text, sgs, subnets in F.faces(r):
                rules = [(x["cidr"], F.port_text(x)) for x in F.ingress(r, sgs) if x["cidr"] and not F.inside(x["cidr"])]
                facing = any(public.search(text) for _, public in WAYS_IN)
                if n["type"] == "load-balancer" and not F.listeners(r):
                    rules, sgs = [], [None]
                elif n["type"] == "load-balancer" and not sgs and facing:       # no security group: every listener is open
                    rules = [("0.0.0.0/0", f"{p}/{proto}") for p, proto in F.listeners(r)]
                if facing and any(g not in F.sg for g in sgs):
                    n["attrs"]["exposure"] = "not known: it has a public address, and " + (
                        "none of its listeners is in the inventory" if sgs == [None] else "its security group was not read")
                elif facing and any(str(x["ref"]).startswith("pl-") for x in F.ingress(r, sgs)):
                    n["attrs"]["exposure"] = "not known in full: a rule admits a prefix list, and its addresses were not read"
                ways = {}
                for cidr, port in rules:
                    way = ways.get(cidr) or ways.setdefault(cidr, self.way_in(r, text, subnets, cidr, WAYS_IN[":" in cidr][1]))
                    (now if way[0] else held)[self._range_region(cidr)].add((way, port))
            for rid in sorted(now.keys() | held.keys()):
                hits = now.get(rid) or held[rid]
                (igw, why, gate), ports = min((w for w, _ in hits), key=lambda w: (not w[2] or w[2][0] != "unknown", str(w))), {p for _, p in hits}
                pt = ", ".join(sorted(ports, key=lambda p: (not p[0].isdigit(), int(re.match(r"\d*", p)[0] or 0), p)))
                if igw:
                    web, src = ports <= catalog.WEB, rid
                    gate = {"state": "fail", "text": "exposed now"} if rid == "x-any" else \
                        {"state": "pass" if web else "fail", "text": f"{pt} only" if web else f"{pt} exposed"}
                    if rid == "x-any" and igw in self.N:
                        src = igw
                        self.add_edge("internet", rid, igw, f"internet → {self.N[igw]['short']} (0.0.0.0/0 inbound)",
                                      gate=gate, trav=True, w=1.0)
                        if igw not in igw_counted:
                            igw_counted.add(igw)
                            self.fp[rid].append((1, f"route 0.0.0.0/0 → {self.N[igw]['short']}"))
                    self.add_edge("internet", src, n["id"], pt, gate=gate, trav=True, w=1.0, open=ports)
                    self.fp[rid].append((1, f"security group rule {pt} on {n['short']}"))
                    n["attrs"]["exposure"] = "exposed now: a public address, a route and a rule all exist"
                else:
                    sure = not gate or gate[0] != "unknown"
                    why = ("latent, " if sure else "not known whether it is reachable: ") + why
                    self.add_edge("latent", rid, n["id"], f"{pt} allow rule; {why}", gate=gate and dict(zip(("state", "text"), gate)), open=ports)
                    self.fp[rid].append((1, f"latent rule {pt} on {n['short']}"))
                    n["attrs"].setdefault("exposure", f"{why}. An allow rule exists" + (", but nothing comes in now" if sure else ""))
        # what a policy, a sharing setting or a bucket access list opens to everyone: no network stands in between. Block Public
        # Access stops a bucket policy with RestrictPublicBuckets and an access list with IgnorePublicAcls.
        for nid, r in self.row.items():
            n = self.N[nid]
            block = F.bucket_block(r) if n["type"] == "s3-bucket" else {}
            acl = sorted({p for k, v in (F.bucket_grants(r) or {}).items() if k in catalog.ACL_GROUPS.values() for p in v}) if block else []
            for what, acts, shut in (("a policy", F.public_actions(r) if n["type"] != "vpc-endpoint" else [], block.get("RestrictPublicBuckets", False)),
                                     ("an access list", acl, block.get("IgnorePublicAcls"))):
                if not acts:
                    continue
                rid, role = self._range_region("0.0.0.0/0"), n["type"] == "iam-role"
                pr = self.role_priv[nid][0] if role else F.actions_privilege(
                    [x for a in acts for x in catalog.ACL_ACTIONS.get(a, [a]) if ":" in x or x == "*"])
                gate = {"state": "fail", "text": "open to everyone"} if shut is False else \
                    {"state": "pass" if shut else "unknown", "text": "Block Public Access" + ("" if shut else " was not read")}
                self.add_edge("latent" if shut else "trust" if role else "grant", rid, nid, f"{what} for everyone: {join_list(acts)}",
                              layers=["outside", n["plane"]], gate=gate, trav=not shut, w=1.0, priv=pr, write=pr != "read", public=shut is False)
                self.fp[rid].append((PRIV_W[pr], f"{pr} on {n['short']} for everyone"))

    # ------------------------------------------------------------------ DNS
    def build_dns(self):
        F = self.F
        cgw_ips = {F.cfg(c).get("IpAddress") for c in F.cgw.values()}
        ours = {}                           # an address, a DNS name or (load balancer name, Region) -> its place on the map
        for r in F.res.values():
            c = F.cfg(r)
            if r["resource_type"] not in ("AWS::Route53::RecordSet", "AWS::EC2::EIP", "AWS::EC2::NatGateway"):
                for v in [c.get(k) for k in catalog.DNS_KEYS] + catalog.OWN_NAME.findall(json.dumps(c)):
                    if v and isinstance(v, str):
                        ours.setdefault(v.lower(), self.at(r["uid"]))
                if r["resource_type"] == "AWS::EC2::NetworkInterface" and str(c.get("Description")).startswith("ELB "):
                    ours.setdefault((c["Description"][4:], r["region"]), self.at(r["uid"]))
        for r in F.t("AWS::Route53::RecordSet"):        # a record can lead to another one of ours
            zone = next((self.n_of(e["dst_uid"]) for e in F.out.get(r["uid"], []) if e["rel"] == "in_zone"), None)
            ours.setdefault(F.cfg(r).get("Name", "").rstrip(".").lower(), zone)
        # "dangling" is only said when the addresses of every account were read
        sure = F.scan["accounts_scanned"] == F.scan["accounts_total"] and not any(
            a["status"] in ("access_denied", "error", "throttled", "partial") for a in F.attempts if a["resource_type"] == "AWS::EC2::EIP")
        for rec in sorted(F.t("AWS::Route53::RecordSet"), key=lambda r: r["uid"]):
            if "aws_managed" in F.labels.get(rec["uid"], ()):
                continue
            c = F.cfg(rec)
            zone = next((self.n_of(e["dst_uid"]) for e in F.out.get(rec["uid"], []) if e["rel"] == "in_zone"), None)
            if not zone:
                continue
            name = c.get("Name", "").rstrip(".").replace("\\052", "*")
            typ = c.get("Type")
            drawn = False                   # whether the scanner already said where the record leads
            for e in F.out.get(rec["uid"], []):
                p, dst = e["props"] or {}, F.res[e["dst_uid"]]
                if e["rel"] == "dns_alias" and self.n_of(dst["uid"]):
                    drawn = True
                    self.add_edge("dns", zone, self.n_of(dst["uid"]), f"{typ} {name} → {F.name(dst)}", layers=["network", "detail"])
                elif e["rel"] == "dns_points_to" and (p.get("ip") or F.name(dst)) not in ours and (sure or e.get("dst_class") != "dangling"):
                    drawn = True
                    ip, rng, dangling = p.get("ip") or F.name(dst), p.get("range"), e.get("dst_class") == "dangling"
                    rc, desc = ("CLOUD_RANGE", rng) if rng else F.classify_ip(ip)
                    party = ("AWS " + rng.split(" (")[0]) if rng else desc
                    rid = f"d-{slug(name.replace('*', 'any'))}-{slug(ip)}"
                    self.add_region(rid, party, f"{name} → {ip}" + (" (dangling)" if dangling else ""), "recon", rc, "hosted-zone",
                                    attrs={"record": f"{name} {typ} → {ip}", "recon": desc,
                                           "evidence": f"dangling: searched {p.get('searched')}" if dangling else None})
                    self.home.setdefault(e["dst_uid"], rid)
                    self.add_edge("dns", zone, rid, f"{typ} {name} → {ip}" + (" (dangling)" if dangling else ""))
                    self.fp[rid].append((1, "dangling DNS record" if dangling else f"{typ} record"))
            alias = (c.get("AliasTarget") or {}).get("DNSName")
            for v in [] if drawn else [x.get("Value", "") for x in c.get("ResourceRecords") or []] + [alias] * bool(alias):
                host = (v.split() or [""])[-1].rstrip(".").lower().removeprefix("dualstack.")
                gone = False
                if m := re.match(r"ec2-(\d+)-(\d+)-(\d+)-(\d+)\.(?:compute-1|([a-z0-9-]+)\.compute)\.", host):
                    host, at = ".".join(m.groups()[:4]), m[5] or "us-east-1"        # the host name of an EC2 address says it all
                    gone = sure and all(at in a["regions_read"] for a in F.accounts.values())
                elb = re.fullmatch(r"(?:internal-)?(.+)-\d+\.([a-z0-9-]+)\.elb\.amazonaws\.com(?:\.cn)?", host)
                s3 = re.match(r"(?:(.+)\.)?s3[.-].*amazonaws\.com", host)     # an alias to a website endpoint: the bucket has the record's name
                bucket = s3 and F.pid.get(("AWS::S3::Bucket", s3[1] or name))
                tn = ours.get(host) or elb and ours.get(elb.groups()) or bucket and self.n_of(bucket["uid"])
                text, address = f"{typ} {name} → {host}", bool(net(host))
                if tn:
                    self.add_edge("dns", zone, tn, text, layers=["network", "detail"])
                elif host in cgw_ips and self.onprem:
                    self.add_edge("dns", zone, self.onprem["id"], text + " (customer gateway)", layers=["outside", "recon"])
                elif host in self.eip_region:
                    self.add_edge("dns", zone, self.eip_region[host], text, layers=["outside", "recon"])
                elif address and not is_private(host):
                    rid, end = f"d-{slug(host)}", " (dangling)" * gone      # when an unread Region can hold it, it is only unidentified
                    self.add_region(rid, "unidentified address", f"{name} → {host}{end}", "recon", "UNIDENTIFIED", "hosted-zone",
                                    attrs={"record": text, "recon": "not an address found in the Regions read"}, what="unidentified address")
                    self.add_edge("dns", zone, rid, text + end)
                    self.fp[rid].append((1, f"{typ} record"))
                elif catalog.AWS_HOSTED.search(host) and (hit := F.hosted_by(host)):
                    rid = f"d-{slug(host)}"
                    self.add_region(rid, "this organization", f"{hit[1]} {hit[2]} · {F.acct_name(hit[0])}", "recon", "OURS", "hosted-zone",
                                    attrs={"record": text, "evidence": "the scan holds it in the detail layer"}, what="DNS target")
                    self.add_edge("dns", zone, rid, text)
                    self.fp[rid].append((1, f"{typ} record"))
                elif not address and typ in ("CNAME", "MX") or v == alias:
                    hosted = catalog.AWS_HOSTED.search(host)
                    vend = catalog.vendor_by_dns("amazonses.com" if hosted and typ == "MX" else host)
                    rid = f"d-{slug(vend['party'] if vend else host)}"
                    party, label = vend["party"] if vend else "AWS-hosted name" if hosted else host, vend["label"] if vend else host
                    reg = self.add_region(rid, party, f"{label} ({name} {typ})", "recon", vend.get("recon", "VENDOR") if vend else
                                          "UNIDENTIFIED", vend["icon"] if vend else "hosted-zone", vend["connector"] if vend else "none",
                                          attrs={"record": text, "evidence": "vendor catalog" if vend else
                                                 "a name that AWS gives to a customer's resource, and no resource on this map has it: it is "
                                                 "in another account, in a Region that was not read, or deleted" if hosted else None},
                                          what="DNS target")
                    if reg["attrs"].get("record") != text:          # several records lead here: the line lists them
                        reg["label"] = label
                        reg["attrs"].pop("record", None)
                    self.add_edge("dns", zone, rid, text)
                    self.fp[rid].append((1, f"{typ} record"))
        for z in F.t("AWS::Route53::HostedZone"):
            zn = self.n_of(z["uid"])
            for e in F.out.get(z["uid"], []):
                if e["rel"] == "associated_with" and self.n_of(e["dst_uid"]) and zn:
                    self.add_edge("dns", zn, self.n_of(e["dst_uid"]), f"private zone {F.name(z)} associated", layers=["network", "detail"])

    # ------------------------------------------------------------------ every other row
    def here(self, x):
        """The id that stands for `x` after the merges so far."""
        while x in self.gone:
            x = self.gone[x]
        return x

    def owner(self, r, seen=()):
        """The node or globe region that lists a row without a token of its own; None when nothing does."""
        F, t, acct, own = self.F, r["resource_type"], self.here(r["account_id"]), self.here(r["primary_id"])
        if (t.startswith("AWS::Organizations::") or t == "AWS::Account") and own in self.N:
            return own
        if re.fullmatch(r"\d{12}", r["account_id"]) and r["account_id"] not in F.accounts:
            return self.here(self.outside_account(r["account_id"]))         # named by one of our security groups, for example
        if r["account_id"] not in F.accounts or t.startswith("AWS::Organizations::"):
            return self.root                # AWS-managed policies and service principals belong to no account of ours
        host = self.here((F.cfg(r).get("Attachment") or {}).get("InstanceId"))
        if host in self.N:
            return host
        if t in VPC_PARTS and own in self.N:
            return own                      # a shared subnet or VPC part, seen again from another account
        near = [r["parent_uid"]] + [e["dst_uid"] for rel in PART_OF for e in F.out.get(r["uid"], []) if e["rel"] == rel] \
            + [e["src_uid"] for e in F.inn.get(r["uid"], []) if e["rel"] in PART_IN]
        seen = (*seen, r["uid"])
        for uid in near:
            if uid in F.res and uid not in seen:
                return self.home.get(uid) or self.n_of(uid) or self.owner(F.res[uid], seen)
        vpc = self.here(F.vpc_of(r))
        if t in VPC_PARTS and vpc in self.N:
            return vpc
        return acct if t in VPC_PARTS | ACCOUNT_PARTS or t.startswith("cloudmap::") else None

    def build_rest(self):
        """Everything collected that no builder above draws: its owner lists it, or it gets a plain token."""
        F = self.F
        for uid, r in sorted(F.res.items()):
            if uid in self.home or self.n_of(uid) or self.owner(r):
                continue
            t, vpc, subnet = r["resource_type"], F.vpc_of(r), next(iter(F.subnets_of(r)), None)
            plane, icon = catalog.place(t)
            secret = (F.cfg(r).get("Sharing") or {}).get("Known") is False       # a snapshot that did not say who may copy it
            self.add_node(uid, t, F.name(r), plane, r, account=r["account_id"], region=r["region"], vpc=vpc, subnet=subnet,
                          icon=self.icon(t, "generic-app" if t.startswith("AWS::EC2::") else self.icon(icon)), alike=(secret,),
                          attrs={"account": F.acct_name(r["account_id"]), "sharing": "not read" if secret else None,
                                 "owner": ", ".join(sorted({str(e["props"]["claim"]) for e in F.inn.get(uid, []) if (e["props"] or {}).get("claim")})),
                                 **self.facts_of(r)},
                          detail=[f"{t.split('::')[-2]} {noun(t)}"])

    def build_detail(self):
        """The detail layer: one token per strip and service, or per strip and plane when that makes too many. What other
        sources name but the scan did not collect (often in a Region it did not read) is one "?" token per strip, always
        visible: unknown is never shown as safe."""
        F = self.F
        # shortcut: every detail row of one account is held in memory, about 0.7 KB each (700 MB for a million); count them in SQL
        # when scans grow past that
        rows, self.shared = F.detail_rows()
        svcs = {(self.here(acct), rtype.split("::")[1].lower()) for acct, _, rtype, _, _ in rows}
        unread, seen, spot = defaultdict(lambda: defaultdict(Counter)), defaultdict(set), {}
        ends = {x for e in F.loose for x in (e["src_uid"], e["dst_uid"])}
        for acct, region, rtype, name, uid in rows:
            acct, svc = self.here(acct), rtype.split("::")[1].lower()
            nid = f"detail|{acct}|{svc if len(svcs) <= BUDGET else catalog.place(rtype)[0]}"
            if acct not in self.N:
                nid = self.root
            elif rtype.startswith("sweep::"):
                nid = f"unread|{acct}"
                unread[nid][region][" ".join(rtype.split("::")[1:])] += 1
            self.listed[nid][rtype].append(name)
            seen[nid].add((acct, svc, rtype))
            if uid in ends:
                spot[uid] = nid
        for nid in sorted(seen.keys() - {self.root}):
            acct, svc, rtype = min(seen[nid])
            n, where = sum(map(len, self.listed[nid].values())), self.N[acct]["name"]
            if nid in unread:
                here = unread[nid]
                self.add_node(nid, "unread", f"{n} resources seen but not read", "network", account=acct, short=f"{n} not read",
                              icon=self.icon("region-group"),
                              attrs={"account": where,
                                     "what": "named by Resource Explorer, AWS Config or the tagging API, but not collected: their settings "
                                             "are unknown, not assumed safe",
                                     **{reg: join_list([f"{t} ×{k}" for t, k in c.most_common()], 12) for reg, c in sorted(here.items())}},
                              detail=[f"in {count_of(len(here), 'Region')}: {join_list(sorted(here), 3)}"])
            else:
                plane, icon = catalog.place(rtype)
                names = sorted({s for _, s, _ in seen[nid]})
                what = join_list(names, 3)
                self.add_node(nid, "detail", f"{what} · {n} more", plane, account=acct, short=what, layers=[plane, "detail"],
                              icon=self.icon(icon if len(names) == 1 else "generic-app"),
                              attrs={"account": where, "services": ", ".join(names)},
                              detail=[count_of(n, "resource") + " in the detail layer"])
        ties = Counter()                    # a relation with a row of this layer, counted per token, as its rows are
        for e in F.loose:
            ends = [self.at(x) if x in F.res else spot.get(x) for x in (e["src_uid"], e["dst_uid"])]
            ties[(*ends, e["rel"])] += None not in ends
        for (a, b, rel), n in sorted((k, n) for k, n in ties.items() if n):
            self._pin(a, b, rel, f"{n} × {self.words.get(rel, rel)}", ["detail"])

    def at(self, uid):
        """Where a row is on the map: its own token, the one that lists it or, failing both, its account."""
        acct = self.here(self.F.res[uid]["account_id"])
        return self.home.get(uid) or self.n_of(uid) or self.owner(self.F.res[uid]) or (acct if acct in self.N else self.root)

    def build_other_edges(self):
        """Relations that no builder draws. A load balancer's targets and shares are part of the picture; the rest, such as
        generic references and observed calls, are thin lines in the detail layer, so no recorded relation is left out."""
        F = self.F
        self.words = {k: v["description"] for k, v in F.inv.edge_kinds().items()} | {"references": "named in its settings"}
        shared = defaultdict(set)
        for e in F.edges:
            a, b, rel = self.at(e["src_uid"]), self.at(e["dst_uid"]), e["rel"]
            if rel in ("ram_shares", "ram_shared_with"):
                shared[e["src_uid"]].add((rel, b))
            elif rel not in SHOWN and a != b:
                on_map = [] if rel == "targets" or self.is_outside(a) != self.is_outside(b) else ["detail"]
                self._pin(a, b, rel, f"{F.name(F.res[e['src_uid']])} → {F.name(F.res[e['dst_uid']])}: {self.words.get(rel, rel)}", on_map)
        for s in F.t("AWS::RAM::ResourceShare"):
            for p in (F.supp(s, "ram:ListPrincipals") or {}).get("principals") or []:
                m = re.match(r"(?:arn:[^:]*:iam::)?(\d{12})", str(p.get("id")))
                if m and m[1] not in F.accounts:
                    shared[s["uid"]].add(("ram_shared_with", self.outside_account(m[1])))
                elif ":organization/" in str(p.get("id")):
                    shared[s["uid"]].add(("ram_shared_with", self.root))
        for uid, ends in shared.items():
            for what in sorted(b for rel, b in ends if rel == "ram_shares"):
                end = (self.N.get(what) or {}).get("vpc") or what       # the shared subnets of a VPC: one line, a label for each
                text = f"{self.N[what]['name'] + ' ' if end != what else ''}shared through AWS RAM: {F.name(F.res[uid])}"
                for who in sorted(b for rel, b in ends if rel == "ram_shared_with"):
                    self.add_edge("pin", end, who, text, eid=f"ram--{end}--{who}",
                                  layers=[self.N[end]["plane"], "accounts"] if end in self.N and who in self.N else ["outside"])

    def _pin(self, a, b, rel, label, layers):
        self.add_edge("pin", a, b, label, layers=[(self.N.get(x) or {"plane": "outside"})["plane"] for x in (a, b)] + layers,
                      eid=f"{rel}--{a}--{b}", w=1.0, trav=rel == "targets" and (self.N.get(a) or {}).get("type") == "load-balancer"
                      and (self.N.get(b) or {}).get("type") not in FRAME | {"vpc", "subnet"})   # an address's interface listed by its VPC: no hop

    # ------------------------------------------------------------------ look-alikes
    def fold(self):
        """Tokens of the same kind, in the same place, with the same connections, become one ×N token that lists them."""
        while True:
            links = defaultdict(set)
            for e in self.edges:
                if "detail" in e["layers"]:
                    continue                # a line of the detail layer does not keep look-alikes apart
                how = (e["kind"], *e["layers"], (e.get("gate") or {}).get("text"), e.get("unused"),
                       e.get("label") if e["kind"] not in ("pin", "dns", "sso_assignment", "hierarchy") else None)
                links[e["from"]].add((">", e["to"], how))
                links[e["to"]].add(("<", e["from"], how))
            alike = defaultdict(list)
            for n in self.nodes:
                if n["type"] not in NOT_FOLDED:
                    alike[tuple(n.get(k) for k in ("plane", "type", "account", "region", "vpc", "subnet", "icon"))
                          + (*n["layers"], n["_alike"], *(str(n["attrs"].get(k)).split(" ")[0] for k in RISK),
                             frozenset(links[n["id"]]))].append(n["id"])
            for r in self.regions:
                party = None if r["recon_class"] == "UNIDENTIFIED" else r["party"]
                alike[("region", r["kind"], r["recon_class"], r["icon"], r["_what"], party, frozenset(links[r["id"]]))].append(r["id"])
            into = {x: ids[0] for ids in alike.values() for x in ids[1:]}
            if not into:
                people = [n["id"] for n in self.nodes if n["type"] in ("sso-user", "sso-group")]
                if len(people) <= MAX_PRINCIPALS:
                    break
                admins = {e["from"] for e in self.edges if e["kind"] == "sso_assignment" and self.role_priv.get(e["to"], ("",))[0] == "admin"}
                into = {x: group[0] for group in ([x for x in people if x in admins], [x for x in people if x not in admins]) for x in group[1:]}
            self._merge(into)
        self.name_groups()

    def name_groups(self):
        """A token that stands for several is named by their number, and shows their settings: "on ×2, none" when they differ."""
        for x in self.nodes + self.regions:
            ms, t = x.get("members"), x.get("type", "")
            if not ms:
                continue
            ms.sort(key=lambda m: (m["name"], m["id"]))
            x["attrs"] = {}
            for k in dict.fromkeys(k for m in ms for k in m["attrs"]):
                vals = [m["attrs"][k] for m in ms if k in m["attrs"]]
                same = Counter(map(str, vals))
                if len(same) == 1 and len(vals) == len(ms):
                    x["attrs"][k] = vals[0]
                elif len(same) <= 3 and len(max(same, key=len)) <= 40:
                    x["attrs"][k] = ", ".join(v + f" ×{n}" * (n > 1) for v, n in sorted(same.items(), key=lambda t: (-t[1], t[0])))
            if x.get("_inner"):
                x["attrs"]["lines between them"] = x["_inner"]
            if t in ("ou", "org-root"):
                continue                    # still that OU, with the ones below it
            start = re.sub(r"[^-_. ]*$", "", os.path.commonprefix([m["name"] for m in ms]))
            what = f"{start}* ×{len(ms)}" if t == "account" and len(start) > 2 else count_of(
                len(ms), "Identity Center principal" if all(str(m.get("type")).startswith("sso-") for m in ms) else f"{x['short']} subnet" if t == "subnet" else
                "resource" if t == MIXED else noun(t) if t else PARTY.get(x["recon_class"], x["_what"]) if x["_what"] == "outside party"
                else x["_what"])
            kinds = [count_of(k, noun(m)) for m, k in Counter(m.get("type") for m in ms).most_common()] if t == MIXED else []
            if t:
                x["name"], x["detail"] = what, [join_list(kinds or [m["name"] for m in ms], 3)]
                x["short"] = x["short"] if t == "subnet" else what
                x["attrs"] |= {"types": ", ".join(kinds)} if kinds else {}
            else:
                x["label"], x["party"] = what, x["party"] or what

    def _merge(self, into):
        """`into`: id of a token or region -> id of the one that takes it over. Whatever names an id follows."""
        if not into:
            return
        self.gone.update(into)

        def to(x):
            return into.get(x, x)

        def card(x):
            return {"id": x["id"], "name": x.get("name") or x["label"], **({"type": x["type"]} if "type" in x else {}),
                    "attrs": {**({"Region": x["region"]} if "region" in x else {}), **x["attrs"]}}
        for old, new in into.items():
            here = self.N if new in self.N else self.R
            a, b = here[new], here.pop(old)
            a.setdefault("members", [card(a)]).extend(b.get("members") or [card(b)])
            a["_inner"] = a.get("_inner", 0) + b.get("_inner", 0)
            for k, other in (("region", None), ("cidr", None), ("party", ""), ("_what", "outside party"), ("connector", "none"),
                             ("type", MIXED), ("icon", "generic-app" if here is self.N else "globe")):
                if a.get(k) != b.get(k):
                    a[k] = other
            self.fp[new] += self.fp.pop(old, [])
            if old in self.role_priv:
                self.role_priv[new] = max(self.role_priv.get(new, ("unknown", "")), self.role_priv.pop(old), key=lambda p: PRIV_W[p[0]])
        self.nodes, self.regions = [n for n in self.nodes if n["id"] in self.N], [r for r in self.regions if r["id"] in self.R]
        for n in self.nodes:
            for k in ("account", "vpc", "subnet", "region", "cidr"):
                if k in n:
                    n[k] = to(n[k])
                    if n[k] is None:
                        del n[k]
        for ref in (self.uid2n, self.home, self.ps_alias, self.ext_region, self.eip_region):
            ref.update({k: to(v) for k, v in ref.items()})
        self.bucket_pol = {to(k): to(v) for k, v in self.bucket_pol.items()}
        for v in (self.onprem or {}).get("vpn", ()):
            v["to_node"] = to(v["to_node"])
        for f in self.findings:
            f.update({k: to(f[k]) for k in ("node", "region") if k in f})
        kept, edges, meta, now = {}, self.edges, self.emeta, {}
        self.edges, self.E, self.emeta = [], {}, {}
        for e in edges:
            old, m, ends = e["id"], meta[e["id"]], (to(e["from"]), to(e["to"]))
            if ends[0] == ends[1]:          # both ends are one token now
                x = self.N.get(ends[0]) or self.R[ends[0]]
                x["_inner"] = x.get("_inner", 0) + len(e.get("labels", "1"))
                continue
            first = kept.setdefault((old.split("--")[0], *ends, e.get("tunnel")), e)
            if first is not e:
                first.setdefault("labels", [first.get("label", e["kind"])]).extend(e.get("labels") or [e.get("label", e["kind"])])
                self._join(first, e, m)
                now[old] = first["id"]
                continue
            if ends != (e["from"], e["to"]):
                e["from"], e["to"] = ends
                e["id"] = "--".join([old.split("--")[0], *ends] + ([f"t{e['tunnel']}"] if e.get("tunnel") else []))
            now[old] = e["id"]
            self.edges.append(e)
            self.E[e["id"]], self.emeta[e["id"]] = e, m
        for q in self.paths:
            q["steps"], q["edges"] = list(dict.fromkeys(map(to, q["steps"]))), list(dict.fromkeys(now[x] for x in q["edges"] if x in now))
        for f in self.findings:
            if "edges" in f:
                f["edges"] = list(dict.fromkeys(now[x] for x in f["edges"] if x in now))

    # ------------------------------------------------------------------ large scans
    def shrink(self):
        """Draw a large scan coarser, by the plan's rules: at most MAX_STRIPS accounts side by side, about BUDGET tokens and
        MAX_REGIONS outside parties. What nothing points at is counted first. Nothing is left out: a group lists what it
        stands for, and findings and attack paths move with their tokens."""
        self._merge_same(self._groups())
        hot = Counter()
        for s, ids in [(f["severity"], [f.get("region")]) for f in self.findings] + [(q["severity"], q["steps"]) for q in self.paths]:
            hot.update({x: 10 ** SEV_RANK[s] for x in ids})
        rest = sorted(self.regions, key=lambda r: (-hot[r["id"]], r["recon_class"] != "UNIDENTIFIED",
                                                   -sum(w for w, _ in self.fp.get(r["id"], ())), r["id"]))[MAX_REGIONS:]
        self._merge_same({r["id"]: (r["kind"], r["recon_class"]) for r in rest})
        self.name_groups()
        self.org["ous"] = [o for o in self.org["ous"] if o["id"] in self.N]
        admin, accts = defaultdict(set), [a for a in self.org["accounts"] if a["id"] in self.N]
        for a in self.org["accounts"]:
            admin[self.here(a["id"])].update(a["delegated_admin"])
        for a in accts:
            x = self.N[a["id"]]
            a |= {"name": x["name"], "ou": self.here(a["ou"]), "delegated_admin": sorted(admin[a["id"]])}
            a |= {"is_management": False, "tags": {}, "policies": []} if "members" in x else {}
        self.org["accounts"] = accts
        first = {}
        for q in self.paths:                    # the same way through the same groups is one path
            same = first.setdefault((*q["steps"], *q["edges"]), q)
            if same is not q:
                same.setdefault("also", []).append(q["title"])
        self.paths = list(first.values())

    def _merge_same(self, keys):
        """Merge what has the same key: {id: key}."""
        same = defaultdict(list)
        for x, key in keys.items():
            same[key].append(x)
        self._merge({x: ids[0] for ids in same.values() for x in ids[1:]})

    def _groups(self):
        """{token id: key}, where tokens with the same key become one: the finest of these steps that fits in BUDGET."""
        loud = {f["node"] for f in self.findings} | {x for q in self.paths for x in q["steps"]} \
            | {x for e in self.edges if e["kind"] not in ("dns", "pin") for x in (e["from"], e["to"])
               if self.is_outside(e["from"]) != self.is_outside(e["to"])}
        every = {n["id"] for n in self.nodes if n["type"] == "vpc"}
        busy = (every & loud) | {n.get("vpc") for n in self.nodes if n["id"] in loud}
        for limit in (MAX_STRIPS, 18, 12, 8, 5, 3, 1):
            frame = self._frames(limit)
            # what stays as it is: VPC boxes, tokens. Then: are the quiet others counted per type, or all types together?
            for boxes, tokens, mixed in ((every, self.N, False), (every, loud, False), (busy, loud, False), (busy, loud, True),
                                         (busy, (), True), ((), (), True)):
                keys = {}

                def key(x):
                    if x is None or x in keys:
                        return keys.get(x)
                    n, t = self.N[x], self.N[x]["type"]
                    if t in FRAME:
                        k = frame.get(x, x)
                    elif x in (boxes if t == "vpc" else tokens):
                        k = x
                    else:
                        k = (n["plane"], key(n.get("account")), key(n.get("vpc")), key(n.get("subnet")),
                             *((MIXED,) if mixed and x not in loud and t not in ("vpc", "subnet") else
                               (t, n["icon"], n["_alike"] if tokens else None)))
                    keys[x] = k
                    return k
                for n in self.nodes:
                    key(n["id"])
                if len(set(keys.values())) <= BUDGET:
                    return keys
        return keys

    def _frames(self, limit):
        """{account or OU id: key} for at most `limit` strips. The accounts that matter most keep their own; the others share
        a tile per OU, or per OU further up when there are many OUs. Accounts that were not read get tiles of their own:
        unknown is not safe."""
        accts = self.org["accounts"]
        if len(accts) <= limit:
            return {}
        up = {o["id"]: o["parent"] for o in self.org["ous"]}

        def line(ou):
            return [*line(up[ou]), ou] if ou in up else [self.root]
        for depth in range(max(len(line(o)) for o in [self.root, *up]), 0, -1):
            tile = {a["id"]: (line(a["ou"])[:depth][-1], a["unread"]) for a in accts}
            if len({k for k in tile.values() if k[0] != self.root}) <= limit // 2:
                break
        worst, hubs = Counter(), {n.get("account") for n in self.nodes if n["type"] in ("transit-gateway", "identity-center")}
        for f in self.findings:
            worst[self.N.get(f["node"], {}).get("account")] += 10 ** SEV_RANK[f["severity"]]
        ranked = sorted(accts, key=lambda a: (a["is_management"], a["id"] in hubs, worst[a["id"]]), reverse=True)
        own = {a["id"]: a["id"] for a in ranked[:max(0, limit - len(set(tile.values())))]}
        return {o: line(o)[:depth][-1] for o in up} | tile | own

    def count_rows(self):
        """Count every inventory row once, on the token that stands for it or the one that lists it."""
        F = self.F
        for uid, r in F.res.items():
            if uid in self.uid2n:
                x = self.N[self.uid2n[uid]]
                x["rows"] = x.get("rows", 0) + 1
            else:
                self.listed[self.at(uid)][r["resource_type"]].append(F.name(r))
        for uid, to in F.alias.items():         # the same resource, seen by a second collector
            self.listed[self.at(to)][uid.split("|")[0]].append(F.name(F.res[to]))
        for nid, types in self.listed.items():
            x = self.N.get(nid) or self.R.get(nid) or self.onprem
            x["holds"] = [[t, len(names), sorted(names)[:MAX_NAMES]] for t, names in sorted(types.items())]
            x["rows"] = x.get("rows", 0) + sum(h[1] for h in x["holds"])
        for (acct, rtype), k in sorted(self.shared.items()):
            x = self.N.get(self.here(acct)) or self.N[self.root]
            x["shared"] = x.get("shared", Counter()) + Counter({rtype: k})
            x["rows"] = x.get("rows", 0) + k
        for x in self.nodes:
            if "shared" in x:
                x["shared"] = sorted(x["shared"].items())

    def finalize_regions(self):
        for r in self.regions:
            items = self.fp.get(r["id"], [])
            r["footprint"] = sum(w for w, _ in items)
            if items:
                r["footprint_why"] = join_list([f"{why} ({w})" for w, why in items], 8)
            elif not r["footprint_why"]:
                r["footprint_why"] = "no scanned relationship"

    # ------------------------------------------------------------------ scan block + coverage
    def build_scan(self):
        F = self.F
        s = F.scan
        ts = re.sub(r"[^0-9]", "", s.get("finished_at") or s.get("started_at") or "")
        self.scan = {"org_id": F.org_id(), "scan_id": f"scan-{ts[:8]}-{ts[8:12]}" if len(ts) >= 12 else s["scan_id"],
                     "inventory_scan_id": s["scan_id"], "scanned_at": s.get("finished_at") or s.get("started_at") or "",
                     "inventory_sha256": s.get("content_sha256") or "", "partition": s.get("partition") or "aws",
                     "regions_read": s["regions_read"], "regions_unknown": s["regions_not_read"],
                     "accounts_scanned": s["accounts_scanned"], "accounts_total": s["accounts_total"],
                     "rows": sum(x.get("rows", 0) for x in self.nodes + self.regions + [self.onprem or {}]),
                     "recon": {"tier": "0a", "non_aws_requests": F.egress_events,
                               "datasets": [{"name": "cloudmap vendor catalog (built in)", "date": catalog.CATALOG_VERSION}]}}

    def build_coverage(self):
        """What the scan could not see, one line per reason, so a gap is never read as "nothing there"."""
        F, s = self.F, self.F.scan
        cov = self.coverage = []

        def add(scope, status, reason, detail, names=()):
            """`names`: everything the line is about; the page lists it on request."""
            cov.append({"scope": scope, "status": status, "reason": reason, "detail": detail, "names": sorted(names)})

        def where(ids):
            ids = sorted(set(ids) & F.accounts.keys())
            return F.acct_name(ids[0]) if len(ids) == 1 else count_of(len(ids), "account") if ids else "whole scan"

        def tally(names):
            return [f"{x} ×{k}" if k > 1 else x for x, k in sorted(Counter(names).items(), key=lambda t: (-t[1], t[0]))]
        known = not F.unread("members")
        add("organization", "ok" if s["accounts_scanned"] == s["accounts_total"] and known else "partial", "accounts reached",
            f"{s['accounts_scanned']} of {s['accounts_total']} accounts scanned" +
            ("" if known else "; the list of member accounts was not read, so there can be more"))
        for what, kind in (("scp", "service control"), ("rcp", "resource control")):
            if F.unread(what):
                add("organization", "unknown", "policies not read", f"{kind} policies were not read in full: what they forbid is not known")
        for (reach, reason), ids in self._unreached().items():
            add(where(ids), "unknown" if reason in LEFT_OUT.values() else "denied", reach, reason, map(F.acct_name, ids))
        total, groups = len(s["regions_read"]) + len(s["regions_not_read"]), defaultdict(list)
        assumed = {a for a, in F.inv._q("SELECT DISTINCT account_id FROM region_status WHERE source = 'assumed'")}
        for a in self.account_order():
            if F.accounts[a]["reachability"] == "ok":
                groups[(*F.accounts[a]["regions_read"], a in assumed)].append(a)
        for (*rr, guess), ids in groups.items():
            miss = total - len(rr)
            add(f"Regions · {where(ids)}", "partial" if miss or guess else "ok", "Regions read",
                f"{len(rr)} of {total} Regions read ({', '.join(rr) or 'none'})" +
                (f"; the other {miss} are unknown, not assumed empty" if miss else "") +
                ("; the list of Regions was not read, so there can be more" if guess else ""))
        # collections that did not come back with data, then every gap the scan recorded
        words = {"not_enabled": ("not_enabled", "the service is not enabled"), "opt_in_required": ("not_enabled", "the service needs an opt-in"),
                 "access_denied": ("denied", "the scanner role was denied; unknown, not assumed empty"),
                 "error": ("unknown", "the call failed; unknown, not assumed empty"),
                 "throttled": ("unknown", "AWS throttled the calls; unknown, not assumed empty")}
        groups = defaultdict(list)
        for a in F.attempts:
            if a["status"] in words:
                groups[(a["status"], a["collector"])].append(a)
        for (status, svc), xs in sorted(groups.items()):
            state, text = words[status]
            add(f"{svc} · {where(a['account_id'] for a in xs)}", state, xs[0].get("error_code") or status,
                f"{join_list(sorted({a['resource_type'] for a in xs}))} in {join_list(sorted({a['region'] for a in xs}))}: {text}")
        unasked = [what for t, key, what in UNASKED if any(r["capture_status"] != "referenced_only" for r in F.t(t))
                   and not any(key in (r["supplementary"] or {}) for r in F.t(t))]     # one answer, even a failed one: asked
        if unasked:
            add("whole scan", "unknown", "not asked", f"the scanner did not ask for {', '.join(unasked[:-1])}{' and ' if unasked[1:] else ''}"
                f"{unasked[-1]}: who gets in through them is not known")
        old = [F.name(r) for r in F.t("AWS::ElasticLoadBalancingV2::Listener")      # read by an older scanner
               if F.cfg(r).get("Protocol") in ("HTTP", "HTTPS") and "elbv2:DescribeRules" not in (r["supplementary"] or {})]
        if old:
            add("whole scan", "unknown", "not asked", f"the rules of {count_of(len(old), 'listener')} were not asked: where a path or "
                "host rule forwards is not known", old)
        never = [x["scope"].split(":")[-1] for x in json.loads(F.meta.get("coverage") or "{}").get("denominators", {}).get("services", [])
                 if x["scope"].startswith("*|*|")]
        if never:
            add("whole scan", "unknown", "not asked", f"{len(never)} of the less common services were not asked in this scan: unknown, not empty", never)
        groups = defaultdict(list)
        for g in F.gaps:
            d = g.get("detail") or {}
            kind = d["gap_kind"] if d.get("gap_kind") in GAPS else "budget_exhausted" if d.get("skip_reason") == "budget_exhausted" else g["kind"]
            if d.get("role") and kind == "partial_capture":
                sp = d.get("session_policies") or []
                add(where([g["account_id"]]), "partial", d.get("reason", "partial capture"), f"read through {d['role'].split('/')[-1]}" +
                    (f" with session policies {' + '.join(p.split('/')[-1] for p in sp)}" if sp else ""))
            elif kind not in ("foreign_reference", "region_unscannable", "unmodeled_field", "unreachable_account") and d.get("count", 1):
                groups[kind].append((g, d))         # those four are drawn as outside parties, said above, and no gap
        for kind, gs in sorted(groups.items()):
            state, text = GAPS.get(kind, ("unknown", kind.replace("_", " ")))
            n = sum(d["count"] for _, d in gs) if kind == "summarized" else len(gs)
            names = tally(x for g, d in gs for x in [g["region"] if kind == "scp_denied_region" else g["resource_type"] or g["subject"].split("|")[-1]]
                          * (d["count"] if kind == "summarized" else 1))
            add(f"{text} · {where(g['account_id'] for g, _ in gs)}", state, kind, f"{n} {text}: {join_list(names, 8)}", names)
        for r in self.regions:
            if "identity source" in str(r["attrs"].get("type", "")):
                add(f"{r['party']} MFA policy", "unknown", "outside AWS",
                    f"MFA enforcement at {r['party']} is not visible to the scanner")
        if self.onprem and self.onprem["vpn"]:
            add(f"{self.onprem['name']} egress", "unknown", "outside AWS",
                f"{self.onprem['name']}'s own internet egress is not visible to the scanner")
        add("outside parties", "ok", "offline datasets", f"named from the built-in catalog ({catalog.CATALOG_VERSION}); "
            f"{F.egress_events} requests to anything but AWS")

    def _unreached(self):
        """{(reachability, reason in words): account ids} of the accounts that were not scanned."""
        out, paths = defaultdict(list), {p["account_id"]: p for p in sorted(self.F.access_path, key=lambda p: p["status"] != "ok")}
        for aid, a in self.F.accounts.items():
            if a["reachability"] != "ok":
                p = paths.get(aid) or {}
                role = str(p.get("role_arn") or "").split("/")[-1]
                out[(a["reachability"], LEFT_OUT.get(p.get("reason") or f"skipped_{a['reachability']}") or f"access role {role or 'unknown'}: "
                     f"{p.get('error_code') or p.get('status') or a['reachability']}")].append(aid)
        return out


def is_idc_saml(F, r):
    """The SAML provider that Identity Center itself creates in every account is not an outside party."""
    return r["resource_type"] == "AWS::IAM::SAMLProvider" and (
        F.name(r).startswith("AWSSSO_") or bool(F.label_of(r["uid"], "managed_by:identity_center")))


# ====================================================================== paths
def build_paths(B):
    adj = defaultdict(list)
    for e in B.edges:
        m = B.emeta.get(e["id"], {})
        if not m.get("trav"):
            continue
        w = m.get("w", 1.0)
        if not m.get("back"):
            adj[e["from"]].append((e["to"], e["id"], w, "fwd", bool(m.get("write"))))
        if m.get("both") or m.get("back"):
            adj[e["to"]].append((e["from"], e["id"], w, "rev", False))
        if m.get("consume"):
            adj[e["to"]].append((e["from"], e["id"], 2.0, "consume", False))
    for nexts in adj.values():
        nexts.sort()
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
            for v, eid, w, mode, wflag in adj.get(u, []):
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
    longer = defaultdict(int)               # first steps of a path -> rank of the best path that goes on from there
    for c in cands:
        for i in range(1, len(c["steps"])):
            k = tuple(c["steps"][:i])
            longer[k] = max(longer[k], rank[c["kind"]])
    keep = []
    for c in cands:
        if c["kind"] != "admin" and any(s in admin for s in c["steps"][1:-1]) or longer[tuple(c["steps"])] >= rank[c["kind"]]:
            continue
        gates = [B.E[e].get("gate", {}).get("state") for e in c["edges"]]
        fs = [f for s in c["steps"] for f in fby.get(s, []) if f.get("region") in (None, c["src"])]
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
        hops = [B.E[e].get("label", B.E[e]["kind"]) + (f" (+{k - 1} like it)" if (k := len(B.E[e].get("labels", ()))) > 1 else "") for e in eids]
        story = f"{sl}: " + " → ".join(hops) + "."
        if fs:
            story += " (" + ", ".join(sorted(fs)) + ")"
        out.append({"id": pid, "severity": sev, "title": title, "steps": steps, "edges": eids, "story": story})
    out.sort(key=lambda p: (-SEV_RANK[p["severity"]], p["id"]))
    return out


def rank(B):
    """How loud each thing is drawn at rest, by the plan's rule that colour and strength mean risk and the rest recedes. 2: a
    step of a critical or high attack path or with such a finding (a line: one such a path or finding is about). 1: the same
    for a medium or low one, exposed now, not read (unknown is never shown as safe), an unidentified party, a missing or
    unknown control on a line (a trust inside the organization without a condition is context unless a finding or a path
    names it), or an end of such a line. No rank: context."""
    loud, said = Counter(), Counter()
    for f in B.findings:
        v = 2 if SEV_RANK[f["severity"]] >= SEV_RANK["high"] else 1
        for x in (f["node"], f.get("region")):
            loud[x] = max(loud[x], v)
        for x in f.get("edges", ()):
            said[x] = max(said[x], v)
    for q in B.paths:
        v = 2 if SEV_RANK[q["severity"]] >= SEV_RANK["high"] else 1
        for x in q["steps"]:
            loud[x] = max(loud[x], v)
        for x in q["edges"]:
            said[x] = max(said[x], v)
    for n in B.nodes:
        if n["type"] == "unread" or str(n["attrs"].get("exposure") or "").startswith("exposed"):
            loud[n["id"]] = max(loud[n["id"]], 1)
    unknown = {r["id"] for r in B.regions if r["recon_class"] == "UNIDENTIFIED"}
    for x in unknown:
        loud[x] = max(loud[x], 1)
    for e in B.edges:
        ends = (e["from"], e["to"])
        weak = (e.get("gate") or {}).get("state") in ("fail", "unknown") and (e["kind"] != "trust" or any(map(B.is_outside, ends)))
        v = said[e["id"]] or int(weak or not unknown.isdisjoint(ends))
        if v:
            e["rank"] = v
            for x in ends:
                loud[x] = max(loud[x], 1)
    for x in B.nodes + B.regions + [B.onprem] * bool(B.onprem):
        if loud[x["id"]]:
            x["rank"] = loud[x["id"]]


# ====================================================================== main
def build(inventory) -> dict:
    B = Builder(Facts(inventory))
    for step in (B.build_org, B.build_accounts_plane, B.build_identity, B.build_network, B.build_data, B.build_outside,
                 B.build_onprem, B.build_rest, B.build_identity_edges, B.build_network_edges, B.build_exposure, B.build_dns,
                 B.build_other_edges, B.fold):
        step()
    B.findings = rules.evaluate(B)
    for f in B.findings:                      # gate on the on-prem tunnel when the TGW is flat and inspection is bypassed
        if f["id"].startswith("CM-TGW-001") and f["_meta"].get("bypassed") and B.onprem:
            for e in B.edges:
                if e["kind"] == "vpn" and e.get("tunnel") == 1 and B.F.cfg(B.F.vpn[e["to"]]).get("TransitGatewayId") == f["node"]:
                    e["gate"] = {"state": "fail", "text": "no inspection"}
                    f.setdefault("edges", []).append(e["id"])
    B.paths = build_paths(B)
    B.build_coverage()
    for step in (B.shrink, B.finalize_regions, B.build_detail, B.count_rows, B.build_scan):
        step()
    rank(B)
    B.F.inv.close()
    for x in B.nodes + B.regions + B.findings:
        for k in ("_alike", "_what", "_meta", "_inner"):
            x.pop(k, None)
    return {
        "schema": "cmap-view/1",
        "scan": B.scan,
        "org": B.org,
        "planes": PLANES,
        "nodes": B.nodes,
        "edges": B.edges,
        "globe": {"id": WWW, "label": "Internet (WWW)", "icon": "internet", "layers": ["outside", "network"],
                  "size_rule": "area ∝ scanned footprint (radius ∝ sqrt); admin ×3, write ×2, read or network ×1",
                  "regions": B.regions},
        "onprem": B.onprem,
        "findings": B.findings,
        "paths": B.paths,
        "coverage": B.coverage,
    }
