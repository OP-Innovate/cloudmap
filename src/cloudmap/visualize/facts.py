"""Facts: an indexed, read-only view of one cloudmap inventory, read only through cloudmap.inventory.reader.

Everything the model builder and the rules know about the estate comes from here.
"""
from __future__ import annotations

import functools
import ipaddress
import json
import re
from collections import Counter, defaultdict

from ..inventory.reader import is_marker, open_inventory
from . import catalog
from . import policy as pol


def slug(s: str) -> str:
    s = re.sub(r"[^A-Za-z0-9]+", "-", str(s)).strip("-").lower()
    return s or "x"


@functools.lru_cache(maxsize=None)
def _net(c):
    try:
        return ipaddress.ip_network(c, strict=False)
    except ValueError:
        return None


def net(c):
    return _net(c) if isinstance(c, str) else None


def covers(outer, inner) -> bool:
    return isinstance(outer, str) and isinstance(inner, str) and _covers(outer, inner)


@functools.lru_cache(maxsize=None)
def _covers(outer, inner):
    a, b = _net(outer), _net(inner)
    return bool(a and b and a.version == b.version and b.subnet_of(a))


def best_route(routes, dest):
    """Longest-prefix match over (destination, target) pairs: (target, destination), or (None, None)."""
    d, target = max((r for r in routes if covers(r[0], dest)), key=lambda r: net(r[0]).prefixlen, default=(None, None))
    return target, d


def join_list(xs, n=4):
    xs = list(xs)
    return ", ".join(xs[:n]) + (f" +{len(xs) - n}" if len(xs) > n else "")


def is_private(c) -> bool:
    return any(covers(p, c) for p in catalog.PRIVATE_NETS)


def is_doc(c) -> bool:
    return any(covers(p, c) for p in catalog.DOC_NETS)


class Facts:
    def __init__(self, path):
        self.inv = inv = open_inventory(path)
        self.meta = inv.meta()
        self.scan = inv.scan()
        self.org = inv.org()
        self.accounts = {a["account_id"]: a for a in inv.accounts()}
        used = Counter(a["name"] for a in self.accounts.values())
        for aid, a in self.accounts.items():    # AWS asks for a unique e-mail address, not for a unique name
            a["name"] = aid if not a["name"] else a["name"] if used[a["name"]] == 1 else f"{a['name']} ({aid})"
        # Only the curated rows are parsed. The detail layer can be 100 times larger: see detail_rows().
        self.res = {r["uid"]: r for r in inv.resources(include_detail=False)}
        # That layer is for noise. A queue or a repository whose policy lets in everyone or a stranger is not noise: it is drawn.
        # shortcut: a row whose policy names only principals of ours stays in that layer, where its grants are pins (older scans
        # recorded none); keep those rows as well when a reader asks for it
        curated = {r["arn"] for r in self.res.values()}
        for uid, in inv._q("SELECT r.uid FROM attr a JOIN resource r ON r.uid = a.uid WHERE a.key = 'layer' AND a.value = 'detail' "
                           "AND instr(coalesce(r.configuration, '') || coalesce(r.supplementary, ''), 'Principal') ORDER BY r.uid"):
            r = inv.get(uid)
            if r["arn"] in curated or re.search("Finding|ConfigurationItem", r["resource_type"]):      # a report quotes policies of others
                continue
            sts = list(self.statements(r))
            if any(map(pol.is_public, sts)) or any(self.is_stranger(v) for st in sts for v in pol.lets_in(st)):
                self.res[uid] = r
        # A shared VPC, subnet or peering is in the lists of every account that uses it: its owner's row stands for the others.
        owners = {}

        def owner(r):
            return self.cfg(r).get("OwnerId") or (self.cfg(r).get("RequesterVpcInfo") or {}).get("OwnerId")
        for r in sorted(self.res.values(), key=lambda r: owner(r) != r["account_id"]):
            if owner(r):
                owners.setdefault((r["resource_type"], r["region"], r["primary_id"]), []).append(r["uid"])
        self.alias = {uid: first for first, *copies in owners.values() for uid in copies}
        for uid in self.alias:
            del self.res[uid]
        self.by_type = defaultdict(list)
        self.pid = {}
        self.arn = {}
        for r in self.res.values():
            self.by_type[r["resource_type"]].append(r)
            self.pid.setdefault((r["resource_type"], r["primary_id"]), r)
            self.pid.setdefault(("*", r["primary_id"]), r)
            if r["resource_type"] == "AWS::IAM::Group":
                self.pid[("AWS::IAM::Group", r["account_id"], self.name(r))] = r
            if r["arn"]:
                self.arn.setdefault(r["arn"], r)
        # A detail row with the ARN of a curated row is that resource, seen by a second collector. Relations can hang
        # on either copy (role trusts in GitHub or EKS do), so they all move to the curated one.
        self.alias |= {row["uid"]: r["uid"] for arn, r in self.arn.items() for row in
                       inv._q("SELECT uid FROM resource WHERE arn = ?", (arn,)) if row["uid"] not in self.res and row["uid"] not in self.alias}
        # Likewise the rules and associations that Resource Explorer names one by one: the scan holds them inside these rows.
        inside = {x: r["uid"] for t in ("SecurityGroup", "RouteTable", "NetworkAcl") for r in self.t(f"AWS::EC2::{t}")
                  for x in re.findall(r"\b(?:sgr|rtbassoc|aclassoc)-[0-9a-f]+", json.dumps([r["configuration"], r["supplementary"]]))}
        inside |= {x.rsplit("/", 1)[-1]: r["uid"] for r in self.t("AWS::ElasticLoadBalancingV2::Listener")      # and listener rules
                   for x in re.findall(r':listener-rule/[^"]+', json.dumps(r["supplementary"]))}
        self.alias |= {uid: inside[x] for uid, pid in inv._q("SELECT uid, primary_id FROM resource WHERE resource_type GLOB 'sweep::*'")
                       if (x := re.split("[/:]", pid)[-1]) in inside}
        self.edges, self.loose = [], []         # loose: one end is in the detail layer
        self.out = defaultdict(list)
        self.inn = defaultdict(list)
        for e in inv.edges():
            for end in ("src_uid", "dst_uid"):
                e[end] = self.alias.get(e[end], e[end])
            if e["src_uid"] in self.res and e["dst_uid"] in self.res:
                self.edges.append(e)
                self.out[e["src_uid"]].append(e)
                self.inn[e["dst_uid"]].append(e)
            elif e["src_uid"] in self.res or e["dst_uid"] in self.res:
                self.loose.append(e)
        # An inventory from before the scanner read listener rules and resolved address targets has neither relation: the target
        # groups give them (the load balancers that use one, and the host of each address). Newer ones repeat what is known.
        host = {(c.get("VpcId"), ip): self.pid.get(("AWS::EC2::Instance", c.get("InstanceId") or (c.get("Attachment") or {}).get("InstanceId")))
                for c in map(self.cfg, self.t("AWS::EC2::NetworkInterface") + self.t("AWS::EC2::Instance"))
                for ip in re.findall(r'"PrivateIpAddress": "([^"]+)"', json.dumps(c))}
        known = {(e["src_uid"], e["rel"], e["dst_uid"]) for e in self.edges}
        for tg in self.t("AWS::ElasticLoadBalancingV2::TargetGroup"):
            health = self.supp(tg, "elbv2:DescribeTargetHealth") or {}
            for a, rel, b in [(self.arn.get(x), "forwards_to", tg) for x in self.cfg(tg).get("LoadBalancerArns") or []] + \
                    [(tg, "targets", host.get((self.cfg(tg).get("VpcId"), (d.get("Target") or {}).get("Id"))))
                     for d in health.get("TargetHealthDescriptions") or []]:
                if a and b and (a["uid"], rel, b["uid"]) not in known:
                    known.add((a["uid"], rel, b["uid"]))
                    e = {"src_uid": a["uid"], "rel": rel, "dst_uid": b["uid"], "props": {}}
                    self.edges.append(e)
                    self.out[a["uid"]].append(e)
                    self.inn[b["uid"]].append(e)
        self.labels = {uid: {lb["label"] for lb in inv.labels(uid)} for uid in self.res}
        self.attr = {uid: inv.attrs(uid) for uid in self.res}
        self.gaps = inv.gaps()
        # the attempts that came back without data (the others are 1 row per account, Region and collector), and two complete lists
        self.attempts = [dict(r) for r in inv._q(
            "SELECT account_id, region, resource_type, collector, status, error_code FROM collection_attempt WHERE status IN ('access_denied', "
            "'error', 'throttled', 'not_enabled', 'opt_in_required', 'partial') OR collector = 'guardduty' OR resource_type = 'AWS::EC2::EIP' ORDER BY 1, 2, 3, 4")]
        self.access_path = [dict(r) for r in inv._q("SELECT * FROM access_path ORDER BY account_id, hop, role_arn")]
        self.egress_events = inv._q("SELECT count(*) FROM egress_event")[0][0]
        self.org_path = {n["node_id"]: n["path"] for n in inv._q("SELECT node_id, path FROM org_node")}
        self._named = {}
        self._index_network()

    def detail_rows(self):
        """The detail layer (Tier B and sweep rows): a list of (account, region, type, name, uid) for the rows of one account, and
        {(account, type): number} for rows that look the same in several accounts.

        The second kind is AWS's own catalogue (patch baselines, managed documents, price lists) and defaults, which
        every account returns. It is recognised by an id that repeats once the account number is taken out.
        shortcut: nothing can repeat in a one-account scan, and same-named customer resources in two accounts count as
        shared; keep a list of AWS-owned id patterns if that ever hides something a reader needs."""
        sql = ("SELECT r.uid, r.account_id, r.region, r.resource_type, r.name, r.primary_id FROM attr a JOIN resource r ON r.uid = a.uid "
               "WHERE a.key = 'layer' AND a.value = 'detail'")
        seen, own, shared = {}, [], Counter()           # read twice: there can be millions of rows, most of them shared
        for _, acct, _, rtype, _, pid in self.inv.con.execute(sql):
            k = hash((rtype, pid.replace(acct, "#")))
            seen[k] = acct if seen.get(k, acct) == acct else "*"
        for uid, acct, region, rtype, name, pid in self.inv.con.execute(sql):
            if uid in self.alias or uid in self.res:
                continue
            if seen[hash((rtype, pid.replace(acct, "#")))] == "*" and not rtype.startswith("sweep::"):
                shared[acct, rtype] += 1
            else:
                own.append((acct, region, rtype, self.name({"name": name, "primary_id": pid}), uid))
        return sorted(own), shared

    def unread(self, what) -> bool:
        """Whether a part of the organization could not be read: its 'scp' or 'rcp' policies, or the list of its 'members'."""
        marks = {"scp": ("#SERVICE_CONTROL_POLICY", "#guardrails"), "rcp": ("#RESOURCE_CONTROL_POLICY", "#guardrails"),
                 "members": ("#org_tree",)}[what]
        return any(g["subject"].endswith((*marks, "#org_of_one")) and g["severity"] != "minor" for g in self.gaps) \
            or what != "members" and bool(self.org["organization"]) and not self.org["root"] \
            or any(p["kind"] == what and p["content"] is None for p in self.org["policies"])

    # ------------------------------------------------------------------ generic helpers
    def t(self, rtype):
        return self.by_type.get(rtype, [])

    def name(self, r) -> str:
        r = r or {}
        return r.get("name") or re.sub("^arn:([^:]*:){4}(?=.)", "", r.get("primary_id") or "") or "?"

    def acct_name(self, acct) -> str:
        a = self.accounts.get(acct)
        return a["name"] if a else acct

    def cfg(self, r) -> dict:
        return (r or {}).get("configuration") or {}

    def dead(self, r) -> str | None:
        """The state of a row that is not in use, such as stopped, pending acceptance or deleted; None when it is in use."""
        c = self.cfg(r)
        s = next((c[k] for k in ("State", "Status", "DBInstanceStatus") if c.get(k)), None)
        s = s.get("Name") or s.get("Code") if isinstance(s, dict) else s
        return s if isinstance(s, str) and re.search("stop|pend|reject|delet|fail|expir|terminat|shut", s, re.I) else None

    def supp(self, r, key) -> dict | None:
        s = ((r or {}).get("supplementary") or {}).get(key)
        if s and s.get("status") == "ok":
            return s.get("value")
        return None

    def not_read(self, r) -> list[str]:
        """The detail answers of a row that the scan does not hold: a call failed, or redaction withheld a policy."""
        return sorted(k.split(":")[-1] for k, v in (r["supplementary"] or {}).items() if v.get("status") not in ("ok", "absent") or
                      any("Polic" in x and is_marker(y) for x, y in (v["value"].items() if isinstance(v.get("value"), dict) else ()))) + \
            sorted(k for k, v in self.cfg(r).items() if "Polic" in k and is_marker(v))

    def org_id(self) -> str:
        return self.scan.get("org_id") or self.org.get("id") or ""

    def mgmt_account(self):
        for a in self.accounts.values():
            if a["is_management"]:
                return a["account_id"]
        return None

    def ou_chain(self, acct_or_ou) -> list[str]:
        """[root, ou..., target] ids, from org_node paths."""
        return [x for x in self.org_path.get(acct_or_ou, "").split("/") if x][1:]

    def policies_on(self, target, kind) -> list[dict]:
        return [p for p in self.org["policies"] if p["kind"] == kind and any(t["target_id"] == target for t in p["targets"])]

    def chain_docs(self, target, kind, include_target=True):
        chain = self.ou_chain(target)
        if not include_target:
            chain = chain[:-1]
        return [(lvl, self.policies_on(lvl, kind)) for lvl in chain]

    def label_of(self, uid, prefix) -> list[str]:
        return sorted(lb for lb in self.labels.get(uid, ()) if lb.startswith(prefix))

    # ------------------------------------------------------------------ IAM
    def policy_doc(self, arn):
        """The document in force for a managed policy, or None when the inventory does not hold it."""
        c = self.cfg(self.arn.get(arn))
        live = [v.get("Document") for v in c.get("PolicyVersionList") or [] if v.get("IsDefaultVersion")]
        return catalog.managed_policy(arn) or c.get("PolicyDocument") or (live[0] if live else None)

    def role_docs(self, r) -> list[tuple[str, dict]]:
        """(name, document) of every policy on a role, user or group; a user also gets those of its groups."""
        c = self.cfg(r)
        docs = [(p.get("PolicyName") or p.get("PolicyArn"), self.policy_doc(p.get("PolicyArn")))
                for p in c.get("AttachedManagedPolicies") or []]
        for k in ("RolePolicyList", "UserPolicyList", "GroupPolicyList"):
            docs += [(p.get("PolicyName"), p.get("PolicyDocument")) for p in c.get(k) or []]
        for name in sorted(c.get("GroupList") or []):
            g = self.pid.get(("AWS::IAM::Group", r["account_id"], name))
            docs += [(f"{n} (group {name})", d) for n, d in self.role_docs(g)] if g else []
        return docs

    def ps_policy_arn(self, ps, acct, ref) -> str:
        """A customer managed policy that a permission set names by name and path: Identity Center attaches the policy of
        that name and path in each account the set is assigned in."""
        return f"arn:{ps['partition']}:iam::{acct}:policy{ref.get('Path') or '/'}{ref.get('Name')}"

    def ps_docs(self, ps, acct) -> list[tuple[str, dict]]:
        key = "sso-admin:ListCustomerManagedPolicyReferencesInPermissionSet"
        refs = self.supp(ps, key)
        docs = [] if refs is not None else [("customer managed policies, which this scan did not ask for"
                                             if key not in (ps["supplementary"] or {}) else "customer managed policies not read", None)]
        docs += [(ref.get("Name"), self.policy_doc(self.ps_policy_arn(ps, acct, ref)))
                 for ref in (refs or {}).get("CustomerManagedPolicyReferences") or []]
        mp = self.supp(ps, "sso-admin:ListManagedPoliciesInPermissionSet")
        if mp is None:
            docs.append(("managed policies not read", None))
        for p in (mp or {}).get("AttachedManagedPolicies", []) or []:
            arn = p.get("Arn")
            docs.append((p.get("Name") or arn, catalog.managed_policy(arn)))
        inl = (self.supp(ps, "sso-admin:GetInlinePolicyForPermissionSet") or {}).get("InlinePolicy")
        if inl:
            docs.append(("inline", inl))
        return docs

    def ps_boundary(self, ps, acct) -> str | None:
        """The ARN of the permissions boundary a permission set gives its role in one account, None for none, or "(boundary not
        read)"."""
        if ((ps["supplementary"] or {}).get("sso-admin:GetPermissionsBoundaryForPermissionSet") or {}).get("status") not in (None, "ok", "absent"):
            return "(boundary not read)"        # privilege() then says "its permissions boundary was not read"
        b = (self.supp(ps, "sso-admin:GetPermissionsBoundaryForPermissionSet") or {}).get("PermissionsBoundary") or {}
        ref = b.get("CustomerManagedPolicyReference")
        return b.get("ManagedPolicyArn") or (self.ps_policy_arn(ps, acct, ref) if ref else None)

    def privilege(self, docs, boundary=None) -> tuple[str, str]:
        """('admin'|'write'|'read'|'none'|'unknown', why) for a list of (name, doc), within a permissions boundary (an ARN)."""
        sts = [st for _, d in docs for st in pol.parse_doc(d)["Statement"]]
        unread = [n for n, d in docs if d is None]
        more = f"; not read: {join_list(unread, 3)}" if unread else ""

        def everywhere(st, effect):
            return st.get("Effect") == effect and "*" in pol.as_list(st.get("Resource", "*")) and \
                all(effect == "Allow" and pol.WHEN.match(k) for k in pol.cond_keys(st.get("Condition")))

        def allowed(action):
            """None, or " if <condition keys>" with the fewest conditions under which the action is allowed on everything ("": always)."""
            if any(everywhere(st, "Deny") and pol.action_matches(st, action) for st in sts):
                return None
            return min((f" if {', '.join(ks)}" if (ks := pol.cond_keys(st.get("Condition"))) else ""
                        for st in sts if everywhere(st, "Allow") and pol.action_matches(st, action)), key=len, default=None)
        acts = [a for st in sts if st.get("Effect") == "Allow" for a in pol.as_list(st.get("Action"))]
        broad = any(st.get("Effect") == "Allow" and "NotAction" in st for st in sts)
        if any(everywhere(st, "Deny") and "*" in pol.as_list(st.get("Action")) for st in sts):
            own = "none", "an explicit Deny on everything"
        elif (how := min((x for x in map(allowed, catalog.SELF_GRANT) if x is not None), key=len, default=None)) is not None:
            own = "admin", ("IAM policy writes on * (can grant itself anything)" if allowed("any:Thing") is None else "Allow * on *") + how
        elif broad and allowed("iam:PassRole") is not None:
            own = "admin", "PowerUser-style NotAction iam:* plus iam:PassRole on * (role escalation)"
        elif broad or not all(map(catalog.READ.match, acts)):
            own = "write", ("write actions" if allowed("any:Thing") is None else "everything except IAM") + more
        elif unread:                            # also when the rest only reads: the unread policy may allow more
            own = "unknown", "policy contents not in the inventory: " + ", ".join(unread)
        else:
            own = ("read", "read-only actions") if acts else ("none", "no permissions")
        doc = self.policy_doc(boundary) if boundary else None
        cap = self.privilege([("", doc)]) if doc else own
        if catalog.PRIV_W[cap[0]] < catalog.PRIV_W[own[0]]:
            return cap[0], f"{cap[1]}, by its permissions boundary"
        return own if doc or not boundary else (own[0], own[1] + "; its permissions boundary was not read")

    def role_privilege(self, r):
        return self.privilege(self.role_docs(r), (self.cfg(r).get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn"))

    def actions_privilege(self, actions) -> str:
        acts = pol.as_list(actions)
        if any(a == "*" or a.endswith(":*") for a in acts):
            return "admin"
        return "read" if all(map(catalog.READ.match, acts)) else "write"

    def named_in(self, docs) -> dict[str, set]:
        """{uid: allowed actions} for the data stores and roles that a list of (name, doc) names one by one.
        shortcut: a pattern such as prod-* names none; expand it when a reader asks who reaches a bucket by pattern."""
        out = defaultdict(set)
        for st in (st for _, d in docs for st in pol.parse_doc(d)["Statement"] if st.get("Effect") == "Allow"):
            for arn in map(str, pol.as_list(st.get("Resource"))):
                r = self.arn.get(re.sub(r"^(arn:[^:]*:s3:::[^/]*)/.*", r"\1", arn, flags=re.S))
                acts = [a for a in pol.as_list(st.get("Action", "*")) if a.split(":")[0].lower() in ("*", *arn.split(":")[2:3], "sts")]
                if r and acts and (r["resource_type"] == "AWS::IAM::Role" or catalog.place(r["resource_type"])[0] == "data"):
                    out[r["uid"]] |= set(acts)
        return out

    def may_assume(self, docs, arn) -> bool:
        """Whether a list of (name, doc) allows sts:AssumeRole on a role (and no Deny without a condition stops it)."""
        def on(st, effect):
            return st.get("Effect") == effect and pol.action_matches(st, "sts:AssumeRole") and \
                any(pol.wild(str(x), arn, ci=False) for x in pol.as_list(st.get("Resource", "*")))
        sts = [st for _, d in docs for st in pol.parse_doc(d)["Statement"]]
        return any(on(st, "Allow") for st in sts) and not any(on(st, "Deny") and not st.get("Condition") for st in sts)

    def is_stranger(self, who: str) -> bool:
        """Whether a principal, or what a condition asks for, is an account or an organization that is not ours."""
        m = pol.ACCOUNT.match(who)
        return m[1] not in self.accounts if m else bool(pol.ORG.match(who)) and who != self.org_id()

    def statements(self, r):
        """Every statement of the policies in a row's settings and detail answers, whatever the service."""
        todo = [self.cfg(r), r["supplementary"]]
        while todo:
            v = todo.pop()
            if isinstance(v, str) and 'Principal"' in v:
                v = pol.parse_doc(v)
            if isinstance(v, dict) and "Statement" in v:
                yield from pol.parse_doc(v)["Statement"]
            elif isinstance(v, (dict, list)):
                todo += v.values() if isinstance(v, dict) else v

    def grant_statements(self, k) -> list[dict]:
        """The KMS grants of a key as Allow statements; an encryption context constraint is their condition."""
        return [{"Effect": "Allow", "Principal": {"AWS": g.get("GranteePrincipal")}, "Action": [f"kms:{o}" for o in g.get("Operations") or []],
                 "Condition": {"StringEquals": {f"kms:EncryptionContext:{x}": v for c in (g.get("Constraints") or {}).values()
                                                if isinstance(c, dict) for x, v in c.items()}}}
                for g in (self.supp(k, "kms:ListGrants") or {}).get("Grants") or []]

    def naming(self, sts, src) -> list[dict]:
        """The Allow statements that name the row `src`. An outside account stands for every principal in it, one of ours
        only for the account itself."""
        a = src["primary_id"]
        if src["resource_type"] in ("AWS::Account", "AWS::Organizations::Account"):
            who = rf"{a}|arn:[^:]*:iam::{a}:root" + ("" if a in self.accounts else rf"|arn:[^:]*:(iam|sts)::{a}:.*")
        else:
            who = "|".join(re.escape(x) for x in (src["arn"], a) if x)
        return [st for st in sts if st.get("Effect") == "Allow" and any(re.fullmatch(who, p) for p in pol.principals(st))]

    def public_actions(self, r) -> list[str]:
        """What the policies in a row of any service allow to everyone; [] when nothing is open."""
        found = {a for st in self.statements(r) if pol.is_public(st) for a in pol.as_list(st.get("Action", "*"))}
        if ((r["supplementary"] or {}).get("lambda:GetFunctionUrlConfig") or {}).get("status") == "absent":
            found -= {"lambda:InvokeFunctionUrl"}       # the grant is there, but the function has no URL
        return sorted(found) or ["restore a copy"] * ("public" in self.labels[r["uid"]])

    def bucket_block(self, b) -> dict:
        """The four Block Public Access settings that hold for a bucket, set on it or on its account: {name: True, False, or
        None when that was not read}."""
        own = (b["supplementary"] or {}).get("s3:GetPublicAccessBlock") or {}
        acct = self.pid.get(("cloudmap::S3::AccountPublicAccessBlock", b["account_id"]))
        on = [(own.get("value") or {}).get("PublicAccessBlockConfiguration") or {}, self.cfg(acct)]
        off = False if acct and own.get("status") in ("ok", "absent") else None
        return {k: any(x.get(k) for x in on) or off
                for k in ("BlockPublicAcls", "BlockPublicPolicy", "IgnorePublicAcls", "RestrictPublicBuckets")}

    def trust_statements(self, role):
        return pol.parse_doc(self.cfg(role).get("AssumeRolePolicyDocument"))["Statement"]

    # ------------------------------------------------------------------ S3
    def bucket_policy(self, b) -> dict | None:
        v = self.supp(b, "s3:GetBucketPolicy")
        if not v or not v.get("Policy"):
            return None
        return pol.parse_doc(v["Policy"])

    def bucket_grants(self, b) -> dict | None:
        """{grantee: [ACL permissions]} past the bucket's owner: "everyone", "any AWS account", an AWS service such as "CloudFront
        log delivery" or another account's canonical user id (S3 log delivery is left out); {} when ACLs are off (BucketOwnerEnforced),
        None when the access list was not read."""
        if "BucketOwnerEnforced" in json.dumps(self.supp(b, "s3:GetBucketOwnershipControls")):
            return {}
        v = self.supp(b, "s3:GetBucketAcl")
        if v is None:
            return None
        out = defaultdict(list)
        for g in v.get("Grants") or []:
            who = g.get("Grantee") or {}
            # S3 stores a grant by e-mail under the canonical id
            k = catalog.ACL_GROUPS.get(who.get("URI")) or catalog.AWS_CANONICAL_IDS.get(who.get("ID")) or who.get("ID")
            if k and k != (v.get("Owner") or {}).get("ID"):
                out[k].append(g.get("Permission"))
        return dict(out)

    def bucket_tags(self, b) -> dict:
        v = self.supp(b, "s3:GetBucketTagging") or {}
        return {t["Key"]: t["Value"] for t in v.get("TagSet", [])}

    def bucket_encryption(self, b) -> str:
        v = self.supp(b, "s3:GetBucketEncryption")
        if not v:
            return "unknown"
        rules = (v.get("ServerSideEncryptionConfiguration") or {}).get("Rules", [])
        algs = [r.get("ApplyServerSideEncryptionByDefault", {}).get("SSEAlgorithm") for r in rules]
        return "SSE-KMS" if any(str(a).startswith("aws:kms") for a in algs) else ("SSE-S3" if "AES256" in algs else "none")

    # ------------------------------------------------------------------ network index
    def _index_network(self):
        """What is in use. A deleted VPN or a rejected attachment stays in AWS's lists for a while: it gets a plain token."""
        self.vpc = {self.cfg(r).get("VpcId") or r["primary_id"]: r for r in self.t("AWS::EC2::VPC")}
        self.subnet = {r["primary_id"]: r for r in self.t("AWS::EC2::Subnet")}
        self.rtb = {r["primary_id"]: r for r in self.t("AWS::EC2::RouteTable")}
        self.sg = {r["primary_id"]: r for r in self.t("AWS::EC2::SecurityGroup")}
        self.igw = {r["primary_id"]: r for r in self.t("AWS::EC2::InternetGateway")}
        self.nat = {r["primary_id"]: r for r in self.t("AWS::EC2::NatGateway") if not self.dead(r)}
        self.vpce = {r["primary_id"]: r for r in self.t("AWS::EC2::VPCEndpoint") if not self.dead(r)}
        self.tgw = {r["primary_id"]: r for r in self.t("AWS::EC2::TransitGateway")}
        self.tgw_att = {r["primary_id"]: r for r in self.t("AWS::EC2::TransitGatewayAttachment") if not self.dead(r)}
        self.tgw_rt = {r["primary_id"]: r for r in self.t("AWS::EC2::TransitGatewayRouteTable")}
        self.vpn = {r["primary_id"]: r for r in self.t("AWS::EC2::VPNConnection") if not self.dead(r)}
        self.cgw = {r["primary_id"]: r for r in self.t("AWS::EC2::CustomerGateway") if not self.dead(r)}
        self.eip = {r["primary_id"]: r for r in self.t("AWS::EC2::EIP")}
        self.ip_at = {ip: r for t in ("NetworkInterface", "Instance", "EIP") for r in self.t(f"AWS::EC2::{t}")      # an EIP row wins
                      for ip in re.findall(r'"PublicIp(?:Address)?": "([^"]+)"', json.dumps(self.cfg(r)))}
        self.own_nets = [x for r in self.vpc.values() for x in re.findall(r'CidrBlock": "([^"]+)"', json.dumps(self.cfg(r)))
                         if not is_private(x)]
        self.subnets_in = defaultdict(list)     # VPC id -> ids of its subnets
        for sid, s in sorted(self.subnet.items()):
            self.subnets_in[self.cfg(s).get("VpcId")].append(sid)
        self.att_of = {}                        # (VPC id, transit gateway id or None for any) -> attachment id
        for aid, a in sorted(self.tgw_att.items()):
            if self.cfg(a).get("ResourceType") == "vpc":
                for tgw in (None, self.cfg(a).get("TransitGatewayId")):
                    self.att_of.setdefault((self.cfg(a).get("ResourceId"), tgw), aid)
        self.subnet_rt = {}
        self.main_rt = {}
        for rid, rt in sorted(self.rtb.items()):
            for a in self.cfg(rt).get("Associations", []) or []:
                if a.get("Main"):
                    self.main_rt[self.cfg(rt).get("VpcId")] = rid
                elif a.get("SubnetId"):
                    self.subnet_rt[a["SubnetId"]] = rid
        self.rt_of_att = {a: rid for rid in sorted(self.tgw_rt, reverse=True) for a in self.tgw_assoc(rid)}

    def named(self, r, prefix) -> list[str]:
        """Ids like vpc-..., subnet-... or sg-... anywhere in a row's settings. Every type lays them out differently
        (a DB instance holds a subnet group record, a DB cluster only its name), so the layout is not relied on."""
        if r["uid"] not in self._named:
            ids = self._named[r["uid"]] = {"vpc": [], "subnet": [], "sg": []}
            own = {k: v for k, v in self.cfg(r).items() if "Polic" not in k}       # a policy names what it is about, not where it is
            for m in re.finditer(r"\b(vpc|subnet|sg)-[0-9a-f]{8,17}\b", json.dumps(own)):
                if m[0] not in ids[m[1]]:
                    ids[m[1]].append(m[0])
        return self._named[r["uid"]][prefix]

    def vpc_of(self, r):
        """The VPC a row sits in, or None when its settings name no VPC or several (a peering connection)."""
        v = self.cfg(r).get("VpcId") or next(iter(self.attr.get(r["uid"], {}).get("vpc_id", [])), None)
        if v:
            return v
        vpcs = set(self.named(r, "vpc")) | {self.cfg(x[i]).get("VpcId") for kind, x in (("subnet", self.subnet), ("sg", self.sg))
                                            for i in self.named(r, kind) if i in x}
        return vpcs.pop() if len(vpcs) == 1 else None

    def subnets_of(self, r) -> list[str]:
        if r["resource_type"] == "AWS::EC2::TransitGatewayAttachment":
            return list((self.supp(r, "ec2:DescribeTransitGatewayVpcAttachments") or {}).get("SubnetIds") or [])
        own = self.cfg(r).get("SubnetId")               # an instance's own subnet before those of its other interfaces
        out = ([own] if own else []) + [x for x in self.named(r, "subnet") if x != own]
        az = r["resource_type"] == "AWS::RDS::DBInstance" and self.cfg(r).get("AvailabilityZone")
        return [x for x in out if self.cfg(self.subnet.get(x)).get("AvailabilityZone") == az] or out

    def sgs_of(self, r) -> list[str]:
        return sorted(set(self.named(r, "sg")) | {self.res[e["dst_uid"]]["primary_id"] for e in self.out.get(r["uid"], [])
                                                  if e["rel"] == "uses_sg"})

    def sg_rules(self, sg_id, egress=False) -> list[dict]:
        sg = self.sg.get(sg_id)
        if not sg:
            return []
        v = self.supp(sg, "ec2:DescribeSecurityGroupRules")
        out = []
        if v:
            for r in v.get("SecurityGroupRules", []):
                if bool(r.get("IsEgress")) != egress:
                    continue
                out.append({"proto": r.get("IpProtocol"), "from": r.get("FromPort"), "to": r.get("ToPort"),
                            "cidr": r.get("CidrIpv4") or r.get("CidrIpv6"),
                            "ref": (r.get("ReferencedGroupInfo") or {}).get("GroupId") or r.get("PrefixListId"),
                            "desc": r.get("Description"), "id": r.get("SecurityGroupRuleId"), "sg": sg_id})
        else:
            perms = self.cfg(sg).get("IpPermissionsEgress" if egress else "IpPermissions", []) or []
            for p in perms:
                for rng in (p.get("IpRanges") or []) + (p.get("Ipv6Ranges") or []):
                    out.append({"proto": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort"),
                                "cidr": rng.get("CidrIp") or rng.get("CidrIpv6"), "ref": None, "desc": rng.get("Description"), "id": None, "sg": sg_id})
                for g in (p.get("UserIdGroupPairs") or []) + (p.get("PrefixListIds") or []):
                    out.append({"proto": p.get("IpProtocol"), "from": p.get("FromPort"), "to": p.get("ToPort"), "cidr": None,
                                "ref": g.get("GroupId") or g.get("PrefixListId"), "desc": g.get("Description"), "id": None, "sg": sg_id})
        for x in out:
            x["proto"] = catalog.PROTO.get(str(x["proto"]), str(x["proto"]))
        out.sort(key=lambda x: (str(x["cidr"]), str(x["ref"]), x["from"] if x["from"] is not None else -9, str(x["proto"])))
        return out

    def listeners(self, lb) -> list[tuple[int, str]]:
        """The (port, protocol) pairs a load balancer or a database answers on."""
        rows = [self.cfg(self.res[e["src_uid"]]) for e in self.inn.get(lb["uid"], []) if e["rel"] == "listener_of"]
        name = str(self.cfg(lb).get("Description"))[4:] if str(self.cfg(lb).get("Description")).startswith("ELB ") else ""
        if lb["resource_type"] == "AWS::EC2::NetworkInterface" and name and "/" not in name:      # of a classic load balancer
            rows = [x["Listener"] for c in self.inv._q("SELECT configuration FROM resource WHERE resource_type = "
                                                       "'botocore::elb::LoadBalancerDescription' AND account_id = ? AND region = ? AND name = ?",
                                                       (lb["account_id"], lb["region"], name))
                    for x in json.loads(c[0] or "{}").get("ListenerDescriptions") or [] if x.get("Listener")]
            rows = [{"Port": x.get("LoadBalancerPort"), "Protocol": x.get("Protocol")} for x in rows]
        if lb["resource_type"].startswith(("AWS::RDS::", "AWS::Redshift::")):
            e = self.cfg(lb).get("Endpoint")            # a cluster names its endpoint, an instance holds it with its port
            rows = [{"Port": (e.get("Port") if isinstance(e, dict) else None) or self.cfg(lb).get("Port"), "Protocol": "TCP"}]
        return sorted({(x["Port"], p) for x in rows if x.get("Port") for p in catalog.LISTENER_PROTO.get(x.get("Protocol"), ("tcp",))})

    def faces(self, r) -> list[tuple[str, list, list]]:
        """(settings as text, security groups, subnets) of each network interface: an instance lists them, any other row is one."""
        nics = self.cfg(r).get("NetworkInterfaces") if r["resource_type"] == "AWS::EC2::Instance" else None
        return [(json.dumps(x), [g["GroupId"] for g in x.get("Groups") or []], [x.get("SubnetId")]) for x in nics or ()] or \
            [(json.dumps(self.cfg(r)), self.sgs_of(r), self.subnets_of(r))]

    def ingress(self, r, sgs=None) -> list[dict]:
        """The allow rules of a row's security groups; for a load balancer, what they let through to its listeners."""
        rules, ports = [x for g in (self.sgs_of(r) if sgs is None else sgs) for x in self.sg_rules(g)], self.listeners(r)
        if not ports:
            return rules
        return [{**x, "from": n, "to": n, "proto": p} for n, p in ports for x in rules
                if x["proto"] == "all" or x["proto"] == p and (x["from"] or 0) <= n <= (x["to"] or 0)]

    @staticmethod
    def port_text(rule) -> str:
        f, t = rule["from"], rule["to"]
        if f in (None, -1) or rule["proto"] not in ("tcp", "udp"):      # ICMP has types, not ports
            return rule["proto"]
        return f"{f}/{rule['proto']}" if f == t else f"{f}-{t}/{rule['proto']}"

    def rt_of_subnet(self, subnet_id):
        rt = self.subnet_rt.get(subnet_id)
        if rt:
            return rt
        s = self.subnet.get(subnet_id)
        return self.main_rt.get(self.cfg(s).get("VpcId")) if s else None

    def routes(self, rt_id) -> list[tuple[str, str]]:
        rt = self.rtb.get(rt_id)
        out = []
        for r in self.cfg(rt).get("Routes", []) or []:
            dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock") or r.get("DestinationPrefixListId")
            tgt = next((v for k, v in sorted(r.items()) if v and re.fullmatch("(?!Dest).*(Id|Arn)", k) and k != "InstanceOwnerId"), None)
            if r.get("State", "active") != "active" or not dest or not tgt:
                continue
            out.append((dest, tgt))
        return out

    def rts_in(self, vpc_id) -> list[str]:
        """The route tables that the subnets of a VPC use."""
        return sorted({self.rt_of_subnet(s) for s in self.subnets_in.get(vpc_id, ())} - {None})

    @functools.cache
    def route_target(self, rt_id, dest_cidr):
        """(target id, matching route) for a destination CIDR or IP."""
        return best_route(self.routes(rt_id), dest_cidr)

    def way_out(self, subnet_id, dest="0.0.0.0/0"):
        """What the route of a subnet to everywhere leads to, "" for none, or None when its route table was not read."""
        rt = self.rt_of_subnet(subnet_id)
        return rt and (self.route_target(rt, dest)[0] or "")

    @functools.cache
    def vpc_cidrs(self, vpc_id) -> list[str]:
        v = self.vpc.get(vpc_id)
        c = self.cfg(v)
        out = [a["CidrBlock"] for a in c.get("CidrBlockAssociationSet", []) or []
               if (a.get("CidrBlockState") or {}).get("State", "associated") == "associated"]
        return out or ([c["CidrBlock"]] if c.get("CidrBlock") else [])

    # ------------------------------------------------------------------ transit gateway
    @functools.cache
    def tgw_routes(self, rt_id) -> list[dict]:
        rt = self.tgw_rt.get(rt_id)
        v = self.supp(rt, "ec2:SearchTransitGatewayRoutes")
        out = []
        if v:
            for r in v.get("Routes", []):
                if r.get("State") not in (None, "active"):
                    continue
                for a in r.get("TransitGatewayAttachments", []) or []:
                    out.append({"dest": r.get("DestinationCidrBlock") or str(r.get("PrefixListId")),
                                "att": a.get("TransitGatewayAttachmentId"), "type": r.get("Type", "static")})
        elif rt:
            for e in self.out.get(rt["uid"], []):
                if e["rel"] == "routes_to" and e["dst_uid"] in self.res:
                    for d in (e["props"] or {}).get("destinations", []):
                        out.append({"dest": d, "att": self.res[e["dst_uid"]]["primary_id"], "type": "unknown"})
        return out

    @functools.cache
    def tgw_assoc(self, rt_id) -> list[str]:
        rt = self.tgw_rt.get(rt_id)
        v = self.supp(rt, "ec2:GetTransitGatewayRouteTableAssociations")
        if v:
            return [a["TransitGatewayAttachmentId"] for a in v.get("Associations", []) if a.get("State") == "associated"]
        return [a for a, r in self.tgw_att.items() if (self.cfg(r).get("Association") or {}).get("TransitGatewayRouteTableId") == rt_id]

    @functools.cache
    def tgw_prop(self, rt_id) -> list[str]:
        rt = self.tgw_rt.get(rt_id)
        v = self.supp(rt, "ec2:GetTransitGatewayRouteTablePropagations")
        if v:
            return [a["TransitGatewayAttachmentId"] for a in v.get("TransitGatewayRouteTablePropagations", [])
                    if a.get("State") == "enabled"]
        return [self.res[e["dst_uid"]]["primary_id"] for e in self.out.get(rt["uid"], []) if e["rel"] == "tgw_propagates"] if rt else []

    def tgw_read(self, tgw_id) -> bool:
        """Whether the scan holds the routes of every route table of a transit gateway."""
        rts = [rid for rid, rt in self.tgw_rt.items() if self.cfg(rt).get("TransitGatewayId") == tgw_id]
        return bool(rts) and all(self.supp(self.tgw_rt[r], "ec2:SearchTransitGatewayRoutes") is not None or self.tgw_routes(r) for r in rts)

    def att_rt(self, att_id):
        return self.rt_of_att.get(att_id) or (self.cfg(self.tgw_att.get(att_id)).get("Association") or {}).get("TransitGatewayRouteTableId")

    def vpc_att(self, vpc_id, tgw_id=None):
        return self.att_of.get((vpc_id, tgw_id))

    @functools.cache
    def tgw_target(self, rt_id, dest):
        return best_route([(r["dest"], r["att"]) for r in self.tgw_routes(rt_id)], dest)

    def tgw_forward(self, from_att, dest):
        """(attachment, matching route) the TGW forwards `dest` to, for traffic entering on `from_att`."""
        return self.tgw_target(self.att_rt(from_att), dest)

    # ------------------------------------------------------------------ recon
    @functools.cache
    def inside(self, cidr) -> bool:
        """Whether an address range is private or part of a VPC that was scanned."""
        return is_private(cidr) or any(covers(x, cidr) for x in self.own_nets)

    def hosted_by(self, host):
        """(account, service, name) of the detail-layer row that holds a name AWS gave, such as a classic load balancer."""
        for part in host.split(".")[1:]:
            svc = {"execute-api": "apigateway"}.get(part, part.removeprefix("aws"))
            for r in self.inv._q("SELECT account_id, name, primary_id FROM resource WHERE resource_type GLOB ? AND "
                                 "instr(lower(configuration), ?) ORDER BY uid LIMIT 1", (f"botocore::{svc}*", f'"{host}')):
                return r["account_id"], svc, r["name"] or r["primary_id"]

    def classify_ip(self, cidr) -> tuple[str, str]:
        """(recon_class, description) for a public CIDR or address."""
        if cidr in ("0.0.0.0/0", "::/0"):
            return "SPECIAL", "any address"
        if is_doc(cidr):
            return "SPECIAL", "RFC 5737 documentation range"
        n = net(cidr)
        r = n and n.num_addresses == 1 and self.ip_at.get(str(n.network_address))
        if r:
            return "OURS", f"{'Elastic IP' if r['resource_type'] == 'AWS::EC2::EIP' else 'public address of'} {self.name(r)}"
        return "UNIDENTIFIED", "not in any offline dataset"
