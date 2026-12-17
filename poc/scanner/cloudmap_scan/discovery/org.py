"""Organization discovery, run through the engine like a collector (scope "org", region "global").

DescribeOrganization -> ListRoots -> ListOrganizationalUnitsForParent / ListAccountsForParent (recursive) ->
ListAccounts (all states) -> ListPolicies per enabled type -> DescribePolicy + ListTargetsForPolicy ->
ListDelegatedAdministrators (+ ListDelegatedServicesForAccount) -> ListAWSServiceAccessForOrganization ->
ListTagsForResource per account. Falls back to a standalone account when Organizations is not in use or denied.
Produces the org_* rows, the AWS::Organizations::{Account,OrganizationalUnit,Policy} resources and the
member_of / policy_attached edges.
"""
from __future__ import annotations

import hashlib
import json

from ..collectors.base import Call, CallError, Emit, Res
from ..edges.base import EdgeOut

POLICY_TYPES_DEFAULT = ("SERVICE_CONTROL_POLICY",)
OPS = ("DescribeOrganization", "ListRoots", "ListOrganizationalUnitsForParent", "ListAccountsForParent", "ListAccounts",
       "ListPolicies", "DescribePolicy", "ListTargetsForPolicy", "ListDelegatedAdministrators",
       "ListDelegatedServicesForAccount", "ListAWSServiceAccessForOrganization", "ListTagsForResource")


def _sha(o) -> str:
    return hashlib.sha256(json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()


class OrgDiscovery:
    type = "AWS::Organizations::Account"
    types = ("AWS::Organizations::Account", "AWS::Organizations::OrganizationalUnit", "AWS::Organizations::Policy")
    service = "organizations"
    name = "organizations"
    version = "0.1.0"
    scope = "org"
    tier = "discovery"
    ops = OPS
    absent_codes = ()

    def __init__(self):
        self.org: dict | None = None
        self.org_ref = None
        self.standalone_reason: str | None = None
        self.mode_error: CallError | None = None
        self.roots: list[dict] = []
        self.nodes: dict[str, dict] = {}        # node_id -> org_node row (call = ukey)
        self.accounts: dict[str, dict] = {}     # id -> {item, ukey, ptr, parent, tags}
        self.policies: dict[str, dict] = {}
        self.targets: list[dict] = []
        self.delegated: list[dict] = []
        self.trusted: list[dict] = []
        self.parent_of: dict[str, str] = {}
        self.policy_types: set[str] = set()
        self.errors: list[tuple] = []

    # ------------------------------------------------------------ collector protocol
    def enumerate(self, ctx):
        return [Call("organizations", "DescribeOrganization", {}, paginate=False)]

    def on_result(self, ctx, call: Call, result):
        op = call.op
        ukey = getattr(ctx, "current_ukey", None)
        if isinstance(result, CallError):
            self.errors.append((op, call.params, result.outcome, result.code))
            if op == "DescribeOrganization":
                self.mode_error = result
                self.standalone_reason = result.code or result.outcome
            if op == "ListAccounts" and not self.accounts:
                pass
            return Emit()
        h = getattr(self, "_on_" + op, None)
        return h(ctx, call, result, ukey) if h else Emit()

    # ------------------------------------------------------------ handlers
    def _on_DescribeOrganization(self, ctx, call, r, ukey):
        o = r.get("Organization") or {}
        self.org = o
        self.org_ref = (ukey, "/Organization")
        oid = o.get("Id")
        self.nodes[oid] = dict(node_id=oid, kind="organization", parent_id=None, name=oid, arn=o.get("Arn"),
                               path=f"{oid}/", depth=0, uid=None, call=ukey, ptr="/Organization")
        for t in o.get("AvailablePolicyTypes") or []:
            if t.get("Status") == "ENABLED":
                self.policy_types.add(t["Type"])
        return Emit(calls=[Call("organizations", "ListRoots", {}),
                           Call("organizations", "ListAccounts", {}),
                           Call("organizations", "ListDelegatedAdministrators", {}, optional=True),
                           Call("organizations", "ListAWSServiceAccessForOrganization", {}, optional=True)])

    def _on_ListRoots(self, ctx, call, r, ukey):
        calls = []
        oid = self.org["Id"]
        for i, root in enumerate(r.get("Roots") or []):
            self.roots.append(root)
            self.nodes[root["Id"]] = dict(node_id=root["Id"], kind="root", parent_id=oid, name=root.get("Name"),
                                          arn=root.get("Arn"), path=f"{oid}/{root['Id']}/", depth=1, uid=None,
                                          call=ukey, ptr=f"/Roots/{i}")
            for t in root.get("PolicyTypes") or []:
                if t.get("Status") == "ENABLED":
                    self.policy_types.add(t["Type"])
            calls += self._children(root["Id"])
        for pt in sorted(self.policy_types | set(POLICY_TYPES_DEFAULT)):
            calls.append(Call("organizations", "ListPolicies", {"Filter": pt}))
        return Emit(calls=calls)

    @staticmethod
    def _children(parent_id):
        return [Call("organizations", "ListOrganizationalUnitsForParent", {"ParentId": parent_id}),
                Call("organizations", "ListAccountsForParent", {"ParentId": parent_id})]

    def _on_ListOrganizationalUnitsForParent(self, ctx, call, r, ukey):
        parent = call.params["ParentId"]
        pnode = self.nodes.get(parent, {})
        res, calls = [], []
        for i, ou in enumerate(r.get("OrganizationalUnits") or []):
            self.parent_of[ou["Id"]] = parent
            rr = Res(type="AWS::Organizations::OrganizationalUnit", provider_id=ou["Id"], configuration=ou,
                     arn=ou.get("Arn"), name=ou.get("Name"), tags={}, region="global", attrs={"parent_id": parent})
            res.append((f"ou:{ou['Id']}", rr))
            self.nodes[ou["Id"]] = dict(node_id=ou["Id"], kind="ou", parent_id=parent, name=ou.get("Name"),
                                        arn=ou.get("Arn"), path=f"{pnode.get('path', '')}{ou['Id']}/",
                                        depth=int(pnode.get("depth", 1)) + 1, uid=None, call=ukey, ptr=f"/OrganizationalUnits/{i}")
            calls += self._children(ou["Id"])
        return Emit(resources=res, calls=calls)

    def _on_ListAccountsForParent(self, ctx, call, r, ukey):
        parent = call.params["ParentId"]
        for a in r.get("Accounts") or []:
            self.parent_of[a["Id"]] = parent
        return Emit()

    def _on_ListAccounts(self, ctx, call, r, ukey):
        res, calls = [], []
        for i, a in enumerate(r.get("Accounts") or []):
            self.accounts[a["Id"]] = {"item": a, "ukey": ukey, "ptr": f"/Accounts/{i}", "tags": {}}
            labels = [("is_management", "definitive", "org.master_account_id")] \
                if self.org and a["Id"] == self.org.get("MasterAccountId") else []
            rr = Res(type="AWS::Organizations::Account", provider_id=a["Id"], configuration=a, arn=a.get("Arn"),
                     name=a.get("Name"), tags={}, region="global", labels=labels)
            res.append((f"acct:{a['Id']}", rr))
            calls.append(Call("organizations", "ListTagsForResource", {"ResourceId": a["Id"]}, key=f"acct:{a['Id']}",
                              optional=True))
        return Emit(resources=res, calls=calls)

    def _on_ListTagsForResource(self, ctx, call, r, ukey):
        k = call.key
        tags = {t["Key"]: t["Value"] for t in r.get("Tags") or []}
        try:
            res = ctx.resource(k)
        except KeyError:
            return Emit()
        res.tags = tags
        res.supplementary["organizations:ListTagsForResource"] = r
        aid = k.split(":", 1)[1]
        if aid in self.accounts:
            self.accounts[aid]["tags"] = tags
        return Emit()

    def _on_ListPolicies(self, ctx, call, r, ukey):
        calls = []
        for p in r.get("Policies") or []:
            pid = p["Id"]
            calls.append(Call("organizations", "DescribePolicy", {"PolicyId": pid}, key=f"pol:{pid}"))
        return Emit(calls=calls)

    def _on_DescribePolicy(self, ctx, call, r, ukey):
        pol = r.get("Policy") or {}
        s = pol.get("PolicySummary") or {}
        pid = s.get("Id") or call.params["PolicyId"]
        content = None
        try:
            content = json.loads(pol.get("Content") or "null")
        except ValueError:
            pass
        self.policies[pid] = dict(policy_id=pid, policy_type=s.get("Type") or "SERVICE_CONTROL_POLICY", name=s.get("Name"),
                                  aws_managed=int(bool(s.get("AwsManaged"))), read_status="ok",
                                  content=content, call=ukey)
        labels = [("aws_managed", "definitive", "org.policy.aws_managed")] if s.get("AwsManaged") else []
        rr = Res(type="AWS::Organizations::Policy", provider_id=pid, configuration=pol, arn=s.get("Arn"), name=s.get("Name"),
                 tags={}, region="global", labels=labels)
        return Emit(resources=[(f"pol:{pid}", rr)],
                    calls=[Call("organizations", "ListTargetsForPolicy", {"PolicyId": pid}, key=f"pol:{pid}", optional=True)])

    def _on_ListTargetsForPolicy(self, ctx, call, r, ukey):
        pid = call.params["PolicyId"]
        for i, t in enumerate(r.get("Targets") or []):
            self.targets.append(dict(policy_id=pid, target_id=t["TargetId"], target_kind=t.get("Type"), call=ukey,
                                     ptr=f"/Targets/{i}/TargetId"))
        try:
            ctx.resource(call.key).supplementary["organizations:ListTargetsForPolicy"] = r
        except KeyError:
            pass
        return Emit()

    def _on_ListDelegatedAdministrators(self, ctx, call, r, ukey):
        calls = []
        for a in r.get("DelegatedAdministrators") or []:
            calls.append(Call("organizations", "ListDelegatedServicesForAccount", {"AccountId": a["Id"]}, optional=True))
        return Emit(calls=calls)

    def _on_ListDelegatedServicesForAccount(self, ctx, call, r, ukey):
        for s in r.get("DelegatedServices") or []:
            self.delegated.append(dict(account_id=call.params["AccountId"], service_principal=s["ServicePrincipal"],
                                       delegation_enabled_at=s.get("DelegationEnabledDate"), call=ukey))
        return Emit()

    def _on_ListAWSServiceAccessForOrganization(self, ctx, call, r, ukey):
        for s in r.get("EnabledServicePrincipals") or []:
            self.trusted.append(dict(service_principal=s["ServicePrincipal"], enabled_at=s.get("DateEnabled"), call=ukey))
        return Emit()

    # ------------------------------------------------------------ results
    @property
    def org_id(self) -> str:
        return (self.org or {}).get("Id") or "standalone"

    @property
    def management_account(self) -> str | None:
        return (self.org or {}).get("MasterAccountId")

    def account_path(self, acct: str) -> str | None:
        chain, cur = [acct], self.parent_of.get(acct)
        seen = set()
        while cur and cur not in seen:
            seen.add(cur)
            chain.append(cur)
            cur = self.parent_of.get(cur) or (self.nodes.get(cur) or {}).get("parent_id")
        if not self.org:
            return None
        ids = [x for x in reversed(chain) if x != self.org_id]
        return f"{self.org_id}/" + "".join(f"{x}/" for x in ids)

    def finalize_nodes(self, uid_of) -> list[dict]:
        """org_node rows: add account nodes (paths from the parent chain) and resource uids."""
        out = dict(self.nodes)
        for aid, a in sorted(self.accounts.items()):
            path = self.account_path(aid)
            parent = self.parent_of.get(aid)
            out[aid] = dict(node_id=aid, kind="account", parent_id=parent, name=a["item"].get("Name"),
                            arn=a["item"].get("Arn"), path=path, depth=max(0, (path or "").count("/") - 1),
                            uid=uid_of("AWS::Organizations::Account", aid), call=a["ukey"], ptr=a["ptr"])
        for nid, n in out.items():
            if n["kind"] == "ou":
                n["uid"] = uid_of("AWS::Organizations::OrganizationalUnit", nid)
        return [out[k] for k in sorted(out)]


class OrgEdges:
    """member_of (account -> OU) and policy_attached (policy -> OU / account) from discovery state."""
    name = "org"

    def __init__(self, disc: OrgDiscovery, partition: str = "aws"):
        self.disc, self.partition = disc, partition

    def extract(self, index):
        d = self.disc
        if not d.org:
            return
        mg = d.management_account
        ous = {r.provider_id: r for r in index.by_type("AWS::Organizations::OrganizationalUnit")}
        accts = {r.provider_id: r for r in index.by_type("AWS::Organizations::Account")}
        for aid, r in sorted(accts.items()):
            parent = d.parent_of.get(aid)
            if parent in ous:
                yield EdgeOut(r.uid, "member_of", ous[parent].uid, "")
        for ou_id, r in sorted(ous.items()):
            parent = d.parent_of.get(ou_id)
            if parent in ous:
                yield EdgeOut(r.uid, "member_of", ous[parent].uid, "")
        pols = {r.provider_id: r for r in index.by_type("AWS::Organizations::Policy")}
        for t in d.targets:
            p = pols.get(t["policy_id"])
            dst = ous.get(t["target_id"]) or accts.get(t["target_id"])
            if p and dst:
                idx = t["ptr"]
                yield EdgeOut(p.uid, "policy_attached", dst.uid,
                              [("src", p.uid, f"/supplementary/organizations:ListTargetsForPolicy/value{idx}")],
                              props={"policy_type": d.policies.get(t["policy_id"], {}).get("policy_type")})
        _ = mg
