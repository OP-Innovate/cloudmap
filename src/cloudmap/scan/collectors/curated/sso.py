"""IAM Identity Center curated collectors (scope "org", run in the instance's home Region).

Principal ids are kept verbatim from the API (they are opaque ids, not names); identitystore names are not read
here (pseudonymisation of users/groups belongs to a later step).
"""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ok


class _Sso(Curated):
    service = "sso-admin"
    scope = "org"

    # Org-scope collectors run with region "global"; Identity Center lives in one home Region, so ListInstances is
    # asked in every Region read for the management account and the Region that answers is carried on every
    # follow-up Call (Call.region) and used as the resource region (build_sample: us-east-1).
    def region_of(self, ctx):
        return self._region if getattr(self, "_region", None) else (ctx.region if ctx.region != "global" else "us-east-1")

    def list_calls(self, ctx):
        if ctx.region != "global":
            return [Call("sso-admin", "ListInstances", {}, region=ctx.region)]
        regions = list(getattr(ctx, "regions", None) or []) or ["us-east-1"]
        return [Call("sso-admin", "ListInstances", {}, region=r) for r in regions]

    def is_detail(self, call):
        return call.key is not None

    def sso_call(self, op, params, call, **kw):
        return Call("sso-admin", op, params, region=call.region, **kw)

    def on_list(self, ctx, call, body):
        em = Emit()
        self._region = call.region or (ctx.region if ctx.region != "global" else "us-east-1")
        if call.op == "ListInstances":
            for i in body.get("Instances") or []:
                em.calls.append(self.sso_call("ListPermissionSets", {"InstanceArn": i["InstanceArn"]}, call))
        elif call.op == "ListPermissionSets":
            for ps in body.get("PermissionSets") or []:
                self.on_ps(ctx, call, call.params["InstanceArn"], ps, em)
        else:
            self.on_other(ctx, call, body, em)
        self._region = None
        return em

    def on_ps(self, ctx, call, inst, ps, em): ...
    def on_other(self, ctx, call, body, em): ...


class PermissionSet(_Sso):
    type = "AWS::SSO::PermissionSet"
    ops = ("ListInstances", "ListPermissionSets", "DescribePermissionSet", "ListManagedPoliciesInPermissionSet",
           "GetInlinePolicyForPermissionSet", "ListCustomerManagedPolicyReferencesInPermissionSet",
           "GetPermissionsBoundaryForPermissionSet")
    absent_codes = ("ResourceNotFoundException",)     # GetPermissionsBoundaryForPermissionSet: the set has no boundary

    def on_ps(self, ctx, call, inst, ps, em):
        em.calls.append(self.sso_call("DescribePermissionSet", {"InstanceArn": inst, "PermissionSetArn": ps}, call, paginate=False))

    def on_other(self, ctx, call, body, em):
        if call.op != "DescribePermissionSet":
            return
        cfg = body.get("PermissionSet") or {}
        inst, ps = call.params["InstanceArn"], call.params["PermissionSetArn"]
        k, res = self.new(ctx, ps, cfg, arn=ps, name=cfg.get("Name"), tags={}, uid_parts=[inst, ps])
        res.attrs["instance_arn"] = inst
        em.resources.append((k, res))
        p = {"InstanceArn": inst, "PermissionSetArn": ps}
        em.calls += [self.detail("ListManagedPoliciesInPermissionSet", dict(p), k, paginate=True, region=call.region),
                     self.detail("ListCustomerManagedPolicyReferencesInPermissionSet", dict(p), k, paginate=True,
                                 region=call.region),
                     self.detail("GetInlinePolicyForPermissionSet", dict(p), k, region=call.region),
                     self.detail("GetPermissionsBoundaryForPermissionSet", dict(p), k, region=call.region)]


class Assignment(_Sso):
    type = "AWS::SSO::Assignment"
    ops = ("ListInstances", "ListPermissionSets", "ListAccountsForProvisionedPermissionSet", "ListAccountAssignments",
           ("organizations", "ListAccounts"))
    # When ListAccountsForProvisionedPermissionSet returns nothing (provisioning pending/failed, or emulators),
    # fall back to every organization account so an unprovisioned assignment is still seen.

    def on_ps(self, ctx, call, inst, ps, em):
        em.calls.append(self.sso_call("ListAccountsForProvisionedPermissionSet", {"InstanceArn": inst, "PermissionSetArn": ps}, call))

    def __init__(self):
        self._pending: dict = {}     # (account, region) -> [(instance, ps)] waiting for the org account list
        self._accounts: dict = {}    # (account, region) -> [account ids] once ListAccounts returned

    @staticmethod
    def _assign_calls(inst, ps, ids, region):
        return [Call("sso-admin", "ListAccountAssignments", {"AccountId": a, "InstanceArn": inst, "PermissionSetArn": ps},
                     region=region) for a in ids]

    def on_other(self, ctx, call, body, em):
        cx = (ctx.account, ctx.region)
        if call.op == "ListAccounts":
            ids = sorted(a["Id"] for a in body.get("Accounts") or [])
            self._accounts[cx] = ids
            for inst, ps, region in self._pending.pop(cx, []):
                em.calls += self._assign_calls(inst, ps, ids, region)
            return
        inst, ps = call.params["InstanceArn"], call.params["PermissionSetArn"]
        if call.op == "ListAccountsForProvisionedPermissionSet":
            ids = body.get("AccountIds") or []
            if not ids:
                if cx in self._accounts:
                    em.calls += self._assign_calls(inst, ps, self._accounts[cx], call.region)
                else:
                    first = cx not in self._pending
                    self._pending.setdefault(cx, []).append((inst, ps, call.region))
                    if first:
                        em.calls.append(Call("organizations", "ListAccounts", {}))
            em.calls += self._assign_calls(inst, ps, ids, call.region)
        elif call.op == "ListAccountAssignments":
            for a in body.get("AccountAssignments") or []:
                acct = a["AccountId"]
                pid = f"{a['PrincipalId']},{a['PrincipalType']},{acct},AWS_ACCOUNT,{ps},{inst}"
                k, res = self.new(ctx, pid, a, tags={}, uid_parts=[inst, ps, acct, a["PrincipalType"], a["PrincipalId"]],
                                  name=f"{a['PrincipalType']} {a['PrincipalId']} -> {ps.rsplit('/', 1)[-1]} @ {acct}")
                em.resources.append((k, res))


COLLECTORS = [PermissionSet(), Assignment()]
