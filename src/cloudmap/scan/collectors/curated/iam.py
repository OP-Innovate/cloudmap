"""IAM curated collectors (global, once per account). Shapes follow build_sample.py."""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ListThenDetail, failed, ok


# One pass per account: the engine memoises identical calls, so every IAM type that reads GetAccountAuthorizationDetails
# (Role here; User, Group, ManagedPolicy, ServiceLinkedRole in specs/iam/*.yaml) must send exactly these params.
AUTH_DETAILS_PARAMS = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]}


class Role(ListThenDetail):
    """GetAccountAuthorizationDetails: trust, inline + attached policies, boundary, last used, tags, instance
    profiles, all in the shared pass. The RoleDetailList item is the configuration."""
    type = "AWS::IAM::Role"
    service = "iam"
    scope = "global"
    ops = ("GetAccountAuthorizationDetails",)
    list_op, list_key, id_field = "GetAccountAuthorizationDetails", "RoleDetailList", "RoleName"
    list_params = AUTH_DETAILS_PARAMS

    def arn_of(self, ctx, item):
        return item.get("Arn")

    def on_list(self, ctx, call, body):
        em = Emit()
        for item in self.items(body):
            k, res = self.new(ctx, item["RoleName"], item, arn=item.get("Arn"), name=item["RoleName"])
            em.resources.append((k, res))
        return em


class InstanceProfile(ListThenDetail):
    type = "AWS::IAM::InstanceProfile"
    service = "iam"
    scope = "global"
    ops = ("ListInstanceProfiles",)
    list_op, list_key, id_field = "ListInstanceProfiles", "InstanceProfiles", "InstanceProfileName"

    def on_list(self, ctx, call, body):
        em = Emit()
        for item in self.items(body):
            item.setdefault("Tags", [])
            k, res = self.new(ctx, item["InstanceProfileName"], item, arn=item.get("Arn"), name=item["InstanceProfileName"])
            em.resources.append((k, res))
        return em


class _Provider(Curated):
    """List the provider ARNs, then the Get call body is the configuration (as build_sample stores it)."""
    service = "iam"
    scope = "global"
    list_op = get_op = list_key = arn_field = param = ""

    def list_calls(self, ctx):
        return [Call("iam", self.list_op, {}, paginate=False)]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        if call.op == self.list_op:
            return Emit(calls=[Call("iam", self.get_op, {self.param: p[self.arn_field]}, paginate=False)
                               for p in body.get(self.list_key) or []])
        a = call.params[self.param]
        k, res = self.new(ctx, a, body, arn=a, name=self.name_of(a, body), tags={})
        res.tags = {t["Key"]: t["Value"] for t in body.get("Tags") or []}
        return Emit(resources=[(k, res)])

    def name_of(self, a, body):
        return a.split("/", 1)[1]


class OidcProvider(_Provider):
    type = "AWS::IAM::OIDCProvider"
    ops = ("ListOpenIDConnectProviders", "GetOpenIDConnectProvider")
    list_op, get_op, list_key, arn_field, param = ("ListOpenIDConnectProviders", "GetOpenIDConnectProvider",
                                                   "OpenIDConnectProviderList", "Arn", "OpenIDConnectProviderArn")


class SamlProvider(_Provider):
    type = "AWS::IAM::SAMLProvider"
    ops = ("ListSAMLProviders", "GetSAMLProvider")
    list_op, get_op, list_key, arn_field, param = ("ListSAMLProviders", "GetSAMLProvider", "SAMLProviderList", "Arn",
                                                   "SAMLProviderArn")


class AccountPasswordPolicy(Curated):
    """cloudmap::IAM::AccountPasswordPolicy: PasswordPolicy, or {} plus an explicit 'absent' record (NoSuchEntity),
    so 'not set' differs from 'not collected'."""
    type = "cloudmap::IAM::AccountPasswordPolicy"
    service = "iam"
    scope = "global"
    ops = ("GetAccountPasswordPolicy",)

    def list_calls(self, ctx):
        return [Call("iam", "GetAccountPasswordPolicy", {}, paginate=False)]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        k, res = self.new(ctx, ctx.account, body.get("PasswordPolicy") or {}, name=f"password policy ({ctx.account})", tags={})
        return Emit(resources=[(k, res)])

    def on_list_error(self, ctx, call, err):
        if err.code != "NoSuchEntity":
            return None
        k, res = self.new(ctx, ctx.account, {}, name=f"password policy ({ctx.account})", tags={},
                          supp={"iam:GetAccountPasswordPolicy": failed(err)})
        return Emit(resources=[(k, res)])


COLLECTORS = [Role(), InstanceProfile(), OidcProvider(), SamlProvider(), AccountPasswordPolicy()]
