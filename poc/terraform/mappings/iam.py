"""IAM (roles, inline + attached policies, instance profiles, OIDC / SAML providers) and IAM Identity Center
(permission sets, managed policy attachments, inline policy, account assignments)."""
from __future__ import annotations

from .core import A, JsonEncode, ci_get, mapping, parse_policy, tmpl, slug

F = "iam"


def _list(ctx, *names):
    """A list of dicts from configuration or a supplementary entry (unwrapping {Key: [...]})."""
    for n in names:
        v = ctx.get(n)
        if isinstance(v, list):
            return v
    for n in names:
        v = ctx.supp(n)
        if isinstance(v, dict):
            for k, x in v.items():
                if isinstance(x, list):
                    return x
        if isinstance(v, list):
            return v
    return []


@mapping("AWS::IAM::Role")
def role(ctx, r):
    ctx.ignore("RoleId", "RoleName", "InstanceProfileList", "RoleLastUsed", "Arn")
    name = ctx.get("RoleName") or r.get("name") or r["primary_id"]
    path = ctx.get("Path") or "/"
    arn = ctx.get("Arn") or r.get("arn")
    if path.startswith("/aws-service-role/"):
        ctx.not_expressible("AWS service-linked role: created and owned by the service (reference only)")
        return
    if path.startswith("/aws-reserved/sso.amazonaws.com/") or name.startswith("AWSReservedSSO_"):
        ps = name[len("AWSReservedSSO_"):].rsplit("_", 1)[0] if name.startswith("AWSReservedSSO_") else None
        links = ctx.gen.sso_links(ps, r["account_id"])
        if ctx.gen.mode == "clone":
            ctx.reflected("role provisioned by IAM Identity Center: the clone's account assignment creates it (new "
                          "name suffix); nothing to declare")
            return
        d = ctx.data("aws_iam_role", name, [A("name", name)], file=F,
                     comments=(f"Created by IAM Identity Center for permission set {ps!r}; managed through:",)
                     + tuple("  " + x for x in links))
        ctx.publish(d, "arn", arn)
        ctx.publish(d, "name", name)
        ctx.reflected("role provisioned by IAM Identity Center from a permission set: data source "
                      "(managed by the permission set and account assignment)")
        return
    trust = parse_policy(ctx.get("AssumeRolePolicyDocument"))
    pb = ctx.get("PermissionsBoundary") or {}
    attrs = [
        A("name", name),
        A("path", path, "/"),
        A("description", ctx.get("Description")),
        A("max_session_duration", ctx.get("MaxSessionDuration"), 3600),
        A("permissions_boundary", ctx.fk(pb.get("PermissionsBoundaryArn"), "arn")),
        A("assume_role_policy", JsonEncode(trust) if isinstance(trust, dict) else None),
        A("tags", ctx.tags()),
    ]
    oaar = name == "OrganizationAccountAccessRole" and not (ctx.gen.account_row(r["account_id"]) or {}).get("is_management")
    b = ctx.res("aws_iam_role", name, F, attrs, import_id=name, clone_import=oaar)
    if oaar:
        ctx.approx("/configuration/RoleName", "created by Organizations with every new member account: the clone "
                   "adopts it with an import by name, then applies the captured trust policy")
    ctx.publish(b, "name", name)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "unique_id", ctx.get("RoleId"))
    rref = ctx.fk(name, "name")
    inline = _list(ctx, "RolePolicyList", "RolePolicies", "InlinePolicies", "GetRolePolicy", "ListRolePolicies")
    for p in sorted((x for x in inline if isinstance(x, dict)), key=lambda x: str(ci_get(x, "PolicyName")[1])):
        pname = ci_get(p, "PolicyName")[1]
        doc = parse_policy(ci_get(p, "PolicyDocument")[1])
        if not pname or not isinstance(doc, dict):
            ctx.miss("/configuration/RolePolicyList", f"inline policy {pname} without a readable document",
                     "capture_gap")
            continue
        ctx.res("aws_iam_role_policy", f"{name}_{pname}", F,
                [A("name", pname), A("role", rref), A("policy", JsonEncode(doc))],
                part="inline:" + pname, import_id=f"{name}:{pname}")
    attached = _list(ctx, "AttachedManagedPolicies", "ListAttachedRolePolicies")
    for p in sorted({ci_get(x, "PolicyArn")[1] for x in attached if isinstance(x, dict)} - {None}):
        short = p.rsplit("/", 1)[-1]
        ctx.res("aws_iam_role_policy_attachment", f"{name}_{short}", F,
                [A("role", rref), A("policy_arn", ctx.fk(p, "arn"))], part="attach:" + p, import_id=f"{name}/{p}")


@mapping("AWS::IAM::InstanceProfile")
def instance_profile(ctx, r):
    ctx.ignore("InstanceProfileId", "InstanceProfileName", "Arn")
    name = ctx.get("InstanceProfileName") or r.get("name") or r["primary_id"]
    roles = [ci_get(x, "RoleName")[1] for x in (ctx.get("Roles") or []) if isinstance(x, dict)]
    attrs = [A("name", name), A("path", ctx.get("Path"), "/"),
             A("role", ctx.fk(roles[0], "name") if roles else None), A("tags", ctx.tags())]
    b = ctx.res("aws_iam_instance_profile", name, F, attrs, import_id=name)
    ctx.publish(b, "name", name)
    ctx.publish(b, "arn", ctx.get("Arn") or r.get("arn"))


@mapping("AWS::IAM::OIDCProvider")
def oidc(ctx, r):
    ctx.ignore("Arn", "OpenIDConnectProviderArn")
    arn = ctx.get("Arn") or ctx.get("OpenIDConnectProviderArn") or r.get("arn") or r["primary_id"]
    url = ctx.get("Url") or arn.split(":oidc-provider/", 1)[-1]
    if not url.startswith("https://"):
        url = "https://" + url
    attrs = [A("url", url), A("client_id_list", sorted(ctx.get("ClientIDList") or [])),
             A("thumbprint_list", sorted(ctx.get("ThumbprintList") or []) or None), A("tags", ctx.tags())]
    b = ctx.res("aws_iam_openid_connect_provider", url.split("://", 1)[1], F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)


@mapping("AWS::IAM::SAMLProvider")
def saml(ctx, r):
    ctx.ignore("Arn", "SAMLProviderArn", "ValidUntil", "SAMLProviderUUID", "PrivateKeyList", "AssertionEncryptionMode")
    arn = ctx.get("Arn") or ctx.get("SAMLProviderArn") or r.get("arn") or r["primary_id"]
    name = ctx.get("Name") or arn.rsplit("/", 1)[-1]
    if name.startswith("AWSSSO_") and name.endswith("_DO_NOT_DELETE"):
        links = ctx.gen.sso_links(None, r["account_id"])
        if ctx.gen.mode == "clone":
            ctx.reflected("SAML provider owned by IAM Identity Center: the clone's account assignment creates it; "
                          "nothing to declare")
            return
        d = ctx.data("aws_iam_saml_provider", name, [A("arn", arn)], file=F,
                     comments=("Created and owned by IAM Identity Center when an assignment targets this account:",)
                     + tuple("  " + x for x in links))
        ctx.publish(d, "arn", arn)
        ctx.reflected("SAML provider owned by IAM Identity Center: data source (created by the account assignment)")
        return
    doc = ctx.get("SAMLMetadataDocument") or ctx.supp("GetSAMLProvider", inner="SAMLMetadataDocument")
    if doc is None:
        doc = ctx.var(f"saml_metadata_{name}", f"SAML metadata XML for provider {name} (not captured by the scan)")
        ctx.miss("/configuration/SAMLMetadataDocument", "metadata document not captured: supplied through a variable",
                 "capture_gap")
    b = ctx.res("aws_iam_saml_provider", name, F, [A("name", name), A("saml_metadata_document", doc),
                                                    A("tags", ctx.tags())], import_id=arn)
    ctx.publish(b, "arn", arn)


# ------------------------------------------------------------------ Identity Center
def _instance_arn(ctx):
    if ctx.gen.mode == "clone":
        ctx.data("aws_ssoadmin_instances", "this", [], file=F,
                 comments=("The Identity Center instance is enabled manually in the new organization (no API creates it).",))
        return ctx.raw("tolist(data.aws_ssoadmin_instances.this.arns)[0]")
    v = ctx.get("InstanceArn")
    if not v:
        for p in (ctx.r.get("id_parts") or []):
            if isinstance(p, str) and p.startswith("arn:aws:sso:::instance/"):
                v = p
    return v or ctx.var("sso_instance_arn", "IAM Identity Center instance ARN (not captured)")


@mapping("AWS::SSO::PermissionSet")
def permission_set(ctx, r):
    ctx.ignore("PermissionSetArn", "CreatedDate", "InstanceArn")
    arn = ctx.get("PermissionSetArn") or r.get("arn") or r["primary_id"]
    inst = _instance_arn(ctx)
    name = ctx.get("Name") or r.get("name")
    attrs = [A("name", name), A("description", ctx.get("Description")), A("instance_arn", inst),
             A("session_duration", ctx.get("SessionDuration"), "PT1H"), A("relay_state", ctx.get("RelayState")),
             A("tags", ctx.tags())]
    b = ctx.res("aws_ssoadmin_permission_set", name, F, attrs,
                import_id=tmpl(arn, ",", inst))
    ctx.publish(b, "arn", arn)
    ref = ctx.fk(arn, "arn")
    mps = _list(ctx, "ManagedPolicies", "AttachedManagedPolicies", "ListManagedPoliciesInPermissionSet")
    for p in sorted({ci_get(x, "Arn")[1] or ci_get(x, "PolicyArn")[1] for x in mps if isinstance(x, dict)} - {None}):
        ctx.res("aws_ssoadmin_managed_policy_attachment", f"{name}_{p.rsplit('/', 1)[-1]}", F,
                [A("instance_arn", inst), A("managed_policy_arn", p), A("permission_set_arn", ref)],
                part="mp:" + p, import_id=tmpl(p, ",", arn, ",", inst))
    inline = parse_policy(ctx.get("InlinePolicy") or ctx.supp("GetInlinePolicyForPermissionSet", inner="InlinePolicy"))
    if isinstance(inline, dict) and inline:
        ctx.res("aws_ssoadmin_permission_set_inline_policy", name, F,
                [A("inline_policy", JsonEncode(inline)), A("instance_arn", inst), A("permission_set_arn", ref)],
                part="inline", import_id=tmpl(arn, ",", inst))
    for k in ("CustomerManagedPolicyReferences", "PermissionsBoundary"):
        if ctx.get(k):
            ctx.miss(f"/configuration/{k}", f"{k} not generated in the PoC")


@mapping("AWS::SSO::Assignment", "AWS::SSO::AccountAssignment")
def assignment(ctx, r):
    ctx.ignore("InstanceArn")
    inst = _instance_arn(ctx)
    ps = ctx.get("PermissionSetArn")
    pid, ptype = ctx.get("PrincipalId"), ctx.get("PrincipalType")
    tgt = ctx.get("AccountId") or ctx.get("TargetId")
    ttype = ctx.get("TargetType") or "AWS_ACCOUNT"
    ps_row = ctx.gen.find_arn(ps)
    tname = (ctx.gen.account_row(tgt) or {}).get("name") or tgt
    hint = f"{(ps_row or {}).get('name') or 'ps'}_{tname}_{ctx.get('PrincipalName') or pid}"
    ctx.ignore("PrincipalName", "PermissionSetName")
    if ctx.gen.mode == "clone":
        pid = ctx.var(f"sso_principal_{slug(ctx.get('PrincipalName') or pid, 40)}",
                      f"Identity-store {ptype} id in the NEW organization (source: {pid}, from the external IdP)",
                      pointer="/configuration/PrincipalId")
    attrs = [A("instance_arn", inst), A("permission_set_arn", ctx.fk(ps, "arn")), A("principal_id", pid),
             A("principal_type", ptype), A("target_id", tgt), A("target_type", ttype)]
    ctx.approx("/configuration/PrincipalId", "identity-store principal referenced by id (the external IdP group "
               "is outside the inventory)")
    ctx.res("aws_ssoadmin_account_assignment", hint, F, attrs,
            import_id=tmpl(f"{pid},{ptype},{tgt},{ttype},{ps},", inst))
