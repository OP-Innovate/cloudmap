"""AWS Organizations: OUs, accounts (import only), policies (SCP / RCP / ...) and their attachments.
All of it goes to the org/ module, which runs with the management account's provider."""
from __future__ import annotations

from .core import A, JsonEncode, mapping, parse_policy

F = "org"
ORG_DATA = "data.aws_organizations_organization.this"


def _root(ctx):
    """The organization itself (singleton): trusted service access and enabled policy types are behaviour."""
    root = ctx.gen.org_root_id()
    o = ctx.gen._org
    org_id = (o.get("organization") or {}).get("node_id")
    types = sorted({p["policy_type"] for p in ctx.gen.org_policies() if not p.get("aws_managed") or
                    p["policy_type"] != "SERVICE_CONTROL_POLICY"} | {"SERVICE_CONTROL_POLICY"})
    d = ctx.res("aws_organizations_organization", "this", F,
                [A("feature_set", "ALL"),
                 A("aws_service_access_principals", sorted(t["service_principal"] for t in o.get("trusted_services", []))),
                 A("enabled_policy_types", types)],
                part="singleton:organization", import_id=org_id, prevent_destroy=True,
                comments=("The organization: trusted service access and enabled policy types change behaviour.",))
    ctx.publish(d, "roots[0].id", root)
    ctx.publish(d, "id", org_id)
    for da in sorted(o.get("delegated_admins", []), key=lambda x: (x["account_id"], x["service_principal"])):
        ctx.res("aws_organizations_delegated_administrator",
                f"{ctx.gen.org_node_name(da['account_id']) or da['account_id']}_{da['service_principal'].split('.')[0]}", F,
                [A("account_id", ctx.fk(da["account_id"])), A("service_principal", da["service_principal"])],
                part=f"singleton:deladmin:{da['account_id']}:{da['service_principal']}",
                import_id=f"{da['account_id']}/{da['service_principal']}")
    return root


def _parent(ctx, node_id):
    parent = ctx.gen.org_parent(node_id)
    root = _root(ctx)
    if parent is None or parent == root:
        return ctx.fk(root or "org-root")
    return ctx.fk(parent, "id")


@mapping("AWS::Organizations::OrganizationalUnit")
def ou(ctx, r):
    ctx.ignore("Id", "Arn", "ParentId", "Path")
    oid = ctx.get("Id") or r["primary_id"]
    attrs = [A("name", ctx.get("Name") or r.get("name")), A("parent_id", _parent(ctx, oid)), A("tags", ctx.tags())]
    b = ctx.res("aws_organizations_organizational_unit", ctx.get("Name") or oid, F, attrs, import_id=oid,
                prevent_destroy=True)
    ctx.publish(b, "id", oid)
    ctx.publish(b, "arn", ctx.get("Arn") or r.get("arn"))


@mapping("AWS::Organizations::Account")
def account(ctx, r):
    ctx.ignore("Id", "Arn", "Status", "State", "JoinedMethod", "JoinedTimestamp", "Paths", "ParentId")
    aid = ctx.get("Id") or r["primary_id"]
    name = ctx.get("Name") or r.get("name") or aid
    acct = ctx.gen.account_row(aid) or {}
    if acct.get("is_management"):
        d = ctx.data("aws_organizations_account", name, [A("account_id", aid)], file=F,
                     comments=("Management account: reflected read-only. No local provider documentation confirms",
                               "importing it as aws_organizations_account, and deleting it is impossible."))
        ctx.publish(d, "id", aid)
        ctx.reflected("management account: data source aws_organizations_account (it owns the organization; "
                      "not managed as a resource)")
        return
    email = ctx.get("Email")
    if email is None:
        email = ctx.var(f"account_email_{aid}", f"Root email of account {aid} ({name}); only a fingerprint is stored")
        ctx.approx("/configuration/Email", "root email is not stored (fingerprint only); supplied through a variable")
    attrs = [A("name", name), A("email", email), A("parent_id", _parent(ctx, aid)), A("close_on_deletion", False),
             A("tags", ctx.tags())]
    b = ctx.res("aws_organizations_account", name, F, attrs, import_id=aid, prevent_destroy=True,
                ignore_changes=["email", "iam_user_access_to_billing", "role_name"], import_only=True)
    ctx.publish(b, "id", aid)
    ctx.approx("/configuration", "imported and adopted: prevent_destroy, close_on_deletion = false, create-only "
               "arguments (role_name, iam_user_access_to_billing) ignored")


@mapping("AWS::Organizations::Policy")
def policy(ctx, r):
    summ = ctx.get("PolicySummary") or {}
    ctx.ignore("PolicySummary", "Id", "Arn", "AwsManaged", "Name", "Type", "Description", "Targets")
    pid = summ.get("Id") or ctx.get("Id") or r["primary_id"]
    name = summ.get("Name") or ctx.get("Name") or r.get("name") or pid
    ptype = summ.get("Type") or ctx.get("Type") or "SERVICE_CONTROL_POLICY"
    managed = summ.get("AwsManaged", ctx.get("AwsManaged"))
    pol = next((p for p in ctx.gen.org_policies() if p["id"] == pid), None)
    ctx.supp_entry("ListTargetsForPolicy")  # same data as org_policy_target, read through inv.org()
    if managed or (pol and pol.get("aws_managed")):
        d = ctx.data("aws_organizations_policy", name, [A("policy_id", pid)], file=F,
                     comments=("AWS-managed policy: content owned by AWS, reflected read-only; its attachments are managed.",))
        ctx.publish(d, "id", pid)
        if ctx.gen.mode == "clone":
            _root(ctx)
            ctx.reflected("AWS-managed Organizations policy: data source; in a new organization AWS attaches it "
                          "automatically to the root, every OU and account (no attachment resources)")
            return
        ctx.reflected("AWS-managed Organizations policy: data source; attachments are imported resources")
        _attachments(ctx, pol, pid, name, managed=True)
        return
    content = parse_policy(ctx.get("Content"))
    if not isinstance(content, dict):
        ctx.not_expressible("policy content not captured (read denied); cannot be generated")
        return
    attrs = [A("name", name), A("description", summ.get("Description") or ctx.get("Description")),
             A("type", ptype, "SERVICE_CONTROL_POLICY"), A("content", JsonEncode(content)), A("tags", ctx.tags())]
    b = ctx.res("aws_organizations_policy", name, F, attrs, import_id=pid)
    ctx.publish(b, "id", pid)
    ctx.publish(b, "arn", summ.get("Arn") or r.get("arn"))
    _attachments(ctx, pol, pid, name)
    if pol is None:
        ctx.miss("/configuration/Targets", "policy targets not found in org_policy_target", "capture_gap")


def _attachments(ctx, pol, pid, name, managed=False):
    _root(ctx)
    for t in sorted((pol or {}).get("targets") or [], key=lambda t: t["target_id"]):
        tid = t["target_id"]
        tname = ctx.gen.org_node_name(tid) or tid
        ctx.res("aws_organizations_policy_attachment", f"{name}_{tname}", F,
                [A("policy_id", ctx.fk(pid, "id")), A("target_id", ctx.fk(tid))],
                part="attach:" + tid, import_id=f"{tid}:{pid}", prevent_destroy=managed)
