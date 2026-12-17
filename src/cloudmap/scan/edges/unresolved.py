"""Edges to targets that are not in the inventory, each classed with a reason (links.md §2 item 4). The class is what
the sealed edge table calls dst_class; `outside_org` is the brief's outside_party and `deleted_principal_id` its
deleted_principal. The writer turns every such target into a referenced_only row and a gap.

  dangling              a security group rule naming a group of a scanned account that no longer exists, or a trail
                        delivering to a bucket no scanned account owns: both flagged takeover_candidate
  other_account         the same, but the account is in the organization and was not scanned
  outside_org           the same, but the account is not in the organization
  deleted_principal_id  a trust-policy principal that is a unique id (AROA / AIDA) matching no role or user
  aws_managed           an AWS managed policy attached to a role
(service_principal and outside accounts reached through policies come from policy.py / outside.py.)
"""
from __future__ import annotations

import re

from ._common import cfg, edge, mkuid, policy_doc, scanned_accounts, statements, org_accounts, iter_principals, G

UNIQUE_ID = re.compile(r"^A(ROA|IDA)[A-Z0-9]{12,}$")
NEW_EDGE_KINDS = [("has_managed_policy", "identity", 0, "role has an AWS managed policy attached")]


def _acct_reason(ix, acct):
    if acct in scanned_accounts(ix):
        return "dangling"
    return "other_account_unscanned" if acct in org_accounts(ix) else "outside_org"


def _klass(reason):
    return {"other_account_unscanned": "other_account"}.get(reason, reason)


def _e(src, rel, dst, ptr, reason, props=None, **kw):
    p = dict(props or {}, placeholder_reason=reason)
    if reason == "dangling":
        p["takeover_candidate"] = True
    return edge(src, rel, dst, ptr, p, dst_class=_klass(reason), **kw)


class UnresolvedExtractor:
    name = "unresolved"

    def extract(self, ix):
        out = []
        for r in ix.by_type("AWS::EC2::SecurityGroup"):
            for i, perm in enumerate(cfg(r).get("IpPermissions") or []):
                for j, pair in enumerate(perm.get("UserIdGroupPairs") or []):
                    gid, acct = pair.get("GroupId"), pair.get("UserId") or r.account
                    if not gid or gid == r.provider_id or ix.by_provider_id(None, None, gid) is not None:
                        continue
                    out.append(_e(r.uid, "sg_ingress_from", mkuid("AWS::EC2::SecurityGroup", acct, r.region, gid),
                                  f"/IpPermissions/{i}/UserIdGroupPairs/{j}/GroupId", _acct_reason(ix, acct)))
        buckets = {b.provider_id for b in ix.by_type("AWS::S3::Bucket")}
        for t in ix.by_type("AWS::CloudTrail::Trail"):
            bk = cfg(t).get("S3BucketName")
            if bk and buckets and bk not in buckets:   # no bucket rows at all: S3 was not read, say nothing
                out.append(_e(t.uid, "delivers_to", mkuid("AWS::S3::Bucket", t.account, G, bk), "/S3BucketName", "dangling"))
        uids = {cfg(r).get("RoleId") for r in ix.by_type("AWS::IAM::Role")} | {cfg(u).get("UserId") for u in ix.by_type("AWS::IAM::User")}
        for r in ix.by_type("AWS::IAM::Role"):
            doc = policy_doc(cfg(r).get("AssumeRolePolicyDocument"))
            for i, st in enumerate(statements(doc)):
                if st.get("Effect") != "Allow":
                    continue
                for kind, val, suffix in iter_principals(st.get("Principal")):
                    if kind == "AWS" and isinstance(val, str) and UNIQUE_ID.match(val) and val not in uids:
                        out.append(_e(mkuid("AWS::IAM::Role", r.account, G, val), "can_assume", r.uid,
                                      [("dst", r.uid, f"/configuration/AssumeRolePolicyDocument/Statement/{i}/Principal{suffix}")],
                                      "deleted_principal_id"))
            for i, p in enumerate(cfg(r).get("AttachedManagedPolicies") or []):
                arn = p.get("PolicyArn") or ""
                if arn.startswith("arn:aws:iam::aws:policy/"):
                    out.append(edge(r.uid, "has_managed_policy", mkuid("AWS::IAM::ManagedPolicy", "aws", G, arn.split(":policy/", 1)[1]),
                                    f"/AttachedManagedPolicies/{i}/PolicyArn", {"placeholder_reason": "aws_managed", "arn": arn},
                                    dst_class="aws_managed"))
        return out


EXTRACTORS = [UnresolvedExtractor()]
