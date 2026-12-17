"""Effective-value marks: a value that is an AWS default or inherited from a higher level is marked so the map never
credits a control nobody configured. Returns (labels, field marks); a mark is only a field_status when it is certain."""
from __future__ import annotations

from ..edges._common import cfg, supp, supp_ptr
from ._base import absent, lab

PAB = "cloudmap::S3::AccountPublicAccessBlock"
ENC, PABROLE = "s3:GetBucketEncryption", "s3:GetPublicAccessBlock"


def defaults(ix) -> tuple[dict, dict]:
    labels: dict = {}
    marks: dict = {}
    acct_pab = {r.account: r for r in ix.by_type(PAB)}
    for b in ix.by_type("AWS::S3::Bucket"):
        rules = (supp(b, ENC) or {}).get("ServerSideEncryptionConfiguration", {}).get("Rules") or []
        sse = [(r.get("ApplyServerSideEncryptionByDefault") or {}) for r in rules]
        if sse and all(s.get("SSEAlgorithm") == "AES256" and not s.get("KMSMasterKeyID") for s in sse):
            # since Jan 2023 S3 applies SSE-S3 to every bucket; the response of an explicit SSE-S3 rule is identical
            labels.setdefault(b.uid, []).append(lab(
                "is_default:s3_encryption", "hint", "def.s3_sse_s3", pointer=supp_ptr(ENC, "/ServerSideEncryptionConfiguration"),
                why="SSE-S3 is the S3 default since 2023; cannot be told apart from an explicit setting"))
        a = acct_pab.get(b.account)
        on = sorted(k for k, v in cfg(a).items() if v is True) if a is not None else []
        if on and absent(b, PABROLE):
            labels.setdefault(b.uid, []).append(lab(
                "inherited:public_access_block", "definitive", "def.s3_pab_inherited", inherited_from=a.uid,
                pointer="/configuration", blocks=on, why="the bucket has no block of its own; the account-level block applies"))
            marks.setdefault(b.uid, {})["/supplementary/" + PABROLE] = "inherited"
    for g in ix.by_type("AWS::Logs::LogGroup"):
        c = cfg(g)
        # only a describe-shaped, fully read item can show that a field is absent
        if ("logGroupName" in c or "LogGroupName" in c) and not any(k in c for k in ("retentionInDays", "RetentionInDays")) \
                and not getattr(g, "failed", None):
            labels.setdefault(g.uid, []).append(lab(
                "is_default:log_retention", "definitive", "def.logs_never_expire", pointer="/configuration",
                why="no retention set: the log group keeps events forever (AWS default)"))
    return labels, marks
