"""S3 curated collectors. Never GetObject: only bucket-level configuration.

AWS::S3::Bucket: ListBuckets item (Name, CreationDate, BucketRegion) is the configuration; every behaviour-changing
setting is a supplementary record keyed "s3:<Op>" exactly as build_sample.py stores it, with 'absent' for the
"not configured" error codes. Scope is global (one ListBuckets per account); the resource region is the bucket's.
"""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ok

BUCKET_DETAILS = ("GetBucketPolicy", "GetPublicAccessBlock", "GetBucketEncryption", "GetBucketVersioning",
                  "GetBucketOwnershipControls", "GetObjectLockConfiguration", "GetBucketTagging")


class Bucket(Curated):
    type = "AWS::S3::Bucket"
    service = "s3"
    scope = "global"
    ops = ("ListBuckets",) + BUCKET_DETAILS

    def list_calls(self, ctx):
        return [Call("s3", "ListBuckets", {}, paginate=True)]

    def is_detail(self, call):
        return call.op in BUCKET_DETAILS

    def on_list(self, ctx, call, body):
        em = Emit()
        for b in body.get("Buckets") or []:
            region = b.get("BucketRegion") or "us-east-1"
            name = b["Name"]
            k, res = self.new(ctx, name, b, arn=f"arn:{getattr(ctx, 'partition', 'aws') or 'aws'}:s3:::{name}", name=name,
                              tags={}, region=region)
            em.resources.append((k, res))
            em.calls.extend(Call("s3", op, {"Bucket": name}, paginate=False, key=k, optional=True, region=region)
                            for op in BUCKET_DETAILS)
        return em

    def on_detail(self, ctx, call, res, body):
        if call.op == "GetBucketVersioning":
            body = {k: v for k, v in body.items() if k in ("Status", "MFADelete")}
        res.supplementary[self.role(call)] = ok(body)
        if call.op == "GetBucketTagging":
            res.tags = {t["Key"]: t["Value"] for t in body.get("TagSet") or []}


class AccountPublicAccessBlock(Curated):
    type = "cloudmap::S3::AccountPublicAccessBlock"
    service = "s3control"
    scope = "global"
    ops = ("GetPublicAccessBlock",)

    def list_calls(self, ctx):
        return [Call("s3control", "GetPublicAccessBlock", {"AccountId": ctx.account}, paginate=False)]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        k, res = self.new(ctx, ctx.account, body.get("PublicAccessBlockConfiguration") or {},
                          name=f"s3 account PAB ({ctx.account})", tags={})
        return Emit(resources=[(k, res)])

    def on_list_error(self, ctx, call, err):
        if err.code != "NoSuchPublicAccessBlockConfiguration":
            return None
        k, res = self.new(ctx, ctx.account, {}, name=f"s3 account PAB ({ctx.account})", tags={},
                          supp={"s3control:GetPublicAccessBlock": {"status": "absent", "error_code": err.code}})
        return Emit(resources=[(k, res)])


COLLECTORS = [Bucket(), AccountPublicAccessBlock()]
