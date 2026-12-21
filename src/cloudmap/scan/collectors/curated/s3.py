"""S3 curated collectors. Never GetObject: only bucket-level configuration.

AWS::S3::Bucket: ListBuckets item (Name, CreationDate, BucketRegion) is the configuration; every behaviour-changing
setting is a supplementary record keyed "s3:<Op>" exactly as build_sample.py stores it, with 'absent' for the
"not configured" error codes. Scope is global (one ListBuckets per account); the resource region is the bucket's.
"""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ok

BUCKET_DETAILS = ("GetBucketPolicy", "GetPublicAccessBlock", "GetBucketEncryption", "GetBucketVersioning",
                  "GetBucketOwnershipControls", "GetObjectLockConfiguration", "GetBucketTagging", "GetBucketAcl")


class Bucket(Curated):
    type = "AWS::S3::Bucket"
    service = "s3"
    scope = "global"
    ops = ("ListBuckets", "GetBucketLocation") + BUCKET_DETAILS

    def list_calls(self, ctx):
        return [Call("s3", "ListBuckets", {}, paginate=True)]

    def is_detail(self, call):
        return call.op in BUCKET_DETAILS + ("GetBucketLocation",)

    def on_list(self, ctx, call, body):
        """ListBuckets, then GetBucketLocation; the per-bucket detail calls go to the bucket's own Region once known."""
        em = Emit()
        for b in body.get("Buckets") or []:
            name = b["Name"]
            k, res = self.new(ctx, name, b, arn=f"arn:{getattr(ctx, 'partition', 'aws') or 'aws'}:s3:::{name}", name=name,
                              tags={}, region=b.get("BucketRegion") or "us-east-1")
            em.resources.append((k, res))
            em.calls.append(Call("s3", "GetBucketLocation", {"Bucket": name}, paginate=False, key=k, optional=True))
        return em

    @staticmethod
    def routed(call, region) -> Emit:
        """The per-bucket detail calls, sent to the bucket's own Region (LLD 24: no reliance on redirects)."""
        return Emit(calls=[Call("s3", op, {"Bucket": call.params["Bucket"]}, paginate=False, key=call.key, optional=True,
                                region=region) for op in BUCKET_DETAILS])

    def on_detail(self, ctx, call, res, body):
        if call.op == "GetBucketLocation":
            loc = body.get("LocationConstraint") or "us-east-1"      # empty = us-east-1; "EU" is the legacy eu-west-1
            res.region = "eu-west-1" if loc == "EU" else loc      # the Region is the row's; no supplementary key
            return self.routed(call, res.region)
        if call.op == "GetBucketVersioning":
            body = {k: v for k, v in body.items() if k in ("Status", "MFADelete")}
        res.supplementary[self.role(call)] = ok(body)
        if call.op == "GetBucketTagging":
            res.tags = {t["Key"]: t["Value"] for t in body.get("TagSet") or []}

    def on_detail_error(self, ctx, call, res, err):
        if call.op == "GetBucketLocation":      # keep the Region ListBuckets gave (or us-east-1) and carry on
            return self.routed(call, res.region)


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
