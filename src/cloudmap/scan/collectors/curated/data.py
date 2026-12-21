"""RDS, KMS, CloudTrail, GuardDuty curated collectors (regional)."""
from __future__ import annotations

from cloudmap.scan.collectors.base import Call, Emit

from ._common import Curated, ListThenDetail, arn, ok, tags_of


class DBInstance(ListThenDetail):
    """DescribeDBInstances item verbatim. MasterUsername is redacted by the engine (rule rds.master_username);
    the password is never returned."""
    type = "AWS::RDS::DBInstance"
    service = "rds"
    ops = ("DescribeDBInstances",)
    list_op, list_key, id_field = "DescribeDBInstances", "DBInstances", "DBInstanceIdentifier"

    def arn_of(self, ctx, item):
        return item.get("DBInstanceArn")


class KmsKey(Curated):
    """ListKeys -> DescribeKey (KeyMetadata is the configuration). Customer-managed keys only: AWS-managed keys are
    not ClickOps state. Then GetKeyPolicy, GetKeyRotationStatus, ListAliases(KeyId) and ListGrants(KeyId) as supplementary
    (grant tokens are never returned by ListGrants; encryption-context values in grant constraints are redacted)."""
    type = "AWS::KMS::Key"
    service = "kms"
    ops = ("ListKeys", "DescribeKey", "GetKeyPolicy", "GetKeyRotationStatus", "ListAliases", "ListGrants")

    def __init__(self):
        self.arns = {}      # KeyId -> KeyArn from ListKeys, for a key whose DescribeKey is denied

    def list_calls(self, ctx):
        return [Call("kms", "ListKeys", {})]

    def on_list_error(self, ctx, call, err):
        if call.op != "DescribeKey":
            return None
        kid = call.params["KeyId"]      # denied: list the key from ListKeys, partial (managed or not is unknown)
        k, res = self.new(ctx, kid, {"KeyId": kid, "Arn": self.arns.get(kid)}, arn=self.arns.get(kid), tags={})
        return Emit(resources=[(k, res)], calls=[self.detail("DescribeKey", {"KeyId": kid}, k)])   # memoised denial -> partial

    def is_detail(self, call):
        return call.key is not None

    def on_list(self, ctx, call, body):
        if call.op == "ListKeys":
            self.arns.update({k["KeyId"]: k.get("KeyArn") for k in body.get("Keys") or []})
            return Emit(calls=[Call("kms", "DescribeKey", {"KeyId": k["KeyId"]}, paginate=False) for k in body.get("Keys") or []])
        md = body.get("KeyMetadata") or {}
        if md.get("KeyManager") != "CUSTOMER" or md.get("KeyState") == "PendingDeletion":
            return Emit()
        kid = md["KeyId"]
        k, res = self.new(ctx, kid, md, arn=md.get("Arn"), tags={})
        return Emit(resources=[(k, res)], calls=[
            self.detail("GetKeyPolicy", {"KeyId": kid, "PolicyName": "default"}, k),
            self.detail("GetKeyRotationStatus", {"KeyId": kid}, k),
            self.detail("ListAliases", {"KeyId": kid}, k, paginate=True),
            self.detail("ListGrants", {"KeyId": kid}, k, paginate=True)])

    def on_detail(self, ctx, call, res, body):
        if call.op == "ListAliases":
            al = sorted(body.get("Aliases") or [], key=lambda a: a.get("AliasName", ""))
            if al:
                res.supplementary["kms:ListAliases"] = ok(al[0])
                res.name = al[0].get("AliasName")
            return
        res.supplementary[self.role(call)] = ok(body)


class Trail(ListThenDetail):
    type = "AWS::CloudTrail::Trail"
    service = "cloudtrail"
    ops = ("DescribeTrails", "GetTrailStatus", "GetEventSelectors")
    list_op, list_key, id_field = "DescribeTrails", "trailList", "TrailARN"
    list_params = {"includeShadowTrails": False}

    def list_calls(self, ctx):
        return [Call("cloudtrail", "DescribeTrails", {"includeShadowTrails": False}, paginate=False)]

    def on_list(self, ctx, call, body):
        em = Emit()
        for t in body.get("trailList") or []:
            a = t["TrailARN"]
            k, res = self.new(ctx, a, t, arn=a, name=t.get("Name"), tags={})
            em.resources.append((k, res))
            em.calls += [self.detail("GetTrailStatus", {"Name": a}, k), self.detail("GetEventSelectors", {"TrailName": a}, k)]
        return em


class Detector(Curated):
    type = "AWS::GuardDuty::Detector"
    service = "guardduty"
    ops = ("ListDetectors", "GetDetector")

    def list_calls(self, ctx):
        return [Call("guardduty", "ListDetectors", {})]

    def is_detail(self, call):
        return False

    def on_list(self, ctx, call, body):
        if call.op == "ListDetectors":
            return Emit(calls=[Call("guardduty", "GetDetector", {"DetectorId": d}, paginate=False)
                               for d in body.get("DetectorIds") or []])
        did = call.params["DetectorId"]
        k, res = self.new(ctx, did, body, arn=arn(ctx, "guardduty", f"detector/{did}"), name=f"detector ({ctx.account})",
                          tags=tags_of(body, "Tags"))
        return Emit(resources=[(k, res)])


COLLECTORS = [DBInstance(), KmsKey(), Trail(), Detector()]
