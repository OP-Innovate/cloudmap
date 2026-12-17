"""Cloud Control identifier sweep: ListResources for the listable types no collector owns (the types the scanner knows
minus the types of every loaded collector), the one source that sees untagged resources of those types. Completeness full
for the types it lists. A type Cloud Control cannot list (no list handler, or one that needs a parent) is skipped, not a gap.

`--deep cloudcontrol` adds GetResource for each identifier, except the types in DEEP_EXCLUDE (their read handler needs
data-plane or billable permissions). The list is conservative and static: the CloudFormation schemas it should be built
from are not available offline."""
from __future__ import annotations

from ..collectors.base import Call, CallError, SweepRows
from ..collectors.modeldriven import graph as G

DEEP_EXCLUDE = frozenset({"AWS::SSM::Parameter", "AWS::SecretsManager::Secret", "AWS::Lambda::Function",
                          "AWS::Lambda::LayerVersion", "AWS::CloudFormation::Stack", "AWS::ECR::Repository",
                          "AWS::Glue::Connection", "AWS::AppSync::ApiKey", "AWS::ApiGateway::ApiKey"})
SKIPPED = ("UnsupportedActionException", "TypeNotFoundException", "InvalidRequestException", "NotFoundException",
           "ResourceNotFoundException", "InvalidTypeException")


def _covered(ctx) -> set:
    out = set()
    for c in getattr(getattr(ctx, "run", None), "collectors", []) or []:
        out |= {getattr(c, "type", None)} | set(getattr(c, "types", ()) or ())
    return out


class CloudControlSweep:
    name, service, scope, version = "cloudcontrol", "cloudcontrol", "regional", "1"
    ops = ("ListResources",)
    absent_codes = SKIPPED
    redact = [{"pointer": "/configuration/ResourceDescriptions/*/Properties", "rule": "cloudcontrol.properties"}]

    def plan(self, ctx):
        return [Call("cloudcontrol", "ListResources", {"TypeName": t}) for t in sorted(set(G.CFN_TYPES.values()) - _covered(ctx))]

    def on_result(self, ctx, call, result):
        rows = SweepRows(completeness="full")
        if not isinstance(result, CallError):
            for d in result.get("ResourceDescriptions") or []:
                rows.add(ctx.account, ctx.region, call.params["TypeName"], d["Identifier"])
        return rows


class CloudControlDeepSweep:
    """Its own sweep because GetResource carries the deep gate: the list sweep above must run without it."""
    name, service, scope, version, gate = "cloudcontrol_deep", "cloudcontrol", "regional", "1", "deep_cloudcontrol"
    ops = ("GetResource",)
    absent_codes = SKIPPED

    def plan(self, ctx):
        seen = ctx.run.sweep_results.get("cloudcontrol", {})
        return [Call("cloudcontrol", "GetResource", {"TypeName": t, "Identifier": i}, paginate=False, optional=True)
                for (a, r, t), v in sorted(seen.items()) if (a, r) == (ctx.account, ctx.region) and t not in DEEP_EXCLUDE
                for i in sorted(v["ids"])]

    def on_result(self, ctx, call, result):
        return SweepRows()


SWEEPS = [CloudControlSweep(), CloudControlDeepSweep()]
