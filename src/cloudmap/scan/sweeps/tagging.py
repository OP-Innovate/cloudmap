"""Resource Groups Tagging API: every ARN that carries (or once carried) a tag. Completeness tagged-only: a resource that
was never tagged is invisible here, so nothing is concluded from its absence. (GetTagKeys / GetTagValues add no
inventory evidence and are not called.)"""
from __future__ import annotations

from ..collectors.base import Call, CallError, SweepRows
from ..discovery.evidence import arn_sighting


class TaggingSweep:
    name, service, scope, phase, version = "tagging", "resourcegroupstaggingapi", "regional", "evidence", "1"
    ops = ("GetResources",)
    redact = [{"pointer": "/configuration/Tags/*/Value", "rule": "tagging.tag_value"}]    # only the ARNs are needed

    def plan(self, ctx):
        return [Call(self.service, "GetResources", {})]

    def on_result(self, ctx, call, result):
        rows = SweepRows(completeness="tagged-only")
        if isinstance(result, CallError):
            return rows
        for m in result.get("ResourceTagMappingList") or []:
            s = arn_sighting(m.get("ResourceARN"))
            if s:
                rows.add(s[1] or ctx.account, s[0], s[2], m["ResourceARN"])
        return rows


SWEEPS = [TaggingSweep()]
