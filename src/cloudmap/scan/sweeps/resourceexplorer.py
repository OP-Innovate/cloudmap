"""Resource Explorer. ListResources is sent only after ListIndexes and GetIndex show an ACTIVE index owned by this account
in that Region (a first call can create an index and a view); the guard enforces it from note_active_index. Search is never
called. Completeness indexed-only: absence proves nothing. No index is a status (not_enabled), not a failure."""
from __future__ import annotations

from ..collectors.base import Call, CallError, SweepRows
from ..discovery.evidence import arn_sighting

SVC = "resource-explorer-2"


class ResourceExplorerSweep:
    name, service, scope, phase, version = "resourceexplorer", SVC, "global", "evidence", "1"
    ops = ("ListIndexes", "GetIndex", "ListResources")
    redact = [{"pointer": "/configuration/Resources/*/Properties", "rule": "resourceexplorer.properties"}]   # tags live there

    def plan(self, ctx):
        return [Call(SVC, "ListIndexes", {})]

    def on_result(self, ctx, call, result):
        rows = SweepRows(completeness="indexed-only")
        if isinstance(result, CallError):
            return rows
        if call.op == "ListIndexes":
            own = [i for i in result.get("Indexes") or [] if f":{ctx.account}:" in (i.get("Arn") or "") and i.get("Region")]
            rows.calls = [Call(SVC, "GetIndex", {}, paginate=False, region=r) for r in sorted({i["Region"] for i in own})]
            if not rows.calls:
                rows.status, rows.reason = "not_enabled", "no Resource Explorer index in this account"
        elif call.op == "GetIndex":
            if result.get("State") == "ACTIVE" and f":{ctx.account}:" in (result.get("Arn") or ""):
                region = call.region
                ctx.note_active_index(region)
                rows.calls = [Call(SVC, "ListResources", {}, region=region)]
            else:
                rows.status, rows.reason = "not_enabled", f"index state {result.get('State')}"
        else:
            for r in result.get("Resources") or []:
                s = arn_sighting(r.get("Arn"))
                if s:
                    rows.add(s[1] or ctx.account, s[0], r.get("ResourceType") or s[2], r["Arn"])
        return rows


SWEEPS = [ResourceExplorerSweep()]
