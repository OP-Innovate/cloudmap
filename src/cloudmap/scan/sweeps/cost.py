"""Cost Explorer, opt-in (--cost-evidence, request budget in the guard and the engine), run from the management account.
Two requests for the last full month (Cost Explorer allows two groupings per request): spend by (linked account, Region)
and by (service, Region). It is the one source that shows spend in a Region the scan could not read. The sightings are
evidence only (a service name per Region, account "*"); the amounts are rolled into cost_signal by the audit."""
from __future__ import annotations

import datetime as dt

from ..collectors.base import Call, CallError, SweepRows

GROUPS = (("LINKED_ACCOUNT", "REGION"), ("SERVICE", "REGION"))


def month_window(started_at: str) -> tuple[str, str]:
    """Last full month before the scan start: (first day, first day of the next month), Cost Explorer's [start, end)."""
    d = dt.date.fromisoformat(started_at[:10]).replace(day=1)
    last = (d - dt.timedelta(days=1)).replace(day=1)
    return last.isoformat(), d.isoformat()


class CostSweep:
    name, service, scope, version, gate = "cost", "ce", "org", "1", "cost_evidence"
    ops = ("GetCostAndUsage",)

    def plan(self, ctx):
        start, end = month_window(ctx.run.started_at)
        return [Call("ce", "GetCostAndUsage", {"TimePeriod": {"Start": start, "End": end}, "Granularity": "MONTHLY",
                                              "Metrics": ["UnblendedCost"],
                                              "GroupBy": [{"Type": "DIMENSION", "Key": k} for k in g]},
                     paginate=False, budget="cost_explorer", region="us-east-1") for g in GROUPS]

    def on_result(self, ctx, call, result):
        rows = SweepRows(completeness="full")
        if isinstance(result, CallError):
            return rows
        if result.get("NextPageToken"):
            rows.calls = [Call("ce", "GetCostAndUsage", {**call.params, "NextPageToken": result["NextPageToken"]},
                               paginate=False, budget="cost_explorer", region="us-east-1")]
        keys = [g["Key"] for g in call.params["GroupBy"]]
        if keys[0] == "SERVICE":
            for t in result.get("ResultsByTime") or []:
                for g in t.get("Groups") or []:
                    svc, region = (g.get("Keys") or ["", ""])[:2]
                    if svc and region and float(((g.get("Metrics") or {}).get("UnblendedCost") or {}).get("Amount") or 0) > 0:
                        rows.add("*", region, f"cost:{svc}", svc)
        return rows


SWEEPS = [CostSweep()]
