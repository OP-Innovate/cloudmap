"""CloudTrail sweep (breadth.md §3, W3, R8): LookupEvents in the CloudTrail phase only. Management write events, newest first
(up to 90 days), plus a pass per assume-role event name (those are read events). Every call is charged to the "cloudtrail"
budget, which the engine enforces per page. The events are reduced to the kept fields at once (edges/observed.py keep());
`edges/observed.py` and the labels pass read them from `scan.cloudtrail_events`. A denied or over-budget source is a gap raised
by the engine, never an empty answer."""
from __future__ import annotations

from ..collectors.base import Call, SweepRows
from ..edges.observed import ASSUME, parse_lookup


def _call(key, value):
    return Call("cloudtrail", "LookupEvents", {"LookupAttributes": [{"AttributeKey": key, "AttributeValue": value}]},
                budget="cloudtrail")


class CloudTrailSweep:
    name, version, phase, scope, service = "cloudtrail", "1", "cloudtrail", "regional", "cloudtrail"
    ops = (("cloudtrail", "LookupEvents"),)

    def plan(self, ctx):
        return [_call("ReadOnly", "false")] + [_call("EventName", n) for n in ASSUME]

    def on_result(self, ctx, call, result):
        if isinstance(result, dict):
            kept = parse_lookup(result, ctx.account, getattr(ctx.run.redactor, "redact_text", lambda s: s))
            with ctx.run.sweep_lock:
                store = ctx.run.__dict__.setdefault("cloudtrail_events", {})
                store.update({e["eventID"]: e for e in kept if e["eventID"]})
        return SweepRows()


SWEEPS = [CloudTrailSweep()]
