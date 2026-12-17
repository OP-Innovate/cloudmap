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


class ConfigHistorySweep:
    """Feed source 3: Config change history, only where a recorder already records (never created by cloudmap). Built by the
    change feed with its targets {(account, Region): [(resource type, id)]}; deliberately not in SWEEPS, so a normal scan
    never runs it. Config items carry whole configurations (environment variables inside JSON strings), which cannot be
    redacted reliably: capture rules replace `configuration` and `supplementaryConfiguration` by fingerprint markers, and
    only identity and time fields are kept."""
    name, version, phase, scope, service = "config-history", "1", "cloudtrail", "regional", "config"
    ops = (("config", "DescribeConfigurationRecorderStatus"), ("config", "GetResourceConfigHistory"))
    absent_codes = ("ResourceNotDiscoveredException", "ValidationException")     # not recorded / type unsupported
    RULES = [("config", "GetResourceConfigHistory", f"/configurationItems/*/{f}", "secret", "config.item_configuration")
             for f in ("configuration", "supplementaryConfiguration")]

    def __init__(self, targets, since):
        self.targets, self.since = targets, int(since.timestamp())

    def plan(self, ctx):
        ctx.run.redactor.add_rules(self.RULES)                    # before any history call; idempotent
        return [Call("config", "DescribeConfigurationRecorderStatus", {}, paginate=False)]

    def on_result(self, ctx, call, result):
        if not isinstance(result, dict):
            return SweepRows()
        if call.op == "DescribeConfigurationRecorderStatus":
            if not any(r.get("recording") for r in result.get("ConfigurationRecordersStatus") or []):
                return SweepRows()                                # no recorder: no source, no gap
            return SweepRows(calls=[Call("config", "GetResourceConfigHistory", {"resourceType": t, "resourceId": i,
                                                                                "earlierTime": self.since}, budget="cloudtrail")
                                    for t, i in sorted(self.targets.get((ctx.account, ctx.region), []))])
        with ctx.run.sweep_lock:
            store = ctx.run.__dict__.setdefault("cloudtrail_events", {})
            for it in result.get("configurationItems") or []:
                if it.get("configurationItemStatus") in ("ResourceDiscovered", "OK", "ResourceDeleted", "ResourceDeletedNotRecorded", "ResourceNotRecorded"):
                    eid = f"config:{it['resourceType']}:{it['resourceId']}:{it.get('configurationStateId')}"
                    store[eid] = {"eventTime": str(it.get("configurationItemCaptureTime", "")), "eventID": eid,
                                  "eventSource": "config.amazonaws.com", "eventName": f"ConfigItem:{it['configurationItemStatus']}",
                                  "awsRegion": it.get("awsRegion"), "recipientAccountId": it.get("accountId") or ctx.account,
                                  "readOnly": False, "resources": [{"type": it["resourceType"], "name": it["resourceId"]}],
                                  "userIdentity": {}, "channel": None}
        return SweepRows()


SWEEPS = [CloudTrailSweep()]
