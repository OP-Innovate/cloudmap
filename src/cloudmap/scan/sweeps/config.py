"""AWS Config, read only from a recorder the customer already runs (nothing is created). Recorders, then their status,
then the discovered-resource counts (the cheap evidence), then one advanced query for the ARNs. Completeness is full only
when the recorder records every supported type; a selective recorder holds only what it was told to, so it is
indexed-only (absence proves nothing). No recorder, or one that is off, is a status (not_enabled)."""
from __future__ import annotations

import json

from ..collectors.base import Call, CallError, SweepRows
from ..discovery.evidence import arn_sighting

QUERY = "SELECT resourceId, resourceType, arn, awsRegion, accountId"


class ConfigSweep:
    name, service, scope, phase, version = "config", "config", "regional", "evidence", "1"
    ops = ("DescribeConfigurationRecorders", "DescribeConfigurationRecorderStatus", "GetDiscoveredResourceCounts",
           "SelectResourceConfig")
    absent_codes = ("NoSuchConfigurationRecorderException",)

    def plan(self, ctx):
        return [Call("config", "DescribeConfigurationRecorders", {}, paginate=False)]

    def on_result(self, ctx, call, result):
        st = ctx.__dict__.setdefault("_config_sweep", {"full": False})
        rows = SweepRows(completeness="full" if st["full"] else "indexed-only")
        if isinstance(result, CallError):
            return rows
        if call.op == "DescribeConfigurationRecorders":
            recs = result.get("ConfigurationRecorders") or []
            st["full"] = bool(recs) and all((r.get("recordingGroup") or {}).get("allSupported") for r in recs)
            if recs:
                rows.calls = [Call("config", "DescribeConfigurationRecorderStatus", {}, paginate=False)]
            else:
                rows.status, rows.reason = "not_enabled", "no AWS Config recorder in this Region"
        elif call.op == "DescribeConfigurationRecorderStatus":
            if any(r.get("recording") for r in result.get("ConfigurationRecordersStatus") or []):
                rows.calls = [Call("config", "GetDiscoveredResourceCounts", {}, paginate=False)]
            else:
                rows.status, rows.reason = "not_enabled", "the Config recorder is not recording"
        elif call.op == "GetDiscoveredResourceCounts":
            if result.get("nextToken"):
                rows.calls.append(Call("config", call.op, {**call.params, "nextToken": result["nextToken"]}, paginate=False))
            if any(c.get("count") for c in result.get("resourceCounts") or []):
                st["counted"] = True
            if st.get("counted") and not result.get("nextToken"):
                rows.calls.append(Call("config", "SelectResourceConfig", {"Expression": QUERY}, budget="config_query"))
        else:
            for raw in result.get("Results") or []:
                try:
                    r = json.loads(raw)
                except (TypeError, ValueError):
                    continue
                ident = r.get("arn") or r.get("resourceId")
                s = arn_sighting(r.get("arn"))
                region = r.get("awsRegion") or (s[0] if s else ctx.region)
                if ident and r.get("resourceType"):
                    rows.add(r.get("accountId") or ctx.account, "global" if region == "Not Applicable" else region,
                             r["resourceType"], ident)
        return rows


SWEEPS = [ConfigSweep()]
