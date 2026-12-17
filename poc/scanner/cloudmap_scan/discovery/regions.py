"""Region discovery per account: account:ListRegions (all opt-in states) -> ec2:DescribeRegions(AllRegions) fallback ->
'assumed' (the configured list) when neither answers. Disabled Regions stay in the result: they are recorded as
blind coverage (they keep their resources and their bill), never as empty."""
from __future__ import annotations

from ..collectors.base import Call, CallError

OPS = (("account", "ListRegions"), ("ec2", "DescribeRegions"))
LIST_REGIONS_STATUS = {"ENABLED_BY_DEFAULT": "ENABLED_BY_DEFAULT", "ENABLED": "ENABLED", "ENABLING": "ENABLING",
                       "DISABLING": "DISABLING", "DISABLED": "DISABLED"}
EC2_OPT = {"opt-in-not-required": "ENABLED_BY_DEFAULT", "opted-in": "ENABLED", "not-opted-in": "DISABLED"}


class _Discovery:
    name = "regions"
    service = "account"
    version = "0.1.0"
    type = "*"
    scope = "global"
    ops = ("ListRegions", "DescribeRegions")


DISCOVERY = _Discovery()


FOREIGN_PREFIX = {"aws": ("cn-", "us-gov-", "us-iso", "eusc-"), "aws-cn": (), "aws-us-gov": ()}


def _in_partition(region: str, partition: str) -> bool:
    if partition == "aws":
        return not region.startswith(FOREIGN_PREFIX["aws"])
    if partition == "aws-cn":
        return region.startswith("cn-")
    if partition == "aws-us-gov":
        return region.startswith("us-gov-")
    return True


def discover(engine, ctx, fallback_regions, home_region: str = "us-east-1") -> dict:
    """-> {"source": ..., "regions": {name: opt_status}, "ukey": unit key or None, "errors": [...]}"""
    errors = []
    gctx = ctx.with_region("global")
    r = engine.execute(gctx, Call("account", "ListRegions", {"RegionOptStatusContains": sorted(LIST_REGIONS_STATUS)}),
                       DISCOVERY)
    if not isinstance(r, CallError):
        regs = {x["RegionName"]: LIST_REGIONS_STATUS.get(x.get("RegionOptStatus"), "UNKNOWN") for x in r.get("Regions") or []
                if _in_partition(x["RegionName"], ctx.partition)}
        if regs:
            return {"source": "account:ListRegions", "regions": regs, "ukey": gctx.current_ukey, "errors": errors}
    else:
        errors.append(("account:ListRegions", r.outcome, r.code))
    rctx = ctx.with_region(home_region)
    r = engine.execute(rctx, Call("ec2", "DescribeRegions", {"AllRegions": True}, paginate=False), DISCOVERY)
    if not isinstance(r, CallError):
        regs = {x["RegionName"]: EC2_OPT.get(x.get("OptInStatus"), "UNKNOWN") for x in r.get("Regions") or []
                if _in_partition(x["RegionName"], ctx.partition)}
        if regs:
            return {"source": "ec2:DescribeRegions", "regions": regs, "ukey": rctx.current_ukey, "errors": errors}
    else:
        errors.append(("ec2:DescribeRegions", r.outcome, r.code))
    return {"source": "assumed", "regions": {x: "UNKNOWN" for x in fallback_regions}, "ukey": None, "errors": errors}
