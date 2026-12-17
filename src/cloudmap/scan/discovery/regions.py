"""Region discovery per account: account:ListRegions (all opt-in states) -> ec2:DescribeRegions(AllRegions) fallback ->
'assumed' (the configured list) when neither answers. Disabled Regions stay in the result: they are recorded as
blind coverage (they keep their resources and their bill), never as empty.

Also the SCP Region prediction (W1 item 8): which Regions the stored org SCPs deny through aws:RequestedRegion."""
from __future__ import annotations

import fnmatch as _fnmatch
import hashlib as _hashlib
import json as _json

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


# ---------------------------------------------------------------- SCP Region prediction (W1 item 8)
# Org SCPs that deny on `aws:RequestedRegion` predict which Regions an account cannot read. The prediction is pure
# (stored policy documents only); a probe confirms it once per (policy chain, Region) before the engine skips the
# Region's calls. SCPs never apply to the management account (EXEMPT).
# Predictions (region_status.scp_prediction): ALLOW (no Region deny), DENY (every action denied), PARTIAL (some
# actions denied, e.g. NotAction exemptions for global services), CONDITIONAL (the deny also depends on other condition
# keys, e.g. aws:PrincipalArn, or on operators this evaluator does not model), UNKNOWN (an SCP on the path was not
# read), EXEMPT (management account).
PROBE = ("ec2", "DescribeRegions")          # cheap, read-only, already in the allowlist; covered by typical Region denies
PROBE_ACTION = "ec2:DescribeRegions"
_STRING_OPS = {"stringequals": ("eq", False), "stringequalsignorecase": ("eq", True), "stringlike": ("like", False),
               "stringnotequals": ("ne", False), "stringnotequalsignorecase": ("ne", True),
               "stringnotlike": ("unlike", False)}


def _as_list(v) -> list:
    if v is None:
        return []
    return [str(x) for x in v] if isinstance(v, (list, tuple)) else [str(v)]


def _base_op(op: str) -> tuple[str, bool]:
    o = op.split(":", 1)[1] if ":" in op and op.split(":", 1)[0].lower() in ("foranyvalue", "forallvalues") else op
    if_exists = o.lower().endswith("ifexists")
    return (o[:-8] if if_exists else o).lower(), if_exists


def region_statements(doc) -> list[dict]:
    """Deny statements of one SCP document that carry an aws:RequestedRegion condition."""
    if isinstance(doc, str):
        try:
            doc = _json.loads(doc)
        except ValueError:
            return []
    stmts = doc.get("Statement") if isinstance(doc, dict) else None
    if isinstance(stmts, dict):
        stmts = [stmts]
    out = []
    for i, st in enumerate(stmts or []):
        if not isinstance(st, dict) or str(st.get("Effect")) != "Deny":
            continue
        conds, other = [], False
        for op, kv in sorted((st.get("Condition") or {}).items()):
            if not isinstance(kv, dict):
                other = True
                continue
            for k, v in sorted(kv.items()):
                if k.lower() == "aws:requestedregion":
                    conds.append((op, _as_list(v)))
                else:
                    other = True
        if not conds:
            continue
        res = st.get("Resource")
        if "NotResource" in st or (res is not None and _as_list(res) != ["*"]):
            other = True
        out.append({"sid": str(st.get("Sid") or f"#{i}"),
                    "action": _as_list(st.get("Action")) if "Action" in st else None,
                    "not_action": _as_list(st.get("NotAction")) if "NotAction" in st else None,
                    "conds": conds, "other_conditions": other})
    return out


def denies_region(st: dict, region: str) -> bool | None:
    """True/False: the statement's Region conditions (ANDed) match `region`; None: an operator it cannot evaluate."""
    for op, values in st["conds"]:
        base, _ = _base_op(op)
        how = _STRING_OPS.get(base)
        if how is None:
            return None
        kind, icase = how
        r = region.lower() if icase else region
        vals = [v.lower() for v in values] if icase else values
        if kind == "eq":
            hit = r in vals
        elif kind == "ne":
            hit = r not in vals
        elif kind == "like":
            hit = any(_fnmatch.fnmatchcase(r, v) for v in vals)
        else:
            hit = not any(_fnmatch.fnmatchcase(r, v) for v in vals)
        if not hit:
            return False
    return True


def _act_match(pattern: str, action: str) -> bool:
    return _fnmatch.fnmatchcase(action.lower(), pattern.lower())


def covers(st: dict, action: str) -> bool:
    """The statement's Action / NotAction covers the IAM action (IAM matching is case-insensitive)."""
    if st.get("action") is not None:
        return any(_act_match(p, action) for p in st["action"])
    if st.get("not_action") is not None:
        return not any(_act_match(p, action) for p in st["not_action"])
    return False


def denies_everything(st: dict) -> bool:
    return st.get("action") is not None and "*" in st["action"]


def policy_chain(disc, account: str) -> tuple[list[str] | None, list[str]]:
    """(SCP policy ids attached to the account and every ancestor up to the root, unknown reasons). None when the
    path or the targets are not known."""
    unknown = []
    if not getattr(disc, "org", None):
        return None, ["organization not read"]
    if getattr(disc, "scp_list_error", None):
        unknown.append(f"organizations:ListPolicies {disc.scp_list_error}")
    nodes, cur, seen = [account], disc.parent_of.get(account), set()
    if cur is None:
        unknown.append("account path not read")
    while cur and cur not in seen:
        seen.add(cur)
        nodes.append(cur)
        cur = disc.parent_of.get(cur)
    if getattr(disc, "target_errors", None):
        unknown.append("organizations:ListTargetsForPolicy failed for " + ", ".join(sorted(disc.target_errors)))
    on = set(nodes)
    chain = sorted({t["policy_id"] for t in disc.targets if t["target_id"] in on
                    and (disc.policies.get(t["policy_id"], {}).get("policy_type") or "SERVICE_CONTROL_POLICY")
                    == "SERVICE_CONTROL_POLICY"})
    for pid in chain:
        if disc.policies.get(pid, {}).get("content") is None:
            unknown.append(f"SCP {pid} not read")
    return chain, unknown


def chain_key(disc, policy_ids) -> str:
    """sha256 of the canonical chain: (policy id, content sha256) for each SCP that carries a Region deny."""
    items = []
    for pid in sorted(policy_ids):
        c = disc.policies.get(pid, {}).get("content")
        items.append([pid, _hashlib.sha256(_json.dumps(c, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
                      if c is not None else None])
    return _hashlib.sha256(_json.dumps(items, separators=(",", ":")).encode()).hexdigest()


def predict(disc, account: str, regions, management_account: str | None = None) -> dict:
    """{"chain": [...region-deny policy ids], "chain_key", "unknown": [...], "regions": {region: {"prediction",
    "statements": [(policy_id, statement)], "conditional": [(policy_id, statement)]}}}."""
    if management_account and account == management_account:
        return {"chain": [], "chain_key": None, "unknown": [], "exempt": True,
                "regions": {r: {"prediction": "EXEMPT", "statements": [], "conditional": []} for r in regions}}
    chain, unknown = policy_chain(disc, account)
    stmts = {pid: region_statements(disc.policies.get(pid, {}).get("content")) for pid in chain or []}
    rchain = sorted(pid for pid, s in stmts.items() if s)
    out = {"chain": rchain, "chain_key": chain_key(disc, rchain) if rchain else None, "unknown": unknown,
           "exempt": False, "regions": {}}
    for r in regions:
        sure, cond = [], []
        for pid in rchain:
            for st in stmts[pid]:
                hit = denies_region(st, r)
                if hit is False:
                    continue
                (cond if (hit is None or st["other_conditions"]) else sure).append((pid, st))
        if sure:
            pred = "DENY" if any(denies_everything(st) for _, st in sure) else "PARTIAL"
        elif cond:
            pred = "CONDITIONAL"
        else:
            pred = "UNKNOWN" if (chain is None or unknown) else "ALLOW"
        out["regions"][r] = {"prediction": pred, "statements": sure, "conditional": cond}
    return out


class ScpGate:
    """Region denies confirmed by a probe: (account, Region) -> [{"policy_id", "arn", "statement"}]. The engine asks
    `denies(account, region, iam_action)` before every call; built before collection starts, read-only afterwards."""

    def __init__(self):
        self.confirmed: dict[tuple, list] = {}

    def add(self, account: str, region: str, entries: list) -> None:
        self.confirmed[(account, region)] = list(entries)

    def __bool__(self) -> bool:
        return bool(self.confirmed)

    def denies(self, account: str, region: str, action: str) -> str | None:
        ents = self.confirmed.get((account, region))
        if not ents:
            return None
        hit = [e for e in ents if covers(e["statement"], action)]
        if not hit:
            return None
        pols = ", ".join(sorted({e["arn"] or e["policy_id"] for e in hit}))
        return f"not called: SCP {pols} denies {action} in {region} (aws:RequestedRegion; confirmed by a probe)"


class _ScpProbe:
    """Pseudo-collector the probe units are recorded under (api_call.collector)."""
    name = "scp-probe"
    service = "ec2"
    version = "0.1.0"
    type = "*"
    scope = "regional"
    ops = ("DescribeRegions",)


SCP_PROBE = _ScpProbe()
