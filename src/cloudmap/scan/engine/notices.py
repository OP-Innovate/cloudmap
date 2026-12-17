"""Notices (R9, R8) and the end-of-run banner.

PERMISSION REQUIRED: every denial that cost data, rolled up per (account, IAM action). A line names the exact IAM
action (Service Authorization Reference mapping, engine/actions.py), the resource ARN or pattern, the account, the
Regions, the principals tried with their error codes, and what it cost (resources left partial, or the resource
types not collected). Unreachable accounts give an sts:AssumeRole line on the role ARN.
TOO LARGE: a source stopped at its page / byte / request budget (`source_over_budget`), with how much was covered.
NOT REACHED: a source dropped by the time budget (the CloudTrail phase goes first).

Notices are deduplicated and sorted; they go to the banner (stdout), the `scan` table and `--json`. Nothing here
depends on timing or arrival order, so two scans of the same responses print the same notices (R7).
"""
from __future__ import annotations

from .budget import human_bytes


def iam_action(service: str, op: str) -> str:
    try:
        from .actions import iam_action as sar_action      # core-safety: SAR snapshot mapping
    except ImportError:
        sar_action = None
    if sar_action is not None:
        try:
            a = sar_action(service, op)
            if a:
                return a if isinstance(a, str) else str(a)
        except Exception:  # noqa: BLE001  (an unmapped op falls back to the model's signing name)
            pass
    try:
        from .call import model_iam_action
        return model_iam_action(service, op)
    except Exception:  # noqa: BLE001
        return f"{service}:{op}"


def _pattern(arns: list[str]) -> str:
    if not arns:
        return "*"
    if len(arns) == 1:
        return arns[0]
    pre = arns[0]
    for a in arns[1:]:
        n = 0
        while n < min(len(pre), len(a)) and pre[n] == a[n]:
            n += 1
        pre = pre[:n]
    cut = max(pre.rfind(c) for c in (":", "/")) if pre else -1
    return (pre[:cut + 1] if cut >= 0 else pre) + "*"


def _principals(d: dict) -> str:
    return ", ".join(f"{p} ({c})" for p, c in sorted(d.items())) or "none"


def permission_notices(scan) -> list[dict]:
    ledger = scan.engine.ledger
    rec_by_ukey: dict[str, list] = {}
    for uid, rec in sorted(scan.records.items()):
        for role, (uk, outcome, code) in sorted(rec.failed.items()):
            if outcome == "denied":
                rec_by_ukey.setdefault(uk, []).append(rec)
    types_by_root: dict[str, set] = {}
    for _k, a in sorted(scan.attempts.items()):
        for uk in a["root"]:
            types_by_root.setdefault(uk, set()).add(a["type"])
    sweep_names = {getattr(sw, "name", None) for sw in getattr(scan, "sweeps", [])}
    groups: dict[tuple, dict] = {}
    for u in sorted(ledger.values(), key=lambda u: (u.account_id, u.region, u.service, u.operation, u.params)):
        if u.state != "done" or u.outcome != "denied":
            continue
        tried = {a.get("principal"): a.get("error_code") or "AccessDenied" for a in u.attempts
                 if a.get("outcome") == "denied" and a.get("principal")}
        if not tried and scan.planner is not None:
            tried = dict(scan.planner.tried(u.account_id, u.service, u.operation))
        if not tried:
            continue          # no principal reaches the account: the unreachable_account notice covers it
        action = iam_action(u.service, u.operation)
        g = groups.setdefault((u.account_id, action), {
            "kind": "permission_required", "account": u.account_id, "action": action, "regions": set(),
            "resources": set(), "items": 0, "types": set(), "sources": set(), "principals_tried": {}, "list_level": False})
        g["regions"].add(u.region)
        for p, c in tried.items():
            g["principals_tried"].setdefault(p, c)
        recs = rec_by_ukey.get(u.ukey)
        if recs:
            for r in recs:
                if (r.arn or r.uid) not in g["resources"]:
                    g["resources"].add(r.arn or r.uid)
                    g["items"] += 1
                g["types"].add(r.type)
        else:
            g["list_level"] = True
            g["types"] |= {t for t in types_by_root.get(u.ukey, ()) if t and t != "*"}
            if u.collector in sweep_names:
                g["sources"].add(u.collector)
    out = []
    for (acct, action), g in sorted(groups.items()):
        res = sorted(g["resources"])
        resource = "*" if g["list_level"] and not res else _pattern(res)
        if g["list_level"] and res:
            resource = "*"
        regions = sorted(g["regions"])
        types = sorted(g["types"])
        if g["list_level"]:
            what = [f"{', '.join(types)} not collected"] if types else []
            what += [f"source {', '.join(sorted(g['sources']))} unavailable (reconciliation unknown)"] if g["sources"] else []
            cost = ("; ".join(what) or "data not collected") + f" in {len(regions)} Region(s)"
            items = None
        else:
            cost = f"{g['items']} resource(s) left partial" + (f" ({', '.join(types)})" if types else "")
            items = g["items"]
        text = (f"PERMISSION REQUIRED: grant {action} on {resource} in account {acct} "
                f"(Regions: {', '.join(regions)}); tried: {_principals(g['principals_tried'])}; cost: {cost}")
        out.append({"kind": "permission_required", "account": acct, "action": action, "resource": resource,
                    "resources": res if len(res) <= 50 else res[:50], "regions": regions,
                    "principals_tried": [{"principal": p, "error_code": c} for p, c in sorted(g["principals_tried"].items())],
                    "items": items, "types": types, "text": text})
    return out


def unreachable_notices(scan) -> list[dict]:
    out = []
    planner = scan.planner
    if planner is None:
        return out
    by_acct: dict[str, list] = {}
    for (acct, arn), r in sorted(planner.paths.items()):
        if acct not in scan.in_scope or not arn:
            continue
        if r["status"] in ("denied", "no_role", "trust_mismatch", "error", "expired"):
            by_acct.setdefault(acct, []).append(r)
    for acct, rows in sorted(by_acct.items()):
        if planner.reachability(acct) == "ok":
            continue
        arns = sorted({r["role_arn"] for r in rows})
        tried = {r["principal"]: r["error_code"] or r["status"] for r in rows if r.get("principal")}
        text = (f"PERMISSION REQUIRED: grant sts:AssumeRole on {', '.join(arns)} in account {acct} "
                f"(create the role or let its trust policy admit the scanner); tried: {_principals(tried)}; "
                f"cost: the whole account was not scanned")
        out.append({"kind": "permission_required", "account": acct, "action": "sts:AssumeRole", "resource": ", ".join(arns),
                    "resources": arns, "regions": [], "items": None, "types": [],
                    "principals_tried": [{"principal": p, "error_code": c} for p, c in sorted(tried.items())],
                    "text": text})
    return out


def budget_notices(gaps) -> list[dict]:
    out = []
    for g in gaps:
        if g["kind"] != "source_over_budget":
            continue
        d = g.get("detail") or {}
        src, budget = d.get("source", "?"), d.get("budget")
        where = f"account {g.get('account') or '*'}" + (f" Region {g['region']}" if g.get("region") else "")
        if budget == "time":
            text = (f"NOT REACHED (time budget): {src} in {where}: the time budget ran out before this phase "
                    f"(CloudTrail is dropped first); history unknown, not empty")
            kind = "not_reached"
        else:
            lim = d.get("limit") or {}
            shown = ", ".join(f"{k.replace('max_', '')} {human_bytes(v) if k == 'max_bytes' else v}" for k, v in sorted(lim.items()))
            text = (f"TOO LARGE: {src} in {where} stopped at its {budget} budget ({shown}); "
                    f"covered {d.get('covered', '?')}; the rest is unknown, not empty")
            kind = "too_large"
        out.append({"kind": kind, "account": g.get("account"), "region": g.get("region"), "source": src,
                    "budget": budget, "limit": d.get("limit"), "covered": d.get("covered"), "text": text})
    return out


def build_notices(scan) -> list[dict]:
    gaps = (getattr(scan, "coverage", None) or {}).get("gaps", [])
    seen, out = set(), []
    for n in sorted(permission_notices(scan) + unreachable_notices(scan), key=lambda n: (n["account"], n["action"], n["text"])) \
            + sorted(budget_notices(gaps), key=lambda n: n["text"]):
        if n["text"] in seen:
            continue
        seen.add(n["text"])
        out.append(n)
    return out


def banner_lines(scan, unaccepted=None) -> list[str]:
    """Gaps, client-side-only principals, enabled gates, then every notice."""
    gaps = (getattr(scan, "coverage", None) or {}).get("gaps", [])
    lines = []
    counts: dict[str, int] = {}
    for g in gaps:
        counts[g["kind"]] = counts.get(g["kind"], 0) + 1
    lines.append("gaps: " + (f"{len(gaps)} (" + ", ".join(f"{k} {n}" for k, n in sorted(counts.items())) + ")"
                             if gaps else "none"))
    if scan.opts.strict:
        n = len(unaccepted or [])
        lines.append(f"strict: {n} gap(s) not accepted" + (" -> exit 3" if n else ""))
    used = set()
    for u in scan.engine.ledger.values():
        for a in u.attempts:
            if a.get("principal"):
                used.add(a["principal"])
    cso = sorted(p.id for p in (scan.planner.principals if scan.planner else []) if p.client_side_only and p.id in used)
    if cso:
        lines.append("client-side read-only only (no session policy): " + ", ".join(cso))
    gates = sorted(scan.opts.gates)
    if gates:
        lines.append("gates enabled: " + ", ".join(gates))
    lines.extend(n["text"] for n in scan.notices)
    return lines
