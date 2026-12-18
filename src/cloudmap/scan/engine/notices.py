"""Notices (R9, R8) and the end-of-run banner.

PERMISSION REQUIRED: every denial that cost data, rolled up per (account, IAM action). A line names the exact IAM
action (Service Authorization Reference mapping, engine/actions.py), the resource ARN or pattern, the account, the
Regions, the principals tried with their error codes, and what it cost (resources left partial, or the resource
types not collected). Unreachable accounts give an sts:AssumeRole line on the role ARN.
TOO LARGE: a source stopped at its page / byte / request budget (`source_over_budget`), with how much was covered.
NOT REACHED: a source dropped by the time budget (the CloudTrail phase goes first).
W1 batch 2 adds: SCP-denied Regions (the policy ARN and statement to exempt the scanner from), AssumeRole retried
without SourceIdentity (sts:SetSourceIdentity missing from a trust policy; nothing lost), role sessions that could not
be renewed (where their calls went), and collector modules / specs that did not load.

Notices are deduplicated and sorted; they go to the banner (stdout), the `scan` table and `--json`. Nothing here
depends on timing or arrival order, so two scans of the same responses print the same notices (R7).
"""
from __future__ import annotations

import json

from .budget import human_bytes
from .redact import MARKER_PREFIX
from .trail import TRAIL_OPS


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


# what a denied Organizations read costs (the generic "data not collected" says too little)
COST_HINTS = {
    "organizations:DescribeOrganization": "organization not read: scanned as an organization of one",
    "organizations:ListAccounts": "member accounts not listed: only the accounts otherwise known were scanned",
    "organizations:ListRoots": "organization tree not read",
    "organizations:ListPolicies": "SCP guardrails not read: Region and action denies not predicted (SCP effects not "
                                  "evaluated)",
    "organizations:DescribePolicy": "SCP content not read: SCP effects not evaluated below these policies",
    "organizations:ListTargetsForPolicy": "SCP attachments not read: SCP effects not evaluated",
}
PROBE_COLLECTORS = ("scp-probe",)       # covered by the SCP notice, not an IAM grant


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
        if u.state != "done" or u.outcome != "denied" or u.collector in PROBE_COLLECTORS \
                or (u.service, u.operation) in TRAIL_OPS:        # trail_notices
            continue
        tried = {a.get("principal"): a.get("error_code") or "AccessDenied" for a in u.attempts
                 if a.get("outcome") == "denied" and a.get("principal")}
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
        if g["list_level"] and action in COST_HINTS:
            cost, items = COST_HINTS[action], None
        elif g["list_level"]:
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


def trail_notices(scan) -> list[dict]:
    """One line per trail whose S3 logs were denied (D7): S3 answers AccessDenied for a missing S3 permission and for
    a refused decryption alike, so the line names everything the read needs, and the bucket's account."""
    tried: dict[str, dict] = {}
    for u in sorted(scan.engine.ledger.values(), key=lambda u: u.ukey):
        if (u.service, u.operation) in TRAIL_OPS and u.outcome == "denied":
            for a in u.attempts:
                if a.get("outcome") == "denied" and a.get("principal"):
                    tried.setdefault(json.loads(u.params).get("Bucket"), {}).setdefault(a["principal"], a.get("error_code"))
    out = []
    for t in getattr(scan, "trails", []):
        if t.bucket not in tried:
            continue
        arn = f"arn:{scan.partition}:s3:::{t.bucket}"
        need = [("s3:ListBucket", arn), ("s3:GetObject", f"{arn}/{t.base}*")]
        if t.kms_key_id:
            need.append(("kms:Decrypt", t.kms_key_id))
        where = f"account {t.bucket_account}" if t.bucket_account else "the bucket's account (not seen in this scan)"
        text = (f"PERMISSION REQUIRED: grant {', '.join(f'{a} on {r}' for a, r in need)} in {where}, to the principal "
                f"that reads account {t.account} (bucket policy" + (" and key policy; decryption is only ever asked "
                f"through S3" if t.kms_key_id else "") + f"); tried: {_principals(tried[t.bucket])}; cost: the S3 logs "
                f"of trail {t.trail_arn} not read (activity unknown, not empty)")
        out.append({"kind": "permission_required", "account": t.bucket_account or t.account,
                    "action": ", ".join(a for a, _ in need), "resource": ", ".join(r for _, r in need),
                    "resources": [r for _, r in need], "regions": [], "items": None, "types": [],
                    "principals_tried": [{"principal": p, "error_code": c} for p, c in sorted(tried[t.bucket].items())],
                    "text": text})
    return out


def secret_notices(scan) -> list[dict]:
    """--secret-scan: what was checked, then one line per response with findings (location and rule, never a value)."""
    if not scan.opts.secret_scan:
        return []
    out, total, unchecked = [], 0, 0
    for u in sorted(scan.engine.ledger.values(), key=lambda u: (u.account_id, u.region, u.service, u.operation, u.params)):
        if u.outcome != "ok" or not u.attempts:
            continue
        found = u.attempts[-1].get("secrets")
        if found is None:             # answered from a work DB written without --secret-scan
            unchecked += MARKER_PREFIX in json.dumps(u.body)
            continue
        if found:
            total += len(found)
            out.append({"kind": "secret_finding", "account": u.account_id, "region": u.region,
                        "operation": f"{u.service}:{u.operation}", "params": u.params, "findings": found,
                        "text": f"SECRET FOUND: account {u.account_id} Region {u.region} {u.service}:{u.operation} "
                                f"{u.params}: " + ", ".join(f"{f['pointer']} ({f['rule']})" for f in found)})
    text = (f"SECRET SCAN ON (--secret-scan): redacted values (user data, environment values, ...) were checked in "
            f"memory: {total} finding(s), kept as location and rule, never the value; code was not read")
    if unchecked:
        text += f"; {unchecked} response(s) from the resumed work DB not checked (unknown, not clean)"
    return [{"kind": "secret_scan", "account": None, "findings": total, "unchecked": unchecked, "text": text}] + out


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


def scp_notices(scan) -> list[dict]:
    """One line per (policies, statements) and Region set: the accounts it closes, the probe that confirmed it, and
    how many calls were skipped."""
    groups: dict[tuple, dict] = {}
    skipped: dict[tuple, int] = {}
    for u in scan.engine.ledger.values():
        if u.state == "skipped" and u.skip_reason == "scp_denied_region":
            k = (u.account_id, u.call_region)
            skipped[k] = skipped.get(k, 0) + 1
    gaps = (getattr(scan, "coverage", None) or {}).get("gaps", []) or scan.gaps
    for g in gaps:
        if g["kind"] != "scp_denied_region":
            continue
        d = g.get("detail") or {}
        k = (tuple(d.get("policy_arns") or ()), tuple(d.get("statements") or ()), d.get("scan_mode"))
        e = groups.setdefault(k, {"accounts": set(), "regions": set(), "tried": {}, "skipped": 0, "code": None})
        e["accounts"].add(g["account"])
        e["regions"].add(g["region"])
        e["skipped"] += skipped.get((g["account"], g["region"]), 0)
        e["code"] = e["code"] or (d.get("probe") or {}).get("error_code")
        for t in d.get("principals_tried") or []:
            e["tried"].setdefault(t["principal"], t["error_code"])
    out = []
    for (arns, sids, mode), e in sorted(groups.items()):
        accts, regs = sorted(e["accounts"]), sorted(e["regions"])
        what = "every call" if mode == "blind_scp" else "the calls it denies"
        text = (f"PERMISSION REQUIRED: SCP {', '.join(arns)} (statement {', '.join(sids)}) denies Region(s) "
                f"{', '.join(regs)} in account(s) {', '.join(accts)} (aws:RequestedRegion; confirmed by one probe per "
                f"policy chain, {e['code'] or 'denied'}); exempt the scanner role from that statement to read them; "
                f"tried: {_principals(e['tried'])}; cost: {what} there not made ({e['skipped']} skipped); "
                f"unknown, not empty")
        out.append({"kind": "scp_denied_region", "account": accts[0] if accts else None, "accounts": accts,
                    "regions": regs, "action": "SCP exemption (aws:PrincipalArn)", "resource": ", ".join(arns),
                    "statements": list(sids), "skipped": e["skipped"], "text": text})
    return out


def source_identity_notices(scan) -> list[dict]:
    out, seen = [], set()
    factory = getattr(scan, "factory", None)
    for ev in sorted(getattr(factory, "source_identity_events", []) or [], key=lambda e: (e["account_id"], e["role_arn"])):
        k = (ev["account_id"], ev["role_arn"])
        if k in seen:
            continue
        seen.add(k)
        via = f" through a {ev['via']}" if ev.get("via") else ""
        text = (f"PERMISSION REQUIRED: allow sts:SetSourceIdentity in the trust policy of {ev['role_arn']} in account "
                f"{ev['account_id']}; AssumeRole with SourceIdentity was refused ({ev['error_code']}) and retried "
                f"without it{via}; cost: nothing collected was lost, but this scan's CloudTrail events there carry no "
                f"cloudmap SourceIdentity")
        out.append({"kind": "source_identity_dropped", "account": ev["account_id"], "action": "sts:SetSourceIdentity",
                    "resource": ev["role_arn"], "error_code": ev["error_code"], "text": text})
    return out


def renewal_notices(scan) -> list[dict]:
    out = []
    for g in sorted((getattr(scan, "coverage", None) or {}).get("gaps", []), key=lambda g: g["subject"]):
        if g["kind"] != "capture_gap" or "|session:" not in g["subject"]:
            continue
        d = g.get("detail") or {}
        left = d.get("fallback") or []
        cost = (f"later calls went to {', '.join(left)}" if left else
                f"{d.get('calls_not_read', 0)} call(s) after the failure not read (unknown, not empty)")
        code = d.get("error_code")
        tried = ", ".join(f"{p} ({code})" for p in d.get("principals_dropped") or []) or "none"
        text = (f"PERMISSION REQUIRED: grant sts:AssumeRole on {d.get('role_arn')} in account {g['account']} "
                f"(the session could not be renewed: {code}); tried: {tried}; cost: {cost}")
        out.append({"kind": "session_renewal_failed", "account": g["account"], "action": "sts:AssumeRole",
                    "resource": d.get("role_arn"), "fallback": left, "text": text})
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
    extra = scp_notices(scan) + source_identity_notices(scan) + renewal_notices(scan) + \
        list(getattr(scan, "extra_notices", None) or [])
    for n in secret_notices(scan) + sorted(permission_notices(scan) + trail_notices(scan) + unreachable_notices(scan), key=lambda n: (n["account"], n["action"], n["text"])) \
            + sorted(extra, key=lambda n: n["text"]) + sorted(budget_notices(gaps), key=lambda n: n["text"]):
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
    saved = scan.engine.stats.known_denied_skips
    if saved:
        lines.append(f"{saved} call(s) not made: the role was already denied for that operation in that account and "
                     f"another role was asked (--robust asks every role every time)")
    guard = getattr(scan, "guard", None)
    gates = guard.enabled_gates() if guard is not None and hasattr(guard, "enabled_gates") else sorted(scan.opts.gates)
    lines.append("gates enabled: " + (", ".join(gates) if gates else "none"))
    lines.extend(n["text"] for n in scan.notices)
    return lines
