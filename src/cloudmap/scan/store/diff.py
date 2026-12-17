"""`cloudmap diff A B` (links.md §3): resources added / removed / changed (per JSON pointer) between two catalog snapshots.

Coverage-aware: a resource of A that B does not list is `removed` only when B's listing of its (account, Region, type)
was complete; otherwise it is `unknown` with the reason (R3: unscanned is never clean). Redaction markers are compared by
fingerprint, which needs a stable CMAP_FP_KEY: markers made under different keys are not comparable, are never reported
as changes, and the diff warns.
"""
from __future__ import annotations

import json

from .writer import parse_marker

CLEAN = ("ok", "ok_empty")
ACCOUNT_GAPS = ("blind_access_denied", "region_unscannable", "unreachable_account")     # cover the whole scope they name
TYPE_GAPS = ("partial_capture", "capture_gap", "collector_missing_items", "not_enumerable")   # only their own type
SWEEP_GAPS = ("missing_from_inventory", "seen_not_collected")       # subject account|region|svc:kind (a sweep's type)


def _same_service(subject, rtype) -> bool:
    from ..audit.reconcile import _compat, _svc_of_type
    return _compat((subject or "").rsplit("|", 1)[-1].split(":")[0], _svc_of_type(rtype or ""))


def _esc(t) -> str:
    return str(t).replace("~", "~0").replace("/", "~1")


def _unread(v) -> bool:
    """A supplementary entry B could not read (denied, error, skipped): its silence is not a removal."""
    return isinstance(v, dict) and "status" in v and set(v) <= {"status", "value", "error_code"} \
        and v["status"] not in ("ok", "absent")


def _walk(a, b, ptr, out, stats):
    ma, mb = parse_marker(a), parse_marker(b)
    if _unread(b) and a != b:
        stats["unread"].append(ptr)
    elif ma and mb:
        if ma["kid"] != mb["kid"]:
            stats["unverifiable"] += 1          # different key: the fingerprints cannot be compared
        elif a != b:
            out.append((ptr, "replace", a, b))
    elif isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            p = f"{ptr}/{_esc(k)}"
            if k not in b:
                out.append((p, "remove", a[k], None))
            elif k not in a:
                out.append((p, "add", None, b[k]))
            else:
                _walk(a[k], b[k], p, out, stats)
    elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        for i, (x, y) in enumerate(zip(a, b)):
            _walk(x, y, f"{ptr}/{i}", out, stats)
    elif a != b:
        out.append((ptr, "replace", a, b))


def _volatile(ptr: str, vols) -> bool:
    return any(ptr == v or ptr.startswith(v + "/") for v in vols)


def _unknown_reason(con, sid, uid, acct, region, rtype):
    """Why B's silence about `uid` proves nothing, or None when B's listing of its scope was complete."""
    for kind, subj, ga, gr, gt in con.execute("SELECT kind, subject, account, region, rtype FROM gap WHERE scan_id=?", (sid,)):
        if subj == uid:
            return f"gap {kind}"
        if kind in SWEEP_GAPS and ga == acct and gr in (None, region, "global") and _same_service(subj, rtype):
            return f"gap {kind}: a sweep saw an item of this service the listing did not return"
        if ga == acct and gr in (None, region) and (kind in ACCOUNT_GAPS and gt in (None, rtype) or kind in TYPE_GAPS and gt == rtype):
            return f"gap {kind}"
    st = [r[0] for r in con.execute("SELECT status FROM attempt WHERE scan_id=? AND account=? AND region=? AND rtype IN (?, '*')",
                                    (sid, acct, region, rtype))]
    if not st:
        return "not listed in B"
    bad = sorted(set(st) - set(CLEAN))
    return f"listing {bad[0]}" if bad else None


def diff(cat, a: str, b: str) -> dict:
    con = cat.con
    snap = {s: con.execute("SELECT fp_key_id, volatile FROM snapshot WHERE scan_id=?", (s,)).fetchone() for s in (a, b)}
    vol = json.loads(snap[b][1] or "{}")
    mem = {s: {r[0]: r[1:] for r in con.execute(
        "SELECT uid, sha, stable, rtype, account, region, capture_status FROM member WHERE scan_id=?", (s,))} for s in (a, b)}
    out = {"from": a, "to": b, "added": [], "removed": [], "unknown": [], "changed": [], "warnings": [], "unverifiable_markers": 0}
    stats = {"unverifiable": 0, "unread": []}
    for uid in sorted(set(mem[a]) | set(mem[b])):
        ra, rb = mem[a].get(uid), mem[b].get(uid)
        if rb is None:
            reason = _unknown_reason(con, b, uid, ra[3], ra[4], ra[2])
            (out["unknown"].append({"uid": uid, "reason": reason}) if reason else out["removed"].append(uid))
        elif ra is None:
            out["added"].append(uid)
        elif ra[1] != rb[1]:
            if ra[5] in ("recorded", "partial") and rb[5] not in ("recorded", "partial"):
                out["unknown"].append({"uid": uid, "reason": f"B holds no body ({rb[5]})"})
                continue
            ch, stats["unread"] = [], []
            _walk(cat.body(ra[0]), cat.body(rb[0]), "", ch, stats)
            ch = [c for c in ch if not _volatile(c[0], vol.get(rb[2], []))]
            if stats["unread"]:
                out["unknown"].append({"uid": uid, "reason": f"B could not read {', '.join(stats['unread'])}"})
            if ch:
                out["changed"].append({"uid": uid, "changes": [dict(zip(("pointer", "op", "before", "after"), c)) for c in ch]})
    out["unverifiable_markers"] = stats["unverifiable"]
    ka, kb = snap[a][0], snap[b][0]
    if ka != kb:
        out["warnings"].append(f"CMAP_FP_KEY changed between the scans (key id {ka} -> {kb}): redaction markers cannot be "
                               f"compared; {stats['unverifiable']} marker(s) left out of the diff. Keep one stable key.")
    return out


def render(d: dict) -> str:
    lines = [f"diff {d['from']} -> {d['to']}: {len(d['added'])} added, {len(d['removed'])} removed, "
             f"{len(d['changed'])} changed, {len(d['unknown'])} unknown"]
    lines += [f"WARNING: {w}" for w in d["warnings"]]
    lines += [f"+ {u}" for u in d["added"]] + [f"- {u}" for u in d["removed"]]
    lines += [f"? {x['uid']}  ({x['reason']})" for x in d["unknown"]]
    for c in d["changed"]:
        lines += [f"~ {c['uid']} {x['pointer']}" for x in c["changes"]]
    return "\n".join(lines)
