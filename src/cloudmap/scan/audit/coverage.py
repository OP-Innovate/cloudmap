"""The six completeness denominators, the coverage score and the per-resource settings coverage (breadth.md §4).

Every row is (scope, status, reason) with status in ok | partial | denied | not_enabled | unknown; unread is never ok.
They are sealed as JSON under the `meta` key `coverage` (schema 1.0 has no table for them)."""
from __future__ import annotations

from collections import defaultdict

CLEAN = ("ok", "ok_empty")
BAD_ATT = {"access_denied": "denied", "opt_in_required": "not_enabled", "not_enabled": "not_enabled"}


def _row(scope, status, reason=None) -> dict:
    return {"scope": scope, "status": status, "reason": reason}


def denominators(scan, cov, recon_rows) -> dict:
    gaps = defaultdict(list)
    for g in cov["gaps"]:
        gaps[g["kind"]].append(g)
    att = defaultdict(list)
    for r in cov["collection_attempt"]:
        att[(r["account_id"], r["region"])].append(r)
    d = {"accounts": [], "regions": [], "services": [], "resources": [], "references": [], "attributes": []}
    unreachable = {g["account"] for g in gaps["unreachable_account"]}
    for a in sorted(scan.account_ids):
        if a in unreachable:
            d["accounts"].append(_row(a, "denied", "no principal reached it"))
        elif a not in scan.in_scope:
            d["accounts"].append(_row(a, "unknown", f"known but not scanned ({scan.account_state(a) or 'out of scope'})"))
        elif any(g["account"] == a for g in gaps["region_unscannable"]):
            d["accounts"].append(_row(a, "partial", "some Regions were not read"))
        else:
            d["accounts"].append(_row(a, "ok"))
    for a in sorted(scan.account_ids & scan.in_scope):
        for r, s in sorted((scan.region_info.get(a) or {}).get("regions", {}).items()):
            rows = att.get((a, r), [])
            if r not in scan.regions_for.get(a, []):
                d["regions"].append(_row(f"{a}|{r}", "not_enabled" if s in ("DISABLED", "DISABLING", "ENABLING") else "unknown",
                                         "blind: the Region keeps its resources and its bill" if s != "UNKNOWN" else "not read"))
            elif any(x["status"] not in CLEAN + ("summarized",) for x in rows):
                d["regions"].append(_row(f"{a}|{r}", "partial", "some collectors did not finish in full"))
            else:
                d["regions"].append(_row(f"{a}|{r}", "ok"))
    for svc in (getattr(scan, "rotation", None) or {}).get("not_probed", []):
        d["services"].append(_row(f"*|*|modeldriven:{svc}", "unknown", "not probed this cycle (Tier B rotation)"))
    for g in sorted(gaps["seen_not_collected"], key=lambda g: g["subject"]):
        d["services"].append(_row(g["subject"], "unknown", "activity seen, no collector ran there"))
    for (a, r), rows in sorted(att.items()):
        for x in rows:
            if x["resource_type"] != "*":
                st = "ok" if x["status"] in CLEAN + ("summarized",) else "partial" if x["status"] == "partial" else \
                    BAD_ATT.get(x["status"], "unknown")
                d["services"].append(_row(f"{a}|{r}|{x['collector']}", st, x["error_code"] or x["skip_reason"]))
    for row in recon_rows:
        v = row[-1] and __import__("json").loads(row[-1])["verdict"]
        d["resources"].append(_row("|".join((row[0], row[3], row[4])), {"match": "ok", "unknown": "unknown"}.get(v, "partial"), v))
    bad = [e for e in scan.edges.values() if (e["edge"].dst_class or "") in ("dangling", "deleted_principal_id", "not_enumerable")]
    for a in sorted(scan.account_ids & scan.in_scope):
        mine = [e for e in bad if e["edge"].src_uid.split("|")[2:3] == [a]]
        hard = [e for e in mine if e["edge"].dst_class != "not_enumerable"]
        d["references"].append(_row(a, "partial" if hard else "unknown" if mine else "ok",
                                    f"{len(hard)} dangling, {len(mine) - len(hard)} not enumerable" if mine else None))
    for g in sorted(gaps["partial_capture"], key=lambda g: g["subject"]):
        d["attributes"].append(_row(g["subject"], "partial", "missing: " + ", ".join(sorted(g["detail"].get("missing", {})))))
    return d


def score(cov) -> list:
    """Per account x Region x service: the share of operations that were read (ok or empty) of those attempted."""
    acc = defaultdict(lambda: [0, 0])
    for r in cov["operation_coverage"]:
        k = (r["account_id"], r["region"], r["service"])
        acc[k][1] += 1
        acc[k][0] += r["status"] in CLEAN
    return [{"account": a, "region": r, "service": s, "ok_ops": ok, "ops": n, "score": round(ok / n, 4)}
            for (a, r, s), (ok, n) in sorted(acc.items())]


def _leaves(o) -> int:
    return sum(_leaves(v) for v in o.values()) if isinstance(o, dict) else sum(_leaves(v) for v in o) if isinstance(o, list) else 1


def settings(scan) -> None:
    """Per resource, as attr rows: fields captured (every leaf of the raw responses kept), detail calls expected (declared or
    attempted for it) and read. The Terraform side fills `reproducible` later."""
    for r in scan.records.values():
        if r.tier == "sweep":
            continue
        res = r.res
        calls = set(r.supp_src) | set(r.failed) | set(res.field_status or {})
        res.attrs = {**(res.attrs or {}), "settings_fields": str(_leaves(res.configuration) + _leaves(res.supplementary or {})),
                     "settings_calls_expected": str(len(calls)), "settings_calls_read": str(len(set(r.supp_src) - set(r.failed)))}
