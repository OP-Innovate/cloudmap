"""Reconciliation: what the sweeps saw against what the collectors stored (breadth.md §4).

Verdict per (account, Region, type): match, collector_missing_items, unmodelled_type, activity_without_collector or
unknown. Absence is claimed only from a source that is complete (full) and whose own listing finished in full
(edges.base.ledger_coverage); an unavailable or partial source gives unknown, never match. Sightings no collector produced
become discovered-only rows (tier "sweep", no configuration), added before the edges are built so references to them resolve.
Schema 1.0 has no `unknown` verdict: it is stored as second_source_partial with the real verdict in detail."""
from __future__ import annotations

import json
import re
from collections import defaultdict

from ..collectors.base import make_gap
from ..discovery.evidence import type_key
from ..edges._common import supp

SOURCE = {"tagging": "tagging_api", "resourceexplorer": "resource_explorer", "config": "config", "cloudcontrol": "cloud_control",
          "cost": "cost_explorer"}
COUNT = {"tagging": 4, "resourceexplorer": 3, "config": 5, "cloudcontrol": 6}     # reconciliation column slots
STORED = {"match": "match", "collector_missing_items": "collector_missing_items", "unmodelled_type": "unmodeled_type",
          "activity_without_collector": "activity_without_collector", "unknown": "second_source_partial"}
WORST = ("activity_without_collector", "unmodelled_type", "collector_missing_items")
QUALITY = {"full": "complete", "tagged-only": "partial", "indexed-only": "partial"}
LIST_ARNS = 200


def _tail(x):
    return re.split(r"[:/]", x)[-1] if x else None


def _svc_of_type(t: str):
    p = t.split("::")
    return (p[1].lower() if p[0] == "AWS" and len(p) >= 3 else p[1] if p[0] in ("modeldriven", "botocore", "sweep") and len(p) >= 2 else None)


def _compat(a, b) -> bool:
    return bool(a and b and (a == b or (min(len(a), len(b)) >= 3 and (a.startswith(b) or b.startswith(a)))))


def _csvcs(c) -> set:
    return {c.service, *(_svc_of_type(t) for t in {c.type, *(getattr(c, "types", ()) or ())})} - {None}


def _body(scan, u):
    return u.body if u.body is not None else (scan.queue.get_blob(u.body_sha256) if u.body_sha256 else None)


def _tk(t: str) -> str:
    """Type key of an inventory or collector type (Tier B types are service-wide: ec2:* style wildcard)."""
    p = t.split("::")
    if p[0] == "botocore" and len(p) >= 3 or p[0] == "sweep" and len(p) >= 3:
        return f"{p[1]}:{p[2]}".lower()
    return f"{p[1]}:*" if p[0] == "modeldriven" and len(p) >= 2 else type_key(t)


def match(scan) -> dict:
    """Sightings against the records: {"sightings": [...], "ran": {(acct, region): {services}}}; cached on the scan."""
    if getattr(scan, "recon", None) is not None:
        return scan.recon
    exact, tails = {}, defaultdict(list)
    for uid in sorted(scan.records):
        r = scan.records[uid]
        if r.tier == "sweep":
            continue
        for k in {r.arn, r.provider_id} - {None}:
            exact.setdefault((r.account, k), r)
        for k in {_tail(r.arn), _tail(r.provider_id)} - {None}:
            tails[(r.account, k)].append(r)
        for rl in (supp(r, "elbv2:DescribeRules") or {}).get("Rules") or []:     # a listener's rules are read with it, not as rows
            exact.setdefault((r.account, rl.get("RuleArn")), r)
    by_name = {(getattr(c, "name", None) or c.service): c for c in scan.collectors}
    ran: dict[tuple, set] = defaultdict(set)
    for (acct, region, coll, _t), a in scan.attempts.items():
        c = by_name.get(coll)
        if c is not None and (a["root"] or a["detail"]):
            ran[(acct, region)] |= _csvcs(c)
    sightings = []
    for name, res in sorted(scan.sweep_results.items()):
        if name == "cost":
            continue
        for (acct, region, t), v in sorted(res.items()):
            tkey = type_key(t)
            for ident in sorted(v["ids"]):
                r = exact.get((acct, ident))
                if r is None:
                    r = next((x for x in tails.get((acct, _tail(ident)), ()) if _compat(tkey.split(":")[0], _svc_of_type(x.type))), None)
                sightings.append({"source": name, "account": acct, "region": r.region if r else region, "raw": t, "tkey": tkey,
                                  "ident": ident, "rec": r, "completeness": v["completeness"]})
    scan.recon = {"sightings": sightings, "ran": ran}
    return scan.recon


def _kind(scan, s) -> str:
    """Why a sighting is not in the inventory: no collector ran there, the type is not modelled, or the collector missed it."""
    svc = s["tkey"].split(":")[0]
    ran = match(scan)["ran"].get((s["account"], s["region"]), set()) | match(scan)["ran"].get((s["account"], "global"), set())
    if not any(_compat(svc, x) for x in ran):
        return "activity_without_collector"
    types = {_tk(t) for c in scan.collectors for t in {c.type, *(getattr(c, "types", ()) or ())}}
    return "collector_missing_items" if s["tkey"] in types or f"{svc}:*" in types or any(
        _compat(svc, k[:-2]) for k in types if k.endswith(":*")) else "unmodelled_type"


def _deep_config(scan) -> dict:
    """(account, Region, type, identifier) -> properties, from the --deep cloudcontrol GetResource bodies."""
    out = {}
    for u in scan.engine.ledger.values():
        if u.service == "cloudcontrol" and u.operation == "GetResource" and u.state == "done" and u.outcome == "ok":
            p, b = json.loads(u.params), _body(scan, u) or {}
            props = (b.get("ResourceDescription") or {}).get("Properties")
            try:        # the model marks Properties sensitive: the engine may have replaced it with a redaction marker
                props = json.loads(props)
            except (TypeError, ValueError):
                pass
            if props is not None:
                out[(u.account_id, u.region, p["TypeName"], p["Identifier"])] = {"Identifier": p["Identifier"], "Properties": props}
    return out


def discover_only(scan) -> None:
    """Add a discovered-only record for every sighting no collector produced (after finalize_records, before the edges)."""
    from ..engine.scan import ResourceRecord, mkuid
    from ..collectors.base import Res
    deep = _deep_config(scan)
    for s in match(scan)["sightings"]:
        if s["rec"] is not None:
            continue
        svc, kind = (s["tkey"].split(":") + ["resource"])[:2]
        res = Res(type=f"sweep::{svc}::{kind}", provider_id=s["ident"], configuration={}, region=s["region"],
                  arn=s["ident"] if s["ident"].startswith("arn:") else None, account=s["account"], tier="sweep",
                  uid_parts=(s["ident"],), attrs={"layer": "detail"})
        uid = mkuid(res.type, scan.partition, s["account"], s["region"], s["ident"])
        if uid in scan.records:
            s["rec"] = scan.records[uid]
            continue
        cfg = deep.get((s["account"], s["region"], s["raw"], s["ident"]))
        if cfg:
            res.configuration = cfg
        rec = ResourceRecord(res, uid, s["account"], s["region"], [s["ident"]], s["source"], "1", "sweep", None, None, "", (9, "", 0, 0))
        rec.ctx_account, rec.ctx_region = s["account"], s["region"]
        scan.records[uid] = s["rec"] = rec


def _states(scan) -> tuple[dict, dict]:
    """Per (sweep, account, Region) source state from the ledger, plus the units behind it."""
    units = defaultdict(list)
    absent = {w.name: set(getattr(w, "absent_codes", ()) or ()) for w in scan.sweeps}
    for u in scan.engine.ledger.values():
        if u.collector in SOURCE and not (u.outcome != "ok" and u.error_code in absent.get(u.collector, ())):
            units[(u.collector, u.account_id, u.region)].append(u)
    out = {}
    for (name, acct, region), us in sorted(units.items()):
        bad = [u for u in us if u.state != "done" or (u.outcome != "ok" and not u.absent)]
        sw = getattr(scan, "sweep_status", {}).get((name, acct, region)) or getattr(scan, "sweep_status", {}).get((name, acct, "global"))
        if sw and sw[0] == "not_enabled":
            st = "not_enabled"
        elif not bad:
            st = "available"
        elif any(u.outcome == "denied" for u in bad):
            st = "access_denied"
        elif all(u.state == "skipped" for u in bad):
            st = "skipped"
        else:
            st = "error"
        if st == "available" and len(bad) < len(us) and bad:
            st = "partial"
        out[(name, acct, region)] = (st, us, sw[1] if sw else None)
    return out, units


def reconcile(scan, att_rows) -> dict:
    """Rows for reconciliation / source_capability / source_observation / cost_signal, and the gaps they raise."""
    from ..edges.base import ledger_coverage
    part, org = scan.partition, scan.org_id
    m = match(scan)
    states, _ = _states(scan)
    listed = ledger_coverage(scan.engine.ledger)
    att = {(r["account_id"], r["region"], r["resource_type"]): r for r in att_rows}
    groups: dict[tuple, dict] = {}
    gaps, obs = [], []
    inv = defaultdict(int)
    for r in scan.records.values():
        if r.tier != "sweep":
            inv[(r.account, r.region, r.type)] += 1
    for s in m["sightings"]:
        r = s["rec"]
        rtype, region = (r.type, r.region) if r else ("sweep::" + s["tkey"].replace(":", "::"), s["region"])
        g = groups.setdefault((s["account"], region, rtype), {"ids": defaultdict(set), "missing": [], "kinds": set(),
                                                              "full": set(), "partial": set(), "tkeys": set()})
        g["ids"][s["source"]].add(s["ident"])
        g["tkeys"].add(s["tkey"])
        (g["full"] if s["completeness"] == "full" else g["partial"]).add(s["source"])
        if r is None or r.tier == "sweep":
            g["missing"].append(s)
            g["kinds"].add(_kind(scan, s))
        obs.append((s["source"], s["account"], part, org, s["region"], s["raw"], s["ident"], r.type if r else None,
                    s["ident"] if s["ident"].startswith("arn:") else None, r.uid if r else None, None, None, None))
    for k in sorted(inv):
        groups.setdefault(k, {"ids": {}, "missing": [], "kinds": set(), "full": set(), "partial": set(), "tkeys": set()})
    rows = []
    for (acct, region, rtype), g in sorted(groups.items()):
        # a source is usable only if it answered, in full, and its own listing finished
        usable = {n for n in g["full"] if states.get((n, acct, region), states.get((n, acct, "global"), ("",)))[0] == "available"
                  and listed(acct, None, *{"config": ("config", "SelectResourceConfig"), "cloudcontrol": ("cloudcontrol", "ListResources")}.get(n, ("", "")))}
        a = att.get((acct, region, rtype)) or {}
        complete = a.get("status") in ("ok", "ok_empty") and not a.get("truncated")
        if g["missing"]:
            v = next(k for k in WORST if k in g["kinds"])
        elif usable and complete:
            v = "match"
        else:
            v = "unknown"
        why = {n: states.get((n, acct, region), states.get((n, acct, "global"), ("not run",)))[0] for n in sorted(set(g["ids"]) | {"config", "resourceexplorer", "tagging"})}
        cols = {i: len(g["ids"].get(n, ())) or None for n, i in COUNT.items()}
        rows.append((acct, part, org, region, rtype, inv.get((acct, region, rtype)) or 0, cols[3], cols[4], cols[5], cols[6], None, None,
                     STORED[v], json.dumps({"verdict": v, "sources": why, "complete_sources": sorted(usable),
                                            "partial_sources": sorted(g["partial"]), "inventory_listing_complete": complete,
                                            "missing": len(g["missing"]),
                                            **({"reason": "no complete source compared this type"} if v == "unknown" else {})},
                                           sort_keys=True)))
        for kind, gk in (("seen_not_collected", "activity_without_collector"), ("missing_from_inventory", None)):
            miss = [s for s in g["missing"] if (_kind(scan, s) == gk if gk else _kind(scan, s) != "activity_without_collector")]
            for tkey in sorted({s["tkey"] for s in miss}):
                ids = sorted({s["ident"] for s in miss if s["tkey"] == tkey})
                gaps.append(make_gap(kind, f"{acct}|{region}|{tkey}", account=acct, region=region, rtype=rtype, severity="major",
                                     detail={"type": tkey, "count": len(ids), "arns": ids[:LIST_ARNS], "list_truncated": len(ids) > LIST_ARNS,
                                             "sources": sorted({s["source"] for s in miss if s["tkey"] == tkey}),
                                             "meaning": "seen by a sweep, not stored with its configuration: a discovered-only row"}))
    cap = []
    for (name, acct, region), (st, us, reason) in sorted(states.items()):
        comp = next((v["completeness"] for v in scan.sweep_results.get(name, {}).values()), None)
        cap.append((acct, part, org, region, SOURCE[name], st, QUALITY.get(comp) if st in ("available", "partial") else None,
                    sum(len(u.attempts) for u in us if u.state == "done"), 0.0, json.dumps({"reason": reason}) if reason else None))
    return {"reconciliation": rows, "source_capability": cap, "source_observation": sorted(set(obs)), "gaps": gaps,
            "cost_signal": _cost(scan)}


def _cost(scan) -> list:
    """cost_signal rows from the Cost Explorer bodies in the ledger (account "*" for the by-service request, service "*" for
    the by-account one: Cost Explorer takes two groupings per request)."""
    out = {}
    for u in sorted(scan.engine.ledger.values(), key=lambda x: x.ukey):
        if u.service != "ce" or u.state != "done" or u.outcome != "ok":
            continue
        keys = [g["Key"] for g in json.loads(u.params).get("GroupBy", [])]
        for t in (_body(scan, u) or {}).get("ResultsByTime") or []:
            for g in t.get("Groups") or []:
                a, b = (g.get("Keys") or ["", ""])[:2]
                acct, svc = (a, "*") if keys[0] == "LINKED_ACCOUNT" else ("*", a)
                usd = float(((g.get("Metrics") or {}).get("UnblendedCost") or {}).get("Amount") or 0)
                out[(acct, b, svc, t["TimePeriod"]["Start"][:7])] = (usd, None)
    return [(a, scan.partition, scan.org_id, r, s, p, None, usd, None) for (a, r, s, p), (usd, _) in sorted(out.items())]
