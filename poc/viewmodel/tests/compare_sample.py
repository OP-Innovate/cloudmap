#!/usr/bin/env python3
"""Compare a generated cmap-view/1 with the hand-written POC/sample/view.json.

    python3 compare_sample.py GENERATED.json [SAMPLE.json] [--json report.json]

Matches nodes (account + type + name tokens + CIDR), regions (id, then label/party tokens), edges (kind + matched
endpoints, either direction), findings (id), paths (matched steps), decisions (verdict + action). Prints a coverage
table.
"""
from __future__ import annotations

import ipaddress
import json
import re
import sys
from pathlib import Path

POC = Path(__file__).resolve().parents[2]
STOP = {"vpc", "the", "of", "s3", "ec2", "rds", "iam", "role", "sso", "subnet", "subnets", "a", "and", "group", "identity", "center"}


def toks(*ss):
    out = set()
    for s in ss:
        for t in re.split(r"[^a-z0-9]+", str(s or "").lower()):
            if t and t not in STOP:
                out.add(t)
    return out


def cidr_score(a, b):
    try:
        x, y = ipaddress.ip_network(a), ipaddress.ip_network(b)
        return 2 if x == y else (1 if x.overlaps(y) else 0)
    except (ValueError, TypeError):
        return 0


def match_nodes(gen, smp):
    m = {}
    used = set()
    pairs = []
    for s in smp["nodes"]:
        for g in gen["nodes"]:
            if s["id"] == g["id"]:
                pairs.append((100, s["id"], g["id"]))
                continue
            if s["type"] != g["type"] or s.get("account") != g.get("account"):
                if not (s["type"] == g["type"] == "ou"):
                    continue
            sc = len(toks(s["name"], s.get("short")) & toks(g["name"], g.get("short"), g["attrs"].get("name")))
            if s.get("cidr") and g.get("cidr"):
                sc += cidr_score(s["cidr"], g["cidr"]) * 2
            if s["type"] in ("transit-gateway", "tgw-route-table", "vpn-connection", "identity-center", "org-root", "nat-gateway",
                             "network-firewall", "vpc-endpoint"):
                sc += 1
            if sc > 0:
                pairs.append((sc, s["id"], g["id"]))
    for sc, sid, gid in sorted(pairs, key=lambda p: (-p[0], p[1], p[2])):
        if sid in m or gid in used:
            continue
        m[sid] = gid
        used.add(gid)
    return m


def match_regions(gen, smp):
    m, used = {}, set()
    pairs = []
    for s in smp["globe"]["regions"]:
        for g in gen["globe"]["regions"]:
            sc = 100 if s["id"] == g["id"] else len(toks(s["label"], s["party"]) & toks(g["label"], g["party"])) + \
                (1 if s["kind"] == g["kind"] else 0) * (1 if toks(s["label"]) & toks(g["label"]) else 0)
            if sc > 1 or (sc and s["kind"] == g["kind"]):
                pairs.append((sc, s["id"], g["id"]))
    for sc, sid, gid in sorted(pairs, key=lambda p: (-p[0], p[1], p[2])):
        if sid not in m and gid not in used:
            m[sid] = gid
            used.add(gid)
    return m


def compare(gen, smp):
    nm = match_nodes(gen, smp)
    rm = match_regions(gen, smp)
    ent = dict(nm)
    ent.update(rm)
    ent[smp["onprem"]["id"]] = gen["onprem"]["id"]
    ent[smp["globe"].get("id", "www")] = gen["globe"].get("id", "www")
    for a in smp["org"]["accounts"]:
        ent.setdefault(a["id"], a["id"])
    gedges = {}
    for e in gen["edges"]:
        gedges.setdefault((e["kind"], e["from"], e["to"]), []).append(e["id"])
    em = {}
    for e in smp["edges"]:
        f, t = ent.get(e["from"]), ent.get(e["to"])
        free = [g for key in ((e["kind"], f, t), (e["kind"], t, f)) for g in gedges.get(key, []) if g not in em.values()]
        if not free:   # same endpoints, different kind
            free = [g for (k, a, b), gs in sorted(gedges.items()) if {a, b} == {f, t} for g in gs if g not in em.values()]
        if free:
            em[e["id"]] = free[0]
    fm = {f["id"]: f["id"] for f in smp["findings"] if any(g["id"] == f["id"] for g in gen["findings"])}
    pm = {}
    for p in smp["paths"]:
        st = {ent.get(s) for s in p["steps"]}
        best = None
        for q in gen["paths"]:
            j = len(st & set(q["steps"])) / max(1, len(st | set(q["steps"])))
            if q["steps"][0] == ent.get(p["steps"][0]) and (best is None or j > best[0]):
                best = (j, q["id"])
        if best and best[0] >= 0.5:
            pm[p["id"]] = best[1]
    dm = {}
    for d in smp["decisions"]:
        for q in gen["decisions"]:
            if q["verdict"] == d["verdict"] and q.get("action") == d.get("action"):
                dm[d["id"]] = q["id"]
    rowm = {}
    for r in smp["matrix"]["rows"]:
        for q in gen["matrix"]["rows"]:
            if q["ref"] == ent.get(r["ref"]):
                rowm[r["id"]] = q["id"]
    colm = {}
    for c in smp["matrix"]["cols"]:
        for q in gen["matrix"]["cols"]:
            if q["ref"] == ent.get(c["ref"]):
                colm[c["id"]] = q["id"]
    return {"nodes": nm, "regions": rm, "edges": em, "findings": fm, "paths": pm, "decisions": dm, "rows": rowm, "cols": colm}


def report(gen, smp, mp):
    sections = [("nodes", smp["nodes"], gen["nodes"]), ("regions", smp["globe"]["regions"], gen["globe"]["regions"]),
                ("edges", smp["edges"], gen["edges"]), ("findings", smp["findings"], gen["findings"]),
                ("paths", smp["paths"], gen["paths"]), ("decisions", smp["decisions"], gen["decisions"]),
                ("matrix rows", smp["matrix"]["rows"], gen["matrix"]["rows"]), ("matrix cols", smp["matrix"]["cols"], gen["matrix"]["cols"])]
    keys = {"matrix rows": "rows", "matrix cols": "cols"}
    out = {}
    lines = [f"{'section':<12} {'sample':>6} {'generated':>9} {'both':>5} {'missing':>8} {'extra':>6}"]
    for name, s, g in sections:
        m = mp[keys.get(name, name)]
        both = len(m)
        missing = [x["id"] for x in s if x["id"] not in m]
        extra = [x["id"] for x in g if x["id"] not in set(m.values())]
        out[name] = {"sample": len(s), "generated": len(g), "both": both, "missing": missing, "extra": extra}
        lines.append(f"{name:<12} {len(s):>6} {len(g):>9} {both:>5} {len(missing):>8} {len(extra):>6}")
    cells_s = {(c["row"], c["col"]): c for c in smp["matrix"]["cells"] if c["verdict"] != "none"}
    cells_g = {(c["row"], c["col"]): c for c in gen["matrix"]["cells"] if c["verdict"] != "none"}
    hit = sum(1 for (r, c), x in cells_s.items() if (mp["rows"].get(r), mp["cols"].get(c)) in cells_g)
    same = sum(1 for (r, c), x in cells_s.items() if cells_g.get((mp["rows"].get(r), mp["cols"].get(c)), {}).get("verdict") == x["verdict"])
    out["cells"] = {"sample_nonempty": len(cells_s), "generated_nonempty": len(cells_g), "present_in_both": hit, "same_verdict": same}
    lines.append(f"{'cells≠none':<12} {len(cells_s):>6} {len(cells_g):>9} {hit:>5}   same verdict: {same}")
    return out, "\n".join(lines)


def main(argv):
    args = [a for i, a in enumerate(argv) if not a.startswith("--") and not (i and argv[i - 1] == "--json")]
    gen = json.loads(Path(args[0]).read_text())
    smp = json.loads(Path(args[1] if len(args) > 1 else POC / "sample" / "view.json").read_text())
    mp = compare(gen, smp)
    out, text = report(gen, smp, mp)
    print(text)
    for name in ("nodes", "regions", "edges", "findings", "paths"):
        print(f"\n{name} missing (sample only): {', '.join(out[name]['missing']) or '-'}")
        print(f"{name} extra (generated only): {', '.join(out[name]['extra']) or '-'}")
    if "--json" in argv:
        Path(argv[argv.index("--json") + 1]).write_text(json.dumps({"map": mp, "report": out}, indent=1, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
