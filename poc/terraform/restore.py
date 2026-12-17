"""Restore mode: configuration from the GOOD scan, import ids from the CURRENT scan, plus restore_diff.md/json.

    tfgen.py --mode restore --good GOOD.sqlite --current CURRENT.sqlite -o OUT

Matching is by stable identity: the inventory uid (type|partition|account|region|id), else (type, account, region,
Name). A GOOD block is imported with the id the CURRENT scan reports for the same object/part; a block whose object is
gone from CURRENT is created. Objects only in CURRENT are listed (never destroyed automatically), with a suggested
cleanup file. The plan then shows exactly the revert: in-place updates for modified objects, creates for deleted ones.
"""
from __future__ import annotations

import json

from mappings.hcl import render_file
from mappings.core import Block, Attr, Raw

JSON_STRING_KEYS = {"Policy", "PolicyDocument", "Content", "AssumeRolePolicyDocument"}


def _flatten(v, base, out):
    if isinstance(v, str) and base.rsplit("/", 1)[-1] in JSON_STRING_KEYS:
        try:
            v = json.loads(v)
        except ValueError:
            pass
    if isinstance(v, dict):
        if not v:
            out[base] = {}
        for k in sorted(v):
            _flatten(v[k], f"{base}/{k.replace('~', '~0').replace('/', '~1')}", out)
    elif isinstance(v, list):
        if not v:
            out[base] = []
        for i, x in enumerate(v):
            _flatten(x, f"{base}/{i}", out)
    else:
        out[base] = v
    return out


def _view(r, volatile):
    out = {}
    for col in ("configuration", "supplementary", "tags"):
        _flatten(r.get(col), "/" + col, out)
    return {k: v for k, v in out.items() if not any(k == p or k.startswith(p + "/") for p in volatile)}


def _key(r):
    return (r["resource_type"], r["account_id"], r["region"], r.get("name"))


def plan_restore(gg, gc):
    """Wire CURRENT import ids into the GOOD generator; return the diff document."""
    cur_rows = {r["uid"]: r for r in gc.rows}
    by_key = {}
    for r in gc.rows:
        if r.get("name"):
            by_key.setdefault(_key(r), r["uid"])
    match = {}
    for r in gg.rows:
        if r["uid"] in cur_rows:
            match[r["uid"]] = r["uid"]
        elif r.get("name") and _key(r) in by_key:
            match[r["uid"]] = by_key[_key(r)]
        else:
            match[r["uid"]] = None
    cur_blocks = {}
    for b in gc._all_blocks():
        cur_blocks[(b.uid, b.tf_type, b.part)] = b
    gg.restore_match = match
    gg.restore_blocks = cur_blocks
    try:
        tm = gg.inv.type_map()
    except Exception:
        tm = {}
    changes = []
    matched_cur = {u for u in match.values() if u}
    for r in sorted(gg.rows, key=lambda x: x["uid"]):
        cu = match[r["uid"]]
        vol = set((tm.get(r["resource_type"]) or {}).get("volatile_pointers") or [])
        if cu is None:
            changes.append({"uid": r["uid"], "change": "deleted", "resource_type": r["resource_type"],
                            "name": r.get("name"), "fields": []})
            continue
        a, b = _view(r, vol), _view(cur_rows[cu], vol)
        fields = []
        for k in sorted(set(a) | set(b)):
            if a.get(k, "\0absent") != b.get(k, "\0absent"):
                fields.append({"pointer": k, "good": a.get(k), "current": b.get(k),
                               "kind": "removed" if k not in b else "added" if k not in a else "changed"})
        if fields or cu != r["uid"]:
            changes.append({"uid": r["uid"], "current_uid": cu, "change": "modified", "resource_type": r["resource_type"],
                            "name": r.get("name"), "fields": fields})
    for u in sorted(set(cur_rows) - matched_cur):
        r = cur_rows[u]
        changes.append({"uid": u, "change": "added", "resource_type": r["resource_type"], "name": r.get("name"),
                        "fields": []})
    return {"good_scan": gg.scan.get("scan_id"), "current_scan": gc.scan.get("scan_id"), "changes": changes}


def import_for(gg, b):
    cu = gg.restore_match.get(b.uid)
    if cu is None:
        return None
    return gg.restore_blocks.get((cu, b.tf_type, b.part))


def render_restore(gg, gc, diff):
    files = {}
    eff = []
    for b in gg._all_blocks():
        if b.kind != "resource":
            continue
        cb = import_for(gg, b)
        eff.append((b, "import" if cb is not None and (cb.import_id is not None or cb.import_identity is not None)
                    else "in_place" if b.no_import else "create"))
    creates = sorted(f"{gg.modules[b.module].path}:{b.address}" for b, a in eff if a == "create")
    by_uid = {}
    for b, a in eff:
        by_uid.setdefault(b.uid, []).append((f"{gg.modules[b.module].path}:{b.address}", a))
    for c in diff["changes"]:
        c["terraform"] = sorted(by_uid.get(c["uid"], []))
    diff["creates"] = creates
    diff["summary"] = {k: sum(1 for c in diff["changes"] if c["change"] == k) for k in ("modified", "deleted", "added")}
    files["restore_diff.json"] = json.dumps(diff, indent=1, sort_keys=True, default=str) + "\n"
    L = ["# Restore diff", "", f"GOOD scan `{diff['good_scan']}` (configuration) vs CURRENT scan `{diff['current_scan']}` "
         "(import ids). `terraform plan` on this tree shows exactly the revert below.", "",
         "| change | resources |", "|---|---:|"]
    for k, v in diff["summary"].items():
        L.append(f"| {k} | {v} |")
    L += ["", "Resources Terraform will CREATE (gone since GOOD): " + (", ".join(f"`{x}`" for x in creates) or "none"), ""]
    for c in diff["changes"]:
        L.append(f"## {c['change']}: `{c['uid']}`" + (f" ({c['name']})" if c.get("name") else ""))
        if c["change"] == "deleted":
            L.append("- deleted since GOOD: Terraform creates it again: " +
                     ", ".join(f"`{a}` ({x})" for a, x in c["terraform"]))
        elif c["change"] == "added":
            L.append("- added since GOOD (unknown to the GOOD configuration): NOT managed, never destroyed "
                     "automatically. To remove it with Terraform, see `restore_cleanup.tf.example`.")
        else:
            L.append("- Terraform: " + ", ".join(f"`{a}` ({x})" for a, x in c["terraform"]) +
                     "; values below go from CURRENT back to GOOD")
            for f in c["fields"]:
                L.append(f"  - `{f['pointer']}` {f['kind']}: current `{json.dumps(f['current'])}` -> good "
                         f"`{json.dumps(f['good'])}`")
        L.append("")
    files["restore_diff.md"] = "\n".join(L)
    # cleanup suggestion for added objects: import them, then delete the blocks and apply to destroy
    added = {c["uid"] for c in diff["changes"] if c["change"] == "added"}
    blocks = [b for b in gc._all_blocks() if b.uid in added and b.kind == "resource"]
    if blocks:
        body = []
        for b in sorted(blocks, key=lambda b: b.address):
            rb = gc._resource_block(b)
            body.append(rb)
            ib = gc.import_block(b)
            if ib is not None:
                body.append(ib)
        text = render_file(body, ("Objects that exist now but not in the GOOD scan (ClickOps additions).",
                                  "Optional cleanup: copy into the module of the same account/region, apply (imports "
                                  "them), then delete these blocks and apply again (destroys them).",
                                  "Never applied automatically."))
        files["restore_cleanup.tf.example"] = text
    return files
