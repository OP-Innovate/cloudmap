"""Cron entry point (links.md §4): a nightly full scan plus the feed between scans. cloudmap never creates trails, Config
rules or EventBridge targets; the feed only reads what the customer already has.

    python -m cloudmap.scan.continuous.scheduler full --catalog DIR <scan flags>   # scan, ingest, reconcile the feed
    python -m cloudmap.scan.continuous.scheduler feed --catalog DIR <scan flags>   # LookupEvents, re-collect what changed

`feed` writes its re-collected scopes as small sealed inventories under DIR/recollect/ (never as catalog snapshots: they are
partial). Every full scan is diffed against the last snapshot; a change the feed did not announce is `missed_by_change_feed`.
The org-trail source needs a fetch function wired by the caller (`run_feed(org_trail=...)`).
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from ..collectors.base import make_gap
from ..store.diff import diff
from ..store.snapshots import Catalog
from . import changefeed


def reconcile(cat, a: str, b: str) -> dict:
    """Diff the last snapshot `a` (+ what the feed announced since) against the full scan `b`. A changed, added or removed
    resource whose (account, Region, type) the feed never announced is `missed_by_change_feed`. Resources in a coverage
    gap of b are `unknown`, not missed."""
    d = diff(cat, a, b)
    seen = cat.con.execute("SELECT account, region, rtype FROM feed WHERE base=?", (a,)).fetchall()
    rows = {u: r for u, *r in cat.con.execute("SELECT uid, account, region, rtype FROM member WHERE scan_id IN (?, ?) ORDER BY scan_id DESC",
                                              (a, b))}
    changed = sorted(set(d["added"]) | set(d["removed"]) | {c["uid"] for c in d["changed"]})
    def announced(u):
        acct, region, rtype = rows[u]
        return any(fa == acct and ft == rtype and (region == "global" or fr == region) for fa, fr, ft in seen)

    missed = [u for u in changed if not announced(u)]
    return {"changes": len(changed), "announced": len(changed) - len(missed), "unknown": len(d["unknown"]),
            "gaps": [make_gap("missed_by_change_feed", u, account=rows[u][0], region=rows[u][1], rtype=rows[u][2],
                              severity="minor", detail={"base": a, "scan": b}) for u in missed]}


def recollect_scan(opts, out_dir: Path):
    """Re-collect the touched (account, Region, type) scopes through the normal engine and collectors."""
    from ..collectors.base import load_collectors
    from ..engine.scan import run_scan
    cols = load_collectors()

    def go(scopes):
        by = {}
        for acct, region, rtype in scopes:
            by.setdefault((acct, region), set()).add(rtype)
        for (acct, region), types in sorted(by.items()):
            out_dir.mkdir(parents=True, exist_ok=True)
            run_scan(dataclasses.replace(opts, out=str(out_dir / f"{acct}-{region}.cmap.sqlite"), work=None, accounts=[acct],
                                         regions=[region], collectors=[], sweeps=[],
                                         extra_collectors=[c for c in cols if getattr(c, "type", None) in types]))
    return go


def main(argv=None) -> int:
    from .. import cli
    from ..engine.scan import ScanOptions, run_scan
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="cloudmap.scan.continuous.scheduler")
    ap.add_argument("mode", choices=["full", "feed"])
    ap.add_argument("--catalog")
    a, rest = ap.parse_known_args(argv)
    cat = Catalog(a.catalog)
    try:
        if a.mode == "full":
            prev = cat.resolve("latest") if cat.list() else None
            rc = cli.main(["scan", *rest])
            out = cli.build_parser().parse_args(["scan", *rest]).out
            if out and Path(out).is_file():
                new = cat.add(out)
                if prev and prev != new:
                    print(json.dumps({"reconcile": {k: v for k, v in reconcile(cat, prev, new).items() if k != "gaps"}}))
            return rc
        s = cli.build_parser().parse_args(["scan", "--out", "unused", *rest])
        kw = {f.name: getattr(s, f.name) for f in dataclasses.fields(ScanOptions) if hasattr(s, f.name)}
        for k in ("roles", "regions", "accounts"):
            kw[k] = cli._csv(kw.get(k)) or ([] if k == "roles" else None)
        kw.update(argv=["cloudmap", "feed", *rest], deep=sorted(set(s.deep)), progress=False, collectors=[])
        opts = ScanOptions(**kw)
        if not cat.list():
            print("cloudmap: feed needs a full scan in the catalog first", file=sys.stderr)
            return 2
        res = changefeed.run_feed(cat, lookup=lambda: changefeed.lookup_via_scan(opts),
                                  recollect=recollect_scan(opts, Path(cat.con.execute("PRAGMA database_list").fetchone()[2]).parent / "recollect"))
        print(json.dumps({k: v for k, v in res.items() if k != "gaps"}, sort_keys=True, default=str))
        return 0
    finally:
        cat.close()


if __name__ == "__main__":
    sys.exit(main())
