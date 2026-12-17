"""Cron entry point (links.md §4): a nightly full scan plus the feed between scans. cloudmap never creates trails, Config
rules or EventBridge targets; the feed only reads what the customer already has.

    python -m cloudmap.scan.continuous.scheduler full --catalog DIR <scan flags>   # scan, ingest, reconcile the feed
    python -m cloudmap.scan.continuous.scheduler feed --catalog DIR <scan flags>   # LookupEvents, re-collect what changed

`feed` writes its re-collected scopes as small sealed inventories under DIR/recollect/ (never as catalog snapshots: they are
partial). Every full scan is diffed against the last snapshot; a change the feed did not announce is `missed_by_change_feed`.
The org-trail source runs first (`changefeed.org_trail_via_scan`); LookupEvents is the fallback when it is incomplete.
"""
from __future__ import annotations

import argparse
import dataclasses
import datetime as dt
import json
import shutil
import sys
import tempfile
from pathlib import Path

from ..collectors.base import make_gap
from ..store.diff import diff
from ..store.output import encrypted_path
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


def _clean_types(rows, acct, region, types) -> set:
    """Types of `types` whose collection in the re-collect scan finished clean (its collection_attempt rows, read in memory:
    the sealed file may be encrypted). No row: not collected, so not clean."""
    st = {}
    for r in rows:
        if r["account_id"] == acct and r["region"] in (region, "global"):
            st.setdefault(r["resource_type"], []).append(r["status"])
    return {t for t in types if st.get(t) and set(st[t]) <= {"ok", "ok_empty"}}


def recollect_scan(opts, out_dir: Path):
    """Re-collect the touched (account, Region, type) scopes through the normal engine and collectors. Returns the scopes
    that could not be re-collected cleanly: the caller marks them stale; nothing already known is ever dropped."""
    from ..collectors.base import load_collectors
    from ..engine.scan import run_scan
    cols = load_collectors()

    def go(scopes):
        by, stale = {}, []
        for acct, region, rtype in scopes:
            by.setdefault((acct, region), set()).add(rtype)
        for (acct, region), types in sorted(by.items()):
            out_dir.mkdir(parents=True, exist_ok=True)
            out = out_dir / f"{acct}-{region}.cmap.sqlite"
            (encrypted_path(out) if opts.encrypt_to else out).unlink(missing_ok=True)   # an older file must not pass for this run
            work = tempfile.mkdtemp(prefix="cmap-recollect-")      # fresh work DB: never replay an earlier run's answers
            res = {}
            try:
                code, res = run_scan(dataclasses.replace(opts, out=str(out), work=f"{work}/w", resume=False, accounts=[acct],
                                                       regions=[region], collectors=[], sweeps=[], plan=False,
                                                       extra_collectors=[c for c in cols if getattr(c, "type", None) in types]))
            except Exception:  # noqa: BLE001
                code = 1
            finally:
                shutil.rmtree(work, ignore_errors=True)
            s = res.get("scan")
            rows = (getattr(s, "coverage", None) or {}).get("collection_attempt", [])
            ok = _clean_types(rows, acct, region, types) if code == 0 else set()
            stale += [(acct, region, t) for t in sorted(types - ok)]
        return stale
    return go


def history_targets(cat, base: str) -> dict:
    """Every resource of the base snapshot, by (account, Region): where Config might hold history for it."""
    from urllib.parse import unquote
    out = {}
    for uid, acct, region, rtype in cat.con.execute("SELECT uid, account, region, rtype FROM member WHERE scan_id=? ORDER BY uid", (base,)):
        out.setdefault((acct, region if region != "global" else "us-east-1"), []).append((rtype, unquote(uid.split("|")[-1])))
    return out


def main(argv=None) -> int:
    from .. import cli
    from ..engine.scan import ScanOptions, run_scan
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = argparse.ArgumentParser(prog="cloudmap.scan.continuous.scheduler")
    ap.add_argument("mode", choices=["full", "feed"])
    ap.add_argument("--catalog")
    try:
        a, rest = ap.parse_known_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    cat = Catalog(a.catalog)
    try:
        if a.mode == "full":
            prev = cat.resolve("latest") if cat.list() else None
            rc = cli.main(["scan", *rest])
            sa = cli.build_parser().parse_args(["scan", *rest])
            out = sa.out
            if out and sa.encrypt_to:
                print(f"cloudmap: {encrypted_path(out)} is encrypted: not added to the catalog and not reconciled "
                      f"(the catalog reads plaintext inventories)", file=sys.stderr)
            elif out and Path(out).is_file():
                new = cat.add(out)
                if prev and prev != new:
                    print(json.dumps({"reconcile": {k: v for k, v in reconcile(cat, prev, new).items() if k != "gaps"}}))
            return rc
        try:
            s = cli.build_parser().parse_args(["scan", "--out", "unused", *rest])
        except SystemExit:
            return 2
        kw = {f.name: getattr(s, f.name) for f in dataclasses.fields(ScanOptions) if hasattr(s, f.name)}
        for k in ("roles", "regions", "accounts"):
            kw[k] = cli._csv(kw.get(k)) or ([] if k == "roles" else None)
        kw.update(out=str(Path(cat.con.execute("PRAGMA database_list").fetchone()[2]).parent / "feed.cmap.sqlite"),
                  argv=["cloudmap", "feed", *rest], deep=sorted(set(s.deep)), progress=False, collectors=[])
        opts = ScanOptions(**kw)
        if not cat.list():
            print("cloudmap: feed needs a full scan in the catalog first", file=sys.stderr)
            return 2
        base = cat.resolve("latest")
        since = dt.datetime.fromisoformat(cat.con.execute("SELECT started_at FROM snapshot WHERE scan_id=?", (base,)).fetchone()[0]
                                      .replace("Z", "+00:00"))
        now = dt.datetime.now(dt.timezone.utc)
        res = changefeed.run_feed(cat, org_trail=lambda: changefeed.org_trail_via_scan(opts, since, now),
                                  lookup=lambda: changefeed.lookup_via_scan(opts),
                                  config_history=lambda: changefeed.config_via_scan(opts, history_targets(cat, base), since),
                                  recollect=recollect_scan(opts, Path(cat.con.execute("PRAGMA database_list").fetchone()[2]).parent / "recollect"))
        print(json.dumps(res, sort_keys=True, default=str))
        return 0
    finally:
        cat.close()


if __name__ == "__main__":
    sys.exit(main())
