"""Snapshot catalog (links.md §3). Outside the sealed file: ingesting a sealed inventory never writes to it.

catalog.sqlite holds, per snapshot, a manifest (uid -> body sha) plus the coverage rows the diff needs; bodies are
content-addressed by the SHA-256 of their canonical JSON (`object`), so an unchanged resource costs nothing in a new
snapshot. Known-good marks live in `mark`, never in the sealed file.

    cloudmap snapshot add FILE | list | mark REF [--note T] | unmark REF      cloudmap diff A B [--json]
REF: a sealed .cmap.sqlite path (ingested on use), a scan id (or prefix), `known-good` (latest marked) or `latest`.
Common flag: --catalog DIR (default $CMAP_CATALOG, else ./cloudmap-catalog).
"""
from __future__ import annotations

import datetime as _dt
import json
import os
import sqlite3
import zlib
from pathlib import Path

from .writer import canon

SCHEMA = """
CREATE TABLE IF NOT EXISTS object (sha TEXT PRIMARY KEY, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS snapshot (scan_id TEXT PRIMARY KEY, org_id TEXT, started_at TEXT, status TEXT,
  content_sha256 TEXT, fp_key_id TEXT, volatile TEXT, source_path TEXT, added_at TEXT);
CREATE TABLE IF NOT EXISTS member (scan_id TEXT, uid TEXT, sha TEXT, stable TEXT, rtype TEXT, account TEXT, region TEXT,
  capture_status TEXT, PRIMARY KEY (scan_id, uid));
CREATE TABLE IF NOT EXISTS attempt (scan_id TEXT, account TEXT, region TEXT, rtype TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS gap (scan_id TEXT, kind TEXT, subject TEXT, account TEXT, region TEXT, rtype TEXT);
CREATE TABLE IF NOT EXISTS stale (base TEXT, account TEXT, region TEXT, rtype TEXT, PRIMARY KEY (base, account, region, rtype));
CREATE TABLE IF NOT EXISTS mark (scan_id TEXT PRIMARY KEY, note TEXT, marked_at TEXT);
CREATE TABLE IF NOT EXISTS feed (base TEXT, event_id TEXT, account TEXT, region TEXT, rtype TEXT, PRIMARY KEY (base, event_id, rtype));
"""


def _now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Catalog:
    def __init__(self, directory=None):
        d = Path(directory or os.environ.get("CMAP_CATALOG") or "cloudmap-catalog")
        old = os.umask(0o077)           # every resource body lives here: 0700 / 0600, like the inventory
        try:
            d.mkdir(parents=True, exist_ok=True)
            self.con = sqlite3.connect(d / "catalog.sqlite")
            self.con.executescript(SCHEMA)
        finally:
            os.umask(old)

    def close(self):
        self.con.close()

    # ---------------------------------------------------------------- ingest
    def add(self, inv_path) -> str:
        """Ingest a sealed inventory (read-only); idempotent. Returns the scan id."""
        src = sqlite3.connect(f"file:{Path(inv_path).resolve()}?mode=ro&immutable=1", uri=True)
        try:
            meta = dict(src.execute("SELECT key, value FROM meta"))
            sid = meta["scan_id"]
            if self.con.execute("SELECT 1 FROM snapshot WHERE scan_id=?", (sid,)).fetchone():
                return sid
            org, started, status = src.execute("SELECT org_id, started_at, status FROM scan").fetchone()
            vol = {r[0]: json.loads(r[1]) for r in src.execute("SELECT resource_type, volatile_pointers FROM type_map")
                   if json.loads(r[1])}
            c = self.con
            with c:
                for uid, rt, acct, reg, cs, cfg, supp, tags, stable in src.execute(
                        "SELECT uid, resource_type, account_id, region, capture_status, configuration, supplementary, "
                        "tags, stable_sha256 FROM resource ORDER BY uid"):
                    whole = {"configuration": json.loads(cfg) if cfg else None, "supplementary": json.loads(supp),
                             "tags": json.loads(tags) if tags else None}
                    sha = canon.sha256_hex(whole)
                    c.execute("INSERT OR IGNORE INTO object VALUES (?,?)", (sha, zlib.compress(canon.dumps(whole).encode())))
                    c.execute("INSERT INTO member VALUES (?,?,?,?,?,?,?,?)", (sid, uid, sha, stable, rt, acct, reg, cs))
                c.executemany("INSERT INTO attempt VALUES (?,?,?,?,?)",
                              [(sid, *r) for r in src.execute("SELECT account_id, region, resource_type, status FROM collection_attempt")])
                for kind, subj, acct, reg, rt, det in src.execute(
                        "SELECT kind, subject, account_id, region, resource_type, detail FROM gap"):
                    kind = (json.loads(det).get("gap_kind") if det else None) or kind   # writer stores new kinds as schema ones
                    c.execute("INSERT INTO gap VALUES (?,?,?,?,?,?)", (sid, kind, subj, acct, reg, rt))
                c.execute("INSERT INTO snapshot VALUES (?,?,?,?,?,?,?,?,?)",
                          (sid, org, started, status, meta.get("content_sha256"), meta.get("fp_key_id"),
                           canon.dumps(vol), str(inv_path), _now()))
            return sid
        finally:
            src.close()

    # ---------------------------------------------------------------- marks / lookup
    def resolve(self, ref: str) -> str:
        if Path(ref).is_file():
            return self.add(ref)
        q = {"known-good": "SELECT s.scan_id FROM snapshot s JOIN mark m USING (scan_id) ORDER BY s.started_at DESC, s.scan_id LIMIT 1",
             "latest": "SELECT scan_id FROM snapshot ORDER BY started_at DESC, scan_id LIMIT 1"}.get(ref)
        rows = self.con.execute(q).fetchall() if q else self.con.execute(
            "SELECT scan_id FROM snapshot WHERE scan_id LIKE ? ORDER BY scan_id", (ref + "%",)).fetchall()
        if len(rows) != 1 or not ref:
            raise KeyError(f"snapshot {ref!r}: {'no match' if not rows else 'ambiguous'}")
        return rows[0][0]

    def mark(self, ref: str, note: str = "") -> str:
        sid = self.resolve(ref)
        with self.con:
            self.con.execute("INSERT OR REPLACE INTO mark VALUES (?,?,?)", (sid, note, _now()))
        return sid

    def unmark(self, ref: str) -> str:
        sid = self.resolve(ref)
        with self.con:
            self.con.execute("DELETE FROM mark WHERE scan_id=?", (sid,))
        return sid

    def list(self) -> list[dict]:
        return [dict(zip(("scan_id", "org_id", "started_at", "status", "resources", "known_good", "note"), r)) for r in
                self.con.execute("SELECT s.scan_id, s.org_id, s.started_at, s.status, "
                                 "(SELECT count(*) FROM member m WHERE m.scan_id = s.scan_id), m.scan_id IS NOT NULL, m.note "
                                 "FROM snapshot s LEFT JOIN mark m USING (scan_id) ORDER BY s.started_at, s.scan_id")]

    def body(self, sha: str) -> dict:
        return json.loads(zlib.decompress(self.con.execute("SELECT data FROM object WHERE sha=?", (sha,)).fetchone()[0]))


# -------------------------------------------------------------------- CLI
def add_parsers(sub) -> None:
    def cat(p):
        p.add_argument("--catalog", help="catalog directory (default $CMAP_CATALOG or ./cloudmap-catalog)")
        return p
    sp = sub.add_parser("snapshot", help="snapshot catalog: add, list, mark, unmark")
    sp.add_argument("action", choices=["add", "list", "mark", "unmark"])
    sp.add_argument("ref", nargs="?")
    sp.add_argument("--note", default="")
    sp.add_argument("--json", action="store_true")
    cat(sp)
    dp = cat(sub.add_parser("diff", help="compare two snapshots (coverage-aware)"))
    dp.add_argument("a")
    dp.add_argument("b")
    dp.add_argument("--json", action="store_true")


def run_cli(a) -> int:
    import sys
    cat = Catalog(a.catalog)
    try:
        if a.cmd == "diff":
            from .diff import diff, render
            d = diff(cat, cat.resolve(a.a), cat.resolve(a.b))
            print(json.dumps(d, sort_keys=True) if a.json else render(d))
            return 0
        if a.action == "list":
            rows = cat.list()
            print(json.dumps(rows) if a.json else "\n".join(
                f"{r['scan_id']}\t{r['started_at']}\t{r['status']}\t{r['resources']}\t{'known-good' if r['known_good'] else '-'}\t{r['note'] or ''}"
                for r in rows))
            return 0
        if not a.ref:
            print(f"cloudmap: snapshot {a.action} needs a file or scan id", file=sys.stderr)
            return 2
        sid = {"add": lambda: cat.add(a.ref), "mark": lambda: cat.mark(a.ref, a.note), "unmark": lambda: cat.unmark(a.ref)}[a.action]()
        print(sid)
        return 0
    except (KeyError, FileNotFoundError, sqlite3.Error) as e:
        print(f"cloudmap: {e}", file=sys.stderr)
        return 2
    finally:
        cat.close()
