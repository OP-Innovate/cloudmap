"""SQLite work queue / response cache (the working DB of one scan; never the sealed inventory).

Every unit of work is (account, region, service, operation, canonical params). A unit is idempotent: its
redacted result (or classified error) is committed in one transaction, so a crash or Ctrl-C loses at most the
units in flight. The scan is a deterministic function of this cache: `--resume` re-runs the whole pipeline and
every unit already committed is answered from here instead of AWS, which is why a resumed scan produces the same
inventory as an uninterrupted one. Prototype: SP/build/scan-core/exp/resume_proto.py.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import zlib
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS run_meta (key TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS unit (
  ukey        TEXT NOT NULL PRIMARY KEY,         -- sha256 of (account, region, service, op, params)
  account_id  TEXT NOT NULL,
  region      TEXT NOT NULL,                     -- inventory region label ('global' for global endpoints)
  call_region TEXT NOT NULL,                     -- client region actually used
  service     TEXT NOT NULL,
  operation   TEXT NOT NULL,
  params      TEXT NOT NULL,                     -- canonical, redacted
  collector   TEXT NOT NULL,
  state       TEXT NOT NULL CHECK (state IN ('done','skipped')),
  outcome     TEXT NOT NULL,                     -- ok | denied | throttled | not_enabled | opted_out | unavailable | not_found | invalid | error | skipped
  body_sha256 TEXT REFERENCES blob(sha256),
  error_code  TEXT,
  error_message TEXT,
  attempts    TEXT NOT NULL DEFAULT '[]',        -- json list: one entry per principal tried
  pages       INTEGER NOT NULL DEFAULT 0,
  seq         INTEGER NOT NULL                   -- commit order (diagnostics only; never used for output order)
) STRICT;
CREATE TABLE IF NOT EXISTS blob (sha256 TEXT NOT NULL PRIMARY KEY, raw_len INTEGER NOT NULL, z BLOB NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS stage (name TEXT NOT NULL PRIMARY KEY, status TEXT NOT NULL, detail TEXT) STRICT;
"""


def canon_dumps(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def unit_key(account: str, region: str, service: str, op: str, params_canon: str) -> str:
    return hashlib.sha256("\x1f".join((account, region, service, op, params_canon)).encode()).hexdigest()


class WorkQueue:
    def __init__(self, path: str | Path, resume: bool = False):
        self.path = Path(path)
        if self.path.exists() and not resume:
            for suf in ("", "-wal", "-shm"):
                p = Path(str(self.path) + suf)
                if p.exists():
                    p.unlink()
        self.db = sqlite3.connect(str(self.path), isolation_level=None, check_same_thread=False)
        for p in ("journal_mode=WAL", "synchronous=NORMAL", "foreign_keys=ON", "secure_delete=ON"):
            self.db.execute(f"PRAGMA {p}")
        self.db.executescript(SCHEMA)
        self.lock = threading.RLock()
        self._seq = (self.db.execute("SELECT coalesce(max(seq), 0) FROM unit").fetchone()[0])
        self.hits = 0
        self.misses = 0

    # ---- meta
    def get_meta(self, key: str, default=None):
        with self.lock:
            r = self.db.execute("SELECT value FROM run_meta WHERE key = ?", (key,)).fetchone()
        return r[0] if r else default

    def set_meta(self, key: str, value: str) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO run_meta(key, value) VALUES (?, ?)", (key, value))

    def stage(self, name: str, status: str, detail=None) -> None:
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO stage(name, status, detail) VALUES (?, ?, ?)",
                            (name, status, canon_dumps(detail) if detail is not None else None))

    # ---- units
    def lookup(self, ukey: str) -> dict | None:
        with self.lock:
            r = self.db.execute("SELECT ukey, account_id, region, call_region, service, operation, params, collector, state, "
                                "outcome, body_sha256, error_code, error_message, attempts, pages FROM unit WHERE ukey = ?",
                                (ukey,)).fetchone()
            if not r:
                self.misses += 1
                return None
            self.hits += 1
            d = dict(zip(("ukey", "account_id", "region", "call_region", "service", "operation", "params", "collector",
                          "state", "outcome", "body_sha256", "error_code", "error_message", "attempts", "pages"), r))
            d["attempts"] = json.loads(d["attempts"])
            d["body"] = self.get_blob(d["body_sha256"]) if d["body_sha256"] else None
            return d

    def get_blob(self, sha: str):
        r = self.db.execute("SELECT z FROM blob WHERE sha256 = ?", (sha,)).fetchone()
        return json.loads(zlib.decompress(r[0]).decode("utf-8", "surrogatepass")) if r else None

    def commit_unit(self, u: dict) -> None:
        """u: ukey, account_id, region, call_region, service, operation, params, collector, state, outcome,
        body (redacted JSON value or None), error_code, error_message, attempts (list), pages."""
        body_sha = None
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                if u.get("body") is not None:
                    raw = canon_dumps(u["body"]).encode("utf-8", "surrogatepass")
                    body_sha = hashlib.sha256(raw).hexdigest()
                    self.db.execute("INSERT OR IGNORE INTO blob(sha256, raw_len, z) VALUES (?, ?, ?)",
                                    (body_sha, len(raw), zlib.compress(raw, 6)))
                self._seq += 1
                self.db.execute(
                    "INSERT OR REPLACE INTO unit(ukey, account_id, region, call_region, service, operation, params, collector,"
                    " state, outcome, body_sha256, error_code, error_message, attempts, pages, seq)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (u["ukey"], u["account_id"], u["region"], u["call_region"], u["service"], u["operation"], u["params"],
                     u["collector"], u["state"], u["outcome"], body_sha, u.get("error_code"), u.get("error_message"),
                     canon_dumps(u.get("attempts") or []), int(u.get("pages") or 0), self._seq))
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise

    def count(self) -> int:
        with self.lock:
            return self.db.execute("SELECT count(*) FROM unit").fetchone()[0]

    def close(self) -> None:
        with self.lock:
            try:
                self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            self.db.close()
