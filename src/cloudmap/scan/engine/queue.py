"""SQLite work queue / response cache (the working DB of one scan; never the sealed inventory).

Every unit of work is (account, region, service, operation, canonical params). A unit is idempotent: its
redacted result (or classified error) is committed in one transaction, so a crash or Ctrl-C loses at most the
units in flight. The scan is a deterministic function of this cache: `--resume` re-runs the whole pipeline and
every unit already committed is answered from here instead of AWS, which is why a resumed scan produces the same
inventory as an uninterrupted one. Prototype: SP/build/scan-core/exp/resume_proto.py.

W1: one supervised writer thread owns every write (group commit, one transaction per batch, a savepoint per job).
Workers hand it a job and wait for it to be durable. If the writer dies (or stalls past `stall_s`), every waiter
gets WriterDied at once and the scan stops: the work DB keeps every unit committed so far, so `--resume` continues
from there. Nothing ever waits forever. Reads use a second connection (WAL readers never block the writer).
"""
from __future__ import annotations

import hashlib
import json
import os
import queue as _queue
import sqlite3
import threading
import time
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
PRAGMAS = ("journal_mode=WAL", "synchronous=NORMAL", "foreign_keys=ON", "secure_delete=ON", "busy_timeout=10000")
FILE_MODE = 0o600


class WriterDied(BaseException):
    """The work-DB writer thread died or stalled: the scan must stop (resumable). A BaseException so no
    `except Exception` on the way up can mistake it for a per-call failure and carry on."""


def canon_dumps(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def unit_key(account: str, region: str, service: str, op: str, params_canon: str) -> str:
    return hashlib.sha256("\x1f".join((account, region, service, op, params_canon)).encode()).hexdigest()


def restrict(path: Path) -> None:
    """0600 on the DB and its WAL / SHM files wherever the filesystem honours it (not on drvfs)."""
    for suf in ("", "-wal", "-shm", "-journal"):
        p = Path(str(path) + suf)
        try:
            if p.exists():
                os.chmod(p, FILE_MODE)
        except OSError:
            pass


class _Job:
    __slots__ = ("fn", "done", "error", "result")

    def __init__(self, fn):
        self.fn, self.done, self.error, self.result = fn, threading.Event(), None, None


class WorkQueue:
    def __init__(self, path: str | Path, resume: bool = False, stall_s: float | None = None, batch: int = 64):
        self.path = Path(path)
        if self.path.exists() and not resume:
            for suf in ("", "-wal", "-shm"):
                p = Path(str(self.path) + suf)
                if p.exists():
                    p.unlink()
        self.db = sqlite3.connect(str(self.path), isolation_level=None, check_same_thread=False)
        for p in PRAGMAS:
            self.db.execute(f"PRAGMA {p}")
        self.db.executescript(SCHEMA)
        self.rdb = sqlite3.connect(str(self.path), isolation_level=None, check_same_thread=False)
        for p in ("foreign_keys=ON", "busy_timeout=10000"):
            self.rdb.execute(f"PRAGMA {p}")
        restrict(self.path)
        self.lock = threading.RLock()          # guards self.db before the writer starts / after it stops
        self.rlock = threading.RLock()         # guards the read connection
        self._seq = (self.db.execute("SELECT coalesce(max(seq), 0) FROM unit").fetchone()[0])
        self.hits = 0
        self.misses = 0
        self.batch = max(1, int(batch))
        self.stall_s = float(stall_s if stall_s is not None else os.environ.get("CMAP_WRITER_STALL_S", "300"))
        self._jobs: _queue.Queue = _queue.Queue()
        self._writer: threading.Thread | None = None
        self._stop = False
        self.failed: BaseException | None = None     # why the writer died (None while healthy)
        self.last_progress = time.monotonic()
        self.commits = 0
        self.fault = None        # tests: callable(n_batches) raising inside the writer (simulated writer death)
        self._closed = False

    # ---- the writer thread
    def start_writer(self) -> None:
        if self._writer is not None:
            return
        self._writer = threading.Thread(target=self._run_writer, name="cmap-workdb-writer", daemon=True)
        self._writer.start()

    def _run_writer(self) -> None:
        try:
            while True:
                try:
                    job = self._jobs.get(timeout=0.2)
                except _queue.Empty:
                    if self._stop:
                        return
                    continue
                if job is None:
                    return
                jobs = [job]
                while len(jobs) < self.batch:
                    try:
                        j = self._jobs.get_nowait()
                    except _queue.Empty:
                        break
                    if j is None:
                        self._stop = True
                        break
                    jobs.append(j)
                self._commit_batch(jobs)
                if self._stop and self._jobs.empty():
                    return
        except BaseException as e:  # noqa: BLE001  (supervision: record, fail every waiter, stop)
            self.failed = e
            self._fail_pending(e)

    def _commit_batch(self, jobs: list) -> None:
        if self.fault is not None:
            self.fault(self.commits)
        db = self.db
        db.execute("BEGIN IMMEDIATE")
        try:
            for i, j in enumerate(jobs):
                db.execute(f"SAVEPOINT j{i}")
                try:
                    j.result = j.fn(db)
                    db.execute(f"RELEASE j{i}")
                except sqlite3.DatabaseError as e:
                    if isinstance(e, sqlite3.OperationalError):
                        raise                      # disk / IO / lock trouble: the writer is not healthy
                    db.execute(f"ROLLBACK TO j{i}")
                    db.execute(f"RELEASE j{i}")
                    j.error = e
                except Exception as e:  # noqa: BLE001  (bad job: only that job fails)
                    db.execute(f"ROLLBACK TO j{i}")
                    db.execute(f"RELEASE j{i}")
                    j.error = e
            db.execute("COMMIT")
        except BaseException:
            try:
                db.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            raise
        self.commits += 1
        self.last_progress = time.monotonic()
        for j in jobs:
            j.done.set()

    def _fail_pending(self, e: BaseException) -> None:
        while True:
            try:
                j = self._jobs.get_nowait()
            except _queue.Empty:
                break
            if j is not None:
                j.error = WriterDied(f"work-DB writer died: {e!r}")
                j.done.set()

    def _check_writer(self) -> None:
        if self.failed is not None:
            raise WriterDied(f"work-DB writer died: {self.failed!r}")
        w = self._writer
        if w is not None and not w.is_alive() and not self._closed:
            raise WriterDied("work-DB writer thread is gone")

    def _write(self, fn):
        """Run fn(db) in a write transaction: on the writer thread when it runs, else inline under the lock."""
        if self._writer is None or self._closed:
            with self.lock:
                self.db.execute("BEGIN IMMEDIATE")
                try:
                    r = fn(self.db)
                    self.db.execute("COMMIT")
                    return r
                except BaseException:
                    self.db.execute("ROLLBACK")
                    raise
        self._check_writer()
        job = _Job(fn)
        self._jobs.put(job)
        t0 = time.monotonic()
        while not job.done.wait(0.25):
            self._check_writer()
            # stalled: alive but no batch committed for stall_s while we wait
            if time.monotonic() - max(t0, self.last_progress) > self.stall_s:
                self.failed = self.failed or TimeoutError(f"no commit for {self.stall_s:.0f}s")
                raise WriterDied(f"work-DB writer stalled (no commit for {self.stall_s:.0f}s)")
        if isinstance(job.error, WriterDied):
            raise job.error
        if job.error is not None:
            raise job.error
        return job.result

    # ---- meta
    def get_meta(self, key: str, default=None):
        with self.rlock:
            r = self.rdb.execute("SELECT value FROM run_meta WHERE key = ?", (key,)).fetchone()
        return r[0] if r else default

    def set_meta(self, key: str, value: str) -> None:
        self._write(lambda db: db.execute("INSERT OR REPLACE INTO run_meta(key, value) VALUES (?, ?)", (key, value)))

    def stage(self, name: str, status: str, detail=None) -> None:
        self._write(lambda db: db.execute("INSERT OR REPLACE INTO stage(name, status, detail) VALUES (?, ?, ?)",
                                          (name, status, canon_dumps(detail) if detail is not None else None)))

    def stages(self) -> list[tuple]:
        with self.rlock:
            return list(self.rdb.execute("SELECT name, status, detail FROM stage ORDER BY rowid"))

    # ---- units
    def lookup(self, ukey: str) -> dict | None:
        with self.rlock:
            r = self.rdb.execute("SELECT ukey, account_id, region, call_region, service, operation, params, collector, state, "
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
        with self.rlock:
            r = self.rdb.execute("SELECT z FROM blob WHERE sha256 = ?", (sha,)).fetchone()
        return json.loads(zlib.decompress(r[0]).decode("utf-8", "surrogatepass")) if r else None

    def commit_unit(self, u: dict) -> None:
        """u: ukey, account_id, region, call_region, service, operation, params, collector, state, outcome,
        body (redacted JSON value or None), error_code, error_message, attempts (list), pages.
        Returns once the unit is durable (raises WriterDied if the writer is gone)."""
        body_sha = raw = None
        if u.get("body") is not None:
            raw = canon_dumps(u["body"]).encode("utf-8", "surrogatepass")
            body_sha = hashlib.sha256(raw).hexdigest()
        z = zlib.compress(raw, 6) if raw is not None else None
        attempts = canon_dumps(u.get("attempts") or [])

        def job(db):
            if raw is not None:
                db.execute("INSERT OR IGNORE INTO blob(sha256, raw_len, z) VALUES (?, ?, ?)", (body_sha, len(raw), z))
            self._seq += 1
            db.execute(
                "INSERT OR REPLACE INTO unit(ukey, account_id, region, call_region, service, operation, params, collector,"
                " state, outcome, body_sha256, error_code, error_message, attempts, pages, seq)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (u["ukey"], u["account_id"], u["region"], u["call_region"], u["service"], u["operation"], u["params"],
                 u["collector"], u["state"], u["outcome"], body_sha, u.get("error_code"), u.get("error_message"),
                 attempts, int(u.get("pages") or 0), self._seq))
        self._write(job)

    def count(self) -> int:
        with self.rlock:
            return self.rdb.execute("SELECT count(*) FROM unit").fetchone()[0]

    def close(self) -> None:
        """Stop the writer (after it drains) and close both connections. Safe after a writer death."""
        if self._closed:
            return
        w = self._writer
        if w is not None and w.is_alive():
            self._stop = True
            self._jobs.put(None)
            w.join(timeout=max(5.0, min(self.stall_s, 60.0)))
        self._closed = True
        with self.lock:
            try:
                if w is None or not w.is_alive():
                    self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            try:
                self.db.close()
            except sqlite3.Error:
                pass
        with self.rlock:
            try:
                self.rdb.close()
            except sqlite3.Error:
                pass
        restrict(self.path)
