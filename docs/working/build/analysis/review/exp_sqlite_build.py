# Local experiment (no network, no AWS): derived.db build model checks on the floor SQLite.
import os, sqlite3, sys, hashlib, tempfile, stat
from pathlib import Path
print("python", sys.version.split()[0], "sqlite", sqlite3.sqlite_version)
B = Path(sys.argv[1]); W = B / "analysis" / "review" / "w"; W.mkdir(exist_ok=True)
os.chmod(W, 0o700)
for f in W.iterdir(): f.unlink()
inv_path = B / "inventory" / "run" / "s1a.cmap.sqlite"
# (a) query_only on the writer connection blocks writes to main too
con = sqlite3.connect(f"file:{W/'d_a.db'}", uri=True, isolation_level=None)
con.execute("CREATE TABLE t(a INTEGER) STRICT")
con.execute(f"ATTACH 'file:{inv_path}?mode=ro&immutable=1' AS inv")
con.execute("PRAGMA query_only=ON")
try:
    con.execute("INSERT INTO t VALUES (1)"); print("(a) query_only: write to main ALLOWED")
except sqlite3.Error as e:
    print("(a) query_only also blocks main:", e)
con.execute("PRAGMA query_only=OFF")
try:
    con.execute("DELETE FROM inv.gap"); print("(a) write to ro-attached inv ALLOWED (bad)")
except sqlite3.Error as e:
    print("(a) ro-attached inv write refused:", e)
con.close()
# (b) mutable WAL derived.db with a durable table + analysis staging file, final copy in one transaction
d = W / "derived.db"
con = sqlite3.connect(f"file:{d}", uri=True, isolation_level=None)
os.chmod(d, 0o600)
con.execute("PRAGMA journal_mode=WAL")
con.executescript("""
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE idmap(run_id TEXT, source_uid TEXT, PRIMARY KEY(run_id, source_uid)) STRICT, WITHOUT ROWID;  -- durable (repro)
CREATE TABLE finding(finding_id TEXT PRIMARY KEY, check_id TEXT NOT NULL) STRICT;                         -- analysis, rebuildable
INSERT INTO idmap VALUES ('r1','u1');
INSERT INTO finding VALUES ('old','CM-OLD-001');
""")
st = W / "derived.analysis-staging.db"
con.execute(f"ATTACH 'file:{st}' AS stg")
os.chmod(st, 0o600)
print("(b) staging journal_mode:", con.execute("PRAGMA stg.journal_mode=OFF").fetchone()[0], "| main:", con.execute("PRAGMA main.journal_mode").fetchone()[0])
con.execute("PRAGMA stg.synchronous=OFF")
con.execute("CREATE TABLE stg.finding(finding_id TEXT PRIMARY KEY, check_id TEXT NOT NULL) STRICT")
con.execute("BEGIN")
con.executemany("INSERT INTO stg.finding VALUES (?,?)", [(f"f{i:06d}", "CM-NET-001") for i in range(200000)])
con.execute("COMMIT")
# reader on another connection sees the old snapshot during the swap
rd = sqlite3.connect(f"file:{d}?mode=ro", uri=True, isolation_level=None)
rd.execute("BEGIN"); before = rd.execute("SELECT count(*) FROM finding").fetchone()[0]
con.execute("BEGIN IMMEDIATE")
con.execute("DELETE FROM main.finding")
con.execute("INSERT INTO main.finding SELECT * FROM stg.finding ORDER BY finding_id")
during = rd.execute("SELECT count(*) FROM finding").fetchone()[0]
con.execute("INSERT OR REPLACE INTO main.meta VALUES ('analysis.content_sha256','x')")
con.execute("COMMIT"); rd.execute("COMMIT")
after = rd.execute("SELECT count(*) FROM finding").fetchone()[0]
print("(b) reader snapshot before/during/after swap:", before, during, after, "| durable idmap rows kept:", con.execute("SELECT count(*) FROM idmap").fetchone()[0])
con.execute("DETACH stg"); st.unlink()
# (b2) failure mid-swap keeps the previous analysis tables
con.execute(f"ATTACH 'file:{st}' AS stg"); con.execute("CREATE TABLE stg.finding(finding_id TEXT PRIMARY KEY, check_id TEXT NOT NULL) STRICT")
con.execute("BEGIN IMMEDIATE"); con.execute("DELETE FROM main.finding")
con.execute("ROLLBACK")
print("(b2) after rollback finding rows:", con.execute("SELECT count(*) FROM finding").fetchone()[0])
con.execute("DETACH stg"); st.unlink(); con.close(); rd.close()
print("(b) modes:", oct(stat.S_IMODE(os.stat(d).st_mode)), oct(stat.S_IMODE(os.stat(W).st_mode)))
# (c) encrypted-inventory path: ATTACH ':memory:' AS inv + deserialize + authorizer; temp views before query_only not needed on writer
data = inv_path.read_bytes()
con = sqlite3.connect(f"file:{d}", uri=True, isolation_level=None)
con.execute("ATTACH ':memory:' AS inv"); con.deserialize(data, name="inv")
con.execute("CREATE TEMP VIEW v_res AS SELECT uid, resource_type FROM inv.resource")
WR = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_DROP_TABLE,
      sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_DROP_INDEX, sqlite3.SQLITE_ALTER_TABLE, sqlite3.SQLITE_CREATE_VIEW, sqlite3.SQLITE_CREATE_TRIGGER}
def auth(action, a1, a2, db, src):
    if db == "inv" and action in WR: return sqlite3.SQLITE_DENY
    if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH): return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_PRAGMA and a1 in ("writable_schema", "query_only", "trusted_schema"): return sqlite3.SQLITE_DENY
    return sqlite3.SQLITE_OK
con.set_authorizer(auth)
print("(c) temp view over deserialized inv:", con.execute("SELECT count(*) FROM v_res").fetchone()[0])
for q in ("DELETE FROM inv.resource", "UPDATE inv.meta SET value='x'", "PRAGMA writable_schema=ON"):
    try: con.execute(q); print("(c) ALLOWED (bad):", q)
    except sqlite3.Error as e: print("(c) denied:", q.split()[0], "->", e)
con.execute("INSERT INTO main.meta VALUES ('analysis.test','1')"); print("(c) main write ok")
con.close()
