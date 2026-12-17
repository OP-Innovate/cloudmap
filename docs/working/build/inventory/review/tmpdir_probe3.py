"""With temp_store=MEMORY (argv[1]=MEMORY) or FILE, does SQLite create spill files for big sorts and CREATE INDEX?"""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
want = os.path.join(here, "tmpdir_probe_target"); os.makedirs(want, mode=0o700, exist_ok=True)
os.environ["SQLITE_TMPDIR"] = want
import sqlite3
store = sys.argv[1]
seen = set()
def peek(x):
    for fd in os.listdir("/proc/self/fd"):
        try: seen.add(os.readlink(f"/proc/self/fd/{fd}"))
        except OSError: pass
    return x
db = os.path.join(here, "probe3.db")
for f in (db, db + "-journal"):
    if os.path.exists(f): os.unlink(f)
con = sqlite3.connect(db, isolation_level=None)
con.create_function("peek", 1, peek)
con.execute(f"PRAGMA temp_store={store}"); con.execute("PRAGMA cache_size=-64")
con.execute("CREATE TABLE t(a TEXT)")
con.execute("BEGIN"); con.executemany("INSERT INTO t VALUES (?)", ((os.urandom(64).hex(),) for _ in range(80000))); con.execute("COMMIT")
con.execute("SELECT count(*) FROM (SELECT peek(a) FROM t ORDER BY a)").fetchone()
con.execute("CREATE INDEX ti ON t(a)")
con.execute("SELECT count(*) FROM (SELECT DISTINCT peek(a) FROM t)").fetchone()
spill = sorted(s for s in seen if "etilqs" in s or s.startswith(want))
print(sqlite3.sqlite_version, f"temp_store={store} spill files:", len(spill), "in", sorted({os.path.dirname(s) for s in spill}))
con.close(); os.unlink(db)
