"""When does SQLite read SQLITE_TMPDIR?  Scenario passed as argv[1]:
   A = env set before 'import sqlite3'; B = after import, before first connect; C = after first connect.
A UDF called mid-sort lists /proc/self/fd targets so we see where spill files were created."""
import os, sys
here = os.path.dirname(os.path.abspath(__file__))
want = os.path.join(here, "tmpdir_probe_target"); os.makedirs(want, mode=0o700, exist_ok=True)
scenario = sys.argv[1]
os.environ.pop("SQLITE_TMPDIR", None); os.environ.pop("TMPDIR", None)
if scenario == "A":
    os.environ["SQLITE_TMPDIR"] = want
import sqlite3
if scenario == "B":
    os.environ["SQLITE_TMPDIR"] = want
warm = sqlite3.connect(":memory:"); warm.execute("select 1"); warm.close()
if scenario == "C":
    os.environ["SQLITE_TMPDIR"] = want
seen = set()
def peek(x):
    for fd in os.listdir("/proc/self/fd"):
        try:
            t = os.readlink(f"/proc/self/fd/{fd}")
        except OSError:
            continue
        if ("etilqs" in t or t.startswith(want) or t.startswith("/var/tmp") or t.startswith("/tmp/etilqs")) and "tasks" not in t:
            seen.add(t.replace(" (deleted)", ""))
    return x
con = sqlite3.connect(":memory:")
con.create_function("peek", 1, peek)
con.execute("PRAGMA temp_store=FILE"); con.execute("PRAGMA cache_size=-64"); print("temp_store now", con.execute("PRAGMA temp_store").fetchone())
con.execute("CREATE TEMP TABLE t(a TEXT)")   # TEMP db with temp_store=FILE -> a temp file
con.executemany("INSERT INTO t VALUES (?)", ((os.urandom(64).hex(),) for _ in range(60000)))
con.execute("SELECT count(*) FROM (SELECT peek(a) FROM t ORDER BY a)").fetchone()
dirs = sorted({os.path.dirname(p) for p in seen})
print(f"sqlite {sqlite3.sqlite_version} scenario {scenario}: temp files in {dirs}  target_used={any(d == want for d in dirs)}")
