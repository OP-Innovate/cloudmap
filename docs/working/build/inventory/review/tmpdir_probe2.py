import os, sys
here = os.path.dirname(os.path.abspath(__file__))
want = os.path.join(here, "tmpdir_probe_target"); os.makedirs(want, mode=0o700, exist_ok=True)
os.environ["SQLITE_TMPDIR"] = want
import sqlite3
seen = set()
def peek(x):
    for fd in os.listdir("/proc/self/fd"):
        try: seen.add(os.readlink(f"/proc/self/fd/{fd}"))
        except OSError: pass
    return x
con = sqlite3.connect(":memory:")
con.create_function("peek", 1, peek)
con.execute("PRAGMA temp_store=FILE"); con.execute("PRAGMA temp.cache_size=-64"); con.execute("PRAGMA cache_size=-64")
con.execute("CREATE TEMP TABLE t(a TEXT)")
con.executemany("INSERT INTO t VALUES (?)", ((os.urandom(64).hex(),) for _ in range(60000)))
con.execute("SELECT count(*) FROM (SELECT peek(a) FROM t ORDER BY a)").fetchone()
print(sqlite3.sqlite_version, sorted(s for s in seen if not s.startswith(("pipe:", "socket:", "/dev/", "anon_inode"))))
