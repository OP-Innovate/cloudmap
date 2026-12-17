"""Does the seal's read-only ATTACH of the WAL working DB leave -wal/-shm behind, and does switching to DELETE mode first avoid it?"""
import os, sqlite3
for mode in ("wal_kept", "switch_to_delete"):
    w = f"wl_{mode}.sqlite"
    for f in (w, w + "-wal", w + "-shm"):
        if os.path.exists(f): os.unlink(f)
    c = sqlite3.connect(w, isolation_level=None); c.execute("PRAGMA journal_mode=WAL"); c.execute("CREATE TABLE t(a)"); c.execute("INSERT INTO t VALUES (1)")
    c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    if mode == "switch_to_delete":
        c.execute("PRAGMA journal_mode=DELETE")
    c.close()
    s = sqlite3.connect(":memory:", uri=True, isolation_level=None)
    s.execute(f"ATTACH 'file:{os.path.abspath(w)}?mode=ro' AS w"); s.execute("SELECT count(*) FROM w.t").fetchone(); s.close()
    left = [x for x in (w + "-wal", w + "-shm") if os.path.exists(x)]
    print(sqlite3.sqlite_version, mode, "-> leftover files after read-only attach:", left)
    for f in (w, w + "-wal", w + "-shm"):
        if os.path.exists(f): os.unlink(f)
