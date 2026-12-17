import os, sqlite3
print("sqlite", sqlite3.sqlite_version)
data = open("s1a.cmap.sqlite", "rb").read()
for f in ("d_auth.db", "d_auth.db-wal", "d_auth.db-shm"):
    os.path.exists(f) and os.unlink(f)
con = sqlite3.connect("file:d_auth.db", uri=True, isolation_level=None)
con.executescript(open("../derived.sql").read())
con.execute("ATTACH ':memory:' AS inv")
con.deserialize(data, name="inv")
WRITE = {sqlite3.SQLITE_INSERT, sqlite3.SQLITE_UPDATE, sqlite3.SQLITE_DELETE, sqlite3.SQLITE_CREATE_TABLE, sqlite3.SQLITE_DROP_TABLE,
         sqlite3.SQLITE_CREATE_INDEX, sqlite3.SQLITE_DROP_INDEX, sqlite3.SQLITE_ALTER_TABLE, sqlite3.SQLITE_CREATE_VIEW, sqlite3.SQLITE_CREATE_TRIGGER}
def auth(action, a1, a2, db, src):
    if db == "inv" and action in WRITE:
        return sqlite3.SQLITE_DENY
    if action == sqlite3.SQLITE_ATTACH or action == sqlite3.SQLITE_DETACH:
        return sqlite3.SQLITE_DENY          # no further attaches once the build starts
    return sqlite3.SQLITE_OK
con.set_authorizer(auth)
print("inventory rows via attached in-memory copy:", con.execute("SELECT count(*) FROM inv.resource").fetchone()[0])
for q in ("DELETE FROM inv.gap", "UPDATE inv.resource SET name='x'", "CREATE TABLE inv.evil(a)", "ATTACH 'x.db' AS y"):
    try:
        con.execute(q); print("ALLOWED (bad):", q)
    except sqlite3.DatabaseError as e:
        print("denied:", q.split()[0], q.split()[1] if len(q.split())>1 else "", "->", e)
con.execute("INSERT INTO build(kind,table_class,status,inventory_sha256,tool_version,started_at) VALUES ('checks','rebuildable','running','x','0.1','2026-11-20T00:00:00Z')")
print("write to derived main allowed:", con.execute("SELECT count(*) FROM build").fetchone()[0] == 1)
con.close()
for f in ("d_auth.db", "d_auth.db-wal", "d_auth.db-shm"):
    os.path.exists(f) and os.unlink(f)
