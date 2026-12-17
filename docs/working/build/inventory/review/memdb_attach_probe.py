import secrets, sqlite3
src = sqlite3.connect(":memory:"); src.execute("CREATE TABLE resource(uid TEXT PRIMARY KEY)"); src.execute("INSERT INTO resource VALUES ('u1')"); src.commit()
data = src.serialize(); src.close()
name = "/cmap-" + secrets.token_hex(8)
tmp = sqlite3.connect(":memory:"); tmp.deserialize(data); del data
holder = sqlite3.connect(f"file:{name}?vfs=memdb", uri=True, isolation_level=None)
tmp.backup(holder); tmp.close()
d = sqlite3.connect(":memory:", uri=True, isolation_level=None)       # stands in for derived.db
d.execute(f"ATTACH 'file:{name}?vfs=memdb&mode=ro' AS inv")
print(sqlite3.sqlite_version, "attached rows:", d.execute("select count(*) from inv.resource").fetchone()[0],
      "| database_list:", [(r[1], r[2]) for r in d.execute("pragma database_list")])
for sql in ("INSERT INTO inv.resource VALUES ('x')", "DELETE FROM inv.resource", "CREATE TABLE inv.t(a)"):
    try:
        d.execute(sql); print("  ALLOWED:", sql)
    except sqlite3.Error as e:
        print("  refused without authorizer:", sql.split()[0], "->", e)
