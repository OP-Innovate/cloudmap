import secrets, sqlite3, threading
src = sqlite3.connect(":memory:"); src.execute("CREATE TABLE t(x)"); src.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(1000)]); src.commit()
data = src.serialize(); src.close()
name = "/cmap-" + secrets.token_hex(8)
tmp = sqlite3.connect(":memory:"); tmp.deserialize(data); del data
shared = sqlite3.connect(f"file:{name}?vfs=memdb", uri=True, isolation_level=None, check_same_thread=False)
tmp.backup(shared); tmp.close()
c2 = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True, isolation_level=None)
print(sqlite3.sqlite_version, "shared via backup, reader rows:", c2.execute("select count(*) from t").fetchone()[0])
try:
    c2.execute("insert into t values (1)"); print("  mode=ro reader write: ALLOWED")
except sqlite3.Error as e:
    print("  mode=ro reader write refused:", e)
out = []
def worker():
    c = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True); out.append(c.execute("select sum(x) from t").fetchone()[0]); c.close()
th = [threading.Thread(target=worker) for _ in range(4)]; [t.start() for t in th]; [t.join() for t in th]
print("  threads:", out)
c2.close(); shared.close()
c5 = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True)
try:
    print("  after last close, tables left:", c5.execute("select count(*) from sqlite_schema").fetchone()[0])
except sqlite3.Error as e:
    print("  after last close:", e)
