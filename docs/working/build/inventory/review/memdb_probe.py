"""Can several connections share one deserialized (decrypted) inventory through the memdb VFS (SQLite >= 3.36)?"""
import os, secrets, sqlite3, threading
src = sqlite3.connect(":memory:"); src.execute("CREATE TABLE t(x)"); src.executemany("INSERT INTO t VALUES (?)", [(i,) for i in range(1000)]); src.commit()
data = src.serialize()
name = "/cmap-" + secrets.token_hex(8)
try:
    c1 = sqlite3.connect(f"file:{name}?vfs=memdb", uri=True, isolation_level=None, check_same_thread=False)
    c1.deserialize(data)
    print(sqlite3.sqlite_version, "c1 rows:", c1.execute("select count(*) from t").fetchone()[0])
    c2 = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True, isolation_level=None, check_same_thread=False)
    print(sqlite3.sqlite_version, "c2 (shared, mode=ro) rows:", c2.execute("select count(*) from t").fetchone()[0])
    try:
        c2.execute("insert into t values (1)"); print("c2 write: ALLOWED")
    except sqlite3.Error as e:
        print("c2 write refused:", e)
    out = []
    def worker():
        c3 = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True, isolation_level=None)
        out.append(c3.execute("select sum(x) from t").fetchone()[0]); c3.close()
    th = [threading.Thread(target=worker) for _ in range(4)]; [t.start() for t in th]; [t.join() for t in th]
    print(sqlite3.sqlite_version, "4 threads with their own connections:", out)
    c1.close(); c2.close()
    c4 = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True)
    try:
        print("after all closed, reopen sees tables:", c4.execute("select count(*) from sqlite_schema").fetchone()[0])
    except sqlite3.Error as e:
        print("after all closed:", e)
except sqlite3.Error as e:
    print(sqlite3.sqlite_version, "memdb sharing failed:", e)
