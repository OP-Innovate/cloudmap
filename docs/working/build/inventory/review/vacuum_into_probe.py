"""Can user SQL copy a decrypted in-memory inventory to disk with VACUUM INTO, despite query_only and authorizers?"""
import os, sqlite3, sys
here = os.path.dirname(os.path.abspath(__file__))
out = lambda n: os.path.join(here, f"vac_{n}_{sqlite3.sqlite_version}.db")
for n in ("reader", "reader_qonly_only", "derived", "derived_main"):
    if os.path.exists(out(n)): os.unlink(out(n))
src = sqlite3.connect(":memory:"); src.execute("CREATE TABLE secret(x)"); src.execute("INSERT INTO secret VALUES ('plaintext-canary')"); src.commit()
data = src.serialize()
D, A = sqlite3.SQLITE_DENY, sqlite3.SQLITE_OK
READ_OK = {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_READ, sqlite3.SQLITE_FUNCTION, sqlite3.SQLITE_RECURSIVE}
log = []
def read_authorizer(action, a1, a2, db, trig):
    log.append((action, a1, a2, db))
    return A if action in READ_OK else D
def inv_deny(action, a1, a2, db, trig):
    log.append((action, a1, a2, db))
    if action in (sqlite3.SQLITE_ATTACH, sqlite3.SQLITE_DETACH):
        return D
    if db == "inv" and action not in READ_OK:
        return D
    return A
def attempt(con, sql, name):
    log.clear()
    try:
        con.execute(sql); res = "EXECUTED"
    except sqlite3.Error as e:
        res = f"refused: {e}"
    exists = os.path.exists(out(name))
    print(f"{sqlite3.sqlite_version} {name:18s} {res:45s} file_created={exists} auth_actions={sorted({a for a,*_ in log})}")
# 1) reader: deserialized main + READ authorizer + query_only (as open_encrypted would do)
r = sqlite3.connect(":memory:", isolation_level=None); r.deserialize(data)
r.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True); r.execute("PRAGMA query_only=ON"); r.set_authorizer(read_authorizer)
attempt(r, f"VACUUM INTO '{out('reader')}'", "reader")
# 2) query_only alone, no authorizer
q = sqlite3.connect(":memory:", isolation_level=None); q.deserialize(data); q.execute("PRAGMA query_only=ON")
attempt(q, f"VACUUM INTO '{out('reader_qonly_only')}'", "reader_qonly_only")
# 3) derived.db connection: inv attached in memory + deserialized, INV_WRITE_DENY authorizer
d = sqlite3.connect(":memory:", isolation_level=None); d.execute("ATTACH ':memory:' AS inv"); d.deserialize(data, name="inv")
d.set_authorizer(inv_deny)
attempt(d, f"VACUUM inv INTO '{out('derived')}'", "derived")
attempt(d, f"VACUUM main INTO '{out('derived_main')}'", "derived_main")
