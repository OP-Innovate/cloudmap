import sqlite3
c = sqlite3.connect(":memory:", isolation_level=None)
c.execute("CREATE TABLE api_call (call_id INTEGER PRIMARY KEY, account_id TEXT NOT NULL, region TEXT NOT NULL, collector TEXT NOT NULL) STRICT")
for sql in ("ALTER TABLE api_call ADD COLUMN _order_key TEXT NOT NULL",
            "ALTER TABLE api_call ADD COLUMN _order_key TEXT NOT NULL DEFAULT '' CHECK (_order_key <> '')",
            "ALTER TABLE api_call ADD COLUMN _scope_id INTEGER NOT NULL DEFAULT 0",
            "CREATE UNIQUE INDEX w_api_call_order ON api_call(account_id, region, collector, _order_key)"):
    try:
        c.execute(sql); print(sqlite3.sqlite_version, "OK   ", sql)
    except sqlite3.Error as e:
        print(sqlite3.sqlite_version, "ERROR", sql, "->", e)
try:
    c.execute("INSERT INTO api_call(account_id,region,collector) VALUES ('1','r','c')"); print("  insert without _order_key accepted (CHECK not enforced?)")
except sqlite3.Error as e:
    print("  insert without _order_key refused:", e)
