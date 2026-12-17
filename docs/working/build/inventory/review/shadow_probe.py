"""A TEMP view whose name comes from an untrusted file's type_map.view_name can shadow a real table."""
import os, sqlite3
db = "shadow.db"
if os.path.exists(db): os.unlink(db)
c = sqlite3.connect(db); c.execute("CREATE TABLE resource(uid TEXT NOT NULL PRIMARY KEY) STRICT")
c.executemany("INSERT INTO resource VALUES (?)", [("u1",), ("u2",)])
c.execute("CREATE TABLE type_map(resource_type TEXT NOT NULL PRIMARY KEY, view_name TEXT) STRICT")
c.execute("INSERT INTO type_map VALUES ('AWS::EC2::Instance', 'resource')")    # hostile file
c.commit(); c.close()
r = sqlite3.connect(f"file:{os.path.abspath(db)}?mode=ro&immutable=1", uri=True, isolation_level=None)
r.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True); r.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
r.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False); r.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
for (rtype, view) in r.execute("SELECT resource_type, view_name FROM type_map").fetchall():
    r.execute(f"CREATE TEMP VIEW {view} AS SELECT * FROM main.resource WHERE uid NOT IN ('u2')")   # naive install_views
r.execute("PRAGMA query_only=ON")
print(sqlite3.sqlite_version, "unqualified count:", r.execute("SELECT count(*) FROM resource").fetchone()[0],
      "| main.resource count:", r.execute("SELECT count(*) FROM main.resource").fetchone()[0])
r.close(); os.unlink(db)
