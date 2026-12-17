"""IF NOT EXISTS normalization in sqlite_schema, and library defaults (secure_delete, USE_URI) of the SQLite in use."""
import sqlite3
c = sqlite3.connect(":memory:")
c.execute("CREATE TABLE IF NOT EXISTS   recon_x (a TEXT NOT NULL PRIMARY KEY) STRICT, WITHOUT ROWID")
print(sqlite3.sqlite_version, "stored DDL:", c.execute("select sql from sqlite_schema where name='recon_x'").fetchone()[0])
print(sqlite3.sqlite_version, "secure_delete default:", c.execute("pragma secure_delete").fetchone()[0],
      "| USE_URI compiled in:", any("USE_URI" in r[0] for r in c.execute("pragma compile_options")),
      "| SECURE_DELETE compiled in:", any(r[0] == "SECURE_DELETE" for r in c.execute("pragma compile_options")))
