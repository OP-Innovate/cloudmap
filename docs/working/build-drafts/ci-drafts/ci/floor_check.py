"""Floor-image self-check (DRAFT, quality-release part). Exits non-zero unless this interpreter links
SQLite 3.37.2 with JSON1 compiled in and without 3.38+ syntax, i.e. what Ubuntu 22.04 users have."""
import sqlite3
import sys

c = sqlite3.connect(":memory:")
problems = []
if sqlite3.sqlite_version != "3.37.2":
    problems.append(f"sqlite_version is {sqlite3.sqlite_version}, expected 3.37.2")
try:
    c.execute("select json_extract('{\"a\":1}', '$.a')").fetchone()
except sqlite3.OperationalError as e:
    problems.append(f"JSON1 missing: {e}")
for sql in ("select '{}' ->> '$'", "select unixepoch()"):
    try:
        c.execute(sql)
        problems.append(f"3.38+ feature unexpectedly available: {sql}")
    except sqlite3.OperationalError:
        pass
if "--allow-any-python" not in sys.argv and sys.version_info[:2] != (3, 12):
    problems.append(f"python is {sys.version.split()[0]}, expected 3.12.x")
if not hasattr(c, "setconfig"):
    problems.append("Connection.setconfig missing (needs Python 3.12+)")
print("\n".join(problems) or "floor ok: Python %s, SQLite %s" % (sys.version.split()[0], sqlite3.sqlite_version))
sys.exit(1 if problems else 0)
