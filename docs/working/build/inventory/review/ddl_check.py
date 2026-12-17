"""Create the revised inventory and derived DDL, count objects, derive call-reference columns from FK declarations."""
import sqlite3, sys, os, re
sys.path.insert(0, os.path.abspath(".."))
os.environ["CMAP_SCHEMA"] = os.path.abspath("../schema.sql")
import proto
con = sqlite3.connect(":memory:")
for s in proto.TABLE_DDL + proto.INDEX_DDL:
    con.execute(s)
tables = [r[0] for r in con.execute("select name from sqlite_schema where type='table' and name not like 'sqlite_%'")]
indexes = [r[0] for r in con.execute("select name from sqlite_schema where type='index' and sql is not null")]
strict_rowid = all(re.search(r"\)\s*STRICT\s*$", ddl) for ddl in proto.TABLE_DDL)
print(f"sqlite {sqlite3.sqlite_version}: inventory tables={len(tables)} indexes={len(indexes)} all STRICT rowid={strict_rowid}")
call_fk, named = set(), set()
for t in tables:
    for fk in con.execute(f"pragma foreign_key_list({t})"):
        if fk[2] == "api_call" and fk[4] == "call_id":
            call_fk.add(f"{t}.{fk[3]}")
    for c in con.execute(f"pragma table_info({t})"):
        if c[1].endswith("call_id") and not (t == "api_call" and c[1] == "call_id"):
            named.add(f"{t}.{c[1]}")
print("call-id-like columns without REFERENCES api_call(call_id):", sorted(named - call_fk) or "none")
print("call reference columns derived from FKs:", len(call_fk))
nullable_json = []
for name, ddl in zip([re.match(r"CREATE TABLE (\w+)", d).group(1) for d in proto.TABLE_DDL], proto.TABLE_DDL):
    for col in re.findall(r"json_valid\((\w+)\)", ddl):
        info = {r[1]: r for r in con.execute(f"pragma table_info({name})")}[col]
        if not info[3]:
            nullable_json.append(f"{name}.{col}")
print("nullable JSON columns (writer stores JSON null as SQL NULL):", len(nullable_json))
d = sqlite3.connect(":memory:")
d.executescript(open("../derived.sql").read())
print("derived core tables:", [r[0] for r in d.execute("select name from sqlite_schema where type='table'")],
      "| application_id", d.execute("pragma application_id").fetchone()[0], "user_version", d.execute("pragma user_version").fetchone()[0])
