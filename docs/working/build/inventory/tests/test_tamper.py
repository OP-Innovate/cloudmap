import os, shutil, sqlite3, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1]); os.chdir(Path(sys.argv[1]) / "run")
import proto
SRC = Path("s1a.cmap.sqlite")
def case(name, mutate, raw=False):
    p = Path(f"t_{name}.sqlite"); shutil.copy(SRC, p); os.chmod(p, 0o600)
    if raw:
        mutate(p)
    else:
        con = sqlite3.connect(p, isolation_level=None); mutate(con); con.close()
    res = proto.verify(p)
    fails = [f"{c}: {d[:90]}" for c, s, d in res if s == "FAIL"]
    print(f"{name:28s} -> {'DETECTED' if fails else 'NOT DETECTED'}  {fails[:2]}")
    p.unlink()
case("planted_view", lambda c: c.execute("CREATE VIEW resource_public AS SELECT * FROM resource"))
case("planted_trigger", lambda c: c.execute("CREATE TRIGGER t AFTER INSERT ON gap BEGIN SELECT 1; END"))
case("extra_table", lambda c: c.execute("CREATE TABLE notes(x TEXT)"))
case("dropped_index", lambda c: c.execute("DROP INDEX resource_arn"))
case("edited_config", lambda c: c.execute("UPDATE resource SET configuration='{\"x\":1}' WHERE rowid=(SELECT min(rowid) FROM resource WHERE configuration IS NOT NULL)"))
case("deleted_gap_row", lambda c: (c.execute("INSERT INTO gap(kind,subject,partition,org_id,severity) VALUES ('capture_gap','x','aws','o-a1b2c3d4e5','minor')")))
case("edited_meta_hash", lambda c: c.execute("UPDATE meta SET value=substr(value,2)||'0' WHERE key='content_sha256'"))
case("edited_status", lambda c: c.execute("UPDATE collection_attempt SET status='ok' WHERE rowid IN (SELECT rowid FROM collection_attempt LIMIT 1)") if False else c.execute("UPDATE collection_attempt SET items=items+1 WHERE account_id=(SELECT min(account_id) FROM collection_attempt)"))
def flip(p):
    b = bytearray(p.read_bytes()); i = len(b) // 2; b[i] ^= 0x01; p.write_bytes(bytes(b))
case("flipped_byte_mid_file", flip, raw=True)
def wal(p):
    c = sqlite3.connect(p); c.execute("PRAGMA journal_mode=WAL"); c.close()
case("wal_mode_file", wal, raw=True)
def trunc(p):
    b = p.read_bytes(); p.write_bytes(b[: len(b) - 4096 * 3])
case("truncated_3_pages", trunc, raw=True)
# hardened behaviour: planted view is unusable, TEMP views work, Python UDF in TEMP view under trusted_schema=OFF
p = Path("t_hv.sqlite"); shutil.copy(SRC, p)
c = sqlite3.connect(p); c.execute("CREATE VIEW resource_public AS SELECT uid FROM resource"); c.commit(); c.close()
def setup(con):
    con.execute("""CREATE TEMP VIEW aws_ec2_security_group AS SELECT r.uid, r.account_id, r.region,
               json_extract(r.configuration,'$.Id') AS group_id, (SELECT count(*) FROM json_each(r.configuration,'$.Nested')) AS n
               FROM main.resource r WHERE r.resource_type='AWS::EC2::SecurityGroup'""")
    con.create_function("cm_len", 1, lambda s: len(s or ""), deterministic=True)
    con.execute("CREATE TEMP VIEW v_udf AS SELECT cm_len(configuration) AS l FROM main.resource")
con = proto.open_hardened(p, setup=setup)
try:
    con.execute("SELECT count(*) FROM resource_public").fetchone(); print("planted view usable: YES (bad)")
except sqlite3.Error as e:
    print("planted view under ENABLE_VIEW=off:", type(e).__name__, str(e))
print("TEMP view with json_extract/json_each rows:", con.execute("SELECT count(*), sum(n) FROM aws_ec2_security_group").fetchone())
try:
    print("Python UDF inside TEMP view with trusted_schema=OFF:", con.execute("SELECT max(l) FROM v_udf").fetchone())
except sqlite3.Error as e:
    print("Python UDF inside TEMP view blocked:", e)
try:
    con.execute("CREATE TEMP VIEW late AS SELECT 1"); print("TEMP view after query_only: allowed")
except sqlite3.Error as e:
    print("TEMP view after query_only=ON:", e)
try:
    con.execute("INSERT INTO gap(kind,subject,partition,org_id,severity) VALUES ('capture_gap','x','aws','o-a1b2c3d4e5','minor')"); print("write allowed (bad)")
except sqlite3.Error as e:
    print("write through hardened connection:", e)
con.close(); p.unlink()
# derived.db attaches the inventory read-only
d = Path("derived_test.db")
for q in (d, Path(str(d) + "-wal"), Path(str(d) + "-shm")):
    q.exists() and q.unlink()
dc = sqlite3.connect(f"file:{d}", uri=True, isolation_level=None)
dc.executescript(open(Path(sys.argv[1]) / "derived.sql").read())
dc.execute("PRAGMA journal_mode=WAL")
dc.execute(f"ATTACH 'file:{SRC.resolve()}?mode=ro&immutable=1' AS inv")
print("derived attaches inventory, resources visible:", dc.execute("SELECT count(*) FROM inv.resource").fetchone()[0])
for stmt in ("INSERT INTO inv.gap(kind,subject,partition,org_id,severity) VALUES ('capture_gap','x','aws','o-a1b2c3d4e5','minor')", "DELETE FROM inv.resource", "CREATE TABLE inv.x(a)"):
    try:
        dc.execute(stmt); print("WRITE TO INVENTORY SUCCEEDED (bad):", stmt)
    except sqlite3.Error as e:
        print(f"write to attached inventory refused: {stmt.split()[0]} -> {e}")
dc.execute("INSERT INTO meta VALUES ('schema_version','1')")
print("derived.db itself writable: yes")
dc.close()
