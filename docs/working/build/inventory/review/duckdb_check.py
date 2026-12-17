"""DuckDB 2.0.0 reads every table of the revised 39-table inventory (count(*)), offline, with a cached extension."""
import hashlib, os, sys
from pathlib import Path
sys.path.insert(0, os.path.abspath("."))
import proto_review as P
import duckdb
w, s = Path("dk_work.sqlite"), Path("dk.cmap.sqlite")
for f in (w, s):
    if f.exists(): f.unlink()
P.gen_working(w, 5, False, n_accounts=1, target_resources=300)
P.seal(w, s)
before = hashlib.sha256(s.read_bytes()).hexdigest()
con = duckdb.connect(config={"autoinstall_known_extensions": False, "autoload_known_extensions": False})
con.execute("LOAD sqlite")
con.execute(f"ATTACH '{s}' AS inv (TYPE sqlite, READ_ONLY)")
fails = []
for t in P.REG:
    try:
        con.execute(f'SELECT count(*) FROM inv."{t["name"]}"').fetchone()
    except Exception as e:
        fails.append((t["name"], str(e)[:80]))
print("duckdb", duckdb.__version__, f"count(*) ok on {len(P.REG) - len(fails)}/{len(P.REG)} tables", fails)
con.close()
print("file unchanged after DuckDB read:", hashlib.sha256(s.read_bytes()).hexdigest() == before)
w.unlink(); s.unlink()
