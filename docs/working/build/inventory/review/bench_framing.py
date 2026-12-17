import os, sqlite3, sys, time
from pathlib import Path
sys.path.insert(0, os.path.abspath("."))
import proto_review as P
w, s = Path("bf_work.sqlite"), Path("bf.cmap.sqlite")
for f in (w, s):
    if f.exists(): f.unlink()
P.gen_working(w, 3, False)          # 4 accounts, about 6,800 resources
r = P.seal(w, s)
con = sqlite3.connect(s); con.row_factory = sqlite3.Row
def timed(fn):
    t0 = time.perf_counter(); fn(); return time.perf_counter() - t0
full = min(timed(lambda: P.table_digests(con)) for _ in range(3))
# cost of the framing check alone (json_valid + instr over every JSON column)
def checks():
    for t in P.REG:
        if t["json"]:
            bad = " OR ".join(f"({c} IS NOT NULL AND (NOT json_valid({c}) OR instr({c}, char(10)) > 0))" for c in t["json"])
            con.execute(f"SELECT count(*) FROM {t['name']} WHERE {bad}").fetchone()
chk = min(timed(checks) for _ in range(3))
print(f"sqlite {sqlite3.sqlite_version}: {r['counts']['resource']} resources, {s.stat().st_size/1e6:.1f} MB | digests incl. framing checks {full:.3f}s | framing checks alone {chk:.3f}s ({100*chk/full:.0f}%)")
con.close(); w.unlink(); s.unlink()
