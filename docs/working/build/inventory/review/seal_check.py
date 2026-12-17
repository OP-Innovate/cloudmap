"""Seal + verify the revised schema on this SQLite; orphan-body resume equivalence; framing attack against the fixed hash."""
import hashlib, os, shutil, sqlite3, sys, time
sys.path.insert(0, os.path.abspath("."))
import proto_review as P
from pathlib import Path
v = sqlite3.sqlite_version
w, s = Path(f"sc_work_{v}.sqlite"), Path(f"sc_{v}.cmap.sqlite")
for f in (w, s): 
    if f.exists(): f.unlink()
P.gen_working(w, 11, False, n_accounts=2, target_resources=1500)
r = P.seal(w, s)
print(v, "sealed:", r["content_sha256"][:16], "bytes", r["bytes"], "| verify:", [x[1] for x in P.verify(s)])
# orphan body (left behind by a deleted, interrupted chunked scope) must not change the content hash
w2, s2 = Path(f"sc_work2_{v}.sqlite"), Path(f"sc2_{v}.cmap.sqlite")
for f in (w2, s2):
    if f.exists(): f.unlink()
shutil.copy(w, w2)
c = sqlite3.connect(w2, isolation_level=None)
import zlib
txt = b'{"orphan":true}'
c.execute("INSERT INTO body(sha256,raw_len,codec,data) VALUES (?,?,?,?)", (hashlib.sha256(txt).hexdigest(), len(txt), "zlib", zlib.compress(txt)))
c.close()
r2 = P.seal(w2, s2)
print(v, "orphan body ignored by seal: same content hash =", r2["content_sha256"] == r["content_sha256"], "| same file bytes =", r2["file_sha256"] == r["file_sha256"])
# framing attack (collection_attempt merge) must now be rejected
f = Path(f"sc_forged_{v}.cmap.sqlite"); shutil.copy(s, f)
c = sqlite3.connect(f, isolation_level=None); c.row_factory = sqlite3.Row
t = P.REG_BY["collection_attempt"]
rows = c.execute("SELECT * FROM collection_attempt ORDER BY account_id, region, collector, resource_type").fetchall()
r1, rr2 = rows[0], rows[1]
L1 = P._row_line(t, r1).decode()[:-1]; L2 = P._row_line(t, rr2).decode()[:-1]
key = '"accepted_exception":'
tail1 = L1[L1.index(key) + len(key) + 4:]; head2 = L2[:L2.index(key) + len(key)]
forged = "null" + tail1 + "\n" + head2 + "null"
after = [x for x in sorted(t["cols"]) if x > "accepted_exception"]
c.execute("PRAGMA ignore_check_constraints=ON"); c.execute("BEGIN")
c.execute("DELETE FROM collection_attempt WHERE account_id=? AND region=? AND collector=? AND resource_type=?", (rr2["account_id"], rr2["region"], rr2["collector"], rr2["resource_type"]))
c.execute(f"UPDATE collection_attempt SET accepted_exception=?, {', '.join(x + '=?' for x in after)} WHERE account_id=? AND region=? AND collector=? AND resource_type=?",
          [forged] + [rr2[x] for x in after] + [r1["account_id"], r1["region"], r1["collector"], r1["resource_type"]])
c.execute("COMMIT"); c.close()
print(v, "forged file verify:", [(x[0][:2], x[1], x[2][:70]) for x in P.verify(f) if x[1] != "PASS"])
t0 = time.perf_counter(); P.verify(s); print(v, f"verify with framing checks: {time.perf_counter()-t0:.3f}s for {s.stat().st_size/1e6:.1f} MB")
for x in (w, s, w2, s2, f):
    x.unlink()
