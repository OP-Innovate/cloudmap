"""Second-preimage on the table digest via RawCanon splicing: delete a coverage row, keep table_sha256.
Uses the prototype (proto.py) unchanged. Local files only."""
import hashlib, os, shutil, sqlite3, sys
sys.path.insert(0, os.path.abspath(".."))
import proto, canon
here = os.path.abspath(".")
work, sealed, forged = (os.path.join(here, n) for n in ("fa_work.sqlite", "fa.cmap.sqlite", "fa_forged.cmap.sqlite"))
for f in (work, sealed, forged):
    if os.path.exists(f): os.unlink(f)
proto.gen_working(proto.Path(work), 7, False, n_accounts=1, target_resources=200)
proto.seal(proto.Path(work), proto.Path(sealed))
shutil.copy(sealed, forged)
con = sqlite3.connect(forged, isolation_level=None); con.row_factory = sqlite3.Row
t = proto.REG_BY["collection_attempt"]
rows = con.execute("SELECT * FROM collection_attempt ORDER BY account_id, region, collector, resource_type").fetchall()
# mark row 0 as a denied, unaccepted gap first (simulating what the attacker wants to hide) -- in the ORIGINAL too
con.close()
def set_denied(path):
    c = sqlite3.connect(path, isolation_level=None)
    k = rows[0]
    c.execute("UPDATE collection_attempt SET status='access_denied', error_code='AccessDenied' WHERE account_id=? AND region=? AND collector=? AND resource_type=?",
              (k["account_id"], k["region"], k["collector"], k["resource_type"]))
    c.close()
set_denied(sealed); set_denied(forged)
def digest(path):
    c = sqlite3.connect(path); c.row_factory = sqlite3.Row
    h = hashlib.sha256(); n = 0
    for line in proto.iter_table_lines(c, t):
        h.update(line); n += 1
    c.close(); return h.hexdigest(), n
orig_digest, orig_n = digest(sealed)
con = sqlite3.connect(forged, isolation_level=None); con.row_factory = sqlite3.Row
rows = con.execute("SELECT * FROM collection_attempt ORDER BY account_id, region, collector, resource_type").fetchall()
r1, r2 = rows[0], rows[1]
L1 = proto._row_line(t, r1).decode()[:-1]; L2 = proto._row_line(t, r2).decode()[:-1]
key = '"accepted_exception":'
i1 = L1.index(key) + len(key); i2 = L2.index(key) + len(key)
v1 = "null" if r1["accepted_exception"] is None else r1["accepted_exception"]
v2 = "null" if r2["accepted_exception"] is None else r2["accepted_exception"]
tail1 = L1[i1 + len(v1):]          # rest of row 1 after its accepted_exception value
head2 = L2[:i2]                    # row 2 up to its accepted_exception key
forged_json = v1 + tail1 + "\n" + head2 + v2
cols_after = [c for c in sorted(t["cols"]) if c > "accepted_exception"]
con.execute("PRAGMA ignore_check_constraints=ON")
con.execute("BEGIN")
con.execute("DELETE FROM collection_attempt WHERE account_id=? AND region=? AND collector=? AND resource_type=?",
            (r2["account_id"], r2["region"], r2["collector"], r2["resource_type"]))
sets = ", ".join(f"{c}=?" for c in cols_after)
con.execute(f"UPDATE collection_attempt SET accepted_exception=?, {sets} WHERE account_id=? AND region=? AND collector=? AND resource_type=?",
            [forged_json] + [r2[c] for c in cols_after] + [r1["account_id"], r1["region"], r1["collector"], r1["resource_type"]])
con.execute("COMMIT"); con.close()
forged_digest, forged_n = digest(forged)
print("original : rows", orig_n, "digest", orig_digest[:16], "| access_denied rows:",
      sqlite3.connect(sealed).execute("select count(*) from collection_attempt where status='access_denied'").fetchone()[0])
print("forged   : rows", forged_n, "digest", forged_digest[:16], "| access_denied rows:",
      sqlite3.connect(forged).execute("select count(*) from collection_attempt where status='access_denied'").fetchone()[0])
print("SAME TABLE DIGEST WITH ONE ROW REMOVED:", orig_digest == forged_digest and forged_n == orig_n - 1)
c = sqlite3.connect(forged)
print("caught by json_valid on JSON columns:", c.execute("select count(*) from collection_attempt where accepted_exception is not null and not json_valid(accepted_exception)").fetchone()[0], "row(s)")
print("caught by 'no control characters in spliced text':", c.execute("select count(*) from collection_attempt where instr(accepted_exception, char(10)) > 0").fetchone()[0], "row(s)")
print("foreign_key_check rows:", len(c.execute("pragma foreign_key_check").fetchall()))
for f in (work, sealed, forged):
    os.unlink(f)
