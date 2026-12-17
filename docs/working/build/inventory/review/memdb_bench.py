"""Decrypt an age inventory into a shared, read-only memdb (one plaintext copy per process) and time it."""
import io, os, secrets, sqlite3, sys, time
from pathlib import Path
sys.path.insert(0, os.path.abspath("."))
import proto_review as P
import pyrage
from pyrage import x25519
os.umask(0o077)
w, s = Path("mb_work.sqlite"), Path("mb.cmap.sqlite")
for f in (w, s):
    if f.exists(): f.unlink()
P.gen_working(w, 3, False); P.seal(w, s)
ident = x25519.Identity.generate()
fd = os.open("mb.cmap.age", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with open(s, "rb") as src, os.fdopen(fd, "wb") as dst:
    pyrage.encrypt_io(src, dst, [ident.to_public()])
t0 = time.perf_counter()
bio = io.BytesIO()
with open("mb.cmap.age", "rb") as f:
    pyrage.decrypt_io(f, bio, [ident])
buf = bio.getbuffer()
assert bytes(buf[:16]) == b"SQLite format 3\x00" and buf[18] == 1 and buf[19] == 1
t1 = time.perf_counter()
tmp = sqlite3.connect(":memory:", isolation_level=None); tmp.deserialize(buf); del buf; bio.close()
name = "/cmap-" + secrets.token_hex(16)
holder = sqlite3.connect(f"file:{name}?vfs=memdb", uri=True, isolation_level=None, check_same_thread=False)
tmp.backup(holder); tmp.close()
t2 = time.perf_counter()
r = sqlite3.connect(f"file:{name}?vfs=memdb&mode=ro", uri=True, isolation_level=None)
r.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True); r.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
ok = r.execute("PRAGMA quick_check").fetchone()[0]
t3 = time.perf_counter()
print(f"sqlite {sqlite3.sqlite_version}: {s.stat().st_size/1e6:.1f} MB | decrypt {t1-t0:.3f}s | deserialize+backup into memdb {t2-t1:.3f}s | quick_check {t3-t2:.3f}s ({ok}) | total {t3-t0:.3f}s")
r.close(); holder.close()
for f in (w, s, Path("mb.cmap.age")):
    f.unlink()
