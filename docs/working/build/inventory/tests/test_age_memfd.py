import fcntl, hashlib, os, sqlite3, sys, time, tempfile
from pathlib import Path
sys.path.insert(0, sys.argv[1]); os.chdir(Path(sys.argv[1]) / "run")
import proto, pyrage
from pyrage import x25519
print("sqlite", sqlite3.sqlite_version)
src = Path("s1a.cmap.sqlite"); plain_sha = hashlib.sha256(src.read_bytes()).hexdigest()
alice = x25519.Identity.generate(); bob = x25519.Identity.generate()
t = time.perf_counter()
pyrage.encrypt_file(str(src), "s1a.cmap.age.tmp", [alice.to_public(), bob.to_public()])
os.chmod("s1a.cmap.age.tmp", 0o600); os.replace("s1a.cmap.age.tmp", "s1a.cmap.age")
hdr = open("s1a.cmap.age", "rb").read(300)
print("age header:", hdr.split(b"\n")[0].decode(), "| recipient stanzas:", hdr.count(b"\n-> X25519 "), "| bytes", os.path.getsize("s1a.cmap.age"), "vs", src.stat().st_size, f"| encrypt_file {time.perf_counter()-t:.3f}s")
# A) sealed memfd via /proc/self/fd/N
fd = os.memfd_create("cmap", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
with open("s1a.cmap.age", "rb") as fin, os.fdopen(os.dup(fd), "wb") as fout:
    pyrage.decrypt_io(fin, fout, [bob])
fcntl.fcntl(fd, fcntl.F_ADD_SEALS, fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL)
print("A memfd: readlink =", os.readlink(f"/proc/self/fd/{fd}"))
try:
    c = sqlite3.connect(f"file:/proc/self/fd/{fd}?mode=ro&immutable=1", uri=True); c.execute("select 1 from meta").fetchone(); print("A memfd open: OK")
except sqlite3.Error as e:
    print("A memfd open via /proc/self/fd:", e)
os.close(fd)
# B) deserialize into :memory: with hardening
t = time.perf_counter()
data = pyrage.decrypt(open("s1a.cmap.age", "rb").read(), [alice])
con = sqlite3.connect(":memory:", isolation_level=None)
con.deserialize(data); del data
for op, v in ((sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True), (sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False),
              (sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False), (sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)):
    con.setconfig(op, v)
qc = con.execute("PRAGMA quick_check").fetchone()[0]
con.execute("CREATE TEMP VIEW v AS SELECT count(*) n FROM main.resource")
con.execute("PRAGMA query_only=ON")
print("B deserialize+hardened: quick_check", qc, "| TEMP view n =", con.execute("select n from v").fetchone()[0], f"| {time.perf_counter()-t:.3f}s")
try:
    con.execute("DELETE FROM main.gap"); print("B write: allowed (bad)")
except sqlite3.Error as e:
    print("B write refused:", e)
con.close()
# C) unlinked 0600 file on tmpfs ($XDG_RUNTIME_DIR), opened immutable then unlinked
rt = os.environ.get("XDG_RUNTIME_DIR") or "/dev/shm"
fdt, p = tempfile.mkstemp(prefix="cloudmap-", suffix=".sqlite", dir=rt)
with open("s1a.cmap.age", "rb") as fin, os.fdopen(fdt, "wb") as fout:
    pyrage.decrypt_io(fin, fout, [alice])
print("C tmpfs file mode:", oct(os.stat(p).st_mode & 0o777), "dir:", rt)
c = proto.open_hardened(Path(p)); os.unlink(p)
print("C open then unlink: resources =", c.execute("select count(*) from resource").fetchone()[0], "| exists on disk:", os.path.exists(p))
c.close()
# wrong identity / truncation
b = open("s1a.cmap.age", "rb").read()
for name, blob, ids in (("wrong identity", b, [x25519.Identity.generate()]), ("truncated", b[:-1000], [alice]), ("bit flip", b[:500] + bytes([b[500] ^ 1]) + b[501:], [alice])):
    try:
        pyrage.decrypt(blob, ids); print(name, "-> decrypted (bad)")
    except pyrage.DecryptError as e:
        print(name, "->", type(e).__name__)
pp = pyrage.passphrase.encrypt(b"x", "correct horse")
print("passphrase stanza:", pp.split(b"\n")[1].split(b" ")[1].decode())
os.unlink("s1a.cmap.age")
