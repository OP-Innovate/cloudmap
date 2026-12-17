"""pyrage: file mode of encrypt_file output, streaming encrypt_io into a pre-created 0600 fd, decrypt_io into a hashing
sink, and the plaintext-size formula from the age payload (16-byte nonce + 64 KiB chunks with 16-byte tags)."""
import hashlib, io, os, stat, time
import pyrage
from pyrage import x25519
os.umask(0o022)
alice, bob = x25519.Identity.generate(), x25519.Identity.generate()
rec = [alice.to_public(), bob.to_public()]
plain = os.urandom(5 * 65536 + 123)            # 5 full chunks + a partial one
open("ap_plain.bin", "wb").write(plain)
pyrage.encrypt_file("ap_plain.bin", "ap_file.age", rec)
print("encrypt_file output mode under umask 022:", oct(stat.S_IMODE(os.stat("ap_file.age").st_mode)))
fd = os.open("ap_io.age", os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
with open("ap_plain.bin", "rb") as src, os.fdopen(fd, "wb") as dst:
    pyrage.encrypt_io(src, dst, rec)
print("encrypt_io into pre-created fd mode:", oct(stat.S_IMODE(os.stat("ap_io.age").st_mode)))
class Sink:
    def __init__(self): self.h = hashlib.sha256(); self.n = 0
    def write(self, b): self.h.update(b); self.n += len(b); return len(b)
    def flush(self): pass
s = Sink()
with open("ap_io.age", "rb") as f:
    pyrage.decrypt_io(f, s, [bob])
print("decrypt_io into hashing sink matches plaintext sha256:", s.h.hexdigest() == hashlib.sha256(plain).hexdigest(), s.n)
def plaintext_size(path):
    data = open(path, "rb").read()
    end = data.index(b"\n--- ") + 1
    end = data.index(b"\n", end) + 1          # header ends after the MAC line
    c = len(data) - end - 16                  # minus the 16-byte payload nonce
    n = -(-c // (65536 + 16))                 # number of chunks
    return c - 16 * n
print("plaintext size from age payload:", plaintext_size("ap_io.age"), "actual:", len(plain))
for n in (0, 1, 65536, 65537, 2 * 65536):
    open("ap_t.bin", "wb").write(os.urandom(n)); pyrage.encrypt_file("ap_t.bin", "ap_t.age", rec)
    assert plaintext_size("ap_t.age") == n, n
print("formula holds for 0, 1, 64Ki, 64Ki+1, 128Ki bytes")
for f in ("ap_plain.bin", "ap_file.age", "ap_io.age", "ap_t.bin", "ap_t.age"):
    os.unlink(f)
