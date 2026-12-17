"""gzip_det: fixed 10-byte header (mtime 0, XFL 2, OS 255) + raw deflate + CRC32/ISIZE trailer.
Same bytes on Python 3.12-3.15 for a given deflate implementation (3.11/3.12 gzip.compress(mtime=0) delegated to
zlib.compress(wbits=31) and wrote the zlib build's OS byte)."""
import struct, sys, zlib, gzip, hashlib, json
HDR = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x02\xff"
def gzip_det(raw: bytes, level: int = 9) -> bytes:
    c = zlib.compressobj(level, zlib.DEFLATED, -15, 8, zlib.Z_DEFAULT_STRATEGY)
    return HDR + c.compress(raw) + c.flush() + struct.pack("<II", zlib.crc32(raw) & 0xffffffff, len(raw) & 0xffffffff)
def payload_sha256(chunks):  # [(id, raw_bytes)] -> list hash, unambiguous at chunk boundaries
    rows = [[cid, len(raw), hashlib.sha256(raw).hexdigest()] for cid, raw in sorted(chunks)]
    return hashlib.sha256(json.dumps(rows, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
if __name__ == "__main__":
    raw = json.dumps({"k": list(range(5000))}).encode()
    g = gzip_det(raw)
    assert gzip.decompress(g) == raw
    print(sys.version.split()[0], hashlib.sha256(g).hexdigest()[:16], "matches gzip.compress(mtime=0):", g == gzip.compress(raw, 9, mtime=0))
    # boundary ambiguity of naive concatenation:
    a = [("a", b"xy"), ("b", b"z")]; b = [("a", b"x"), ("b", b"yz")]
    naive = lambda cs: hashlib.sha256(b"".join(r for _, r in sorted(cs))).hexdigest()
    print("naive concat collides:", naive(a) == naive(b), "| list hash collides:", payload_sha256(a) == payload_sha256(b))
