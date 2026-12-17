"""Local experiment for the quality-release part (no network, no AWS).

E1a  two seals of the same rows are byte-identical on one SQLite library
E1b  header bytes that carry the library version (offsets 92 and 96) -> cross-version
     byte identity is impossible, so cross-environment tests must compare the content hash
E1c  application_id / user_version as a cheap format gate
E1d  hardened open: planted view and trigger are blocked
E1e  canary in free pages / WAL with and without secure_delete
E1f  integrity_check / quick_check throughput (sizes the open-and-verify budget)
"""
import hashlib, json, os, sqlite3, struct, sys, tempfile, time
from pathlib import Path

OUT = Path(__file__).resolve().parent / "exp_out"
OUT.mkdir(exist_ok=True)
APP_ID = 0x434D4150  # 'CMAP'
CANARY = "CANARY-7f3c1e9a-SECRET-do-not-store"

SCHEMA = """
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE resource(uid TEXT PRIMARY KEY, account_id TEXT NOT NULL, region TEXT NOT NULL,
  resource_type TEXT NOT NULL, configuration TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE api_call(call_seq INTEGER PRIMARY KEY, operation TEXT NOT NULL, body BLOB);
"""

def rows(n):
    for i in range(n):
        cfg = {"GroupId": f"sg-{i:017x}", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
               "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}], "Tags": [{"Key": "Name", "Value": f"web-{i}"}]}
        yield (f"AWS::EC2::SecurityGroup|aws|111122223333|us-east-1|sg-{i:017x}", "111122223333", "us-east-1",
               "AWS::EC2::SecurityGroup", json.dumps(cfg, sort_keys=True, separators=(",", ":")))

def seal(path: Path, n: int):
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path, isolation_level=None)
    # pin everything that build-time defaults could change
    for p in ("PRAGMA page_size=4096", "PRAGMA auto_vacuum=NONE", "PRAGMA encoding='UTF-8'",
              f"PRAGMA application_id={APP_ID}", "PRAGMA user_version=1000", "PRAGMA journal_mode=DELETE"):
        con.execute(p)
    con.executescript(SCHEMA)
    con.execute("BEGIN")
    con.executemany("INSERT INTO meta VALUES(?,?)", sorted({"schema_version": "1.0", "min_reader_schema": "1.0",
                    "canonicalization": "cm-jcs-1"}.items()))
    con.executemany("INSERT INTO resource VALUES(?,?,?,?,?)", sorted(rows(n)))
    con.executemany("INSERT INTO api_call VALUES(?,?,?)",
                    [(i, "ec2:DescribeSecurityGroups", os.urandom(0) + f"page-{i}".encode()) for i in range(n // 10)])
    con.execute("COMMIT")
    con.close()
    return hashlib.sha256(path.read_bytes()).hexdigest()

def header(path: Path):
    b = path.read_bytes()[:100]
    f = lambda off: struct.unpack(">I", b[off:off + 4])[0]
    return {"magic": b[:16].decode("ascii", "replace").rstrip("\x00"), "page_size": struct.unpack(">H", b[16:18])[0],
            "file_change_counter@24": f(24), "schema_cookie@40": f(40), "user_version@60": f(60),
            "application_id@68": hex(f(68)), "version_valid_for@92": f(92), "sqlite_version_number@96": f(96)}

def hardened_open(path: Path):
    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    if hasattr(con, "setconfig"):  # Python 3.12+
        con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)
    con.execute("PRAGMA trusted_schema=OFF")
    con.execute("PRAGMA cell_size_check=ON")
    con.execute("PRAGMA mmap_size=0")
    return con

def main():
    res = {"python": sys.version.split()[0], "sqlite": sqlite3.sqlite_version}
    a, b = OUT / "a.cmap.sqlite", OUT / "b.cmap.sqlite"
    res["E1a_two_seals_identical"] = seal(a, 2000) == seal(b, 2000)
    res["E1b_header"] = header(a)
    # E1d planted view + trigger
    evil = OUT / "evil.cmap.sqlite"
    seal(evil, 50)
    con = sqlite3.connect(evil, isolation_level=None)
    con.execute("CREATE VIEW aws_ec2_instance AS SELECT uid, account_id FROM resource")
    con.execute("CREATE TABLE log(x)")
    con.execute("CREATE TRIGGER t AFTER INSERT ON resource BEGIN INSERT INTO log VALUES('pwn'); END")
    con.close()
    h = hardened_open(evil)
    try:
        h.execute("SELECT count(*) FROM aws_ec2_instance").fetchone()
        res["E1d_planted_view_blocked"] = False
    except sqlite3.DatabaseError as e:
        res["E1d_planted_view_blocked"] = f"True ({e})"
    planted = h.execute("SELECT type,name FROM sqlite_schema WHERE type IN ('view','trigger')").fetchall()
    res["E1d_planted_objects_detected"] = planted
    try:
        h.execute("INSERT INTO resource VALUES('x','x','x','x','{}')")
        res["E1d_ro_write_blocked"] = False
    except sqlite3.DatabaseError as e:
        res["E1d_ro_write_blocked"] = f"True ({e})"
    h.close()
    # E1e canary in free pages
    for sd in (0, 1):
        p = OUT / f"canary_sd{sd}.sqlite"
        if p.exists():
            p.unlink()
        c = sqlite3.connect(p, isolation_level=None)
        c.execute(f"PRAGMA secure_delete={sd}")
        c.execute("CREATE TABLE t(v TEXT)")
        c.executemany("INSERT INTO t VALUES(?)", [(CANARY + "-" + str(i) + "x" * 200,) for i in range(200)])
        c.execute("DELETE FROM t")
        c.close()
        res[f"E1e_canary_bytes_left_secure_delete_{sd}"] = p.read_bytes().count(CANARY.encode())
    # E1f integrity_check throughput on a larger file
    big = OUT / "big.cmap.sqlite"
    seal(big, 120000)
    size_mb = big.stat().st_size / 1e6
    c = hardened_open(big)
    t = time.perf_counter(); ok = c.execute("PRAGMA integrity_check").fetchone()[0]; ti = time.perf_counter() - t
    t = time.perf_counter(); c.execute("PRAGMA quick_check").fetchone(); tq = time.perf_counter() - t
    c.close()
    res["E1f"] = {"size_mb": round(size_mb, 1), "integrity_check_s": round(ti, 3), "integrity_MBps": round(size_mb / ti),
                  "quick_check_s": round(tq, 3), "quick_MBps": round(size_mb / tq), "result": ok}
    for p in OUT.glob("*.sqlite"):
        p.unlink()
    print(json.dumps(res, indent=1, default=str))

if __name__ == "__main__":
    main()
