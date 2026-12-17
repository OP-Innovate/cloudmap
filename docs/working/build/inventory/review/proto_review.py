"""Prototype of the cloudmap inventory store: working DB, seal, hardened open, verify (no AWS involved).

Usage: python proto.py gen   WORK.sqlite SEED [SHUFFLE]
       python proto.py seal  WORK.sqlite OUT.cmap.sqlite
       python proto.py verify OUT.cmap.sqlite
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import re
import sqlite3
import sys
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(HERE))
import canon  # noqa: E402

SCHEMA_SQL = Path(os.environ.get("CMAP_SCHEMA", HERE / "schema.sql")).read_text()
SEAL_RESULT_KEYS = {"content_sha256", "table_sha256", "state_sha256", "row_counts", "prev_scan_id",
                    "prev_content_sha256", "chain_sha256", "sealed_by_sqlite"}

# ------------------------------------------------------------------ schema registry (derived from the DDL)
def _split_ddl(sql: str):
    """Split the DDL into statements, keeping inline comments (they stay visible in sqlite_schema for SQL users)."""
    stmts, cur = [], []
    for line in sql.splitlines():
        code = line.split("--", 1)[0]
        if not cur and not code.strip():
            continue
        cur.append(line)
        if code.rstrip().endswith(";"):
            last = cur[-1]
            cut = last.split("--", 1)[0].rstrip()
            cur[-1] = cut[:-1]
            stmts.append("\n".join(cur).strip())
            cur = []
    tables = [s for s in stmts if s.upper().startswith("CREATE TABLE")]
    indexes = [s for s in stmts if s.upper().startswith(("CREATE INDEX", "CREATE UNIQUE INDEX"))]
    return tables, indexes

TABLE_DDL, INDEX_DDL = _split_ddl(SCHEMA_SQL)

def registry():
    con = sqlite3.connect(":memory:")
    for t in TABLE_DDL:
        con.execute(t)
    reg = []
    for ddl in TABLE_DDL:
        name = re.match(r"CREATE TABLE (\w+)", ddl).group(1)
        cols = con.execute(f"PRAGMA table_info({name})").fetchall()  # cid,name,type,notnull,dflt,pk
        pk = [c[1] for c in sorted((c for c in cols if c[5]), key=lambda c: c[5])]
        json_cols = set(re.findall(r"json_valid\((\w+)\)", ddl))
        call_refs = {fk[3] for fk in con.execute(f"PRAGMA foreign_key_list({name})") if fk[2] == "api_call" and fk[4] == "call_id"}
        nullable = {c[1] for c in cols if not c[3]}
        reg.append({"name": name, "cols": [c[1] for c in cols], "types": {c[1]: c[2] for c in cols},
                    "pk": pk, "json": json_cols, "call_refs": call_refs, "nullable": nullable})
    con.close()
    return reg

REG = registry()
REG_BY = {t["name"]: t for t in REG}

# ------------------------------------------------------------------ synthetic working DB (stands in for the scanner)
REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-west-2", "eu-central-1", "eu-north-1",
           "ap-south-1", "ap-northeast-1", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2", "ca-central-1",
           "sa-east-1", "eu-west-3", "ap-northeast-3"]
TYPES = [("ec2", "DescribeVpcs", "AWS::EC2::VPC", "Vpcs", 1), ("ec2", "DescribeSubnets", "AWS::EC2::Subnet", "Subnets", 4),
         ("ec2", "DescribeSecurityGroups", "AWS::EC2::SecurityGroup", "SecurityGroups", 6),
         ("ec2", "DescribeInstances", "AWS::EC2::Instance", "Reservations", 5),
         ("ec2", "DescribeRouteTables", "AWS::EC2::RouteTable", "RouteTables", 3),
         ("ec2", "DescribeNetworkAcls", "AWS::EC2::NetworkAcl", "NetworkAcls", 2),
         ("lambda", "ListFunctions", "AWS::Lambda::Function", "Functions", 3),
         ("rds", "DescribeDBInstances", "AWS::RDS::DBInstance", "DBInstances", 1)]

def _rand_item(rnd: random.Random, rtype: str, i: int) -> dict:
    blob = lambda n: "".join(rnd.choice("abcdef0123456789") for _ in range(n))
    base = {"Id": f"{rtype.split('::')[-1].lower()}-{blob(17)}", "OwnerId": "111122223333",
            "Tags": [{"Key": "Name", "Value": f"svc-{i}"}, {"Key": "env", "Value": rnd.choice(["prod", "dev", "stage"])}],
            "Description": "created in the console " + blob(24), "State": rnd.choice(["available", "running", "stopped"]),
            "Nested": [{"K": blob(12), "V": [blob(8) for _ in range(6)], "Port": rnd.randrange(65536), "Enabled": True,
                        "Null": None} for _ in range(rnd.randrange(4, 9))]}
    if rtype.startswith("AWS::Lambda"):
        base["Created"] = 1.712345678e9 + rnd.random()  # epoch float as on JSON-protocol wires
        base["Environment"] = {"Variables": {"API_TOKEN": "cmap:redacted:v1:hmac-sha256:k1:" + blob(32) + ":len=16-31:rule=lambda.env"}}
    return base

def gen_working(path: Path, seed: int, shuffle: bool, n_accounts: int = 4, target_resources: int = 6800):
    rnd = random.Random(seed)
    if path.exists():
        path.unlink()
    con = sqlite3.connect(path, isolation_level=None)
    con.execute("PRAGMA journal_mode=WAL"); con.execute("PRAGMA synchronous=NORMAL"); con.execute("PRAGMA secure_delete=ON")
    for t in TABLE_DDL:
        con.execute(t)
    accounts = [f"{111122223333 + k * 1111:012d}" for k in range(n_accounts)]
    per_cell = max(1, target_resources // (n_accounts * len(REGIONS) * sum(w for *_, w in TYPES)))
    # Build all logical facts first (deterministic in seed), then insert in an order that depends on `shuffle`
    calls, resources, attempts, edges = [], [], [], []
    for acct in accounts:
        for region in REGIONS:
            for svc, op, rtype, key, weight in TYPES:
                n = per_cell * weight if region in REGIONS[:6] else (weight if rnd.random() < 0.15 else 0)
                items = [_rand_item(rnd, rtype, i) for i in range(n)]
                pages = [items[j:j + 50] for j in range(0, len(items), 50)] or [[]]
                for pno, page in enumerate(pages):
                    body = {key: page, "NextToken": None if pno == len(pages) - 1 else f"tok{pno}"}
                    calls.append(dict(account_id=acct, region=region, service=svc, operation=op, page_no=pno,
                                      params={"MaxResults": 50}, body=body, rtype=rtype, key=key, items=page))
                attempts.append(dict(account_id=acct, region=region, collector=svc, resource_type=rtype,
                                     status="ok" if items else "ok_empty", items=len(items), pages=len(pages)))
            for svc, op in (("account", "ListRegions"),):
                pass
    order = list(range(len(calls)))
    if shuffle:
        random.Random(seed + 99).shuffle(order)
    con.execute("BEGIN")
    bodies = {}
    tmp_ids = list(range(1, len(calls) + 1))
    if shuffle:
        random.Random(seed + 7).shuffle(tmp_ids)   # temp ids depend on thread timing in real scans
    for n, ci in enumerate(order):
        c = calls[ci]
        txt = canon.dumps(c["body"]); sha = hashlib.sha256(txt.encode()).hexdigest()
        if sha not in bodies:
            con.execute("INSERT INTO body(sha256,raw_len,codec,data) VALUES (?,?,?,?)",
                        (sha, len(txt.encode()), "zlib", zlib.compress(txt.encode(), 6)))
            bodies[sha] = con.execute("SELECT body_id FROM body WHERE sha256=?", (sha,)).fetchone()[0]
        cid = tmp_ids[ci]
        con.execute("""INSERT INTO api_call(call_id,tenant_id,partition,org_id,account_id,region,service,operation,iam_action,protocol,params,page_no,
                       http_status,request_id,outcome,retries,started_at,duration_ms,body_form,body_id,collector,collector_version)
                       VALUES (?,'o-a1b2c3d4e5','aws','o-a1b2c3d4e5',?,?,?,?,?,?,?,?,200,?, 'ok',0,?,?,?,?,?,?)""",
                    (cid, c["account_id"], c["region"], c["service"], c["operation"], f"{c['service']}:{c['operation']}",
                     "ec2" if c["service"] == "ec2" else "rest-json", canon.dumps(c["params"]), c["page_no"],
                     f"det-{ci}", "2026-11-19T10:00:00Z", 12,
                     "parsed_xml" if c["service"] == "ec2" else "wire_json", bodies[sha], c["service"], "1.0.0"))
        for idx, item in enumerate(c["items"]):
            ident = item["Id"]
            uid = "|".join([c["rtype"], "aws", c["account_id"], c["region"], ident])
            conf = canon.dumps(item)
            tags = {t["Key"]: t["Value"] for t in item["Tags"]}
            supp = {} if not c["rtype"].endswith("SecurityGroup") else {"ec2:DescribeSecurityGroupRules": {"status": "ok", "value": {"Rules": []}}}
            cfg_sha = canon.sha256_hex({"configuration": item, "supplementary": supp, "tags": tags})
            con.execute("""INSERT INTO resource(uid,org_id,tenant_id,partition,account_id,region,resource_type,id_parts,primary_id,arn,name,
                           capture_status,discovered_by,configuration,supplementary,tags,captured_at,config_sha256,stable_sha256,collector,
                           collector_version,source_call_id,source_pointer) VALUES (?,'o-a1b2c3d4e5',?,?,?,?,?,?,?,?,?,'recorded',?,?,?,?,?,?,?,?,?,?,?)""",
                        (uid, "o-a1b2c3d4e5", "aws", c["account_id"], c["region"], c["rtype"], canon.dumps([ident]), ident,
                         f"arn:aws:{c['service']}:{c['region']}:{c['account_id']}:{ident}", tags.get("Name"),
                         canon.dumps([f"collector:{c['service']}"]), conf, canon.dumps(supp), canon.dumps(tags),
                         "2026-11-19T10:00:00Z", cfg_sha, cfg_sha, c["service"], "1.0.0", cid, f"/{c['key']}/{idx}"))
            con.execute("INSERT INTO resource_evidence(uid,role,call_id,json_pointer,status) VALUES (?,?,?,?,'ok')",
                        (uid, "primary", cid, f"/{c['key']}/{idx}"))
            for key in ("vpc_id", "subnet_id"):
                con.execute("INSERT INTO attr(uid,key,value) VALUES (?,?,?)", (uid, key, f"{key}-{c['account_id']}-{c['region']}"))
            if c["rtype"] != "AWS::EC2::VPC":
                vpc_uid = "|".join(["AWS::EC2::VPC", "aws", c["account_id"], c["region"], "vpc-shared"])
                edges.append((uid, "in_vpc", vpc_uid, cid, f"/{c['key']}/{idx}/VpcId"))
    # placeholders and edges
    con.execute("INSERT OR IGNORE INTO edge_kind VALUES ('in_vpc','containment',1,'resource is placed in the VPC')")
    seen = set()
    for src, rel, dst, cid, ptr in (edges if not shuffle else random.Random(seed + 3).sample(edges, len(edges))):
        if dst not in seen:
            seen.add(dst)
            a, r = dst.split("|")[2], dst.split("|")[3]
            con.execute("""INSERT OR IGNORE INTO resource(uid,org_id,tenant_id,partition,account_id,region,resource_type,id_parts,primary_id,
                           capture_status,placeholder_reason,discovered_by,captured_at,config_sha256,stable_sha256)
                           VALUES (?,'o-a1b2c3d4e5',?,?,?,?,?,?,?, 'referenced_only','dangling','[\"link\"]','2026-11-19T10:00:00Z',?,?)""",
                        (dst, "o-a1b2c3d4e5", "aws", a, r, "AWS::EC2::VPC", '["vpc-shared"]', "vpc-shared", canon.sha256_hex(None), canon.sha256_hex(None)))
        con.execute("""INSERT INTO edge(src_uid,rel,dst_uid,basis,certainty,dst_class,cross_account,confirmed_by)
                       VALUES (?,?,?,'api','definite','dangling',0,'src')""", (src, rel, dst))
        con.execute("INSERT INTO edge_evidence VALUES (?,?,?,1,'src',?,?,NULL)", (src, rel, dst, cid, ptr))
    for a in (attempts if not shuffle else random.Random(seed + 5).sample(attempts, len(attempts))):
        con.execute("""INSERT INTO collection_attempt(partition,org_id,account_id,region,collector,resource_type,status,items,pages,calls)
                       VALUES ('aws','o-a1b2c3d4e5',?,?,?,?,?,?,?,?)""", (a["account_id"], a["region"], a["collector"], a["resource_type"],
                                                    a["status"], a["items"], a["pages"], a["pages"]))
    for acct in accounts:
        con.execute("""INSERT INTO account(account_id,partition,org_id,tenant_id,name,in_scope,reachability)
                       VALUES (?,?,?,?,?,1,'ok')""", (acct, "aws", "o-a1b2c3d4e5", "o-a1b2c3d4e5", f"acct-{acct[-4:]}"))
        for region in REGIONS:
            con.execute("INSERT INTO region_status(partition,org_id,account_id,region,opt_status,scannable,source,scp_prediction,scan_mode) VALUES ('aws','o-a1b2c3d4e5',?,?,?,?,?,'ALLOW','full')",
                        (acct, region, "ENABLED_BY_DEFAULT", 1, "account:ListRegions"))
    con.execute("""INSERT INTO scan(scan_id,org_key,partition,org_id,tenant_id,mode,status,started_at,finished_at,plan_sha256,
                   tool,args,exit_code) VALUES ('0193a2f4-6b1c-7d2e-8f30-415263748596','acme','aws','o-a1b2c3d4e5',
                   'o-a1b2c3d4e5','organization','complete','2026-11-19T10:00:00Z','2026-11-19T10:20:00Z',?,?,?,0)""",
                (canon.sha256_hex({"plan": 1}), canon.dumps({"cloudmap": "0.1.0"}), canon.dumps({"argv": ["scan"]})))
    for k, v in (("format", "cloudmap-inventory"), ("schema_version", "1.0"), ("min_reader_version", "1.0"),
                 ("canon", canon.CANON_ID), ("scan_id", "0193a2f4-6b1c-7d2e-8f30-415263748596"), ("org_key", "acme"),
                 ("fp_key_id", "k1"), ("redaction_policy_version", "1")):
        con.execute("INSERT INTO meta VALUES (?,?)", (k, v))
    con.execute("COMMIT")
    con.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    con.close()
    return len(calls), len(bodies)

# ------------------------------------------------------------------ canonical export lines and hashes
def _row_line(t: dict, row: sqlite3.Row, extra: dict | None = None) -> bytes:
    obj = {}
    for c in t["cols"]:
        v = row[c]
        if t["name"] == "body" and c == "data":
            continue
        if t["name"] == "body" and c == "codec":
            continue
        if v is not None and c in t["json"]:
            obj[c] = canon.RawCanon(v)
        else:
            obj[c] = v
    if extra:
        obj.update(extra)
    return (canon.dumps(obj) + "\n").encode("utf-8")

_CTRL = re.compile(r"[\x00-\x1f]")
_CTRLB = re.compile(rb"[\x00-\x1f]")
class FramingError(ValueError):
    pass
def iter_table_lines(con: sqlite3.Connection, t: dict, schema: str = "main"):
    order = ", ".join(t["pk"])
    if t["json"]:
        bad = " OR ".join(f"({c} IS NOT NULL AND (NOT json_valid({c}) OR instr({c}, char(10)) > 0 OR instr({c}, char(13)) > 0 OR instr({c}, char(9)) > 0"
                          + (f" OR {c} = 'null'" if c in t["nullable"] else "") + "))" for c in sorted(t["json"]))
        n = con.execute(f"SELECT count(*) FROM {schema}.{t['name']} WHERE {bad}").fetchone()[0]
        if n:
            raise FramingError(f"{t['name']}: {n} row(s) with a JSON column that is not single-line canonical-shaped JSON")
    q = f"SELECT * FROM {schema}.{t['name']} ORDER BY {order}"
    if t["name"] == "meta":
        q = f"SELECT * FROM {schema}.meta WHERE key NOT IN ({','.join('?' * len(SEAL_RESULT_KEYS))}) ORDER BY key"
        rows = con.execute(q, sorted(SEAL_RESULT_KEYS))
    else:
        rows = con.execute(q)
    for row in rows:
        if t["name"] == "body":
            data = row["data"]
            raw = zlib.decompress(data) if row["codec"] == "zlib" else data
            if hashlib.sha256(raw).hexdigest() != row["sha256"]:
                raise ValueError(f"body {row['body_id']} sha256 mismatch")
            if _CTRLB.search(raw):
                raise FramingError(f"body {row['body_id']} contains raw control characters")
            yield _row_line(t, row, {"content": canon.RawCanon(raw.decode("utf-8"))})
        else:
            yield _row_line(t, row)

def table_digests(con: sqlite3.Connection, schema: str = "main"):
    con.row_factory = sqlite3.Row
    out, counts = {}, {}
    for t in REG:
        h = hashlib.sha256(); n = 0
        for line in iter_table_lines(con, t, schema):
            h.update(line); n += 1
        out[t["name"]] = h.hexdigest(); counts[t["name"]] = n
    content = canon.sha256_hex({"canon": canon.CANON_ID, "schema": "1.0", "tables": out})
    return content, out, counts

# ------------------------------------------------------------------ seal
def seal(work: Path, out: Path, prev: dict | None = None) -> dict:
    t0 = time.perf_counter()
    tmp = out.with_name(out.name + ".sealing")
    if tmp.exists():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    os.close(fd)
    con = sqlite3.connect(f"file:{tmp}", uri=True, isolation_level=None)
    con.execute("PRAGMA page_size=4096"); con.execute("PRAGMA auto_vacuum=NONE")
    con.execute("PRAGMA journal_mode=OFF"); con.execute("PRAGMA synchronous=OFF")
    con.execute("PRAGMA application_id=1129136464"); con.execute("PRAGMA user_version=1000")
    con.execute(f"ATTACH 'file:{work}?mode=ro' AS w")
    dbl = {r[1]: r[2] for r in con.execute("PRAGMA database_list")}
    if os.path.realpath(dbl.get("w", "")) != os.path.realpath(work):   # stock builds without SQLITE_USE_URI need uri=True
        raise RuntimeError(f"ATTACH did not open the working DB read-only: {dbl}")
    con.execute("BEGIN")
    for ddl in TABLE_DDL:
        con.execute(ddl)
    # canonical renumbering maps (window functions: SQLite >= 3.25)
    con.execute("""CREATE TEMP TABLE callmap AS
                   SELECT call_id AS old, ROW_NUMBER() OVER (ORDER BY account_id, region, service, operation, params,
                          page_no, (SELECT sha256 FROM w.body b WHERE b.body_id = c.body_id), started_at, call_id) AS new
                   FROM w.api_call c""")
    con.execute("CREATE UNIQUE INDEX temp.callmap_old ON callmap(old)")
    con.execute("CREATE TEMP TABLE bodymap AS SELECT body_id AS old, ROW_NUMBER() OVER (ORDER BY sha256) AS new FROM w.body WHERE body_id IN (SELECT body_id FROM w.api_call WHERE body_id IS NOT NULL)")
    con.execute("CREATE UNIQUE INDEX temp.bodymap_old ON bodymap(old)")
    for t in REG:
        call_cols = t["call_refs"]
        cols = t["cols"]
        sel = []
        for c in cols:
            if c in call_cols or (t["name"] == "api_call" and c == "call_id"):
                sel.append(f"(SELECT new FROM temp.callmap WHERE old = x.{c}) AS {c}")
            elif (t["name"] in ("body", "api_call")) and c == "body_id":
                sel.append(f"(SELECT new FROM temp.bodymap WHERE old = x.{c}) AS {c}")
            else:
                sel.append(f"x.{c}")
        order = ", ".join(t["pk"])
        where = " WHERE x.body_id IN (SELECT old FROM temp.bodymap)" if t["name"] == "body" else ""
        con.execute(f"INSERT INTO main.{t['name']} ({', '.join(cols)}) SELECT * FROM (SELECT {', '.join(sel)} FROM w.{t['name']} x{where}) ORDER BY {order}")
    con.execute("COMMIT")
    t1 = time.perf_counter()
    con.execute("BEGIN")
    for ddl in INDEX_DDL:
        con.execute(ddl)
    con.execute("COMMIT")
    t2 = time.perf_counter()
    content, digests, counts = table_digests(con)
    state = hashlib.sha256()
    for uid, cs in con.execute("SELECT uid, config_sha256 FROM resource ORDER BY uid"):
        state.update(f"{uid}\t{cs}\n".encode())
    chain = canon.sha256_hex({"prev": (prev or {}).get("chain_sha256"), "content_sha256": content,
                              "scan_id": con.execute("SELECT value FROM meta WHERE key='scan_id'").fetchone()[0]})
    con.execute("BEGIN")
    for k, v in (("content_sha256", content), ("table_sha256", canon.dumps(digests)), ("state_sha256", state.hexdigest()),
                 ("row_counts", canon.dumps(counts)), ("chain_sha256", chain),
                 ("prev_content_sha256", (prev or {}).get("content_sha256") or ""),
                 ("sealed_by_sqlite", sqlite3.sqlite_version)):
        con.execute("INSERT INTO meta(key,value) VALUES (?,?)", (k, v))
    con.execute("COMMIT")
    con.execute("DETACH w")
    con.close()
    t3 = time.perf_counter()
    fd = os.open(tmp, os.O_RDONLY); os.fsync(fd); os.close(fd)
    os.replace(tmp, out)
    dfd = os.open(out.parent, os.O_RDONLY); os.fsync(dfd); os.close(dfd)
    return {"content_sha256": content, "chain_sha256": chain, "copy_s": round(t1 - t0, 3), "index_s": round(t2 - t1, 3),
            "hash_s": round(t3 - t2, 3), "bytes": out.stat().st_size, "counts": counts,
            "file_sha256": hashlib.sha256(out.read_bytes()).hexdigest(), "sqlite": sqlite3.sqlite_version}

# ------------------------------------------------------------------ hardened open + verify
EXPECTED_SCHEMA = None

def expected_schema():
    global EXPECTED_SCHEMA
    if EXPECTED_SCHEMA is None:
        con = sqlite3.connect(":memory:")
        for s in TABLE_DDL + INDEX_DDL:
            con.execute(s)
        EXPECTED_SCHEMA = sorted(con.execute("SELECT type, name, tbl_name, sql FROM sqlite_schema").fetchall(),
                                 key=lambda r: (r[0], r[1]))
        con.close()
    return EXPECTED_SCHEMA

def open_hardened(path: Path, setup=None) -> sqlite3.Connection:
    with open(path, "rb") as f:
        hdr = f.read(100)
    if hdr[:16] != b"SQLite format 3\x00":
        raise ValueError("not a SQLite file")
    if hdr[18] != 1 or hdr[19] != 1:
        raise ValueError("WAL-mode file: sealed inventories use rollback-journal format (bytes 18/19 must be 1)")
    if int.from_bytes(hdr[68:72], "big") != 1129136464:
        raise ValueError("application_id is not CMAP")
    con = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True, isolation_level=None)
    if hasattr(con, "setconfig"):
        con.setconfig(sqlite3.SQLITE_DBCONFIG_DEFENSIVE, True)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_TRUSTED_SCHEMA, False)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_TRIGGER, False)
        con.setconfig(sqlite3.SQLITE_DBCONFIG_ENABLE_VIEW, False)
    for p in ("PRAGMA cell_size_check=ON", "PRAGMA mmap_size=0", "PRAGMA trusted_schema=OFF"):
        con.execute(p)
    if setup:            # TEMP views and UDFs must be created before query_only (it also blocks CREATE TEMP VIEW)
        setup(con)
    con.execute("PRAGMA query_only=ON")
    con.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 2)
    return con

def verify(path: Path, full: bool = False) -> list:
    res = []
    def r(check, ok, detail=""):
        res.append((check, "PASS" if ok else "FAIL", detail))
    try:
        con = open_hardened(path)
    except Exception as e:
        return [("V1 open", "FAIL", str(e))]
    r("V1 header+hardened open", True)
    try:
        ic = con.execute("PRAGMA quick_check" if not full else "PRAGMA integrity_check").fetchall()
    except sqlite3.DatabaseError as e:
        r("V3 integrity", False, f"{type(e).__name__}: {e}")
        con.close()
        return res   # never parse further into a malformed file
    r("V3 integrity", ic == [("ok",)], str(ic[:3]))
    if ic != [("ok",)]:
        con.close()
        return res
    got = sorted(con.execute("SELECT type, name, tbl_name, sql FROM sqlite_schema").fetchall(), key=lambda x: (x[0], x[1]))
    exp = expected_schema()
    extra = [g[:2] for g in got if g not in exp]
    missing = [e[:2] for e in exp if e not in got]
    r("V4 schema allowlist (no extra tables/views/triggers/indexes)", not extra and not missing,
      f"extra={extra} missing={missing}")
    fk = con.execute("PRAGMA foreign_key_check").fetchall()
    r("V5 foreign keys", not fk, str(fk[:3]))
    meta = dict(con.execute("SELECT key, value FROM meta").fetchall())
    try:
        content, digests, counts = table_digests(con)
        bad = [k for k, v in digests.items() if json.loads(meta.get("table_sha256", "{}")).get(k) != v]
        r("V6 content hash", content == meta.get("content_sha256") and not bad, f"tables differing: {bad}")
    except Exception as e:
        r("V6 content hash", False, str(e))
    con.close()
    return res

if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "gen":
        print(json.dumps(gen_working(Path(sys.argv[2]), int(sys.argv[3]), len(sys.argv) > 4 and sys.argv[4] == "shuffle")))
    elif cmd == "seal":
        r = seal(Path(sys.argv[2]), Path(sys.argv[3]))
        r.pop("counts")
        print(json.dumps(r))
    elif cmd == "verify":
        for row in verify(Path(sys.argv[2]), full=len(sys.argv) > 3):
            print(*row, sep=" | ")
