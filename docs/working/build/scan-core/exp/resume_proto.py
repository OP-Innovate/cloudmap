"""Prototype: scope-atomic commits with page staging, simulated crash, resume, and equivalence check."""
import hashlib, json, os, queue, re, sqlite3, sys, threading, zlib
HERE = os.path.dirname(os.path.abspath(__file__))
FORBIDDEN = [r"->", r"\bunixepoch\s*\(", r"\bformat\s*\(", r"\bjsonb", r"\bjson_pretty\s*\(", r"\bconcat\s*\(", r"\bstring_agg\s*\(", r"\btimediff\s*\(", r"\boctet_length\s*\("]
def lint(sql):
    body = "\n".join(l for l in sql.splitlines() if not l.strip().startswith("--"))
    return [p for p in FORBIDDEN if re.search(p, body, re.I)]

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def open_db(path):
    db = sqlite3.connect(path, isolation_level=None, check_same_thread=False)
    for p in ("journal_mode=WAL", "synchronous=NORMAL", "secure_delete=ON", "foreign_keys=ON"):
        db.execute(f"PRAGMA {p}")
    return db

def plan(db, scan_id):
    tid = 0
    rows = []
    for a in ("111122223333", "222200000002", "444455556666"):
        for r in ("eu-west-1", "us-east-1", "global"):
            for op in ("ec2.DescribeVpcs", "ec2.DescribeSecurityGroups", "ec2.DescribeSubnets", "ec2.DescribeNetworkAcls", "ec2.DescribeRouteTables"):
                tid += 1
                rows.append((tid, scan_id, f"{a}|{r}|ec2.network", "aws", "o-abc123defg", a, r, "ec2.network", op, "", None, 10, "pending"))
    db.executemany("INSERT INTO scan_task(task_id,scan_id,scope_key,partition,org_id,account_id,region,collector,operation,item_key,parent_task,priority,state) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)

def fake_pages(task):
    """Deterministic fake AWS: 1-3 pages per op, one op always denied in one account."""
    tid, acct, region, op = task
    if acct == "444455556666" and op.endswith("DescribeNetworkAcls"):
        return "access_denied", []
    n = (int(hashlib.sha256(f"{acct}{region}{op}".encode()).hexdigest(), 16) % 3) + 1
    return "ok", [{"Items": [f"{op}-{acct}-{region}-{p}-{i}" for i in range(2)], "page": p} for p in range(n)]

class Writer(threading.Thread):
    """Single supervised writer: stages pages (committed=0), commits a scope atomically."""
    def __init__(self, db, crash_after_scopes=None):
        super().__init__(daemon=True); self.db, self.q, self.crash_after = db, queue.Queue(maxsize=256), crash_after_scopes
        self.scopes_committed = 0; self.error = None
    def run(self):
        try:
            while True:
                msg = self.q.get()
                if msg is None: return
                kind = msg[0]
                if kind == "page":
                    _, tid, acct, region, op, page, body = msg
                    raw = canon(body).encode(); sha = hashlib.sha256(raw).hexdigest()
                    self.db.execute("BEGIN")
                    self.db.execute("INSERT OR IGNORE INTO body_blob VALUES (?,?,?)", (sha, zlib.compress(raw, 6), len(raw)))
                    self.db.execute("INSERT INTO api_call(task_id,partition,org_id,account_id,region,service,operation,page,attempt,params,http_status,body_sha256,committed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,0)",
                                    (tid, "aws", "o-abc123defg", acct, region, "ec2", op.split(".")[1], page, 1, "{}", 200, sha))
                    self.db.execute("COMMIT")
                elif kind == "scope":
                    _, scope_key, results = msg
                    if self.crash_after is not None and self.scopes_committed >= self.crash_after:
                        raise SystemExit("simulated crash mid-scope (pages staged, scope not committed)")
                    self.db.execute("BEGIN IMMEDIATE")
                    for (tid, acct, region, op, status, items, pages) in results:
                        self.db.execute("UPDATE api_call SET committed=1 WHERE task_id=?", (tid,))
                        self.db.execute("INSERT INTO collection_attempt(partition,org_id,account_id,region,collector,operation,resource_type,status,item_count,pages,started_at,finished_at,collector_version) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                        ("aws", "o-abc123defg", acct, region, "ec2.network", op, "AWS::EC2::*", status, items if status == "ok" else None, pages, "T0", "T1", "1.0.0"))
                        self.db.execute("UPDATE scan_task SET state='done', outcome=?, pages=?, items=? WHERE task_id=?", (status, pages, items, tid))
                    self.db.execute("COMMIT"); self.scopes_committed += 1
        except BaseException as e:
            self.error = e
            try: self.db.execute("ROLLBACK")
            except Exception: pass

def run(db, scan_id, crash_after=None):
    # resume prologue: drop staged pages of unfinished tasks, reset running tasks
    db.execute("BEGIN IMMEDIATE")
    staged = db.execute("SELECT count(*) FROM api_call WHERE committed=0").fetchone()[0]
    db.execute("DELETE FROM api_call WHERE committed=0")
    db.execute("DELETE FROM body_blob WHERE sha256 NOT IN (SELECT body_sha256 FROM api_call WHERE body_sha256 IS NOT NULL)")
    db.execute("UPDATE scan_task SET state='pending' WHERE state='running'")
    db.execute("COMMIT")
    w = Writer(db, crash_after); w.start()
    scopes = [r[0] for r in db.execute("SELECT DISTINCT scope_key FROM scan_task WHERE scan_id=? AND state='pending' ORDER BY scope_key", (scan_id,))]
    for sk in scopes:
        tasks = db.execute("SELECT task_id, account_id, region, operation FROM scan_task WHERE scope_key=? AND state='pending' ORDER BY task_id", (sk,)).fetchall()
        results = []
        for t in tasks:
            status, pages = fake_pages(t)
            for i, p in enumerate(pages):
                w.q.put(("page", t[0], t[1], t[2], t[3], i, p))
            results.append((t[0], t[1], t[2], t[3], status, sum(len(p["Items"]) for p in pages), len(pages)))
        w.q.put(("scope", sk, results))
        if w.error: break
    w.q.put(None); w.join()
    return staged, w.error

def fingerprint(db):
    h = hashlib.sha256()
    for row in db.execute("SELECT a.account_id,a.region,a.operation,a.page,b.zbody FROM api_call a JOIN body_blob b ON b.sha256=a.body_sha256 WHERE committed=1 ORDER BY a.account_id,a.region,a.operation,a.page"):
        h.update(canon([row[0], row[1], row[2], row[3], zlib.decompress(row[4]).decode()]).encode())
    for row in db.execute("SELECT account_id,region,operation,status,item_count,pages FROM collection_attempt ORDER BY 1,2,3"):
        h.update(canon(list(row)).encode())
    return h.hexdigest()

def main():
    schema = open(os.path.join(HERE, "schema_scan_core.sql")).read()
    print("sqlite", sqlite3.sqlite_version, "lint hits:", lint(schema))
    out = {}
    for name in ("clean", "crashy"):
        p = os.path.join(HERE, f"work_{name}.sqlite")
        for suffix in ("", "-wal", "-shm"):
            if os.path.exists(p + suffix): os.remove(p + suffix)
        db = open_db(p); db.executescript(schema); plan(db, "0193a2f4")
        if name == "clean":
            run(db, "0193a2f4")
        else:
            staged0, err = run(db, "0193a2f4", crash_after=4)
            done_after_crash = db.execute("SELECT count(*) FROM scan_task WHERE state='done'").fetchone()[0]
            staged_rows = db.execute("SELECT count(*) FROM api_call WHERE committed=0").fetchone()[0]
            staged1, err2 = run(db, "0193a2f4")     # resume
            out["crash"] = {"error": str(err), "tasks_done_at_crash": done_after_crash, "staged_rows_left_by_crash": staged_rows,
                            "staged_rows_dropped_on_resume": staged1, "resume_error": str(err2)}
        out[name] = {"fingerprint": fingerprint(db),
                     "tasks_done": db.execute("SELECT count(*) FROM scan_task WHERE state='done'").fetchone()[0],
                     "denied_rows": db.execute("SELECT count(*) FROM collection_attempt WHERE status='access_denied'").fetchone()[0],
                     "denied_with_item_count": db.execute("SELECT count(*) FROM collection_attempt WHERE status='access_denied' AND item_count IS NOT NULL").fetchone()[0]}
        db.close()
    out["equivalent"] = out["clean"]["fingerprint"] == out["crashy"]["fingerprint"]
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
