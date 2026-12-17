"""derived.db experiment: read-only ATTACH of a sealed inventory, a check as SQL with json_each,
UNKNOWN propagation from coverage, deterministic finding IDs and a canonical content hash."""
import hashlib, json, os, random, sqlite3, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
WORK = os.path.join(HERE, "..", "work"); os.makedirs(WORK, exist_ok=True)

def canon(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

def build_inventory(path, seed):
    if os.path.exists(path): os.remove(path)
    db = sqlite3.connect(path)
    db.executescript("""
    CREATE TABLE resource (uid TEXT PRIMARY KEY, resource_type TEXT NOT NULL, partition TEXT NOT NULL,
      org_id TEXT NOT NULL, account_id TEXT NOT NULL, region TEXT NOT NULL, name TEXT, configuration TEXT NOT NULL) STRICT;
    CREATE TABLE collection_attempt (account_id TEXT, region TEXT, collector TEXT, resource_type TEXT,
      status TEXT, gap_id TEXT, PRIMARY KEY (account_id, region, collector, resource_type)) STRICT;
    CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT) STRICT;""")
    rows = []
    for i in range(300):
        acct = ["111122223333", "444455556666"][i % 2]
        perms = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
        if i % 7 == 0: perms.append({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})
        if i % 11 == 0: perms.append({"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]})
        sg = f"sg-{i:017x}"
        rows.append((f"AWS::EC2::SecurityGroup|aws|{acct}|us-east-1|{sg}", "AWS::EC2::SecurityGroup", "aws", "o-abc", acct,
                     "us-east-1", f"sg{i}", canon({"GroupId": sg, "IpPermissions": perms})))
    random.Random(seed).shuffle(rows)  # insertion order must not matter
    db.executemany("INSERT INTO resource VALUES (?,?,?,?,?,?,?,?)", rows)
    db.executemany("INSERT INTO collection_attempt VALUES (?,?,?,?,?,?)", [
        ("111122223333", "us-east-1", "ec2", "AWS::EC2::SecurityGroup", "ok", None),
        ("444455556666", "us-east-1", "ec2", "AWS::EC2::SecurityGroup", "ok", None),
        ("444455556666", "eu-west-1", "ec2", "AWS::EC2::SecurityGroup", "access_denied", "gap-0007")])
    db.execute("INSERT INTO meta VALUES ('content_sha256','test')"); db.commit(); db.close()
    os.chmod(path, 0o600)

CHECK_SQL = """
SELECT r.uid, r.account_id, r.region, json_extract(p.value,'$.IpProtocol') AS proto,
       json_extract(p.value,'$.FromPort') AS fp, json_extract(p.value,'$.ToPort') AS tp, p.key AS idx
FROM inv.resource r, json_each(r.configuration,'$.IpPermissions') p
WHERE r.resource_type='AWS::EC2::SecurityGroup'
  AND (json_extract(p.value,'$.IpProtocol') IN ('-1')
       OR (json_extract(p.value,'$.IpProtocol') IN ('tcp','6','udp','17')
           AND (json_extract(p.value,'$.FromPort') <= 22 AND json_extract(p.value,'$.ToPort') >= 22
             OR json_extract(p.value,'$.FromPort') <= 3389 AND json_extract(p.value,'$.ToPort') >= 3389)))
  AND (EXISTS (SELECT 1 FROM json_each(p.value,'$.IpRanges') x WHERE json_extract(x.value,'$.CidrIp')='0.0.0.0/0')
    OR EXISTS (SELECT 1 FROM json_each(p.value,'$.Ipv6Ranges') y WHERE json_extract(y.value,'$.CidrIpv6')='::/0'))
ORDER BY r.uid, p.key
"""

def run(inv_path, out_path):
    if os.path.exists(out_path): os.remove(out_path)
    tmp = out_path + ".tmp"
    if os.path.exists(tmp): os.remove(tmp)
    db = sqlite3.connect(tmp, uri=False, isolation_level=None)
    db.execute("PRAGMA trusted_schema=OFF"); db.execute("PRAGMA foreign_keys=ON")
    db.execute("ATTACH DATABASE ? AS inv", (f"file:{inv_path}?mode=ro&immutable=1",)) if False else None
    db.close()
    db = sqlite3.connect(f"file:{tmp}?mode=rwc", uri=True, isolation_level=None)
    db.execute("PRAGMA trusted_schema=OFF"); db.execute("PRAGMA foreign_keys=ON")
    db.execute("ATTACH DATABASE ? AS inv", (f"file:{inv_path}?mode=ro&immutable=1",))
    db.executescript(open(os.path.join(HERE, "derived_analysis.sql")).read())
    db.execute("BEGIN")
    db.execute("INSERT INTO rule VALUES ('CM-NET-001',1,'Security group allows SSH or RDP from anywhere','Network','high','resource','Phase 1','[]',0,'x')")
    db.executemany("INSERT INTO rule_framework VALUES ('CM-NET-001',?,?,?)",
                   [("fsbp","EC2.53","equivalent"),("fsbp","EC2.54","equivalent"),("cis-aws-v5.0.0","5.3","equivalent"),("cis-aws-v5.0.0","5.4","equivalent")])
    n = 0
    for uid, acct, region, proto, fp, tp, idx in db.execute(CHECK_SQL).fetchall():
        disc = f"IpPermissions/{idx}"
        fid = hashlib.sha256(f"CM-NET-001|{uid}|{disc}".encode()).hexdigest()[:32]
        db.execute("INSERT INTO finding (finding_id,check_id,status,severity,certainty,scope_key,resource_uid,partition,org_id,account_id,region,discriminator,title,message) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                   (fid, "CM-NET-001", "FAIL", "high", "definite", uid, uid, "aws", "o-abc", acct, region, disc,
                    "Security group allows SSH or RDP from anywhere", f"proto {proto} ports {fp}-{tp} open to the internet"))
        db.execute("INSERT INTO finding_evidence (finding_id,seq,kind,resource_uid,json_pointer) VALUES (?,?,?,?,?)",
                   (fid, 0, "resource_field", uid, f"/configuration/IpPermissions/{idx}"))
        n += 1
    # UNKNOWN propagation: a scope whose collector did not return ok yields one UNKNOWN per scope
    for acct, region, status, gap in db.execute("SELECT account_id, region, status, gap_id FROM inv.collection_attempt WHERE resource_type='AWS::EC2::SecurityGroup' AND status<>'ok' ORDER BY 1,2"):
        scope = f"{acct}|{region}|AWS::EC2::SecurityGroup"
        fid = hashlib.sha256(f"CM-NET-001|{scope}|".encode()).hexdigest()[:32]
        db.execute("INSERT INTO finding (finding_id,check_id,status,severity,certainty,scope_key,account_id,region,title,message) VALUES (?,?,?,?,?,?,?,?,?,?)",
                   (fid, "CM-NET-001", "UNKNOWN", "high", "unknown", scope, acct, region, "Security group allows SSH or RDP from anywhere", f"not evaluated: collector status {status}"))
        db.execute("INSERT INTO finding_gap VALUES (?,?,?)", (fid, gap, "G-DENIED"))
    db.execute("COMMIT")
    try:
        db.execute("INSERT INTO inv.meta VALUES ('x','y')"); wrote = True
    except sqlite3.OperationalError as e:
        wrote = False; err = str(e)
    # canonical content hash over every analysis table in primary-key order
    h = hashlib.sha256()
    tables = [r[0] for r in db.execute("SELECT name FROM main.sqlite_schema WHERE type='table' ORDER BY name")]
    for t in tables:
        cols = [c[1] for c in db.execute(f"PRAGMA main.table_info({t})")]
        for row in db.execute(f"SELECT * FROM main.{t} ORDER BY {', '.join(cols)}"):
            h.update(canon([t, list(row)]).encode()); h.update(b"\n")
    content = h.hexdigest()
    db.execute("INSERT INTO derived_meta VALUES ('derived_content_sha256', ?)", (content,))
    counts = dict(db.execute("SELECT status, count(*) FROM finding GROUP BY status").fetchall())
    db.close(); os.replace(tmp, out_path); os.chmod(out_path, 0o600)
    return content, counts, wrote, err, n

if __name__ == "__main__":
    print("sqlite", sqlite3.sqlite_version)
    results = []
    for seed in (1, 2):
        inv = os.path.join(WORK, f"acme-{seed}.cmap.sqlite"); build_inventory(inv, seed)
        out = os.path.join(WORK, f"derived-{seed}.db")
        results.append(run(inv, out))
    for r in results: print("content", r[0][:16], "counts", r[1], "write_to_inv_blocked", not r[2], "|", r[3], "| fail rows", r[4])
    print("deterministic across shuffled inventories:", results[0][0] == results[1][0])
