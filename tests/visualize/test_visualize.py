"""cloudmap.visualize: a sealed inventory becomes one offline HTML page.

Checked on the sample inventory and on a copy with rows of shapes a real scan holds: detail-layer rows, a queue whose policy is
for everyone, a role that two collectors read, a type the map does not know, a row without settings, a row seen but not read
and a name that tries to end the script block. Every row is counted once, every line, finding and path has its ends, the page
is the same twice and the scanned names cannot leave the data block."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "src"))

from cloudmap.visualize import model, page  # noqa: E402
from cloudmap.visualize.__main__ import main  # noqa: E402

SAMPLE = REPO / "poc" / "inventory" / "sample.cmap.sqlite"
HOSTILE = "</script><script>alert(1)</script><!-- \u2028 x"
ACCT, REGION = "222200000005", "us-east-1"


def count_rows(p):
    with sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True) as c:
        return c.execute("SELECT count(*) FROM resource").fetchone()[0]


def problems(m, p) -> list[str]:
    """What must hold for any inventory."""
    ids = [x["id"] for x in m["nodes"] + m["globe"]["regions"]] + [m["globe"]["id"]] + ([m["onprem"]["id"]] if m["onprem"] else [])
    eids = [e["id"] for e in m["edges"]]
    bad = [f"{m['scan']['rows']} rows on the map, {count_rows(p)} in the inventory"] * (m["scan"]["rows"] != count_rows(p))
    bad += ["two things with one id"] * (len(set(ids)) < len(ids)) + ["two lines with one id"] * (len(set(eids)) < len(eids))
    bad += [f"line {e['id']} has a missing end" for e in m["edges"] if not {e["from"], e["to"]} <= set(ids)]
    bad += [f"finding {f['id']} is on nothing" for f in m["findings"] if f["node"] not in ids]
    bad += [f"path {q['id']} is broken" for q in m["paths"] if not set(q["steps"]) <= set(ids) or not set(q["edges"]) <= set(eids)]
    return bad


def add_rows(p):
    """Rows of the shapes listed above, written into a copy of the sample."""
    def row(rtype, pid, cfg, name=None, arn=None, supp=None):
        return {"uid": f"{rtype}|aws|{ACCT}|{REGION}|{pid}", "tenant_id": org, "partition": "aws", "account_id": ACCT, "org_id": org,
                "region": REGION, "resource_type": rtype, "id_parts": "[]", "primary_id": pid, "arn": arn, "name": name,
                "capture_status": "recorded", "discovered_by": "[]", "configuration": None if cfg is None else json.dumps(cfg),
                "supplementary": json.dumps(supp or {}), "captured_at": "2026-12-20T00:00:00Z", "config_sha256": "0" * 64,
                "stable_sha256": "0" * 64}
    con = sqlite3.connect(p)
    org = con.execute("SELECT org_id FROM scan").fetchone()[0]
    role = con.execute("SELECT * FROM resource WHERE resource_type = 'AWS::IAM::Role' LIMIT 1").fetchone()
    q_arn = f"arn:aws:sqs:{REGION}:{ACCT}:open-queue"
    everyone = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": q_arn}]}
    rows = [row("AWS::Logs::LogGroup", f"/app/log-{i}", {"logGroupName": f"/app/log-{i}"}, f"/app/log-{i}") for i in range(3)]
    rows += [row("AWS::SQS::Queue", q_arn, {"QueueArn": q_arn, "Policy": json.dumps(everyone)}, "open-queue", q_arn),
             row("AWS::Foo::Bar", "odd-1", {"x": [None, {"y": 1}], "Arn": None}, HOSTILE),
             row("AWS::SNS::Topic", "no-settings", None, "no-settings"),
             row("sweep::lambda::function", "seen-1", None, "seen-1")]
    for r in rows:
        con.execute(f"INSERT INTO resource ({', '.join(r)}) VALUES ({', '.join('?' * len(r))})", list(r.values()))
    con.executemany("INSERT INTO attr VALUES (?, 'layer', 'detail')", [(r["uid"],) for r in rows if r["resource_type"] != "AWS::Foo::Bar"])
    cols = [d[0] for d in con.execute("SELECT * FROM resource LIMIT 0").description]
    twin = dict(zip(cols, role)) | {"uid": role[0].replace("AWS::IAM::Role", "AWS::IAM::ServiceLinkedRole"),
                                    "resource_type": "AWS::IAM::ServiceLinkedRole"}
    con.execute(f"INSERT INTO resource ({', '.join(twin)}) VALUES ({', '.join('?' * len(twin))})", list(twin.values()))
    con.execute("UPDATE resource SET name = ? WHERE uid = (SELECT uid FROM resource WHERE resource_type = 'AWS::S3::Bucket' LIMIT 1)", (HOSTILE,))
    con.commit()
    con.close()
    return q_arn


class VisualizeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="cmap-visualize-"))
        cls.odd = cls.tmp / "odd.cmap.sqlite"
        shutil.copyfile(SAMPLE, cls.odd)
        cls.queue = add_rows(cls.odd)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def test_sample_holds_together(self):
        m = model.build(SAMPLE)
        self.assertEqual(problems(m, SAMPLE), [])
        self.assertTrue(m["findings"] and m["paths"] and m["coverage"])

    def test_odd_rows_hold_together(self):
        m = model.build(self.odd)
        self.assertEqual(problems(m, self.odd), [])
        q = next(n for n in m["nodes"] if self.queue in json.dumps(n))
        self.assertNotIn("detail", q["layers"], "a detail row that lets everyone in is no noise")
        self.assertTrue(any(e["to"] == q["id"] and (e.get("gate") or {}).get("text") == "open to everyone" for e in m["edges"]))
        self.assertTrue(any(n["type"] == "unread" for n in m["nodes"]), "what was seen but not read has its own token")

    def test_page_is_the_same_twice_and_keeps_the_data_in_its_block(self):
        m = model.build(self.odd)
        html = page.render(m)
        self.assertEqual(html, page.render(model.build(self.odd)))
        self.assertEqual(html.count("</script"), 2, "a scanned name ended a script block")
        data = re.search(r'<script type="application/json" id="cmap-view">(.*?)</script>', html, re.S)[1]
        self.assertEqual(json.loads(data), json.loads(json.dumps(m)))
        self.assertIn(HOSTILE, json.dumps(json.loads(data), ensure_ascii=False), "the name is shown as it is")
        script = re.search(r"<script>(.*)</script>", html, re.S)[1]
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn(f"script-src 'sha256-{digest}'", html)

    def test_cli_writes_the_same_bytes_whatever_the_hash_seed(self):
        out = []
        for seed in ("0", "1"):
            f = self.tmp / f"map-{seed}.html"
            env = {**os.environ, "PYTHONHASHSEED": seed, "PYTHONPATH": str(REPO / "src")}
            subprocess.run([sys.executable, "-m", "cloudmap.visualize", str(self.odd), "-o", str(f)], env=env, check=True,
                           capture_output=True)
            self.assertEqual(f.stat().st_mode & 0o777, 0o600)
            out.append(f.read_bytes())
        self.assertEqual(out[0], out[1])

    def test_cli_refuses_what_it_cannot_use(self):
        before = self.odd.read_bytes()
        with open(os.devnull, "w") as quiet, unittest.mock.patch("sys.stderr", quiet):
            self.assertEqual(main([str(self.tmp / "missing.cmap.sqlite")]), 2)
            with self.assertRaises(SystemExit):
                main([str(self.odd), "-o", str(self.odd)])
        self.assertEqual(self.odd.read_bytes(), before, "the inventory is never written")


if __name__ == "__main__":
    unittest.main()
