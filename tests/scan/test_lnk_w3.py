"""Links W3 (links.md §3-§4). Pure and offline: hand-made minimal inventories, stub fetch functions, no AWS."""
from __future__ import annotations

import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import test_cur__driver  # noqa: F401  (fake creds + sys.path)

from cloudmap.scan import cli  # noqa: E402
from cloudmap.scan.store.diff import diff  # noqa: E402
from cloudmap.scan.store.snapshots import Catalog  # noqa: E402

A = "111111111111"
M1 = "cmap:redacted:v1:secret:hmac-sha256:k1:%s:len=8-15:rule=r"


def uid(t, i, acct=A, region="us-east-1"):
    return f"{t}|aws|{acct}|{region}|{i}"


def inv(path, scan_id, resources, attempts=(), gaps=(), kid="k1", volatile=None):
    """resources: [(uid, type, region, configuration, capture_status)]. A minimal file with the tables snapshots reads."""
    Path(path).unlink(missing_ok=True)
    c = sqlite3.connect(path)
    c.executescript("""
    CREATE TABLE meta (key TEXT, value TEXT); CREATE TABLE scan (org_id, started_at, status);
    CREATE TABLE resource (uid, resource_type, account_id, region, capture_status, configuration, supplementary, tags, stable_sha256);
    CREATE TABLE type_map (resource_type, volatile_pointers);
    CREATE TABLE collection_attempt (account_id, region, resource_type, status);
    CREATE TABLE gap (kind, subject, account_id, region, resource_type, detail);""")
    c.executemany("INSERT INTO meta VALUES (?,?)", [("scan_id", scan_id), ("fp_key_id", kid), ("content_sha256", "x" * 64)])
    c.execute("INSERT INTO scan VALUES ('o-1', ?, 'complete')", (f"2026-01-0{scan_id[-1]}T00:00:00Z",))
    for u, t, reg, cfg, cs in resources:
        c.execute("INSERT INTO resource VALUES (?,?,?,?,?,?,'{}','{}',?)", (u, t, A, reg, cs, json.dumps(cfg),
                                                                           hashlib.sha256(json.dumps(cfg).encode()).hexdigest()))
    c.executemany("INSERT INTO type_map VALUES (?,?)", [(t, json.dumps(v)) for t, v in (volatile or {}).items()])
    c.executemany("INSERT INTO collection_attempt VALUES (?,?,?,?)", attempts)
    c.executemany("INSERT INTO gap VALUES (?,?,?,?,?,?)", gaps)
    c.commit()
    c.close()
    return path


class SnapshotDiff(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.cat = Catalog(self.d / "cat")
        self.addCleanup(lambda: self.cat.close())
        self.n = 0

    def two(self, ra, rb, **kw):
        ok = [(A, "us-east-1", t, "ok") for t in ("T::Q", "T::R")]
        a = inv(self.d / "a.sqlite", "00000000-0000-0000-0000-00000000000" + "1", ra, attempts=ok)
        b = inv(self.d / "b.sqlite", "00000000-0000-0000-0000-00000000000" + "2", rb, **{"attempts": ok, **kw})
        self.cat.close()
        self.cat = Catalog(self.d / f"cat{self.n}")   # same scan ids every call: a fresh catalog each time
        self.n += 1
        return diff(self.cat, self.cat.add(a), self.cat.add(b))

    def test_add_remove_change(self):
        q1, q2, q3 = (uid("T::Q", i) for i in "123")
        ra = [(q1, "T::Q", "us-east-1", {"x": 1, "y": [1, 2]}, "recorded"), (q2, "T::Q", "us-east-1", {"x": 1}, "recorded")]
        rb = [(q1, "T::Q", "us-east-1", {"x": 2, "y": [1, 3], "z": 0}, "recorded"), (q3, "T::Q", "us-east-1", {}, "recorded")]
        d = self.two(ra, rb)
        self.assertEqual((d["added"], d["removed"], d["unknown"]), ([q3], [q2], []))
        ch = {(c["pointer"], c["op"]) for c in d["changed"][0]["changes"]}
        self.assertEqual(ch, {("/configuration/x", "replace"), ("/configuration/y/1", "replace"), ("/configuration/z", "add")})

    def test_resource_in_a_gap_is_unknown_not_removed(self):
        q1, r1, r2 = uid("T::Q", "1"), uid("T::R", "1"), uid("T::R", "2")
        ra = [(q1, "T::Q", "us-east-1", {}, "recorded"), (r1, "T::R", "us-east-1", {}, "recorded"),
              (r2, "T::R", "us-east-1", {}, "recorded")]
        rb = [(r2, "T::R", "us-east-1", {}, "recorded")]
        d = self.two(ra, rb, attempts=[(A, "us-east-1", "T::Q", "access_denied"), (A, "us-east-1", "T::R", "ok")])
        self.assertEqual([x["uid"] for x in d["unknown"]], [q1])
        self.assertEqual(d["removed"], [r1])
        d = self.two(ra, rb, gaps=[("blind_access_denied", "x", A, "us-east-1", "T::R", None)])   # gap overrides a clean row
        self.assertEqual((d["removed"], [x["uid"] for x in d["unknown"]]), ([q1], [r1]))
        d = self.two(ra, rb, attempts=[])                                                        # never listed
        self.assertEqual(d["removed"], [])

    def test_volatile_pointer_is_not_a_change(self):
        q = uid("T::Q", "1")
        d = self.two([(q, "T::Q", "us-east-1", {"x": 1, "seen": "a"}, "recorded")],
                     [(q, "T::Q", "us-east-1", {"x": 1, "seen": "b"}, "recorded")], volatile={"T::Q": ["/configuration/seen"]})
        self.assertEqual(d["changed"], [])

    def test_markers_by_fingerprint_and_key_change_warning(self):
        q = uid("T::Q", "1")
        f = lambda h: M1 % (h * 32)
        same = self.two([(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")], [(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")])
        self.assertEqual((same["changed"], same["warnings"]), ([], []))
        rot = self.two([(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")], [(q, "T::Q", "us-east-1", {"k": f("b")}, "recorded")])
        self.assertEqual([c["pointer"] for c in rot["changed"][0]["changes"]], ["/configuration/k"])   # same key, other secret: changed
        b = M1.replace(":k1:", ":k2:") % ("c" * 32)
        d = self.two([(q, "T::Q", "us-east-1", {"k": f("a")}, "recorded")], [(q, "T::Q", "us-east-1", {"k": b}, "recorded")], kid="k2")
        self.assertEqual((d["changed"], d["unverifiable_markers"], len(d["warnings"])), ([], 1, 1))

    def test_catalog_dedup_marks_and_sealed_file_untouched(self):
        q = uid("T::Q", "1")
        ok = [(A, "us-east-1", "T::Q", "ok")]
        a = inv(self.d / "a.sqlite", "00000000-0000-0000-0000-000000000001", [(q, "T::Q", "us-east-1", {"x": 1}, "recorded")], ok)
        b = inv(self.d / "b.sqlite", "00000000-0000-0000-0000-000000000002", [(q, "T::Q", "us-east-1", {"x": 1}, "recorded")], ok)
        before = a.read_bytes()
        s1 = self.cat.add(a)
        self.assertEqual(self.cat.add(a), s1)                       # idempotent
        self.cat.add(b)
        self.assertEqual(self.cat.con.execute("SELECT count(*) FROM object").fetchone()[0], 1)   # unchanged body stored once
        self.cat.mark(s1, "good")
        self.assertEqual(self.cat.resolve("known-good"), s1)
        self.assertEqual(a.read_bytes(), before)                    # marks never touch the sealed file
        self.assertEqual([r["known_good"] for r in self.cat.list()], [1, 0])
        self.cat.unmark(s1)
        with self.assertRaises(KeyError):
            self.cat.resolve("known-good")

    def test_cli_diff(self):
        q = uid("T::Q", "1")
        ok = [(A, "us-east-1", "T::Q", "ok")]
        a = inv(self.d / "a.sqlite", "00000000-0000-0000-0000-000000000001", [(q, "T::Q", "us-east-1", {"x": 1}, "recorded")], ok)
        b = inv(self.d / "b.sqlite", "00000000-0000-0000-0000-000000000002", [(q, "T::Q", "us-east-1", {"x": 2}, "recorded")], ok)
        import contextlib
        import io
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cli.main(["diff", str(a), str(b), "--json", "--catalog", str(self.d / "c2")])
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(buf.getvalue())["changed"][0]["changes"][0]["pointer"], "/configuration/x")


if __name__ == "__main__":
    unittest.main()
