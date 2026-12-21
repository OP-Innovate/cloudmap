"""Read-only access to a sealed cloudmap inventory (schema 1.0) for the Terraform PoC.

Standard library only. The file is opened with a sqlite `file:` URI in mode=ro (plus immutable=1, query_only),
so nothing in this module can write to the inventory.

    inv = open_inventory("sample.cmap.sqlite")
    inv.scan(); inv.accounts(); inv.org()
    for r in inv.resources(type="AWS::EC2::VPC", account="222200000005", region="us-east-1"): ...
    inv.get(uid); inv.edges(src=None, rel=None, dst=None); inv.redactions_for(uid); inv.gaps()

Redaction markers (strings that replace secret values inside configuration / supplementary / bodies):

    cmap:redacted:v1:<kind>:hmac-sha256:<kid>:<32hex>:len=<bucket>:rule=<rule_id>[:pii=<cls>:domain=<d>:env=<t>]

`parse_marker(s)` returns a dict or None; `find_markers(obj)` yields (json_pointer, marker_dict) for every marker
inside a parsed JSON value. Every marker has a matching `redaction` row (see `redactions_for`).
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Iterator

SUPPORTED_MAJOR = "1"
MARKER_PREFIX = "cmap:redacted:"
_MARKER_RE = re.compile(
    r"^cmap:redacted:v1:(?P<kind>secret|pii|network_secret|marker_collision):"
    r"(?:hmac-sha256:(?P<kid>[A-Za-z0-9_-]+):(?P<hex>[0-9a-f]{32})|fp=none)"
    r":len=(?P<len>0|1-7|8-15|16-31|32-63|64-127|128\+):rule=(?P<rule>[A-Za-z0-9_.\-]+)"
    r"(?P<extra>(?::[a-z_]+=[^:]*)*)$")

_JSON_COLS = {
    "resource": ("id_parts", "discovered_by", "configuration", "supplementary", "tags"),
    "edge": ("props",),
    "gap": ("detail",),
    "account": ("paths", "tags"),
    "scan": ("tool", "args", "budget", "banners"),
    "label": ("evidence",),
    "field_status": ("detail",),
    "type_map": ("id_props", "set_pointers", "volatile_pointers"),
    "collection_attempt": ("accepted_exception",),
}


# ------------------------------------------------------------------ markers
def parse_marker(s: Any) -> dict | None:
    """Parse an inventory redaction marker string; None if `s` is not a marker."""
    if not isinstance(s, str) or not s.startswith(MARKER_PREFIX):
        return None
    m = _MARKER_RE.match(s)
    if not m:
        return None
    extra = {}
    for part in filter(None, (m.group("extra") or "").split(":")):
        k, _, v = part.partition("=")
        extra[k] = v
    fp = f"hmac-sha256:{m.group('kid')}:{m.group('hex')}" if m.group("hex") else None
    return {"kind": m.group("kind"), "fp": fp, "kid": m.group("kid"), "len_bucket": m.group("len"),
            "rule_id": m.group("rule"), "attrs": extra, "text": s}


def is_marker(s: Any) -> bool:
    return parse_marker(s) is not None


def _esc(token: str) -> str:
    return token.replace("~", "~0").replace("/", "~1")


def find_markers(obj: Any, base: str = "") -> Iterator[tuple[str, dict]]:
    """Yield (RFC 6901 pointer, parsed marker) for every marker string inside a parsed JSON value."""
    if isinstance(obj, dict):
        for k in sorted(obj):
            yield from find_markers(obj[k], f"{base}/{_esc(k)}")
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from find_markers(v, f"{base}/{i}")
    else:
        m = parse_marker(obj)
        if m:
            yield base, m


# ------------------------------------------------------------------ inventory
def _parse_row(table: str, row: sqlite3.Row) -> dict:
    d = dict(row)
    for c in _JSON_COLS.get(table, ()):
        if c in d and d[c] is not None:
            d[c] = json.loads(d[c])
    return d


# a Region was read when a collection in it came back; `scannable` only says that it could have been
_READ = ("FROM region_status s WHERE scannable = 1 AND EXISTS (SELECT 1 FROM collection_attempt c WHERE c.account_id = s.account_id "
         "AND c.region = s.region AND c.status IN ('ok', 'ok_empty', 'partial', 'summarized'))")


class Inventory:
    def __init__(self, path: str | Path):
        p = Path(path).resolve()
        if not p.is_file():
            raise FileNotFoundError(p)
        self.path = p
        self.con = sqlite3.connect(f"file:{p}?mode=ro&immutable=1", uri=True)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA query_only=ON")
        self._meta = dict(self.con.execute("SELECT key, value FROM meta").fetchall())
        ver = self._meta.get("schema_version", "")
        if ver.split(".")[0] != SUPPORTED_MAJOR:
            raise ValueError(f"unsupported inventory schema_version {ver!r} (reader supports {SUPPORTED_MAJOR}.x)")

    # context manager
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def close(self):
        self.con.close()

    def _q(self, sql: str, args=()) -> list[sqlite3.Row]:
        return self.con.execute(sql, args).fetchall()

    # -------------------------------------------------------------- header
    def meta(self) -> dict:
        return dict(self._meta)

    def scan(self) -> dict:
        row = self._q("SELECT * FROM scan")[0]
        d = _parse_row("scan", row)
        d["regions_read"] = [r[0] for r in self._q(f"SELECT DISTINCT region {_READ} ORDER BY region")]
        d["regions_not_read"] = [r[0] for r in self._q(
            f"SELECT DISTINCT region FROM region_status WHERE region NOT IN (SELECT region {_READ}) ORDER BY region")]
        d["accounts_total"] = self._q("SELECT count(*) FROM account")[0][0]
        d["accounts_scanned"] = self._q("SELECT count(*) FROM account WHERE reachability = 'ok'")[0][0]
        d["schema_version"] = self._meta.get("schema_version")
        d["content_sha256"] = self._meta.get("content_sha256")
        return d

    # -------------------------------------------------------------- organization
    def accounts(self) -> list[dict]:
        names = {r["node_id"]: r["name"] for r in self._q("SELECT node_id, name FROM org_node")}
        # with several roles tried, the one that worked comes last and wins
        paths = {r["account_id"]: r for r in self._q("SELECT * FROM access_path WHERE hop = 2 ORDER BY status = 'ok', role_arn")}
        out = []
        for row in self._q("SELECT * FROM account ORDER BY account_id"):
            d = _parse_row("account", row)
            node = self._q("SELECT path FROM org_node WHERE node_id = ?", (d["account_id"],))
            ids = [x for x in (node[0]["path"] if node else "").split("/") if x][1:-1]   # drop o-..., the account
            d["ou_path"] = "/".join(ids)
            d["ou_names"] = "/".join(names.get(i) or i for i in ids)
            d["is_management"] = bool(d["is_management"])
            d["is_delegated_admin"] = bool(d["is_delegated_admin"])
            ap = paths.get(d["account_id"])
            d["access_status"] = d["reachability"]
            d["access_method"] = ap["method"] if ap else None
            d["access_role_arn"] = ap["role_arn"] if ap else None
            d["regions_read"] = [r[0] for r in self._q(f"SELECT region {_READ} AND account_id = ? ORDER BY region", (d["account_id"],))]
            out.append(d)
        return out

    def org(self) -> dict:
        nodes = [dict(r) for r in self._q("SELECT * FROM org_node ORDER BY depth, node_id")]
        orgn = next((n for n in nodes if n["kind"] == "organization"), None)
        root = next((n for n in nodes if n["kind"] == "root"), None)
        ous = [n for n in nodes if n["kind"] == "ou"]
        policies = []
        for p in self._q("SELECT * FROM org_policy ORDER BY policy_id"):
            content = None
            if p["uid"]:
                r = self.get(p["uid"])
                raw = (r and r["configuration"] or {}).get("Content")
                if raw is not None and not is_marker(raw):      # redaction can replace a whole document
                    content = json.loads(raw)
            targets = [dict(t) for t in self._q(
                "SELECT target_id, target_kind FROM org_policy_target WHERE policy_id = ? ORDER BY target_id",
                (p["policy_id"],))]
            kind = {"SERVICE_CONTROL_POLICY": "scp", "RESOURCE_CONTROL_POLICY": "rcp"}.get(p["policy_type"],
                                                                                           p["policy_type"].lower())
            policies.append({"id": p["policy_id"], "name": p["name"], "kind": kind, "policy_type": p["policy_type"],
                             "aws_managed": bool(p["aws_managed"]), "read_status": p["read_status"],
                             "content_sha256": p["content_sha256"], "uid": p["uid"], "content": content,
                             "targets": targets})
        return {"id": orgn["node_id"] if orgn else None, "organization": orgn, "root": root, "ous": ous,
                "accounts": [n for n in nodes if n["kind"] == "account"], "policies": policies,
                "delegated_admins": [dict(r) for r in self._q("SELECT * FROM org_delegated_admin ORDER BY 1, 2")],
                "trusted_services": [dict(r) for r in self._q("SELECT * FROM org_trusted_service ORDER BY 1")]}

    # -------------------------------------------------------------- resources
    def resources(self, type: str | None = None, account: str | None = None, region: str | None = None,
                  include_placeholders: bool = True, include_detail: bool = True) -> Iterator[dict]:
        where, args = [], []
        for col, val in (("resource_type", type), ("account_id", account), ("region", region)):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        if not include_placeholders:
            where.append("capture_status NOT IN ('referenced_only', 'discovered_only')")
        if not include_detail:      # Tier B and sweep rows, marked by the scanner (docs/spec/breadth.md, Noise)
            where.append("uid NOT IN (SELECT uid FROM attr WHERE key = 'layer' AND value = 'detail')")
        sql = "SELECT * FROM resource" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY uid"
        for row in self.con.execute(sql, args).fetchall():
            yield _parse_row("resource", row)

    def get(self, uid: str) -> dict | None:
        rows = self._q("SELECT * FROM resource WHERE uid = ?", (uid,))
        return _parse_row("resource", rows[0]) if rows else None

    def find(self, type: str, primary_id: str, account: str | None = None) -> dict | None:
        """Look up a resource by type and primary id (e.g. find('AWS::EC2::VPC', 'vpc-0...'))."""
        sql, args = "SELECT * FROM resource WHERE resource_type = ? AND primary_id = ?", [type, primary_id]
        if account:
            sql += " AND account_id = ?"
            args.append(account)
        rows = self._q(sql + " ORDER BY uid", args)
        return _parse_row("resource", rows[0]) if rows else None

    def labels(self, uid: str) -> list[dict]:
        return [_parse_row("label", r) for r in self._q("SELECT * FROM label WHERE uid = ? ORDER BY label", (uid,))]

    def attrs(self, uid: str) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for r in self._q("SELECT key, value FROM attr WHERE uid = ? ORDER BY key, value", (uid,)):
            out.setdefault(r["key"], []).append(r["value"])
        return out

    def field_status(self, uid: str) -> list[dict]:
        return [_parse_row("field_status", r) for r in
                self._q("SELECT * FROM field_status WHERE uid = ? ORDER BY json_pointer", (uid,))]

    def type_map(self) -> dict[str, dict]:
        return {r["resource_type"]: _parse_row("type_map", r) for r in self._q("SELECT * FROM type_map ORDER BY 1")}

    def edge_kinds(self) -> dict[str, dict]:
        return {r["rel"]: dict(r) for r in self._q("SELECT * FROM edge_kind ORDER BY rel")}

    # -------------------------------------------------------------- edges
    def edges(self, src: str | None = None, rel: str | None = None, dst: str | None = None) -> list[dict]:
        where, args = [], []
        for col, val in (("src_uid", src), ("rel", rel), ("dst_uid", dst)):
            if val is not None:
                where.append(f"{col} = ?")
                args.append(val)
        sql = "SELECT * FROM edge" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY src_uid, rel, dst_uid"
        return [_parse_row("edge", r) for r in self._q(sql, args)]

    # -------------------------------------------------------------- redactions
    def redactions_for(self, uid: str) -> list[dict]:
        """Redactions behind a resource's values.

        Covers every call in resource_evidence for the uid (the primary describe call plus supplementary calls).
        Each item: call_id, part, json_pointer (into the stored call body), resource_pointer (into the resource row,
        e.g. /configuration/TunnelOptions/0/PreSharedKey or /supplementary/ec2:DescribeInstanceAttribute/value/...),
        kind, rule_id, fp, len_bucket, marker (the marker string found at resource_pointer, or None).
        """
        res = self.get(uid)
        if res is None:
            return []
        ev = self._q("SELECT role, call_id, json_pointer FROM resource_evidence WHERE uid = ? AND call_id IS NOT NULL "
                     "ORDER BY call_id, role", (uid,))
        found = {}
        for col in ("configuration", "supplementary", "tags"):
            for ptr, m in find_markers(res.get(col), f"/{col}"):
                found[ptr] = m
        out = []
        for e in ev:
            base = e["json_pointer"] or ""
            if e["role"] == "primary":
                prefix_res = "/configuration"
            else:
                prefix_res = f"/supplementary/{_esc(e['role'])}/value"
            for r in self._q("SELECT * FROM redaction WHERE call_id = ? ORDER BY part, json_pointer", (e["call_id"],)):
                jp = r["json_pointer"]
                if r["part"] != "body" or not (jp == base or jp.startswith(base + "/")):
                    continue
                rp = prefix_res + jp[len(base):]
                m = found.get(rp)
                out.append({"call_id": r["call_id"], "part": r["part"], "json_pointer": jp, "resource_pointer": rp,
                            "kind": r["kind"], "rule_id": r["rule_id"], "fp": r["fp"], "len_bucket": r["len_bucket"],
                            "marker": m["text"] if m else None})
        return out

    # -------------------------------------------------------------- coverage
    def gaps(self) -> list[dict]:
        return [_parse_row("gap", r) for r in self._q("SELECT * FROM gap ORDER BY kind, subject")]

    def coverage(self, account: str | None = None) -> list[dict]:
        sql, args = "SELECT * FROM collection_attempt", ()
        if account:
            sql, args = sql + " WHERE account_id = ?", (account,)
        return [_parse_row("collection_attempt", r) for r in self._q(sql + " ORDER BY 1, 4, 5, 6", args)]


def open_inventory(path: str | Path) -> Inventory:
    return Inventory(path)


if __name__ == "__main__":  # quick summary: python3 reader.py sample.cmap.sqlite
    import sys
    inv = open_inventory(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name("sample.cmap.sqlite"))
    counts: dict[str, int] = {}
    for r in inv.resources():
        counts[r["resource_type"]] = counts.get(r["resource_type"], 0) + 1
    print(json.dumps({"scan": {k: inv.scan()[k] for k in ("scan_id", "org_id", "regions_read")},
                      "accounts": len(inv.accounts()), "resources": counts, "edges": len(inv.edges()),
                      "gaps": len(inv.gaps())}, indent=1))
