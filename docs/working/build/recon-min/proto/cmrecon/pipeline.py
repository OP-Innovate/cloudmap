"""Recon tier 0a pipeline (prototype of cloudmap/map/recon/__init__.py:run_recon)."""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import egress
from .classify import Classifier, Composition, Label
from .datasets import Dataset
from .dnsgraph import analyse_delegations, analyse_records
from .extract import Occurrence, extract_row
from .held import build_held, seed_ours
from .ipspace import int_to_hex, parse_net
from .names import bucket_name_status

ENGINE = "recon-0a-proto-1"
PRECEDENCE = "ours>declared>catalog>provider>special>unidentified"
ADMIN_PORTS = {22, 3389}
DB_PORTS = {1433, 1521, 3306, 5432, 5439, 6379, 9200, 11211, 27017}
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(os.path.dirname(HERE), "data")


def cj(obj) -> str:
    """Canonical JSON (sorted keys, no spaces); RFC 8785 in production."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)


def hid(*parts) -> str:
    return hashlib.sha256("\x00".join(map(str, parts)).encode()).hexdigest()[:16]


@dataclass
class Finding:
    check_id: str
    severity: str
    status: str               # FAIL | UNKNOWN
    confidence: str           # likely | possible: other account | possible: coverage gap | possible: no dataset
    subject: str
    title: str
    detail: str
    evidence: list = field(default_factory=list)


def load_catalog(clf: Classifier) -> dict:
    sp = json.load(open(os.path.join(DATA, "special_purpose.json")))
    for e in sp["entries"]:
        net = parse_net(e["cidr"])
        tenancy = "private" if e["globally_reachable"] in (False, None) else "n/a"
        clf.add_ip(net, Label("special", f"{e['name']} ({e['ref']})", tenancy=tenancy,
                              source_ref=f"{e['registry']}@{e['registry_updated']}", strength="documented"))
    acc = json.load(open(os.path.join(DATA, "accounts.json")))
    for a in acc["accounts"]:
        clf.add_account(a["account_id"], Label("catalog", a["name"], tenancy="single",
                                               source_ref=a["source"], strength=a["strength"]))
    for a in acc["doc_example_ids"]:
        clf.add_account(a, Label("special", "AWS documentation example account ID (copy-paste?)",
                                 strength="heuristic", source_ref="aws-docs-examples"))
    dom = json.load(open(os.path.join(DATA, "special_domains.json")))
    clf.special_domains = dom["iana_special_use"]
    clf.aws_private_dns = dom["aws_private_dns"]
    raw = b"".join(open(os.path.join(DATA, f), "rb").read() for f in sorted(os.listdir(DATA)))
    return {"version": "proto-2026.11.0", "sha256": hashlib.sha256(raw).hexdigest()}


def seed_declared(clf: Classifier, toml: dict) -> None:
    for i, p in enumerate(toml.get("parties", [])):
        for a in p.get("accounts", []):
            clf.add_account(a, Label("declared", p["name"], source_ref=f"parties[{i}].accounts", strength="declared"))
        for c in p.get("cidrs", []):
            clf.add_ip(parse_net(c), Label("declared", p["name"], tenancy="single",
                                           source_ref=f"parties[{i}].cidrs", strength="declared"))
        for d in p.get("domains", []):
            clf.domains_declared[d] = f"parties[{i}].domains"
    for i, c in enumerate(toml.get("trusted_cidrs", [])):
        clf.add_ip(parse_net(c), Label("declared", "trusted CIDR", tenancy="single",
                                       source_ref=f"trusted_cidrs[{i}]", strength="declared"))
    for d in toml.get("recon", {}).get("owned_domains", []):
        clf.domains_declared[d] = "recon.owned_domains"


def seed_provider(clf: Classifier, datasets: list[Dataset]) -> None:
    for ds in datasets:
        for r in ds.ranges:
            clf.add_ip(r.net, Label("provider", f"{r.provider} {r.service} {r.region}".strip(),
                                    tenancy=r.tenancy, provider=r.provider, service=r.service,
                                    region=r.region, specificity=r.specificity,
                                    dataset_id=ds.dataset_id, strength="documented"))


def _port_class(ports: str) -> str:
    if ports in ("all", "api"):
        return ports
    try:
        proto, rng = ports.split(":")
        lo, _, hi = rng.partition("-")
        lo, hi = int(lo), int(hi or lo)
    except ValueError:
        return "other"
    if any(lo <= p <= hi for p in ADMIN_PORTS):
        return "admin"
    if any(lo <= p <= hi for p in DB_PORTS):
        return "db"
    return "other"


def _composition(clf: Classifier, occ: Occurrence) -> Composition:
    net = parse_net(occ.value)
    eff = occ.extra.get("effective")
    if not eff:
        return clf.classify_cidr(net)
    comp = Composition()
    agg: dict = {}
    for s, e in eff:
        for lab, n in clf.classify_cidr(type(net)(net.family, s, e, -1, "", False, s == e)).parts:
            agg[lab] = agg.get(lab, 0) + n
    comp.parts = sorted(agg.items(), key=lambda kv: kv[0].key())
    return comp


def run(rows: list[dict], org: dict, coverage: list[dict], toml: dict, datasets: list[Dataset],
        inventory_hash: str, scan_time: str, db_path: str, guard_mode: str = "raise") -> list[Finding]:
    egress.install_egress_guard(guard_mode)
    clf = Classifier()
    catalog = load_catalog(clf)
    held = build_held(rows, org, coverage)
    seed_ours(clf, held, rows)
    seed_declared(clf, toml)
    seed_provider(clf, datasets)
    clf.freeze()

    org_complete = all(a.get("scanned", True) for a in org["accounts"])
    gap_services = {c["service"] for c in held.gaps}

    def confidence(services: set[str]) -> str:
        if not org_complete:
            return "possible: other account"
        if services & gap_services:
            return "possible: coverage gap"
        return "likely"

    occs = [o for row in sorted(rows, key=lambda r: r["uid"]) for o in extract_row(row, held.prefix_lists)]
    findings: list[Finding] = []
    has_aws = any(d.provider == "AWS" for d in datasets)
    scan_dt = datetime.fromisoformat(scan_time)

    # ---- CM-RECON-204: allow rules that admit rentable or multi-tenant space
    for o in occs:
        if o.kind not in ("cidr", "ip") or o.position not in ("ingress_source", "allowlist_via_deny"):
            continue
        net = parse_net(o.value)
        if net.prefixlen == 0:
            continue   # internet-wide rules belong to CM-NET-001/002 and CM-EXP-*
        comp = _composition(clf, o)
        rentable = comp.count(lambda l: l.cls == "provider" and l.tenancy == "rentable")
        shared = comp.count(lambda l: l.cls == "provider" and l.tenancy == "multi_tenant")
        if rentable < 2 and not (shared and not net.single):
            continue
        pc = _port_class(o.ports)
        if rentable >= 256 and pc in ("admin", "db", "all"):
            sev = "high"
        elif rentable >= 256 or (rentable >= 2 and pc in ("admin", "db", "all")):
            sev = "medium"
        elif rentable >= 2:
            sev = "low"
        else:
            sev = "low"
        provs = sorted({l.label for l, n in comp.parts if l.cls == "provider" and l.tenancy in ("rentable", "multi_tenant")})
        findings.append(Finding(
            "CM-RECON-204", sev, "FAIL", "likely" if (has_aws or datasets) else "possible: no dataset",
            o.uid, "Allow rule admits address space anyone can rent or share",
            f"{o.value} ({o.ports}) includes {rentable} rentable and {shared} shared-service addresses: {', '.join(provs)[:200]}",
            [{"pointer": o.pointer, "position": o.position}]))

    # ---- DNS: CM-RECON-201 / 202
    dns = analyse_records(held, clf)
    for v in dns:
        if v.check == "CM-RECON-201":
            findings.append(Finding("CM-RECON-201", "high", "FAIL", confidence({"s3", "elasticbeanstalk", "route53"}),
                                    v.zone_uid, "DNS points at a name anyone can claim", f"{v.name} -> {v.target}: {v.detail}",
                                    [{"pointer": v.pointer}]))
        elif v.check == "CM-RECON-202":
            conf = confidence({"ec2", "route53"}) if has_aws else "possible: no dataset"
            findings.append(Finding("CM-RECON-202", "high" if ":" not in v.target else "medium", "FAIL", conf,
                                    v.zone_uid, "DNS record points at an AWS address no scanned account holds",
                                    f"{v.name} -> {v.target}: {v.detail}", [{"pointer": v.pointer}]))
    # ---- CM-RECON-203
    dele = analyse_delegations(held)
    for d in dele:
        sev = "high" if d.verdict.startswith(("mismatch", "no_zone_route53", "reusable_set", "registrar")) else "medium"
        findings.append(Finding("CM-RECON-203", sev, "FAIL", confidence({"route53", "route53domains"}),
                                d.parent_uid, "Delegation does not match the hosted zone",
                                f"{d.child_name}: {d.verdict} (AWS scenario {d.scenario}); parent NS {d.parent_ns}",
                                [{"pointer": d.pointer}]))
    # ---- CM-RECON-205: data destinations held by nobody we know
    for o in occs:
        if o.position != "data_destination":
            continue
        if o.kind == "account":
            lab = clf.classify_account(o.value)
            if lab.cls in ("unidentified", "special"):
                findings.append(Finding("CM-RECON-205", "medium", "FAIL", "likely",
                                        o.uid, "Data can flow to an account nobody identified",
                                        f"{o.value} ({lab.label}) via {o.extra.get('condition_key', o.position)}",
                                        [{"pointer": o.pointer}]))
        elif o.kind == "bucket" and o.value not in held.buckets:
            status, owner = bucket_name_status(o.value)
            if status == "claimable":
                findings.append(Finding("CM-RECON-205", "high", "FAIL", confidence({"s3"}), o.uid,
                                        "Logs or data are sent to a bucket no scanned account holds",
                                        f"{o.extra.get('service')} -> s3://{o.value}: if the bucket was deleted, any AWS account can re-create it and receive this data",
                                        [{"pointer": o.pointer}]))

    findings.sort(key=lambda f: (f.check_id, f.subject, f.detail))
    _write(db_path, clf, occs, dns, dele, datasets, catalog, inventory_hash, scan_time, toml, held, scan_dt, guard_mode)
    return findings


def _write(db_path, clf, occs, dns, dele, datasets, catalog, inventory_hash, scan_time, toml, held, scan_dt, guard_mode):
    if os.path.exists(db_path):
        os.remove(db_path)
    con = sqlite3.connect(db_path)
    con.executescript(open(os.path.join(HERE, "schema.sql")).read())
    run_id = hid(inventory_hash, catalog["sha256"], *sorted(d.dataset_id for d in datasets), ENGINE)
    con.execute("INSERT INTO recon_run VALUES (?,?,?,?,?,?,?,?,?)",
                (run_id, inventory_hash, catalog["version"], catalog["sha256"], ENGINE, PRECEDENCE,
                 hashlib.sha256(cj(toml).encode()).hexdigest(), scan_time, guard_mode))
    for d in sorted(datasets, key=lambda d: d.dataset_id):
        age = d.age_days(scan_dt)
        status = "stale" if (age is not None and age > toml.get("recon", {}).get("max_dataset_age_days", 30)) else "ok"
        con.execute("INSERT INTO recon_dataset VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (d.dataset_id, d.kind, d.provider, d.origin, None, d.published, d.sync_token, d.md5,
                     d.byte_size, sum(1 for r in d.ranges if r.net.family == 4),
                     sum(1 for r in d.ranges if r.net.family == 6), age, status, None))
    seen = {}
    for o in occs:
        iid = hid(o.kind, o.value)
        if iid not in seen:
            fam = s = e = pl = None
            if o.kind in ("ip", "cidr"):
                n = parse_net(o.value)
                fam, s, e, pl = n.family, int_to_hex(n.family, n.start), int_to_hex(n.family, n.end), n.prefixlen
            seen[iid] = (iid, o.kind, o.value, fam, s, e, pl)
    con.executemany("INSERT INTO recon_indicator VALUES (?,?,?,?,?,?,?)", [seen[k] for k in sorted(seen)])
    occ_rows = {}
    for o in occs:
        iid = hid(o.kind, o.value)
        oid = hid(iid, o.uid, o.pointer, o.extra.get("entry", ""))
        extra = {k: v for k, v in o.extra.items() if k != "effective"}
        occ_rows[oid] = (oid, iid, o.uid, o.account_id, o.region, o.pointer, o.position,
                         o.effect if o.effect in ("allow", "deny") else "n/a", o.ports, cj(extra))
    con.executemany("INSERT INTO recon_occurrence VALUES (?,?,?,?,?,?,?,?,?,?)", [occ_rows[k] for k in sorted(occ_rows)])
    for iid in sorted(seen):
        _, kind, value, fam, *_ = seen[iid]
        also = []
        if kind in ("ip", "cidr"):
            net = parse_net(value)
            if net.single:
                lab, also = clf.classify_ip(net)
            else:
                comp = clf.classify_cidr(net)
                lab = comp.headline()
                total = comp.total
                for l, n in comp.parts:
                    con.execute("INSERT OR REPLACE INTO recon_composition VALUES (?,?,?,?,?,?)",
                                (iid, l.cls, l.label, l.tenancy, str(n), n * 1_000_000 // total))
                lab = Label("mixed", lab.label, lab.tenancy) if len(comp.parts) > 1 else lab
        elif kind in ("account",):
            lab = clf.classify_account(value)
        elif kind == "bucket":
            lab = Label("ours", "held bucket", source_ref=held.buckets[value]) if value in held.buckets else \
                Label("unidentified", f"bucket not held ({bucket_name_status(value)[0]})", strength="heuristic")
        else:
            lab = Label("unidentified", kind, strength="heuristic")
        rank = {"ours": 0, "declared": 1, "catalog": 2, "provider": 3, "special": 4, "unidentified": 5, "mixed": 6}[lab.cls]
        con.execute("INSERT INTO recon_classification VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (iid, lab.cls, rank, lab.label, lab.tenancy, lab.provider, lab.service, lab.region,
                     lab.dataset_id or None, lab.source_ref, lab.strength,
                     cj([[a.cls, a.label] for a in also]), None))
    for v in sorted(dns, key=lambda v: (v.zone_uid, v.name, v.rtype, v.set_id, v.target)):
        con.execute("INSERT OR REPLACE INTO recon_dns_target VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (hid(v.zone_uid, v.name, v.rtype, v.set_id, v.target), v.zone_uid, v.zone_name, v.name,
                     v.rtype, v.set_id, v.target_kind, v.target, v.status, v.detail, v.pointer, v.check))
    for d in sorted(dele, key=lambda d: (d.parent_uid, d.child_name)):
        con.execute("INSERT OR REPLACE INTO recon_delegation VALUES (?,?,?,?,?,?,?,?)",
                    (d.parent_uid, d.child_name, cj(d.parent_ns), cj(d.child_uids), cj(d.child_ns),
                     d.verdict, d.scenario, d.pointer))
    if not any(d.provider == "AWS" for d in datasets):
        con.execute("INSERT INTO recon_gap VALUES (?,?,?,?,?)",
                    ("dataset:aws-ip-ranges", "dataset:aws-ip-ranges", "missing",
                     cj(["CM-RECON-202", "CM-RECON-204"]), "add [[recon.datasets]] kind='aws-ip-ranges' to cloudmap.toml"))
    con.commit()
    con.close()
