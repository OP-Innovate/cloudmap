"""Generate the read-only IAM policies for the scanner role from the compiled allowlist (core.md §6 W1 item 14).

    python -I tools/gen_policy.py                 # write deploy/iam/*.json (offline, deterministic)
    python -I tools/gen_policy.py --check         # exit 1 if deploy/iam is out of date
    python -I tools/gen_policy.py vendor-securityaudit   # refresh tools/data/securityaudit.json (needs moto)

Layout (recorded in deploy/iam/manifest.json):
  * the role attaches AWS-managed ``SecurityAudit`` plus every ``cloudmap-readonly*.json`` listed in the manifest;
  * the allow statements grant only the read actions of the allowlist universe (curated + the full Tier B
    universe + discovery) that SecurityAudit does not already grant. Each is an exact action, or a verb wildcard
    ``prefix:Verb*`` when the vendored SAR says every action it matches today is List/Read and not data plane
    (``sar.json`` wildcard_safe). The explicit Deny takes the hard-denied reads back out of it, so all the files
    belong together;
  * managed policies are limited to 6,144 non-whitespace characters, so the statements are packed into as many
    policies as needed, the explicit Deny first (``cloudmap-readonly.json``, continued in the next file when long);
  * gated calls (reports, Cloud Control deep sweep, Cost Explorer, Resource Explorer ListResources) and access
    calls are not granted here;
  * the explicit Deny covers the IAM action of every hard-denied (service, op). Three denies leave room for reading
    the organization trail's logs (D7): ``s3:GetObject`` and ``s3:ListBucket`` except on CloudTrail log keys, and
    ``kms:Decrypt`` except through S3 for data encrypted by a trail (the key id is not known here; CloudTrail's
    encryption context is what ties the exception to a trail's key). Nothing here grants the three: the customer does,
    on the one bucket and key, as the scan's PERMISSION REQUIRED notice names them.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
OUT_DIR = REPO / "deploy" / "iam"
SA_PATH = REPO / "tools" / "data" / "securityaudit.json"
LIMIT = 6144                    # IAM managed policy size, whitespace not counted
BUDGET = LIMIT - 144            # headroom for the account-specific edits customers make
POLICY_NAME = "cloudmap-readonly"
# D7: CloudTrail log objects are the only object keys the scanner may ever read, so the Deny exempts them
TRAIL_OBJECT_ARN = "arn:*:s3:::*/AWSLogs/*/CloudTrail/*.json.gz"
CONDITIONAL_DENY = {"s3:GetObject", "s3:ListBucket", "kms:Decrypt"}     # never granted here, not even by a wildcard
TRAIL_PREFIXES = ["AWSLogs/*/CloudTrail/*", "*/AWSLogs/*/CloudTrail/*"]
VERB = re.compile(r"^(BatchGet|Describe|Get|List|Lookup|Search)")


def _path() -> None:
    for p in (str(REPO / "src"), str(REPO / "tools")):
        if p not in sys.path:
            sys.path.insert(0, p)


def _size(doc) -> int:
    return len(re.sub(r"\s", "", json.dumps(doc, separators=(",", ":"))))


def _matcher(patterns):
    rx = re.compile("|".join(fnmatch.translate(p) for p in patterns) or r"(?!)", re.I)
    return lambda action: bool(rx.fullmatch(action))


def securityaudit() -> dict:
    return json.loads(SA_PATH.read_text(encoding="utf-8"))


def vendor_securityaudit() -> int:
    """Copy the AWS-managed SecurityAudit document from moto's bundled snapshot (offline) into tools/data."""
    from moto.iam.aws_managed_policies import aws_managed_policies_data
    sa = json.loads(aws_managed_policies_data)["SecurityAudit"]
    allow = sorted({a for st in sa["Document"]["Statement"] if st.get("Effect") == "Allow"
                    for a in (st["Action"] if isinstance(st["Action"], list) else [st["Action"]])})
    doc = {"arn": "arn:aws:iam::aws:policy/SecurityAudit", "update_date": sa.get("UpdateDate"),
           "source": "moto bundled AWS managed policy snapshot", "allow_actions": allow}
    SA_PATH.parent.mkdir(parents=True, exist_ok=True)
    SA_PATH.write_text(json.dumps(doc, indent=0, sort_keys=True) + "\n", encoding="utf-8")
    print(f"wrote {SA_PATH}: {len(allow)} action patterns ({doc['update_date']})")
    return 0


def plan() -> dict:
    """Everything the policy files are made of (also used by test_core_sec_policy)."""
    _path()
    import cmap_allowlist
    from cloudmap.scan.engine import actions as A
    from cloudmap.scan.engine import guard as G

    sa = securityaudit()
    in_sa = _matcher(sa["allow_actions"])
    universe = sorted(cmap_allowlist.universe())
    granted, not_granted = set(), set()
    for svc, op in universe:
        if G.hard_denied(svc, op) or G.gate_of(svc, op) or (svc, op) in G.ACCESS_OPS or (svc, op) in G.SAR_EXCEPTIONS:
            continue
        action = A.iam_action(svc, op)
        level = A.access_level(svc, op)
        if not VERB.match(action.partition(":")[2]):
            # e.g. keyspaces GetTable -> cassandra:Select, which also authorises CQL reads of table data
            not_granted.add(f"{svc}:{op} -> {action} (not a read-named action: may authorise data access"
                            + ("; SecurityAudit grants it)" if in_sa(action) else ")"))
        elif level in A.READ_LEVELS and (not A.is_data_plane(svc, op) or (svc, op) in G.DATA_PLANE_METADATA):
            granted.add(action)
        else:
            not_granted.add(f"{svc}:{op} -> {action} ({level or 'no level in SAR'}"
                            + ("; SecurityAudit grants it)" if in_sa(action) else ")"))

    # one IAM action can authorise both a refused and an allowed operation (apigateway:GET): IAM cannot tell them
    # apart, so the Deny leaves it out and the guard alone refuses the operation
    needed = {A.iam_action(s, o) for s, o in universe if not G.hard_denied(s, o)}
    deny = sorted({A.iam_action(s, o) for s, o in G.HARD_DENY} - CONDITIONAL_DENY - needed)
    conflicts = sorted(granted & (set(deny) | CONDITIONAL_DENY))
    if conflicts:
        raise SystemExit(f"granted actions that are also denied: {conflicts}")
    is_denied = _matcher(deny + sorted(CONDITIONAL_DENY))
    missing = sorted(a for a in granted if not in_sa(a))

    safe = A._data().get("wildcard_safe") or {}
    groups: dict[tuple[str, str], list[str]] = {}
    for a in missing:
        pfx, _, name = a.partition(":")
        m = VERB.match(name)
        groups.setdefault((pfx, m.group(1) if m else ""), []).append(a)
    allow: list[str] = []
    for (pfx, verb), acts in sorted(groups.items()):
        pattern = f"{pfx}:{verb}*"
        if verb and len(acts) > 1 and verb in safe.get(pfx, ()) \
                and not any(fnmatch.fnmatchcase(d.lower(), pattern.lower()) for d in CONDITIONAL_DENY):
            allow.append(pattern)
        else:
            allow.extend(acts)
    allow = sorted(set(allow))
    assert not any(is_denied(a) for a in allow if "*" not in a)
    return {"granted": sorted(granted), "missing": missing, "allow": allow, "deny": deny,
            "not_granted": sorted(not_granted), "securityaudit": sa, "universe": len(universe)}


def deny_statements(deny: list[str]) -> list[dict]:
    from cloudmap.scan.engine.sessions import TRAIL_CONTEXT, VIA_S3
    return [
        {"Sid": "DenyDataAndCredentialReads", "Effect": "Deny", "Action": deny, "Resource": "*"},
        {"Sid": "DenyObjectReadsExceptCloudTrailLogs", "Effect": "Deny", "Action": "s3:GetObject",
         "NotResource": TRAIL_OBJECT_ARN},
        {"Sid": "DenyObjectListingExceptCloudTrailLogs", "Effect": "Deny", "Action": "s3:ListBucket", "Resource": "*",
         "Condition": {"StringNotLike": {"s3:prefix": TRAIL_PREFIXES}}},
        {"Sid": "DenyDecryptExceptThroughS3", "Effect": "Deny", "Action": "kms:Decrypt", "Resource": "*",
         "Condition": {"StringNotLike": {"kms:ViaService": VIA_S3}}},
        {"Sid": "DenyDecryptExceptCloudTrailData", "Effect": "Deny", "Action": "kms:Decrypt", "Resource": "*",
         "Condition": {"Null": {TRAIL_CONTEXT: "true"}}},
    ]


def pack(p: dict) -> list[dict]:
    """Policies of at most BUDGET non-whitespace characters: the Deny first, then the allows in sorted order."""
    policies = [{"Version": "2012-10-17", "Statement": deny_statements([])}]
    for a in p["deny"]:
        acts = policies[-1]["Statement"][0]["Action"]
        acts.append(a)
        if _size(policies[-1]) > BUDGET:
            acts.pop()
            policies.append({"Version": "2012-10-17", "Statement": [
                {"Sid": f"DenyDataAndCredentialReads{len(policies) + 1}", "Effect": "Deny", "Action": [a], "Resource": "*"}]})
    cur: list[str] = []

    def stmt(n, acts):
        return {"Sid": f"ReadOnlyNotInSecurityAudit{n}", "Effect": "Allow", "Action": acts, "Resource": "*"}

    def flush():
        if not cur:
            return
        n = sum(1 for pol in policies for s in pol["Statement"] if s["Effect"] == "Allow") + 1
        policies[-1]["Statement"].append(stmt(n, list(cur)))
        cur.clear()

    for a in p["allow"]:
        trial = json.loads(json.dumps(policies[-1]))
        trial["Statement"].append(stmt(0, cur + [a]))
        if _size(trial) > BUDGET:
            flush()
            policies.append({"Version": "2012-10-17", "Statement": []})
        cur.append(a)
    flush()
    return policies


def render(p: dict | None = None) -> dict[str, str]:
    """{file name: content} for deploy/iam/."""
    _path()
    from cloudmap.scan.engine import actions as A
    p = p or plan()
    pols = pack(p)
    names = [f"{POLICY_NAME}.json"] + [f"{POLICY_NAME}-{i}.json" for i in range(2, len(pols) + 1)]
    files = {n: json.dumps(doc, indent=2) + "\n" for n, doc in zip(names, pols)}
    sa = p["securityaudit"]
    info = A.sar_info()
    manifest = {
        "attach": [sa["arn"]] + [n[:-5] for n in names],
        "layout": ("SecurityAudit plus the allowlist's read actions it lacks: exact actions, or prefix:Verb* where "
                   "the vendored SAR says every matching action is List/Read and not data plane. The explicit "
                   "Deny takes hard-denied reads back out of those wildcards: attach every file. Split to stay under 6,144 characters per managed policy; the Deny "
                   "comes first, over as many policies as it needs."),
        "getobject_deny": {"Action": "s3:GetObject", "NotResource": TRAIL_OBJECT_ARN,
                           "note": "denied everywhere except CloudTrail log objects (D7)"},
        "listbucket_deny": {"Action": "s3:ListBucket", "Condition": {"StringNotLike": {"s3:prefix": TRAIL_PREFIXES}}},
        "decrypt_deny": {"Action": "kms:Decrypt",
                         "note": "denied unless S3 asks (kms:ViaService) for data encrypted by a CloudTrail trail "
                                 "(encryption context aws:cloudtrail:arn); never granted here"},
        "sizes": {n: _size(d) for n, d in zip(names, pols)},
        "size_limit": LIMIT,
        "counts": {"allowlist_universe_pairs": p["universe"], "granted_read_actions": len(p["granted"]),
                   "not_in_securityaudit": len(p["missing"]), "allow_entries": len(p["allow"]),
                   "allow_wildcards": sum("*" in a for a in p["allow"]), "deny_actions": len(p["deny"])},
        "not_granted": p["not_granted"],
        "not_granted_note": "allowlisted ops left out: SAR has no access level for them, it is not List/Read, or "
                            "the IAM action is not read-named (it may also authorise data access)",
        "source": {"sar": {k: info.get(k) for k in ("host", "sar_versions", "modified_max", "botocore")},
                   "securityaudit": {"update_date": sa.get("update_date"), "source": sa.get("source")}},
    }
    files["manifest.json"] = json.dumps(manifest, indent=1, sort_keys=True) + "\n"
    return files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("command", nargs="?", default="generate", choices=("generate", "vendor-securityaudit"))
    ap.add_argument("--check", action="store_true", help="exit 1 if deploy/iam differs from a fresh render")
    ap.add_argument("--out-dir", type=Path, default=OUT_DIR)
    a = ap.parse_args(argv)
    if a.command == "vendor-securityaudit":
        return vendor_securityaudit()
    files = render()
    if a.check:
        stale = sorted(n for n, c in files.items() if not (a.out_dir / n).exists()
                       or (a.out_dir / n).read_text(encoding="utf-8") != c)
        extra = sorted(f.name for f in a.out_dir.glob(f"{POLICY_NAME}*.json") if f.name not in files)
        if stale or extra:
            print(f"deploy/iam is out of date: {stale + extra}; run tools/gen_policy.py")
            return 1
        return 0
    a.out_dir.mkdir(parents=True, exist_ok=True)
    for old in a.out_dir.glob(f"{POLICY_NAME}*.json"):
        if old.name not in files:
            old.unlink()
    for n, c in files.items():
        (a.out_dir / n).write_text(c, encoding="utf-8")
    m = json.loads(files["manifest.json"])
    print(f"wrote {len(files)} files to {a.out_dir}: {m['counts']}; sizes {m['sizes']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
