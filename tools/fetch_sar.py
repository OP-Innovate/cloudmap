"""Vendor a compact subset of AWS's Service Authorization Reference (SAR) into src/cloudmap/data/sar.json.

One-time, maintainer-run tool (never at scan time, never in CI). It makes unauthenticated HTTPS GETs to exactly one
host, AWS's public service reference (https://servicereference.us-east-1.amazonaws.com/), and nothing else:
  * no AWS credentials, no signing, no botocore client: plain urllib with every URL checked against SAR_HOST;
  * redirects are refused (a redirect could point at another host);
  * raw responses are cached in --raw-dir (default ~/.cache/cloudmap/sar-raw) and parsed as JSON data only.

Usage:
    python -I tools/fetch_sar.py fetch      # download the index and every service file into --raw-dir, once
    python -I tools/fetch_sar.py build      # write src/cloudmap/data/sar.json from the cached raw files (offline)

The vendored file holds only what the scanner needs: for every (service, op) of the compiled allowlist (curated +
the full Tier B universe + core access/report/gated ops) and the hard-deny list, the IAM action it maps to and
that action's access level (List / Read / Write / Permissions management / Tagging).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

REPO = Path(__file__).resolve().parents[1]
SAR_HOST = "servicereference.us-east-1.amazonaws.com"
SAR_ROOT = f"https://{SAR_HOST}/"
DEFAULT_RAW = Path.home() / ".cache" / "cloudmap" / "sar-raw"
OUT = REPO / "src" / "cloudmap" / "data" / "sar.json"


# ------------------------------------------------------------------------------------------------ network (fetch)
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        raise RuntimeError(f"redirect refused: {req.full_url} -> {newurl}")


def _check_url(url: str) -> str:
    u = urlsplit(url)
    if u.scheme != "https" or u.hostname != SAR_HOST or u.username or u.password or u.port not in (None, 443):
        raise RuntimeError(f"refusing URL outside the service reference host: {url!r}")
    return url


def _get(url: str) -> bytes:
    _check_url(url)
    opener = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "cloudmap-sar-vendor/1", "Accept": "application/json"})
    with opener.open(req, timeout=30) as r:  # noqa: S310 -- URL checked above
        _check_url(r.geturl())
        return r.read()


def _safe_name(prefix: str) -> str:
    if not prefix or not all(c.isalnum() or c in "-_." for c in prefix) or prefix.startswith("."):
        raise RuntimeError(f"unexpected service prefix in index: {prefix!r}")
    return prefix


def fetch(raw_dir: Path, prefixes: set[str] | None = None) -> None:
    """Download the index and every service file it lists (or only ``prefixes``) into raw_dir, once.
    Every service file is needed: a boto3 client's operations can sit under an IAM prefix that no botocore
    metadata predicts (cloudcontrol -> cloudformation), and the SDK table is the only exact source."""
    raw_dir.mkdir(parents=True, exist_ok=True)
    idx_path = raw_dir / "_index.json"
    if not idx_path.exists():
        idx_path.write_bytes(_get(SAR_ROOT))
    index = json.loads(idx_path.read_text())
    got = 0
    for ent in index:
        name = _safe_name(ent["service"])
        if prefixes is not None and name not in prefixes:
            continue
        p = raw_dir / f"{name}.json"
        if p.exists():
            continue
        p.write_bytes(_get(ent["url"]))
        got += 1
    print(f"index: {len(index)} services; fetched {got} new into {raw_dir}")


# ------------------------------------------------------------------------------------------------ allowlist (offline)
def _scanner_path():
    for p in (str(REPO / "src"), str(REPO / "tools")):
        if p not in sys.path:
            sys.path.insert(0, p)


# ------------------------------------------------------------------------------------------------ build (offline)
def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("stage", choices=("fetch", "build"))
    ap.add_argument("--raw-dir", type=Path, default=DEFAULT_RAW)
    ap.add_argument("--out", type=Path, default=OUT)
    a = ap.parse_args(argv)
    if a.stage == "fetch":
        fetch(a.raw_dir)
        return 0
    return build(a.raw_dir, a.out)


def _level_code(props: dict | None) -> str | None:
    """SAR annotations -> access level code (L/R/W/P/T) + 'd' when the action is data plane."""
    if props is None:
        return None
    if props.get("IsPermissionManagement"):
        c = "P"
    elif props.get("IsTaggingOnly"):
        c = "T"
    elif props.get("IsWrite"):
        c = "W"
    elif props.get("IsList"):
        c = "L"
    else:
        c = "R"
    return c + ("d" if props.get("IsDataPlane") else "")


VERBS = ("BatchGet", "Describe", "Get", "List", "Lookup", "Search")


def _wildcard_safe(acts: dict, ops: dict, prefixes: dict) -> dict[str, list[str]]:
    """For every IAM prefix the vendored ops use: the read verbs whose wildcard prefix:Verb* would match only
    List/Read, non-data-plane actions in today's SAR (the policy generator may then use the wildcard)."""
    used = set()
    for svc, v in ops.items():
        for op, e in v.items():
            used.add(e.partition(" ")[0].partition(":")[0] if " " in e else prefixes.get(svc, svc))
    out = {}
    for pfx in sorted(used):
        verbs = []
        for verb in VERBS:
            stem = f"{pfx}:{verb}".lower()      # IAM matches actions case-insensitively (apigateway:GET)
            names = [a for a in acts if a.lower().startswith(stem)]
            if names and all(_level_code(acts[a]) in ("L", "R") for a in names):
                verbs.append(verb)
        if verbs:
            out[pfx] = verbs
    return out


def _common_prefix(a: str, b: str) -> int:
    n = 0
    for x, y in zip(a, b):
        if x != y:
            break
        n += 1
    return n


def _order(actions: list[str], op: str, prefix: str) -> list[str]:
    """Primary action first: same name as the op, then same IAM prefix as the service, then the longest common
    name prefix with the op (ListObjectsV2 -> s3:ListBucket, not s3:GetObjectAcl), then SAR's own order."""
    import difflib
    seen, uniq = set(), []
    for a in actions:
        if a not in seen:
            seen.add(a)
            uniq.append(a)

    def score(ia):
        i, a = ia
        pfx, _, name = a.partition(":")
        return (name != op, pfx != prefix, -_common_prefix(name, op),
                -difflib.SequenceMatcher(None, name, op).ratio(), i)
    return [a for _, a in sorted(enumerate(uniq), key=score)]


def build(raw_dir: Path, out: Path) -> int:
    """Write the vendored subset from the cached raw files. Offline and deterministic for the same inputs."""
    import collections
    _scanner_path()
    import botocore
    import botocore.session
    from botocore import xform_name
    idx_path = raw_dir / "_index.json"
    if not idx_path.exists():
        raise SystemExit(f"{idx_path} missing: run the fetch stage first")
    index = json.loads(idx_path.read_text())
    rev: dict[tuple[str, str], list] = collections.defaultdict(list)
    acts: dict[str, dict | None] = {}
    versions, modified = set(), 0
    for ent in sorted(index, key=lambda e: e["service"]):
        name = _safe_name(ent["service"])
        p = raw_dir / f"{name}.json"
        if not p.exists():
            raise SystemExit(f"{p} missing: run the fetch stage first")
        d = json.loads(p.read_text())
        pfx = d.get("Name") or name
        versions.add(str(d.get("Version")))
        modified = max(modified, int(ent.get("modified") or 0))
        for a in d.get("Actions") or []:
            acts[f"{pfx}:{a['Name']}"] = (a.get("Annotations") or {}).get("Properties")
        for o in d.get("Operations") or []:
            auth = [f"{x['Service']}:{x['Name']}" for x in o.get("AuthorizedActions") or []]
            for sdk in o.get("SDK") or []:
                if sdk.get("Package") == "Boto3":
                    rev[(sdk["Name"], sdk["Method"])].append((pfx, o["Name"], auth))
    if not acts or all(v is None for v in acts.values()):
        raise SystemExit("the service reference has no access-level annotations: stopping (report item 11)")

    # botocore service -> IAM prefix: the prefix most of its operations live under (all botocore services)
    sess = botocore.session.get_session()
    per_svc: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for (svc, _m), hits in rev.items():
        for pfx, _o, _a in hits:
            per_svc[svc][pfx] += 1
    prefixes = {}
    for svc in sorted(sess.get_available_services()):
        c = per_svc.get(svc)
        if c:
            best = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            if best != svc:
                prefixes[svc] = best

    import cmap_allowlist
    pairs = sorted(cmap_allowlist.universe() | cmap_allowlist.hard_pairs())
    ops: dict[str, dict] = {}
    unmapped, derived = [], []
    for svc, op in pairs:
        prefix = prefixes.get(svc, svc)
        hits = rev.get((svc, xform_name(op))) or []
        hits = sorted(hits, key=lambda h: (h[0] != prefix, h[0], h[1]))
        auth = []
        for h in hits:
            auth += h[2]
        if auth:
            action = _order(auth, op, hits[0][0])[0]
        else:
            action = f"{(hits[0][0] if hits else prefix)}:{op}"
            (derived if action in acts else unmapped).append(f"{svc}:{op}")
        code = _level_code(acts.get(action)) or "?"
        # compact: just the level code when the action is the default "<prefix>:<Op>", else "<action> <code>"
        ops.setdefault(svc, {})[op] = code if action == f"{prefix}:{op}" else f"{action} {code}"
    wildcard_safe = _wildcard_safe(acts, ops, prefixes)
    doc = {
        "format": 1,
        "source": {
            "host": SAR_HOST,
            "index_services": len(index),
            "sar_versions": sorted(versions),
            "modified_max": modified,
            "botocore": botocore.__version__,
            "pairs": len(pairs),
            "derived_from_op_name": sorted(derived),
            "unmapped": sorted(unmapped),
            "encoding": "ops[service][Op] = CODE when the IAM action is prefixes.get(service, service):Op, else "
                        "'prefix:Action CODE'. CODE: L=List R=Read W=Write P=Permissions management T=Tagging, "
                        "?=no level in SAR; suffix d=IsDataPlane. Primary action only. wildcard_safe[prefix] = verbs V for which "
                        "every SAR action named prefix:V* is List/Read and not data plane (tools/gen_policy.py).",
        },
        "prefixes": prefixes,
        "wildcard_safe": wildcard_safe,
        "ops": {s: dict(sorted(v.items())) for s, v in sorted(ops.items())},
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, sort_keys=True, indent=0, separators=(",", ":")) + "\n", encoding="utf-8")
    print(f"wrote {out}: {len(pairs)} pairs, {len(prefixes)} prefix renames, "
          f"{len(derived)} derived from the op name, {len(unmapped)} unmapped; {out.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
