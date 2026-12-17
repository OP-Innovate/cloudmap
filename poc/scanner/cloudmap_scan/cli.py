"""cloudmap scan CLI.

    python -m cloudmap_scan scan --out scan.cmap.sqlite [--work work.sqlite] [--resume]
         [--role ARN | --role-template 'arn:aws:iam::{account}:role/cloudmap-readonly' | --hub ARN --spoke-role NAME |
          --profile NAME | --sso-start-url URL --sso-region R] [--ambient]
         [--regions us-east-1,...] [--accounts ...] [--collectors curated,modeldriven] [--time-budget 8h]
         [--allow-reports] [--endpoint-url http://127.0.0.1:PORT]   # tests only; requires CMAP_OFFLINE=1

The scan always completes and seals the inventory, whatever fails: exit 0 with gaps recorded; exit 2 only for
unusable input (bad arguments, refused credentials, --endpoint-url without CMAP_OFFLINE=1).
"""
from __future__ import annotations

import argparse
import json
import re
import sys


def parse_duration(s: str | None) -> float | None:
    if not s:
        return None
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*", s)
    if not m:
        raise argparse.ArgumentTypeError(f"bad duration {s!r} (e.g. 90s, 30m, 8h)")
    return float(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _csv(s):
    return [x.strip() for x in s.split(",") if x.strip()] if s else None


def build_parser():
    ap = argparse.ArgumentParser(prog="cloudmap_scan", description="cloudmap read-only AWS scanner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan AWS into a sealed .cmap.sqlite inventory")
    s.add_argument("--out", required=True)
    s.add_argument("--work")
    s.add_argument("--resume", action="store_true")
    s.add_argument("--role")
    s.add_argument("--roles", help="extra role ARNs (comma separated)")
    s.add_argument("--role-template")
    s.add_argument("--hub")
    s.add_argument("--spoke-role")
    s.add_argument("--profile")
    s.add_argument("--sso-start-url")
    s.add_argument("--sso-region")
    s.add_argument("--sso-cache-dir")
    s.add_argument("--ambient", action="store_true", help="opt in: collect with the caller's own credentials too")
    s.add_argument("--external-id")
    s.add_argument("--regions")
    s.add_argument("--accounts")
    s.add_argument("--collectors", default="curated,modeldriven")
    s.add_argument("--time-budget", type=parse_duration)
    s.add_argument("--allow-reports", action="store_true")
    s.add_argument("--endpoint-url")
    s.add_argument("--workers", type=int, default=4)
    s.add_argument("--org-key")
    s.add_argument("--management-account", help="account to read Organizations from (default: the caller's)")
    s.add_argument("--json", action="store_true", help="print a JSON summary")
    return ap


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    if a.cmd != "scan":
        return 2
    if a.hub and not a.spoke_role:
        print("cloudmap: --hub needs --spoke-role", file=sys.stderr)
        return 2
    if a.sso_start_url and not a.sso_region:
        print("cloudmap: --sso-start-url needs --sso-region", file=sys.stderr)
        return 2
    from .engine.scan import ScanOptions, run_scan
    opts = ScanOptions(out=a.out, work=a.work, resume=a.resume, role=a.role, roles=_csv(a.roles) or [],
                       role_template=a.role_template, hub=a.hub, spoke_role=a.spoke_role, profile=a.profile,
                       sso_start_url=a.sso_start_url, sso_region=a.sso_region, sso_cache_dir=a.sso_cache_dir,
                       ambient=a.ambient, external_id=a.external_id, regions=_csv(a.regions), accounts=_csv(a.accounts),
                       collectors=_csv(a.collectors) or [], time_budget=a.time_budget, allow_reports=a.allow_reports,
                       endpoint_url=a.endpoint_url, workers=a.workers, org_key=a.org_key, management_account=a.management_account, argv=["cloudmap", "scan"] + argv)
    code, res = run_scan(opts)
    if code == 2:
        return 2
    s = res.get("scan")
    summary = {"out": res.get("path"), "content_sha256": res.get("content_sha256"),
               "resources": res.get("counts", {}).get("resource"), "edges": res.get("counts", {}).get("edge"),
               "api_calls": res.get("counts", {}).get("api_call"), "gaps": res.get("counts", {}).get("gap"),
               "cached_units": s.engine.stats.cached if s else None, "executed_units": s.engine.stats.executed if s else None}
    print(json.dumps(summary) if a.json else "cloudmap: sealed %(out)s (%(resources)s resources, %(edges)s edges, "
          "%(api_calls)s calls, %(gaps)s gaps)" % summary)
    return code


if __name__ == "__main__":
    sys.exit(main())
