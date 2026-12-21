"""cloudmap scan CLI.

    python -m cloudmap.scan scan --out scan.cmap.sqlite [--work work.sqlite] [--resume] [--operator NAME]
    python -m cloudmap.scan scan --plan [--regions ...] [access flags] [--json]
         [--role ARN | --role-template 'arn:{partition}:iam::{account}:role/cloudmap-readonly' | --hub ARN --spoke-role NAME |
          --profile NAME | --sso-start-url URL --sso-region R] [--ambient] [--sso-exclude ROLE|ACCOUNT:ROLE,...]
         [--robust]
         [--regions us-east-1,...] [--accounts ...] [--collectors curated,modeldriven] [--time-budget 8h]
         [--allow-reports] [--deep cloudcontrol] [--cost-evidence] [--trail-max-pages 100] [--trail-max-bytes 512MiB]
         [--encrypt-to age1... ...] [--export rows.jsonl] [--secret-scan]
         [--strict [--accept-gap KIND[:SUBJECT_GLOB] ...]] [--workers 32] [--no-progress]
         [--endpoint-url http://127.0.0.1:PORT]   # tests only; requires CMAP_OFFLINE=1

The scan always completes and seals the inventory, whatever fails. Exit codes:
  0  sealed (complete or partial: missing permissions are gaps, never failures)
  2  unusable input: bad arguments, refused / root credentials, Python < 3.12 or SQLite < 3.37,
     --endpoint-url without CMAP_OFFLINE=1, --encrypt-to without pyrage or with a bad recipient
  3  only with --strict: sealed, but gaps nobody accepted (--accept-gap) remain
  4  stopped before sealing because the work-DB writer died; rerun with --resume to continue
Choosing credentials: with no access flag on a terminal, the scan first asks which profile of the AWS config to use.
A plain IAM user or role profile scans only its own account. An SSO profile scans every account and role its login
reaches (the operator may leave some out; default: all). Several roles in one account share the work: a role already
denied for an operation there is not asked again while another role is left; --robust asks every role every time.

The banner (gaps, client-side-only principals, enabled gates, PERMISSION REQUIRED / TOO LARGE notices) is printed
on stdout and stored in the inventory's `scan` table; with --json it is part of the JSON summary.

--plan reads the organization (as a scan does), then prints every remaining (account, Region, operation) with its IAM
action and gate, one tab-separated line each (--json: one JSON document), and exits 0. It makes no other AWS call and
writes no inventory. Every AssumeRole carries SourceIdentity cloudmap-<operator>-<run> (--operator, default: the OS
user name); a trust policy that refuses it is retried without it and named in a notice.

--encrypt-to writes <name>.cmap.age instead of <name>.cmap.sqlite, and encrypts --export too. The plaintext never
reaches the disk, and the work DB (it holds the same data) is deleted once everything is written; until then, and after
an interrupted scan, it stays for --resume.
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


def parse_size_arg(s: str) -> int:
    from .engine.budget import parse_size
    try:
        return parse_size(s)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None


def _positive_int(s: str) -> int:
    try:
        v = int(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {s!r}") from None
    if v < 1:
        raise argparse.ArgumentTypeError(f"must be >= 1: {s!r}")
    return v


def build_parser():
    ap = argparse.ArgumentParser(prog="cloudmap.scan", description="cloudmap read-only AWS scanner")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan AWS into a sealed .cmap.sqlite inventory")
    s.add_argument("--out", help="the sealed inventory (required unless --plan)")
    s.add_argument("--plan", action="store_true",
                   help="read the organization, then print every planned (account, Region, operation), its IAM action "
                        "and gate; no other AWS call, no inventory")
    s.add_argument("--operator", help="name in the AssumeRole SourceIdentity cloudmap-<operator>-<run> "
                                      "(default: the OS user name)")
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
    s.add_argument("--sso-exclude", help="SSO roles not to use: ROLE or ACCOUNT:ROLE, comma separated")
    s.add_argument("--robust", action="store_true",
                   help="ask every role on every request, even one already denied for that operation in that account")
    s.add_argument("--ambient", action="store_true", help="opt in: collect with the caller's own credentials too")
    s.add_argument("--external-id")
    s.add_argument("--regions")
    s.add_argument("--accounts")
    s.add_argument("--collectors", default="curated,modeldriven")
    s.add_argument("--time-budget", type=parse_duration)
    s.add_argument("--allow-reports", action="store_true",
                   help="gate: allow report starters (iam:GenerateCredentialReport, ...); named in the banner")
    s.add_argument("--deep", action="append", choices=["cloudcontrol"], default=[],
                   help="gate: deep sweeps (cloudcontrol: Cloud Control GetResource)")
    s.add_argument("--cost-evidence", action="store_true", help="gate: Cost Explorer evidence (request budget 10)")
    s.add_argument("--trail-max-pages", type=_positive_int, default=100,
                   help="CloudTrail budget: pages per source (default 100); over it the source stops (TOO LARGE)")
    s.add_argument("--trail-max-bytes", type=parse_size_arg, default="512MiB",
                   help="CloudTrail budget: bytes per source, e.g. 512MiB (default), 1GiB")
    s.add_argument("--encrypt-to", action="append", default=[], metavar="AGE_RECIPIENT",
                   help="encrypt every output to this age recipient (repeatable; needs the `encrypt` extra) and delete "
                        "the work DB after sealing")
    s.add_argument("--export", metavar="FILE", help="also write every inventory row as JSON lines")
    s.add_argument("--secret-scan", action="store_true",
                   help="look for secrets in user data and environment values, in memory; only location and rule are kept")
    s.add_argument("--previous", help="the last sealed inventory: the Tier B long-tail probe continues from its rotation state")
    s.add_argument("--longtail-cycle", type=int, default=7, metavar="N",
                   help="scans per full Tier B long-tail probe cycle (default 7; 0 = no probe)")
    s.add_argument("--strict", action="store_true", help="exit 3 when gaps nobody accepted remain")
    s.add_argument("--accept-gap", action="append", default=[], metavar="KIND[:SUBJECT_GLOB]",
                   help="with --strict: gaps accepted (do not cause exit 3)")
    s.add_argument("--endpoint-url")
    s.add_argument("--workers", type=_positive_int, default=32)
    s.add_argument("--no-progress", action="store_true", help="no live progress line on stderr")
    s.add_argument("--org-key")
    s.add_argument("--management-account", help="account to read Organizations from (default: the caller's)")
    s.add_argument("--json", action="store_true", help="print a JSON summary")
    from .store.snapshots import add_parsers
    add_parsers(sub)
    return ap


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    ap = build_parser()
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return 2 if e.code not in (0, None) else 0
    if a.cmd in ("snapshot", "diff"):
        from .store.snapshots import run_cli
        return run_cli(a)
    if a.cmd != "scan":
        return 2
    if a.hub and not a.spoke_role:
        print("cloudmap: --hub needs --spoke-role", file=sys.stderr)
        return 2
    if a.sso_start_url and not a.sso_region:
        print("cloudmap: --sso-start-url needs --sso-region", file=sys.stderr)
        return 2
    if not a.out and not a.plan:
        print("cloudmap: --out is required (unless --plan)", file=sys.stderr)
        return 2
    choose_roles = None
    if sys.stdin.isatty() and not (a.json or a.endpoint_url or a.resume):
        if not any([a.role, a.roles, a.role_template, a.hub, a.profile, a.sso_start_url, a.ambient]):
            a.profile = pick_profile()
        choose_roles = choose_sso_roles
    from .engine.scan import ScanOptions, run_scan
    opts = ScanOptions(out=a.out, work=a.work, resume=a.resume, role=a.role, roles=_csv(a.roles) or [],
                       role_template=a.role_template, hub=a.hub, spoke_role=a.spoke_role, profile=a.profile,
                       sso_start_url=a.sso_start_url, sso_region=a.sso_region, sso_cache_dir=a.sso_cache_dir,
                       sso_exclude=_csv(a.sso_exclude) or [], choose_roles=choose_roles, robust=a.robust,
                       ambient=a.ambient, external_id=a.external_id, regions=_csv(a.regions), accounts=_csv(a.accounts),
                       collectors=_csv(a.collectors) or [], time_budget=a.time_budget, allow_reports=a.allow_reports,
                       endpoint_url=a.endpoint_url, workers=a.workers, org_key=a.org_key,
                       management_account=a.management_account, argv=["cloudmap", "scan"] + argv,
                       strict=a.strict, accept_gaps=list(a.accept_gap), deep=sorted(set(a.deep)),
                       cost_evidence=a.cost_evidence, trail_max_pages=a.trail_max_pages,
                       trail_max_bytes=a.trail_max_bytes, progress=not a.no_progress and not a.plan,
                       plan=a.plan, operator=a.operator, encrypt_to=a.encrypt_to, export=a.export,
                       secret_scan=a.secret_scan, previous=a.previous, longtail_cycle=a.longtail_cycle)
    code, res = run_scan(opts)
    if code == 2:
        return 2
    if a.plan:
        return print_plan(res.get("plan") or {}, a.json)
    s = res.get("scan")
    if code == 4:
        if a.json:
            print(json.dumps({"sealed": False, "exit_code": 4, "error": res.get("error"), "resume": True}))
        return 4
    summary = {"out": res.get("path"), "content_sha256": res.get("content_sha256"),
               "resources": res.get("counts", {}).get("resource"), "edges": res.get("counts", {}).get("edge"),
               "api_calls": res.get("counts", {}).get("api_call"), "gaps": res.get("counts", {}).get("gap"),
               "cached_units": s.engine.stats.cached if s else None, "executed_units": s.engine.stats.executed if s else None,
               "exit_code": code,
               "gates": s.guard.enabled_gates() if s is not None and getattr(s, "guard", None) is not None else []}
    banner = list(dict.fromkeys(s.banners)) if s else []
    if s is not None and s.export_path:
        summary["export"] = str(s.export_path)
    if a.json:
        summary["banner"] = banner
        summary["notices"] = list(s.notices) if s else []
        print(json.dumps(summary, sort_keys=True))
    else:
        for line in banner:
            print(f"cloudmap: {line}")
        print("cloudmap: sealed %(out)s (%(resources)s resources, %(edges)s edges, %(api_calls)s calls, %(gaps)s gaps)"
              % summary)
    return code


def pick_profile(ask=input, out=sys.stderr) -> str | None:
    """Profiles of the AWS config, numbered; 0 (or Enter) keeps the current credentials (environment, default chain)."""
    from .access.profile import sso_settings
    from .engine.sessions import new_session
    cfg = new_session().full_config
    names = sorted(cfg.get("profiles") or {})
    if not names:
        return None
    print("cloudmap: which AWS profile should the scan use?", file=out)
    print("  0) current credentials (environment / default chain)", file=out)
    for i, n in enumerate(names, 1):
        kind = "sso: every account and role it reaches" if sso_settings(cfg, n) else "iam: its own account only"
        print(f"  {i}) {n}  [{kind}]", file=out)
    while True:
        ans = ask("profile number [0]: ").strip() or "0"
        if ans.isdigit() and int(ans) <= len(names):
            return names[int(ans) - 1] if int(ans) else None
        print(f"cloudmap: enter a number from 0 to {len(names)}", file=out)


def choose_sso_roles(pairs, ask=input, out=sys.stderr) -> set:
    """Every (account, role) the SSO login reaches is used unless the operator leaves it out here."""
    print(f"cloudmap: the SSO login reaches {len(pairs)} account role(s); all are used by default:", file=out)
    for i, (acct, role) in enumerate(pairs, 1):
        print(f"  {i}) {acct}  {role}", file=out)
    while True:
        ans = ask("numbers to leave out, comma separated [none]: ").strip()
        picks = [x.strip() for x in ans.split(",") if x.strip()]
        if all(x.isdigit() and 1 <= int(x) <= len(pairs) for x in picks):
            return {pairs[int(x) - 1] for x in picks}
        print(f"cloudmap: enter numbers from 1 to {len(pairs)}, or press Enter to use all", file=out)


def print_plan(plan: dict, as_json: bool = False) -> int:
    if as_json:
        print(json.dumps({"plan": plan}, sort_keys=True))
        return 0
    mgmt = f" (management account {plan.get('management_account')})" if plan.get("management_account") else ""
    print(f"cloudmap plan: {plan.get('mode')} {plan.get('org_id')}{mgmt}; {len(plan.get('accounts') or [])} account(s) "
          f"in scope; {len(plan.get('regions') or [])} Region(s) ({plan.get('regions_source')}); gates: "
          f"{', '.join(plan.get('gates') or []) or 'none'}")
    print(f"cloudmap plan: calls made: {', '.join(plan.get('calls_made') or [])}")
    for b in plan.get("banners") or []:
        print(f"cloudmap: {b}")
    print("ACCOUNT\tREGION\tOPERATION\tIAM ACTION\tGATE\tPHASE\tNOTE")
    for r in plan.get("rows") or []:
        print("\t".join([r["account"], r["region"], r["operation"], r["iam_action"], r["gate"] or "-", r["phase"],
                         r["note"] or ""]))
    print(f"cloudmap plan: {len(plan.get('rows') or [])} operation(s) planned; nothing else was called")
    return 0


if __name__ == "__main__":
    sys.exit(main())
