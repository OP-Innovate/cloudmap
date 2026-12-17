"""Which services are in use, per (account, Region), and what Tier B collects because of it (breadth.md §2).

Evidence comes from the sweeps that enumerate for free (Tagging ARNs, Resource Explorer, an existing Config recorder,
optional Cost Explorer spend); CloudTrail event sources are not needed. Tier B then collects every service with evidence
where it was seen, and probes one rotating slice of the rest everywhere, sized so the whole cycle completes in
`longtail_cycle` scans (default 7). A service the probe finds something in is promoted to active for the next scan.
The rotation state is the `longtail_rotation` key of the inventory's `meta` table; `--previous` hands the last sealed
inventory to the next scan."""
from __future__ import annotations

import json
import os
import re
import sqlite3


ARN = re.compile(r"^arn:[^:]*:([^:]*):([^:]*):([^:]*):(.*)$")
STATE_KEY = "longtail_rotation"
ARN_ALIAS = {"elasticloadbalancing": ("elbv2", "elb"), "es": ("es", "opensearch"), "states": ("stepfunctions",),
             "execute-api": ("apigateway", "apigatewayv2"), "monitoring": ("cloudwatch",), "elasticfilesystem": ("efs",),
             "ecr": ("ecr",), "kafka": ("kafka",), "aoss": ("opensearchserverless",)}
COST_ALIAS = {"amazon elastic compute cloud": "ec2", "amazon virtual private cloud": "ec2", "amazon simple storage service": "s3",
              "amazon relational database service": "rds", "amazon elastic load balancing": "elbv2",
              "amazon simple queue service": "sqs", "amazon simple notification service": "sns", "aws key management service": "kms",
              "amazon elastic container service": "ecs", "amazon elastic kubernetes service": "eks", "amazon opensearch service": "opensearch",
              "aws step functions": "stepfunctions", "amazon route 53": "route53", "amazon elastic file system": "efs",
              "amazon elastic container registry (ecr)": "ecr", "aws secrets manager": "secretsmanager"}
BARE = {"sqs": "queue", "sns": "topic", "s3": "bucket"}      # ARNs whose resource part is just a name
_PREFIX: dict[str, tuple] = {}


def arn_sighting(arn):
    """(region, account, "service:type") of an ARN, or None. A regionless ARN (IAM, S3) is region "global"."""
    m = ARN.match(arn or "")
    if not m:
        return None
    svc, region, acct, res = m.groups()
    kind = re.split(r"[:/]", res, maxsplit=1)[0] if re.search(r"[:/]", res) else BARE.get(svc, "resource")
    return region or "global", acct, f"{svc}:{kind}".lower()


def type_key(raw: str) -> str:
    """One spelling for a type across sources: AWS::EC2::Instance and ec2:instance both become ec2:instance."""
    p = raw.split("::")
    return f"{p[1]}:{p[2]}".lower() if len(p) >= 3 and p[0] == "AWS" else raw.lower()


def botocore_services(prefix: str, available) -> tuple:
    """botocore service names for an IAM / ARN service prefix (elasticloadbalancing -> elbv2, elb)."""
    if prefix in ARN_ALIAS:
        return ARN_ALIAS[prefix]
    if prefix in available:
        return (prefix,)
    if not _PREFIX:     # one pass over the models, only when an unfamiliar prefix shows up
        from ..engine.call import model_iam_action
        for s in sorted(available):
            _PREFIX.setdefault(model_iam_action(s, "X").split(":")[0], []).append(s)
    return tuple(_PREFIX.get(prefix, ()))


def cost_service(name: str, available) -> str | None:
    n = name.lower().split(" - ")[0].strip()
    if n in COST_ALIAS:
        return COST_ALIAS[n]
    n = re.sub(r"^(amazon|aws) ", "", n).replace(" ", "")
    return n if n in available else None


def services_in_use(scan, available, names=None) -> dict:
    """{(account, Region): {botocore service}} from the sweeps' sightings (account "*" = every account in scope)."""
    out: dict[tuple, set] = {}
    for name, res in sorted(scan.sweep_results.items()):
        if names and name not in names:
            continue
        for (acct, region, t), v in sorted(res.items()):
            if not v["ids"]:
                continue
            kind = type_key(t)
            svcs = {cost_service(t[5:], available)} - {None} if t.startswith("cost:") else set(botocore_services(kind.split(":")[0], available))
            for a in (sorted(scan.in_scope) if acct == "*" else [acct]):
                out.setdefault((a, region), set()).update(svcs)
    return out


def read_state(path) -> dict:
    """The previous inventory's rotation state ({} when absent or unreadable)."""
    if not path:
        return {}
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            row = con.execute("SELECT value FROM meta WHERE key=?", (STATE_KEY,)).fetchone()
        finally:
            con.close()
        return json.loads(row[0]) if row else {}
    except (sqlite3.Error, ValueError, OSError):
        return {}


def plan_tier_b(scan, tier_b: list) -> list:
    """Run the evidence sweeps, then add to the Tier B collectors the services with evidence and this scan's long-tail slice."""
    ev = [s for s in scan.sweeps if getattr(s, "phase", "sweeps") == "evidence"]
    if ev:
        scan.run_phase("evidence", ev, kind="sweep")
    o = scan.opts
    if "modeldriven" not in o.collectors or os.environ.get("CMAP_TIERB", "1") == "0" or os.environ.get("CMAP_TIERB_SERVICES"):
        return tier_b                        # Tier B off, or an explicit service list: exactly that, no evidence-first
    from ..collectors.modeldriven import collector as C, graph as G
    from ..collectors.modeldriven.classify import DENY_SERVICES
    from ..engine.guard import HARD_DENY_SERVICES
    avail = set(G.make_session().get_available_services())
    loaded = {c.service for c in tier_b}
    skip = loaded | DENY_SERVICES | HARD_DENY_SERVICES | set((os.environ.get("CMAP_TIERB_EXCLUDE_SERVICES") or "").split(","))
    use = services_in_use(scan, avail)
    n = int(o.longtail_cycle or 0)
    state = read_state(o.previous)
    if n and state.get("cycle") != n:
        state = {}
    prom = set(state.get("promoted") or []) & avail
    k = int(state.get("next") or 0) % n if n else 0
    universe = sorted(avail - DENY_SERVICES - HARD_DENY_SERVICES)
    probe = set(C.longtail_slice(universe, k, n)) - skip - prom if n else set()
    active = (set().union(*use.values()) if use else set()) | prom
    want = sorted((active | probe) - skip)
    errors: list = []
    curated = {t for c in scan.collectors if (getattr(c, "tier", None) or "curated") not in ("modeldriven",)
               for t in {getattr(c, "type", None), *(getattr(c, "types", ()) or ())} if t}
    new = C.build_collectors(want, exclude_types=curated, known_types=frozenset(curated), partition=scan.partition, errors=errors)
    for svc, err in errors:
        scan._not_loaded(f"modeldriven:{svc}", f"Tier B collector for {svc} not built: {err[:200]}", err)
    for c in new:
        if c.service not in probe | prom:    # evidence only: collect where the evidence is
            c.scopes = {(a, "global" if c.scope == "global" else r) for (a, r), s in use.items() if c.service in s}
    scan.guard.add_ops(C.allowlist(new))
    scan.collectors.extend(new)
    scan.rotation = {"cycle": n, "probed": k, "services": sorted(probe), "promoted": sorted(prom),
                     "evidence": sorted(active - prom), "built": sorted(c.service for c in new),
                     "not_probed": sorted(set(universe) - skip - set(want)),     # never asked this scan: unknown, not empty
                     "not_yet": sum(len(set(C.longtail_slice(universe, j, n)) - skip - prom) for j in range(k + 1, n)) if n else 0}
    return tier_b + new


def finish(scan) -> None:
    """After Tier B: promote what the probe found, set the next position and print where the rotation stands."""
    r = getattr(scan, "rotation", None)
    if not r or not r["cycle"]:
        return
    found = {x.collector for x in scan.pending if x.tier == "modeldriven"} & set(r["services"])
    r["found"] = sorted(found)
    r["next"] = (r["probed"] + 1) % r["cycle"]
    r["promoted"] = sorted(set(r["promoted"]) | found)
    scan.banners.append(f"long-tail probe {r['probed'] + 1} of {r['cycle']}: {r['not_yet']} services not yet probed this cycle"
                        + (f"; promoted to active: {', '.join(sorted(found))}" if found else ""))
    if scan.opts.previous and not read_state(scan.opts.previous):
        scan.banners.append("long-tail rotation restarted: the previous inventory has no rotation state")
