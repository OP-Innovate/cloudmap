"""EPR prototype kernel: canonical statements, presence-explicit three-valued conditions, AWS layer order.

Stdlib only; never imports boto3 (the map side of cloudmap never does). Adapted from the research
prototype (scratchpad/epr/engine-validation/proto/engine.py) and extended with: hash-consed formulas,
AWS-style deny attribution, per-layer gates G0..G8, OU-trie chain memoisation hooks.
"""
from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import itertools
import json
import re
from dataclasses import dataclass, field
from functools import lru_cache

# ------------------------------------------------------------------------------------------ matching
@lru_cache(maxsize=200_000)
def _glob_re(pat: str, ic: bool) -> re.Pattern:
    out = []
    for ch in pat:
        out.append(".*" if ch == "*" else "." if ch == "?" else re.escape(ch))
    return re.compile("^" + "".join(out) + "$", re.S | (re.I if ic else 0))


def glob(pat: str, s: str, ic: bool = False) -> bool:
    return _glob_re(pat, ic).match(s) is not None


def arn_like(pat: str, s: str) -> bool:
    p, v = pat.split(":", 5), s.split(":", 5)
    return len(p) == 6 and len(v) == 6 and all(glob(a, b) for a, b in zip(p, v))


def _ip_in(cidr, ip):
    try:
        return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False


BASE = {
    "stringequals": lambda r, p: r == p,
    "stringequalsignorecase": lambda r, p: r.lower() == p.lower(),
    "stringlike": lambda r, p: glob(p, r),
    "numericequals": lambda r, p: float(r) == float(p),
    "numericlessthan": lambda r, p: float(r) < float(p),
    "numericlessthanequals": lambda r, p: float(r) <= float(p),
    "numericgreaterthan": lambda r, p: float(r) > float(p),
    "numericgreaterthanequals": lambda r, p: float(r) >= float(p),
    "bool": lambda r, p: str(r).lower() == str(p).lower(),
    "ipaddress": lambda r, p: _ip_in(p, r),
    "arnlike": lambda r, p: arn_like(p, r),
    "arnequals": lambda r, p: arn_like(p, r),
    "dateequals": lambda r, p: r == p,
    "datelessthan": lambda r, p: r < p,
    "dategreaterthan": lambda r, p: r > p,
}
NEG = {"stringnotequals": "stringequals", "stringnotequalsignorecase": "stringequalsignorecase",
       "stringnotlike": "stringlike", "numericnotequals": "numericequals", "notipaddress": "ipaddress",
       "arnnotlike": "arnlike", "arnnotequals": "arnequals", "datenotequals": "dateequals"}


def safe(base, r, p):
    try:
        return BASE[base](r, p)
    except (ValueError, TypeError):
        return False  # operator/type mismatch never matches (SAR: 'the match always fails')


# ------------------------------------------------------------------------------------------ canonical form
@dataclass(frozen=True)
class Cond:
    qual: str | None
    base: str
    neg: bool
    ifx: bool
    key: str
    vals: tuple


@dataclass(frozen=True)
class Stmt:
    src: str            # policy_ref#idx
    ptype: str          # SCP | RCP | IDENTITY | BOUNDARY | SESSION | RESOURCE | TRUST | VPCE ...
    effect: str
    acts: tuple
    not_act: bool
    res: tuple
    not_res: bool
    princ: tuple | None
    not_princ: bool
    conds: tuple
    pointer: str


def _l(x):
    return list(x) if isinstance(x, list) else [x]


def parse_conditions(block):
    out = []
    for opname, kv in (block or {}).items():
        qual, op = (opname.split(":", 1) if ":" in opname else (None, opname))
        qual = qual.lower() if qual else None
        o = op.lower()
        ifx = o.endswith("ifexists")
        o = o[:-8] if ifx else o
        if o == "null":
            for k, v in kv.items():
                out.append(Cond(None, "null", False, False, k.lower(), tuple(str(x).lower() for x in _l(v))))
            continue
        neg = o in NEG
        base = NEG.get(o, o)
        if base not in BASE:
            raise ValueError(f"unsupported operator {opname}")
        for k, v in kv.items():
            out.append(Cond(qual, base, neg, ifx, k.lower(), tuple(str(x) for x in _l(v))))
    return tuple(sorted(out, key=repr))


def canonical_policy(doc: dict | str) -> dict:
    """Accepts dict, JSON text or URL-encoded JSON text (IAM returns URL-encoded documents)."""
    if isinstance(doc, str):
        from urllib.parse import unquote
        doc = json.loads(doc if doc.lstrip().startswith("{") else unquote(doc))
    st = doc.get("Statement", [])
    st = [st] if isinstance(st, dict) else st
    return {"Version": doc.get("Version", "2008-10-17"), "Statement": st}


def statements(doc, policy_ref: str, ptype: str) -> list[Stmt]:
    doc = canonical_policy(doc)
    out = []
    for i, s in enumerate(doc["Statement"]):
        na, nr = "NotAction" in s, "NotResource" in s
        acts = tuple(sorted({a.lower() for a in _l(s.get("NotAction" if na else "Action", []))}))
        res = tuple(sorted(set(_l(s.get("NotResource" if nr else "Resource", ["*"])))))
        pr, npr = None, False
        if "Principal" in s or "NotPrincipal" in s:
            npr = "NotPrincipal" in s
            raw = s["NotPrincipal" if npr else "Principal"]
            if raw == "*":
                pr = (("*", "*"),)
            else:
                ent = []
                for t, vs in raw.items():
                    for v in _l(vs):
                        if t == "AWS" and re.fullmatch(r"\d{12}", v):
                            v = f"arn:aws:iam::{v}:root"     # 'A' == 'arn:aws:iam::A:root'
                        if t == "AWS" and v == "*":
                            t = "*"
                        ent.append((t, v))
                pr = tuple(sorted(set(ent)))
        out.append(Stmt(f"{policy_ref}#{i}", ptype, s["Effect"], acts, na, res, nr, pr, npr,
                        parse_conditions(s.get("Condition")), f"/Statement/{i}"))
    return out


def doc_sha(doc) -> str:
    return hashlib.sha256(json.dumps(canonical_policy(doc), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


# ------------------------------------------------------------------------------------------ formulas (hash-consed)
T, F = ("T",), ("F",)
_INTERN: dict = {}


def _i(x):
    return _INTERN.setdefault(x, x)


def AND(*xs):
    flat = set()
    for x in xs:
        if x == F:
            return F
        if x == T:
            continue
        flat.update(x[1] if x[0] == "AND" else (x,))
    if not flat:
        return T
    if len(flat) == 1:
        return next(iter(flat))
    return _i(("AND", tuple(sorted(flat, key=repr))))


def OR(*xs):
    flat = set()
    for x in xs:
        if x == T:
            return T
        if x == F:
            continue
        flat.update(x[1] if x[0] == "OR" else (x,))
    if not flat:
        return F
    if len(flat) == 1:
        return next(iter(flat))
    return _i(("OR", tuple(sorted(flat, key=repr))))


def NOT(x):
    if x == T:
        return F
    if x == F:
        return T
    if x[0] == "NOT":
        return x[1]
    return _i(("NOT", x))


def P(k):
    return _i(("P", k))


def M(k, kind, base, vals):
    return _i(("M", k, kind, base, vals))


def cond_formula(c: Cond):
    """Presence-explicit encoding (Zelkova condExists_k): negation stays plain Boolean negation."""
    k = c.key
    if c.base == "null":
        return NOT(P(k)) if (c.vals and c.vals[0] == "true") else P(k)
    if c.qual == "forallvalues":
        return OR(NOT(P(k)), M(k, "none" if c.neg else "all", c.base, c.vals))
    if c.qual == "foranyvalue":
        return AND(P(k), M(k, "somenot" if c.neg else "any", c.base, c.vals))
    hit = AND(P(k), M(k, "any", c.base, c.vals))
    if c.neg:
        return NOT(hit)                                  # NOR over values; TRUE when the key is absent
    if c.ifx:
        return OR(NOT(P(k)), M(k, "any", c.base, c.vals))
    return hit


def eval_atom(a, asg):
    if a[0] == "P":
        v = asg.get(a[1])
        return v is not None and len(v) > 0
    _, k, kind, base, pv = a
    rv = asg.get(k)
    if not rv:
        return kind in ("all", "none")
    if kind == "any":
        return any(safe(base, r, p) for r in rv for p in pv)
    if kind == "all":
        return all(any(safe(base, r, p) for p in pv) for r in rv)
    if kind == "none":
        return all(not any(safe(base, r, p) for p in pv) for r in rv)
    return any(not any(safe(base, r, p) for p in pv) for r in rv)  # somenot


def ev(f, asg):
    t = f[0]
    if t == "T":
        return True
    if t == "F":
        return False
    if t == "NOT":
        return not ev(f[1], asg)
    if t == "AND":
        return all(ev(x, asg) for x in f[1])
    if t == "OR":
        return any(ev(x, asg) for x in f[1])
    return eval_atom(f, asg)


def subst(f, known):
    t = f[0]
    if t in ("T", "F"):
        return f
    if t == "NOT":
        return NOT(subst(f[1], known))
    if t == "AND":
        return AND(*(subst(x, known) for x in f[1]))
    if t == "OR":
        return OR(*(subst(x, known) for x in f[1]))
    return (T if eval_atom(f, known) else F) if f[1] in known else f


def keys_of(f, acc=None):
    acc = set() if acc is None else acc
    if f[0] in ("P", "M"):
        acc.add(f[1])
    elif f[0] in ("AND", "OR"):
        for x in f[1]:
            keys_of(x, acc)
    elif f[0] == "NOT":
        keys_of(f[1], acc)
    return acc


def to_text(f) -> str:
    t = f[0]
    if t in ("T", "F"):
        return "true" if t == "T" else "false"
    if t == "P":
        return f"present({f[1]})"
    if t == "M":
        return f"{f[1]} {f[2]}:{f[3]} {list(f[4])}"
    if t == "NOT":
        return f"NOT({to_text(f[1])})"
    j = " AND " if t == "AND" else " OR "
    return "(" + j.join(to_text(x) for x in f[1]) + ")"


# ------------------------------------------------------------------------------------------ request model
@dataclass
class Principal:
    arn: str                     # role ARN (with path) or user ARN
    account: str
    kind: str                    # IAM_USER | ROLE_SESSION | SERVICE | ANONYMOUS | ROOT
    session_arn: str | None = None
    org_member: bool = True
    is_mgmt_account: bool = False
    is_slr: bool = False


@dataclass
class Layers:
    identity: list = field(default_factory=list)      # flat list of Stmt (user+groups or role)
    boundary: list | None = None
    session: list | None = None                        # None => no session policy (role session -> Allow)
    scp_levels: list | None = None                     # list per level root..account of list[Stmt]; None => N/A
    rcp_levels: list | None = None
    resource: list | None = None
    resource_required: bool = False                    # trust policies, KMS key policies
    vpce: list | None = None                           # endpoint policy statements when the origin uses one


def action_match(s: Stmt, action: str) -> bool:
    return any(glob(p, action, ic=True) for p in s.acts) != s.not_act


def resource_match(s: Stmt, resource: str) -> bool:
    return any(glob(p, resource) for p in s.res) != s.not_res


def grant_kind(s: Stmt, pr: Principal):
    if s.princ is None:
        return "identity"
    kinds = []
    for t, v in s.princ:
        if t == "*":
            kinds.append("direct")
        elif t == "AWS":
            if v == f"arn:aws:iam::{pr.account}:root":
                kinds.append("account")
            elif pr.kind == "IAM_USER" and v == pr.arn:
                kinds.append("direct")
            elif pr.kind == "ROLE_SESSION" and v == pr.session_arn:
                kinds.append("direct")
            elif pr.kind == "ROLE_SESSION" and v == pr.arn:
                kinds.append("role")
        elif t == "Service" and pr.kind == "SERVICE" and v == pr.arn:
            kinds.append("direct")
    if s.not_princ:
        return None if kinds else "direct"
    for pref in ("direct", "role", "account"):
        if pref in kinds:
            return pref
    return None


def layer_split(stmts, action, resource, pr, by_kind=False):
    allow, deny = ({}, []) if by_kind else ([], [])
    for s in stmts or []:
        if not (action_match(s, action) and resource_match(s, resource)):
            continue
        k = grant_kind(s, pr)
        if k is None:
            continue
        cf = AND(*(cond_formula(c) for c in s.conds))
        if s.effect == "Deny":
            deny.append((s, cf))
        elif by_kind:
            allow.setdefault(k, []).append((s, cf))
        else:
            allow.append((s, cf))
    return allow, deny


PHRASE = {"SCP": "service control policy", "RCP": "resource control policy", "IDENTITY": "identity-based policy",
          "BOUNDARY": "permissions boundary", "SESSION": "session policy", "RESOURCE": "resource-based policy",
          "TRUST": "role trust policy", "VPCE": "VPC endpoint policy"}


def build(action, resource, resource_account, pr: Principal, L: Layers):
    """Returns (decision formula, explicit-deny formula, per-gate formulas) in AWS evaluation order."""
    gates = {}
    denies = []
    a_id, d = layer_split(L.identity, action, resource, pr); denies += d
    A_id = OR(*(f for _, f in a_id)); gates["G5_identity"] = A_id
    B = T
    if L.boundary is not None:
        a, d = layer_split(L.boundary, action, resource, pr); denies += d
        B = OR(*(f for _, f in a)); gates["G6_boundary"] = B
    S = T
    if L.session is not None:
        a, d = layer_split(L.session, action, resource, pr); denies += d
        S = OR(*(f for _, f in a)); gates["G7_session"] = S
    SCP = T
    if L.scp_levels is not None:
        lv = []
        for i, level in enumerate(L.scp_levels):
            a, d = layer_split(level, action, resource, pr); denies += d
            lv.append(OR(*(f for _, f in a)))
        SCP = AND(*lv); gates["G2_scp"] = SCP
    RCP = T
    if L.rcp_levels is not None:
        lv = []
        for i, level in enumerate(L.rcp_levels):
            a, d = layer_split(level, action, resource, pr); denies += d
            lv.append(OR(*(f for _, f in a)))
        RCP = AND(*lv); gates["G1_rcp"] = RCP
    V = T
    if L.vpce is not None:
        a, d = layer_split(L.vpce, action, resource, pr); denies += d
        V = OR(*(f for _, f in a)); gates["G3_vpce"] = V
    R = {"direct": F, "role": F, "account": F}
    if L.resource is not None:
        a, d = layer_split(L.resource, action, resource, pr, by_kind=True); denies += d
        for k, lst in a.items():
            if k in R:
                R[k] = OR(*(f for _, f in lst))
        gates["G4_resource"] = OR(*R.values())
    D = OR(*(f for _, f in denies)); gates["G0_explicit_deny"] = D
    same = pr.account == resource_account
    idp = AND(A_id, B, S)
    if pr.kind in ("SERVICE", "ANONYMOUS"):
        grant = R["direct"]                                  # no identity side
    elif same:
        if L.resource_required:
            grant = OR(R["direct"], AND(R["role"], B, S), AND(R["account"], idp))
        else:
            grant = OR(idp, R["direct"], AND(R["role"], B, S))
    else:
        grant = AND(idp, OR(R["direct"], R["role"], R["account"]))
    return AND(NOT(D), RCP, SCP, V, grant), D, gates, denies


@dataclass
class Ctx:
    known: dict = field(default_factory=dict)       # key -> tuple(values) or None (ABSENT)
    unknown: dict = field(default_factory=dict)     # key -> list of alternatives (None = absent)
    scenarios: list | None = None                   # joint assignments for correlated keys (network vantage)


MAX_ENUM = 200_000


def decide(action, resource, resource_account, pr: Principal, L: Layers, ctx: Ctx):
    phi, D, gates, denies = build(action, resource, resource_account, pr, L)
    known = {k.lower(): (None if v is None else tuple(v)) for k, v in ctx.known.items()}
    unknown = {k.lower(): [None if a is None else tuple(a) for a in alts] for k, alts in ctx.unknown.items()}
    scen = [{k.lower(): (None if v is None else tuple(v)) for k, v in sc.items()} for sc in (ctx.scenarios or [])]
    sc_keys = set().union(*(s.keys() for s in scen)) if scen else set()
    for k in keys_of(phi) | keys_of(D):
        if k not in known and k not in unknown and k not in sc_keys:
            unknown[k] = [None, ("__OTHER__",)]   # open world: never collapse UNKNOWN into ABSENT
    r = subst(phi, known)
    dr = subst(D, known)
    trace = {g: to_text(subst(f, known)) for g, f in sorted(gates.items())}
    if r in (T, F):
        label = "ALLOW" if r == T else "DENY"
        return {"label": label, "deny_type": ("explicit" if dr == T else "implicit") if label == "DENY" else None,
                "residual": r, "trace": trace, "phrase": attribute(action, pr, gates, denies, known)}
    ks = sorted(k for k in keys_of(r) if k not in sc_keys)
    worlds = scen or [{}]
    sat = unsat = 0
    per = []
    witnesses = []
    size = len(worlds)
    for k in ks:
        size *= len(unknown[k])
    if size > MAX_ENUM:
        return {"label": "CONDITIONAL", "residual": r, "trace": trace, "note": "not enumerated"}
    for i, w in enumerate(worlds):
        a_any = a_all = None
        for combo in itertools.product(*(unknown[k] for k in ks)):
            asg = dict(w)
            asg.update(zip(ks, combo))
            v = ev(r, asg)
            if v:
                sat += 1
                witnesses.append(asg)
            else:
                unsat += 1
            a_any = v if a_any is None else (a_any or v)
            a_all = v if a_all is None else (a_all and v)
        per.append("ALLOW" if a_all else "DENY" if not a_any else "CONDITIONAL")
    label = "ALLOW" if not unsat else "DENY" if not sat else "CONDITIONAL"
    return {"label": label, "residual": r, "residual_text": to_text(r), "per_scenario": per,
            "witnesses": witnesses[:5], "trace": trace,
            "phrase": attribute(action, pr, gates, denies, known) if label == "DENY" else None}


ORDER = [("G0_explicit_deny", None), ("G1_rcp", "RCP"), ("G2_scp", "SCP"), ("G3_vpce", "VPCE"),
         ("G5_identity", "IDENTITY"), ("G6_boundary", "BOUNDARY"), ("G7_session", "SESSION")]


def attribute(action, pr, gates, denies, known):
    """AWS-style phrase for the first failing layer in AWS order, plus every failing layer."""
    failing = []
    for s, cf in denies:
        if subst(cf, known) == T:
            failing.append(f"with an explicit deny in a {PHRASE.get(s.ptype, s.ptype)}: {s.src}")
    for g, typ in ORDER[1:]:
        if g in gates and subst(gates[g], known) == F:
            failing.append(f"because no {PHRASE[typ]} allows the {action} action")
    return failing
