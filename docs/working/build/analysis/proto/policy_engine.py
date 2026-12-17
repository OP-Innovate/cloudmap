"""Prototype of cloudmap's three-valued, organization-aware policy engine (map/policy/).

decide(principal, action, resource, ctx) -> Decision(ALLOW | DENY | CONDITIONAL, residual, trace)

Semantics follow the AWS docs verified for the analysis part spec:
  * explicit Deny anywhere wins (SCP, RCP, resource, identity, boundary, session)
  * RCP chain of the resource owner, SCP chain of the principal (Allow needed at every level)
  * SCPs skipped for management-account principals and service-linked roles
  * RCPs skipped for management-account resources, service-linked-role callers, AWS-managed KMS keys,
    kms:RetireGrant and services outside the RCP list
  * same account: identity OR resource policy; resource grants to user/session ARN or Principal "*"
    are not limited by identity/boundary/session implicit deny; grants to a role ARN are limited by
    boundary and session policy; grants to the account need the identity policy
  * role trust policies and KMS key policies must allow (resource policy required)
  * cross account: principal-side and resource-side evaluations must both allow
Requester-chosen context keys are resolved in the requester's favour; environment keys that are
unknown become residual atoms (CONDITIONAL).  No regex: wildcard matching is a bounded DP.
"""
from __future__ import annotations

import datetime as _dt
import ipaddress
import json
import urllib.parse
from dataclasses import dataclass, field
from enum import Enum
from typing import Iterable

# ----------------------------------------------------------------------------- three-valued logic


class Tri(Enum):
    FALSE = 0
    TRUE = 1
    UNKNOWN = 2


T, F, U = Tri.TRUE, Tri.FALSE, Tri.UNKNOWN

# A DNF is a tuple of frozensets of Atoms: () == FALSE, (frozenset(),) == TRUE.
DNF_TRUE: tuple = (frozenset(),)
DNF_FALSE: tuple = ()
MAX_ALTERNATIVES = 16  # residual cap; beyond it the residual is marked truncated


@dataclass(frozen=True, order=True)
class Atom:
    """An unresolved condition clause (or an unreadable input) that the result depends on."""

    kind: str  # env | unmodelled | coverage | knowledge
    key: str
    op: str
    values: tuple
    source: str  # policy-ref#Sid-or-index

    def label(self) -> str:
        vals = ",".join(map(str, self.values))
        return f"{self.key} {self.op} [{vals}] ({self.source})"


def dnf_or(*ds: tuple) -> tuple:
    out: list[frozenset] = []
    for d in ds:
        for c in d:
            if c not in out:
                out.append(c)
    return _absorb(out)


def dnf_and(*ds: tuple) -> tuple:
    acc: list[frozenset] = [frozenset()]
    for d in ds:
        if not d:
            return DNF_FALSE
        acc = [a | c for a in acc for c in d]
        acc = list(_absorb(acc))
    return tuple(acc)


def _absorb(cs: Iterable[frozenset]) -> tuple:
    cs = sorted(set(cs), key=lambda c: (len(c), sorted(c)))
    keep: list[frozenset] = []
    for c in cs:
        if not any(k <= c for k in keep):
            keep.append(c)
    return tuple(keep[: MAX_ALTERNATIVES * 4])


def tri_of(d: tuple) -> Tri:
    if not d:
        return F
    if frozenset() in d:
        return T
    return U


# ----------------------------------------------------------------------------- wildcard matching

MAX_DP_CELLS = 400_000  # bound on |pattern| x |text|; beyond it the match is UNKNOWN (G-TRUNC)


def _wild(tokens: list, text: str) -> Tri:
    """tokens: list of ('lit', ch) | ('?', stop) | ('*', stop). stop is a char a star may not cross."""
    n, m = len(tokens), len(text)
    if n * (m + 1) > MAX_DP_CELLS:
        return U
    prev = [False] * (m + 1)
    prev[0] = True
    for i in range(1, n + 1):
        kind, arg = tokens[i - 1]
        cur = [False] * (m + 1)
        if kind == "*":
            cur[0] = prev[0]
            for j in range(1, m + 1):
                cur[j] = prev[j] or (cur[j - 1] and (arg is None or text[j - 1] != arg))
        elif kind == "?":
            for j in range(1, m + 1):
                cur[j] = prev[j - 1] and (arg is None or text[j - 1] != arg)
        else:
            for j in range(1, m + 1):
                cur[j] = prev[j - 1] and text[j - 1] == arg
        prev = cur
    return T if prev[m] else F


def glob(pattern: str, text: str, *, ci: bool = False) -> Tri:
    """StringLike / Action semantics: * and ? anywhere, nothing special about ':' or '/'."""
    if ci:
        pattern, text = pattern.lower(), text.lower()
    if pattern == "*":
        return T
    if "*" not in pattern and "?" not in pattern:
        return T if pattern == text else F
    if pattern.endswith("*") and "*" not in pattern[:-1] and "?" not in pattern:
        return T if text.startswith(pattern[:-1]) else F
    toks = [("*", None) if c == "*" else ("?", None) if c == "?" else ("lit", c) for c in pattern]
    return _wild(toks, text)


def resource_glob(pattern: str, arn: str) -> Tri:
    """Resource element: wildcards stay inside a colon segment, except that a '*' which is the last
    character of a segment may expand beyond colon boundaries (IAM User Guide, Resource element)."""
    if pattern == "*":
        return T
    if "*" not in pattern and "?" not in pattern:
        return T if pattern == arn else F
    toks = []
    for i, c in enumerate(pattern):
        if c == "*":
            last_of_segment = i + 1 == len(pattern) or pattern[i + 1] == ":"
            toks.append(("*", None if last_of_segment else ":"))
        elif c == "?":
            toks.append(("?", ":"))
        else:
            toks.append(("lit", c))
    return _wild(toks, arn)


def arn_like(pattern: str, arn: str) -> Tri:
    """ArnLike/ArnEquals: each of the six colon-delimited components is matched separately."""
    p, a = pattern.split(":", 5), arn.split(":", 5)
    if len(p) != 6 or len(a) != 6:
        return glob(pattern, arn)  # not an ARN on one side: plain string semantics
    out = T
    for ps, as_ in zip(p, a):
        r = glob(ps, as_)
        if r is F:
            return F
        if r is U:
            out = U
    return out


# ----------------------------------------------------------------------------- policies


@dataclass(frozen=True)
class Statement:
    ref: str
    effect: str  # Allow | Deny
    actions: tuple = ()
    not_actions: tuple | None = None
    resources: tuple = ()
    not_resources: tuple | None = None
    principals: dict | None = None  # resource-based policies only
    not_principals: dict | None = None
    condition: dict = field(default_factory=dict)


def _as_list(v) -> list:
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def parse_policy(doc, ref: str) -> tuple[Statement, ...]:
    """Accepts a dict, a JSON string or a URL-encoded JSON string (GetAccountAuthorizationDetails)."""
    if isinstance(doc, str):
        s = doc.strip()
        if s.startswith("%7B") or s.startswith("%7b"):
            s = urllib.parse.unquote(s)
        doc = json.loads(s)
    stmts = doc.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    out = []
    for i, st in enumerate(stmts):
        sid = st.get("Sid") or str(i)

        def princ(v):
            if v is None:
                return None
            if v == "*":
                return {"AWS": ["*"]}
            return {k: _as_list(x) for k, x in v.items()}

        out.append(
            Statement(
                ref=f"{ref}#{sid}",
                effect=st["Effect"],
                actions=tuple(_as_list(st.get("Action"))),
                not_actions=tuple(_as_list(st["NotAction"])) if "NotAction" in st else None,
                # trust policies (and some resource policies) omit Resource: it is the attached resource
                resources=tuple(_as_list(st["Resource"])) if "Resource" in st else ("*",),
                not_resources=tuple(_as_list(st["NotResource"])) if "NotResource" in st else None,
                principals=princ(st.get("Principal")),
                not_principals=princ(st.get("NotPrincipal")),
                condition=st.get("Condition", {}) or {},
            )
        )
    return tuple(out)


# ----------------------------------------------------------------------------- request context

FACT, CHOSEN, ENV = "fact", "chosen", "env"

# Default classification of context keys (map/policy/context.py ships the full table).
KEY_CLASS = {
    "aws:securetransport": CHOSEN,
    "aws:requestedregion": CHOSEN,
    "aws:requesttag/": CHOSEN,
    "aws:tagkeys": CHOSEN,
    "aws:viaawsservice": CHOSEN,
    "aws:calledvia": CHOSEN,
    "s3:prefix": CHOSEN,
    "sts:rolesessionname": CHOSEN,
    "sts:externalid": "knowledge",  # requester must know a shared value: residual 'knowledge'
    "aws:sourceip": ENV,
    "aws:sourcevpce": ENV,
    "aws:sourcevpc": ENV,
    "aws:vpceaccount": ENV,
    "aws:multifactorauthpresent": ENV,
    "aws:multifactorauthage": ENV,
    "aws:tokenissuetime": ENV,
}


def key_class(key: str) -> str:
    k = key.lower()
    if k in KEY_CLASS:
        return KEY_CLASS[k]
    for prefix, cls in KEY_CLASS.items():
        if prefix.endswith("/") and k.startswith(prefix):
            return cls
    return FACT


ABSENT = object()


@dataclass
class RequestContext:
    """Concrete facts (lower-cased key -> list of values or ABSENT); anything not listed is unknown
    and classified by key_class()."""

    values: dict = field(default_factory=dict)

    def get(self, key: str):
        k = key.lower()
        if k in self.values:
            return self.values[k]
        # policy-variable style tag keys are case-insensitive on the key part
        return None  # unknown


# ----------------------------------------------------------------------------- conditions

_NEGATED = {
    "StringNotEquals", "StringNotEqualsIgnoreCase", "StringNotLike", "NumericNotEquals",
    "DateNotEquals", "NotIpAddress", "ArnNotEquals", "ArnNotLike",
}


def _cmp_one(base: str, pval: str, rval: str) -> Tri:
    if base in ("StringEquals", "StringNotEquals"):
        return T if pval == rval else F
    if base in ("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"):
        return T if pval.lower() == rval.lower() else F
    if base in ("StringLike", "StringNotLike"):
        return glob(pval, rval)
    if base in ("ArnEquals", "ArnLike", "ArnNotEquals", "ArnNotLike"):
        return arn_like(pval, rval)
    if base == "Bool":
        return T if str(pval).lower() == str(rval).lower() else F
    if base in ("IpAddress", "NotIpAddress"):
        try:
            net = ipaddress.ip_network(pval, strict=False)
            return T if ipaddress.ip_address(rval) in net else F
        except ValueError:
            return F
    if base.startswith("Numeric"):
        a, b = float(rval), float(pval)
        return T if {
            "NumericEquals": a == b, "NumericNotEquals": a == b, "NumericLessThan": a < b,
            "NumericLessThanEquals": a <= b, "NumericGreaterThan": a > b,
            "NumericGreaterThanEquals": a >= b,
        }[base] else F
    if base.startswith("Date"):
        a, b = _date(rval), _date(pval)
        return T if {
            "DateEquals": a == b, "DateNotEquals": a == b, "DateLessThan": a < b,
            "DateLessThanEquals": a <= b, "DateGreaterThan": a > b, "DateGreaterThanEquals": a >= b,
        }[base] else F
    if base == "BinaryEquals":
        return T if pval == rval else F
    raise KeyError(base)


def _date(v: str) -> float:
    s = str(v)
    if s.replace(".", "", 1).isdigit():
        return float(s)
    return _dt.datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


def _subst_vars(pval: str, ctx: RequestContext) -> str | None:
    """Policy variables ${aws:username} etc.; returns None when a variable is unknown."""
    if "${" not in pval:
        return pval
    out, i = "", 0
    while i < len(pval):
        if pval.startswith("${", i):
            j = pval.index("}", i)
            var = pval[i + 2 : j]
            if var in ("*", "?", "$"):
                out += var
            else:
                v = ctx.get(var)
                if v is None or v is ABSENT:
                    return None
                out += str(v[0])
            i = j + 1
        else:
            out += pval[i]
            i += 1
    return out


def eval_operator(op: str, key: str, pvals: list, ctx: RequestContext, src: str, effect: str) -> tuple:
    """Returns a DNF (tuple of frozensets of Atoms) for 'this clause is true'."""
    qualifier, base = None, op
    if ":" in op:
        qualifier, base = op.split(":", 1)
    if_exists = base.endswith("IfExists")
    if if_exists:
        base = base[: -len("IfExists")]
    if base == "Null":
        rv = ctx.get(key)
        if rv is None:
            return _unknown(key, op, pvals, src, effect)
        absent = rv is ABSENT or rv == []
        want_null = str(pvals[0]).lower() == "true"
        return DNF_TRUE if absent == want_null else DNF_FALSE
    negated = base in _NEGATED
    rv = ctx.get(key)
    if rv is None:  # unknown value
        return _unknown(key, op, pvals, src, effect)
    if rv is ABSENT or rv == []:
        if if_exists:
            return DNF_TRUE
        if qualifier == "ForAllValues":
            return DNF_TRUE
        if qualifier == "ForAnyValue":
            return DNF_FALSE
        return DNF_TRUE if negated else DNF_FALSE
    resolved = []
    for p in pvals:
        s = _subst_vars(str(p), ctx)
        if s is None:
            return _unknown(key, op, pvals, src, effect)
        resolved.append(s)

    def any_match(r: str) -> Tri:
        res = F
        for p in resolved:
            m = _cmp_one(base, p, str(r))
            if m is T:
                return T
            if m is U:
                res = U
        return res

    if qualifier == "ForAllValues":  # every request value matches (or, negated, matches none)
        outs = [any_match(r) for r in rv]
        outs = [_neg(o) for o in outs] if negated else outs
        res = _all(outs)
    elif qualifier == "ForAnyValue":
        outs = [any_match(r) for r in rv]
        outs = [_neg(o) for o in outs] if negated else outs
        res = _any(outs)
    else:  # single-valued: OR over policy values, NOR for negated operators
        m = any_match(rv[0])
        res = _neg(m) if negated else m
    if res is U:
        return _unknown(key, op, pvals, src, effect)
    return DNF_TRUE if res is T else DNF_FALSE


def _neg(x: Tri) -> Tri:
    return {T: F, F: T, U: U}[x]


def _all(xs) -> Tri:
    if any(x is F for x in xs):
        return F
    return U if any(x is U for x in xs) else T


def _any(xs) -> Tri:
    if any(x is T for x in xs):
        return T
    return U if any(x is U for x in xs) else F


def _unknown(key, op, pvals, src, effect) -> tuple:
    cls = key_class(key)
    if cls == CHOSEN:
        # the requester picks the value: Allow clauses can be satisfied, Deny clauses avoided
        return DNF_TRUE if effect == "Allow" else DNF_FALSE
    kind = "knowledge" if cls == "knowledge" else ("env" if cls == ENV else "unmodelled")
    return (frozenset({Atom(kind, key, op, tuple(map(str, pvals)), src)}),)


def eval_condition(cond: dict, ctx: RequestContext, src: str, effect: str) -> tuple:
    parts = [DNF_TRUE]
    for op, kv in cond.items():
        for key, pvals in kv.items():
            parts.append(eval_operator(op, key, _as_list(pvals), ctx, src, effect))
    return dnf_and(*parts)


# ----------------------------------------------------------------------------- principals


@dataclass(frozen=True)
class Principal:
    arn: str  # user ARN, role ARN (the session's role), federated or service principal name
    kind: str  # user | role | root | service | anonymous | federated
    account: str | None
    org_id: str | None = None
    service_linked: bool = False
    session_arn: str | None = None
    tags: tuple = ()


GRANT_DIRECT, GRANT_ROLE, GRANT_ACCOUNT = "direct", "role_arn", "account"


def principal_grant(st: Statement, p: Principal) -> tuple[Tri, str | None]:
    """Does the Principal element of a resource-based statement name p, and how?"""

    def names(pmap: dict) -> tuple[Tri, str | None]:
        best: tuple[Tri, str | None] = (F, None)
        for typ, vals in pmap.items():
            for v in vals:
                if typ == "AWS":
                    if v == "*":
                        return (T, GRANT_DIRECT)  # Principal "*": direct, needs no identity grant
                    if v.isdigit() or v.endswith(":root"):
                        acct = v if v.isdigit() else v.split(":")[4]
                        if p.account == acct and p.kind not in ("service", "anonymous"):
                            best = (T, GRANT_ACCOUNT) if best[0] is not T else best
                    elif p.kind == "user" and v == p.arn:
                        return (T, GRANT_DIRECT)
                    elif p.kind == "role" and v == p.arn:
                        best = (T, GRANT_ROLE)
                    elif p.kind == "role" and p.session_arn and v == p.session_arn:
                        return (T, GRANT_DIRECT)
                elif typ == "Service" and p.kind == "service" and v == p.arn:
                    return (T, GRANT_DIRECT)
                elif typ == "Federated" and p.kind == "federated" and v == p.arn:
                    return (T, GRANT_DIRECT)
        return best

    if st.principals is not None:
        return names(st.principals)
    if st.not_principals is not None:
        hit, _ = names(st.not_principals)
        return (F, None) if hit is T else (T, GRANT_DIRECT)
    return (T, None)  # identity-based / SCP / RCP statements have no Principal element


# ----------------------------------------------------------------------------- statement matching


def action_matches(st: Statement, action: str) -> Tri:
    if st.not_actions is not None:
        return F if any(glob(a, action, ci=True) is T for a in st.not_actions) else T
    return _any([glob(a, action, ci=True) for a in st.actions])


def resource_matches(st: Statement, arn: str) -> Tri:
    if st.not_resources is not None:
        return F if any(resource_glob(r, arn) is T for r in st.not_resources) else T
    return _any([resource_glob(r, arn) for r in st.resources])


def statement_dnf(st: Statement, p: Principal, action: str, arn: str, ctx: RequestContext) -> tuple[tuple, str | None]:
    if action_matches(st, action) is F or resource_matches(st, arn) is F:
        return DNF_FALSE, None
    g, kind = principal_grant(st, p)
    if g is F:
        return DNF_FALSE, None
    return eval_condition(st.condition, ctx, st.ref, st.effect), kind


# ----------------------------------------------------------------------------- organization chains


@dataclass
class OrgModel:
    management_account: str | None
    chains: dict  # account -> list of levels; each level = list of policies (tuple[Statement]) or None if unreadable
    rcp_chains: dict = field(default_factory=dict)
    rcp_services: frozenset = frozenset({"s3", "sts", "kms", "sqs", "secretsmanager", "dynamodb", "ecr", "logs"})


@dataclass
class LayerResult:
    layer: str
    level: str | None
    passes: tuple  # DNF
    deny: tuple  # DNF of explicit denies found in this layer
    statements: tuple = ()
    note: str = ""

    def outcome(self) -> str:
        if tri_of(self.deny) is T:
            return "DENY"
        return {T: "pass", F: "block", U: "conditional"}[tri_of(self.passes)]


def _eval_policies(policies, p, action, arn, ctx, layer, level=None) -> LayerResult:
    allow, deny, refs = DNF_FALSE, DNF_FALSE, []
    for pol in policies:
        for st in pol:
            d, _ = statement_dnf(st, p, action, arn, ctx)
            if not d:
                continue
            refs.append(st.ref)
            if st.effect == "Deny":
                deny = dnf_or(deny, d)
            else:
                allow = dnf_or(allow, d)
    return LayerResult(layer, level, allow, deny, tuple(refs))


def _chain(levels, p, action, arn, ctx, layer) -> list[LayerResult]:
    out = []
    for i, pols in enumerate(levels):
        if pols is None:  # unreadable level: pass is unknown, attributed to a coverage atom
            atom = Atom("coverage", f"{layer}:level{i}", "unreadable", (), f"{layer}-level-{i}")
            out.append(LayerResult(layer, f"level{i}", (frozenset({atom}),), DNF_FALSE, (), "unreadable"))
        else:
            out.append(_eval_policies(pols, p, action, arn, ctx, layer, f"level{i}"))
    return out


# ----------------------------------------------------------------------------- decide()


@dataclass
class Resource:
    arn: str
    account: str | None
    policy: tuple | None = None  # resource-based policy statements
    aws_managed_kms_key: bool = False


@dataclass
class Decision:
    effect: str  # ALLOW | DENY | CONDITIONAL
    allow_if: tuple  # DNF over atoms (empty set == unconditional)
    unless: tuple  # DNF over atoms that would deny
    trace: list
    reason: str

    def residual_labels(self) -> list[list[str]]:
        return [[a.label() for a in sorted(c)] for c in self.allow_if if c]


RESOURCE_POLICY_REQUIRED_PREFIXES = ("kms:",)
TRUST_ACTIONS = ("sts:assumerole", "sts:assumerolewithwebidentity", "sts:assumerolewithsaml", "sts:tagsession", "sts:setsourceidentity")


def decide(
    p: Principal,
    action: str,
    r: Resource,
    ctx: RequestContext,
    *,
    identity: tuple = (),  # tuple of policies (each a tuple[Statement])
    boundary: tuple | None = None,
    session: tuple | None = None,
    org: OrgModel | None = None,
) -> Decision:
    trace: list[LayerResult] = []
    act = action.lower()
    svc = act.split(":", 1)[0]
    deny_dnf = DNF_FALSE
    passes: list[tuple] = []

    # RCP chain of the resource owner
    rcp_applies = (
        org is not None
        and r.account is not None
        and r.account != org.management_account
        and r.account in org.rcp_chains
        and svc in org.rcp_services
        and not p.service_linked
        and not r.aws_managed_kms_key
        and act != "kms:retiregrant"
    )
    if rcp_applies:
        for lr in _chain(org.rcp_chains[r.account], p, action, r.arn, ctx, "rcp"):
            trace.append(lr)
            deny_dnf = dnf_or(deny_dnf, lr.deny)
            passes.append(lr.passes)
    elif org is not None:
        trace.append(LayerResult("rcp", None, DNF_TRUE, DNF_FALSE, (), "not applicable"))

    # SCP chain of the principal's account
    scp_applies = (
        org is not None
        and p.account is not None
        and p.account != org.management_account
        and p.account in org.chains
        and not p.service_linked
        and p.kind not in ("service", "anonymous")
    )
    if scp_applies:
        for lr in _chain(org.chains[p.account], p, action, r.arn, ctx, "scp"):
            trace.append(lr)
            deny_dnf = dnf_or(deny_dnf, lr.deny)
            passes.append(lr.passes)
    elif org is not None:
        trace.append(LayerResult("scp", None, DNF_TRUE, DNF_FALSE, (), "not applicable"))

    # resource-based policy, split by grant kind
    res_direct, res_role, res_account, res_any = DNF_FALSE, DNF_FALSE, DNF_FALSE, DNF_FALSE
    res_deny, res_refs = DNF_FALSE, []
    for st in r.policy or ():
        d, kind = statement_dnf(st, p, action, r.arn, ctx)
        if not d:
            continue
        res_refs.append(st.ref)
        if st.effect == "Deny":
            res_deny = dnf_or(res_deny, d)
            continue
        res_any = dnf_or(res_any, d)
        if kind == GRANT_DIRECT:
            res_direct = dnf_or(res_direct, d)
        elif kind == GRANT_ROLE:
            res_role = dnf_or(res_role, d)
        elif kind == GRANT_ACCOUNT:
            res_account = dnf_or(res_account, d)
    trace.append(LayerResult("resource", None, res_any, res_deny, tuple(res_refs)))
    deny_dnf = dnf_or(deny_dnf, res_deny)

    idl = _eval_policies(identity, p, action, r.arn, ctx, "identity")
    trace.append(idl)
    deny_dnf = dnf_or(deny_dnf, idl.deny)
    bnd = DNF_TRUE
    if boundary is not None:
        bl = _eval_policies((boundary,), p, action, r.arn, ctx, "boundary")
        trace.append(bl)
        deny_dnf = dnf_or(deny_dnf, bl.deny)
        bnd = bl.passes
    ses = DNF_TRUE
    if session is not None:
        sl = _eval_policies((session,), p, action, r.arn, ctx, "session")
        trace.append(sl)
        deny_dnf = dnf_or(deny_dnf, sl.deny)
        ses = sl.passes

    identity_path = dnf_and(idl.passes, bnd, ses)
    same_account = p.account is not None and p.account == r.account
    required = act.startswith(RESOURCE_POLICY_REQUIRED_PREFIXES) or act in TRUST_ACTIONS
    if same_account:
        if required:
            permission = dnf_or(res_direct, dnf_and(res_role, bnd, ses), dnf_and(res_account, identity_path))
        else:
            permission = dnf_or(identity_path, res_direct, dnf_and(res_role, bnd, ses))
    else:  # cross account (or anonymous/service): both sides must allow
        if p.kind in ("anonymous", "service", "federated"):
            permission = res_direct if p.kind != "anonymous" else res_direct
        else:
            permission = dnf_and(identity_path, res_any)

    allow_if = dnf_and(permission, *passes)
    if tri_of(deny_dnf) is T:
        return Decision("DENY", DNF_FALSE, deny_dnf, trace, "explicit deny")
    if not allow_if:
        why = "implicit deny"
        for lr in trace:
            if lr.layer in ("scp", "rcp") and tri_of(lr.passes) is F:
                why = f"implicit deny: no Allow in {lr.layer} {lr.level}"
                break
        return Decision("DENY", DNF_FALSE, deny_dnf, trace, why)
    if allow_if == DNF_TRUE and not deny_dnf:
        return Decision("ALLOW", allow_if, deny_dnf, trace, "allowed")
    return Decision("CONDITIONAL", allow_if, deny_dnf, trace, "depends on unresolved conditions")
