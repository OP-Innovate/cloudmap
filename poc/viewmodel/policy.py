"""A small, three-valued IAM policy evaluator for the view-model builder (stdlib only).

It covers what the resolver and the rules need: Action/NotAction and Resource/NotResource with wildcards,
Principal matching for resource policies, and the common condition operators (String*, Arn*, IpAddress,
NotIpAddress, Bool, with the IfExists suffix). Context values that the inventory cannot fix are UNKNOWN; a
condition over an unknown key evaluates to None, so a statement can be True, False or None ("depends").
"""
from __future__ import annotations

import fnmatch
import ipaddress
import json

UNKNOWN = object()   # context value: present, but not fixed by the inventory
ABSENT = None        # context value: known to be absent from the request


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def parse_doc(doc):
    if doc is None:
        return {"Statement": []}
    if isinstance(doc, str):
        try:
            doc = json.loads(doc)
        except ValueError:
            return {"Statement": []}
    st = doc.get("Statement", [])
    return {"Statement": st if isinstance(st, list) else [st]}


def wild(pattern: str, value: str, ci: bool = True) -> bool:
    if ci:
        pattern, value = pattern.lower(), value.lower()
    return fnmatch.fnmatchcase(value, pattern)


def action_matches(st: dict, action: str) -> bool:
    if "Action" in st:
        return any(wild(p, action) for p in as_list(st["Action"]))
    if "NotAction" in st:
        return not any(wild(p, action) for p in as_list(st["NotAction"]))
    return False


def resource_matches(st: dict, arn: str) -> bool:
    if "Resource" in st:
        return any(wild(p, arn, ci=False) for p in as_list(st["Resource"]))
    if "NotResource" in st:
        return not any(wild(p, arn, ci=False) for p in as_list(st["NotResource"]))
    return True


def principal_matches(st: dict, principal: dict) -> bool:
    """principal: {"arn": ..., "account": ..., "service": ...}."""
    p = st.get("Principal")
    if p is None:
        return True                       # identity policy statement
    if p == "*" or p == {"AWS": "*"}:
        return True
    if not isinstance(p, dict):
        return False
    for v in as_list(p.get("AWS")):
        if v == "*" or v == principal.get("arn"):
            return True
        if v in (principal.get("account"), f"arn:aws:iam::{principal.get('account')}:root"):
            return True
    for v in as_list(p.get("Service")):
        if v == principal.get("service"):
            return True
    return False


def _cmp(op: str, ctxv, vals) -> bool:
    base = op
    for pre in ("ForAnyValue:", "ForAllValues:"):
        if base.startswith(pre):
            base = base[len(pre):]
    neg = base.startswith("StringNot") or base.startswith("ArnNot") or base.startswith("NotIp")
    cvals = as_list(ctxv)
    if base in ("StringEquals", "StringNotEquals", "ArnEquals", "ArnNotEquals"):
        hit = any(str(c) == str(v) for c in cvals for v in vals)
    elif base in ("StringEqualsIgnoreCase", "StringNotEqualsIgnoreCase"):
        hit = any(str(c).lower() == str(v).lower() for c in cvals for v in vals)
    elif base in ("StringLike", "StringNotLike", "ArnLike", "ArnNotLike"):
        hit = any(wild(str(v), str(c), ci=False) for c in cvals for v in vals)
    elif base in ("IpAddress", "NotIpAddress"):
        hit = False
        for c in cvals:
            for v in vals:
                try:
                    if ipaddress.ip_network(str(c), strict=False).subnet_of(ipaddress.ip_network(str(v), strict=False)):
                        hit = True
                except (ValueError, TypeError):
                    pass
    elif base == "Bool":
        hit = any(str(c).lower() == str(v).lower() for c in cvals for v in vals)
    else:
        return None
    return (not hit) if neg else hit


def eval_condition(cond: dict | None, ctx: dict):
    """True / False / None (depends on a context value the inventory cannot fix). Keys missing from ctx are UNKNOWN."""
    if not cond:
        return True
    result = True
    for op, kv in sorted(cond.items()):
        if_exists = op.endswith("IfExists")
        base = op[:-8] if if_exists else op
        neg = base.startswith(("StringNot", "ArnNot", "NotIp"))
        for key, vals in sorted(kv.items()):
            vals = as_list(vals)
            v = ctx.get(key, UNKNOWN) if key not in ctx else ctx[key]
            if key not in ctx:
                v = UNKNOWN
            if v is UNKNOWN:
                r = None
            elif v is ABSENT:
                r = True if (if_exists or neg) else False
            else:
                r = _cmp(base, v, vals)
            if r is False:
                return False
            if r is None:
                result = None
    return result


def cond_keys(cond: dict | None) -> list[str]:
    out = []
    for op, kv in sorted((cond or {}).items()):
        out.extend(sorted(kv))
    return out


def stmt_applies(st: dict, action: str, arn: str = "*", principal: dict | None = None, ctx: dict | None = None):
    """Does this statement apply to the request? True/False/None."""
    if not action_matches(st, action):
        return False
    if arn != "*" and not resource_matches(st, arn):
        return False
    if principal is not None and not principal_matches(st, principal):
        return False
    return eval_condition(st.get("Condition"), ctx or {})


def evaluate(docs: list, action: str, arn: str = "*", principal: dict | None = None, ctx: dict | None = None):
    """Evaluate one policy layer. Returns (effect, statements) with effect in
    'deny' | 'allow' | 'conditional' | 'no-match', where statements lists (sid_or_index, Effect, applies)."""
    hits = []
    for d in docs:
        for i, st in enumerate(parse_doc(d)["Statement"]):
            a = stmt_applies(st, action, arn, principal, ctx)
            if a is not False:
                hits.append((st.get("Sid") or f"#{i}", st.get("Effect"), a, st))
    deny_true = [h for h in hits if h[1] == "Deny" and h[2] is True]
    deny_maybe = [h for h in hits if h[1] == "Deny" and h[2] is None]
    allow_true = [h for h in hits if h[1] == "Allow" and h[2] is True]
    allow_maybe = [h for h in hits if h[1] == "Allow" and h[2] is None]
    if deny_true:
        return "deny", hits
    if deny_maybe:
        return "conditional", hits
    if allow_true:
        return "allow", hits
    if allow_maybe:
        return "conditional", hits
    return "no-match", hits


def summarize_statement(st: dict) -> str:
    """One-line human summary of a policy statement, e.g. 'Deny NotAction [a, b] if aws:RequestedRegion not in [x]'."""
    eff = st.get("Effect", "?")
    if "Action" in st:
        acts = as_list(st["Action"])
        a = "*" if acts == ["*"] else ", ".join(acts[:4]) + (" …" if len(acts) > 4 else "")
        s = f"{eff} {a}"
    else:
        acts = as_list(st.get("NotAction"))
        s = f"{eff} NotAction [{', '.join(acts[:3])}{', …' if len(acts) > 3 else ''}]"
    cond = st.get("Condition") or {}
    parts = []
    for op, kv in sorted(cond.items()):
        for k, v in sorted(kv.items()):
            vs = ", ".join(str(x) for x in as_list(v))
            word = "not in" if ("Not" in op) else "in"
            parts.append(f"{k} {word} [{vs}]")
    if parts:
        s += " if " + " and ".join(parts)
    return s
