"""Reading IAM policy documents: normalise, match actions, summarise (stdlib only)."""
from __future__ import annotations

import fnmatch
import json
import re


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
    st = doc.get("Statement", []) if isinstance(doc, dict) else []
    return {"Statement": [x for x in as_list(st) if isinstance(x, dict)]}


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


def overlap(a: str, b: str) -> bool:
    """Some action fits both patterns. Two wildcards are compared by their literal ends, so a pair that shares no action can
    pass (s3:*Get* and s3:*Put*): that errs towards access."""
    x, y = re.split(r"[*?]", a.lower()), re.split(r"[*?]", b.lower())
    if len(x) == 1 or len(y) == 1:
        return wild(b, a) if len(x) == 1 else wild(a, b)
    return (x[0].startswith(y[0]) or y[0].startswith(x[0])) and (x[-1].endswith(y[-1]) or y[-1].endswith(x[-1]))


def denies_all(st: dict, action: str) -> bool:
    """The statement covers every action the pattern `action` names (s3:* is not covered by a NotAction that spares s3:GetObject)."""
    return action_matches(st, action) and not any(overlap(action, n) for n in as_list(st.get("NotAction")))


def principals(st: dict) -> list[str]:
    """Everyone that the Principal of a statement names."""
    p = st.get("Principal")
    return [str(x) for v in p.values() for x in as_list(v)] if isinstance(p, dict) else as_list(p)


# conditions that say how to ask, not who may ask
HOW_ONLY = {"aws:securetransport", "aws:referer", "aws:useragent", "lambda:functionurlauthtype", "lambda:invokedviafunctionurl"}
# conditions that say when or from where one may ask, not for what: who meets them has the whole right
WHEN = re.compile("aws:(MultiFactorAuth|RequestedRegion|(Vpc)?SourceIp|SourceVpc|SecureTransport|CurrentTime|EpochTime|TokenIssueTime|UserAgent)", re.I)


def is_public(st: dict) -> bool:
    """An Allow statement for everyone, or for everyone but a few, with no condition on who or from where."""
    p, conds = st.get("Principal"), [(k.lower(), v) for kv in (st.get("Condition") or {}).values() for k, v in kv.items()]
    return (st.get("Effect") == "Allow" and (p == "*" or isinstance(p, dict) and "*" in as_list(p.get("AWS")) or "NotPrincipal" in st)
            and all(k in HOW_ONLY and v != "AWS_IAM" for k, v in conds))


ACCOUNT = re.compile(r"(?:arn:[^:]*:[^:]*:[^:]*:)?(\d{12})(?::.*)?$", re.S)
ORG = re.compile(r"o-[a-z0-9]{10,32}$")


def lets_in(st: dict) -> set[str]:
    """Everyone an Allow statement names: its principals and, when it is for everyone or for a service, what its conditions ask for
    (an account number, an organization, the ARN that the service acts for)."""
    who = set(principals(st)) if st.get("Effect") == "Allow" else set()
    if "*" in who or who and isinstance(st["Principal"], dict) and "Service" in st["Principal"]:
        who |= {str(v) for op, kv in (st.get("Condition") or {}).items() if "Not" not in op for vs in kv.values() for v in as_list(vs)}
    return who


def shuts_out(st: dict, account: str, actions) -> bool:
    """A Deny of these actions for everyone outside an organization or a list of accounts that `account` is not in."""
    asks = [(op, k.lower(), as_list(v)) for op, kv in (st.get("Condition") or {}).items() for k, v in kv.items()]
    return (st.get("Effect") == "Deny" and "*" in principals(st) and all(denies_all(st, a) for a in actions)
            and any("Not" in op and k in ("aws:principalorgid", "aws:principalaccount") and account not in v for op, k, v in asks)
            and all(k in ("aws:principalorgid", "aws:principalaccount", "aws:principalisawsservice", "aws:viaawsservice") for _, k, _ in asks))


def cond_keys(cond: dict | None) -> list[str]:
    out = []
    for op, kv in sorted((cond or {}).items()):
        out.extend(sorted(kv))
    return out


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
