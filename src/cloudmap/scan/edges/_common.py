"""Helpers shared by the curated edge extractors.

Records in the ResourceIndex are engine ResourceRecords (uid, type, account, region, provider_id, arn, name, tags,
configuration, supplementary, res). `RecordView` adapts inventory rows (reader.py dicts) to the same attributes so
the extractors can run on POC/inventory/sample.cmap.sqlite.

Evidence pointers: a plain string is a JSON pointer into the SOURCE resource's configuration ("/VpcId").
Evidence that lives in a supplementary record, or on the destination resource, is a list of
(side, uid, resource_pointer) where resource_pointer starts with /configuration or /supplementary/<role>/value.

Placeholders (principals, accounts, addresses outside the inventory) use build_sample's uids:
  AWS::Account|<partition>|<acct>|global|<acct>, AWS::ServicePrincipal|<partition>|aws|global|<svc>,
  cloudmap::IPAddress|<partition>|aws|<region>|<ip>
`placeholder()` returns the node description; outside.OutsideExtractor.placeholders(index) lists them all so the
writer can insert referenced_only resource rows.
"""
from __future__ import annotations

import json
import re
from urllib.parse import unquote

from cloudmap.scan.edges.base import EdgeOut

PART = "aws"
G = "global"


def esc(p: str) -> str:
    return p.replace("%", "%25").replace("|", "%7C")


def mkuid(rtype, acct, region, *parts, part=PART) -> str:
    return "|".join([rtype, part, acct, region] + [esc(str(p)) for p in parts])


def ptr_esc(tok: str) -> str:
    return str(tok).replace("~", "~0").replace("/", "~1")


def supp_ptr(role: str, rest: str = "") -> str:
    return f"/supplementary/{ptr_esc(role)}/value{rest}"


class RecordView:
    """Inventory row (reader.py dict) -> ResourceRecord-like object."""

    def __init__(self, row: dict, attrs: dict | None = None):
        self.uid = row["uid"]
        self.type = row["resource_type"]
        self.account = row["account_id"]
        self.region = row["region"]
        self.provider_id = row["primary_id"]
        self.arn = row.get("arn")
        self.name = row.get("name")
        self.tags = row.get("tags") or {}
        self.configuration = row.get("configuration") or {}
        self.supplementary = row.get("supplementary") or {}
        self.id_parts = row.get("id_parts") or [self.provider_id]
        self.res = None
        self.attrs = {k: (v[0] if isinstance(v, list) and len(v) == 1 else v) for k, v in (attrs or {}).items()}


def attrs_of(r) -> dict:
    a = getattr(r, "attrs", None)
    if a:
        return a
    res = getattr(r, "res", None)
    return (getattr(res, "attrs", None) or {}) if res is not None else {}


def id_parts_of(r) -> list:
    p = getattr(r, "id_parts", None)
    if p:
        return list(p)
    res = getattr(r, "res", None)
    if res is not None and getattr(res, "uid_parts", None):
        return list(res.uid_parts)
    return [r.provider_id]


def supp(r, role):
    """Value of a supplementary record when its status is ok, else None."""
    ent = (r.supplementary or {}).get(role)
    if isinstance(ent, dict) and "status" in ent:
        return ent.get("value") if ent.get("status") == "ok" else None
    return ent


def cfg(r) -> dict:
    return r.configuration or {}


def edge(src, rel, dst, ptr="", props=None, **kw) -> EdgeOut:
    return EdgeOut(src_uid=src, rel=rel, dst_uid=dst, evidence_pointer=ptr, props=props or {}, **kw)


_CACHE: dict = {}


def _by_type_pid(index):
    key = id(index)
    ent = _CACHE.get(key)
    n = len(index.by_uid)
    if ent is None or ent[0] is not index or ent[1] != n:
        m: dict = {}
        for r in index.all():
            m.setdefault((r.type, r.provider_id), []).append(r)
            m.setdefault((None, r.provider_id), []).append(r)
        ent = (index, n, m)
        _CACHE.clear()
        _CACHE[key] = ent
    return ent[2]


def find(index, rtype, pid, account=None, region=None):
    """Resource by (type, provider id); rtype None = any type. Prefers the given account / region, then any
    (AWS ids are globally unique, so a cross-account hit is the other side of a shared or attached resource)."""
    if pid is None:
        return None
    cands = _by_type_pid(index).get((rtype, pid)) or []
    if not cands:
        return None
    return sorted(cands, key=lambda r: (r.account != account, r.region != region, r.uid))[0]


def find_any(index, pid, types, account=None):
    rs = [r for t in types for r in [find(index, t, pid, account)] if r is not None]
    rs.sort(key=lambda r: (r.account != account, r.uid))
    return rs[0] if rs else None


def as_list(v):
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def policy_doc(v):
    """A policy document as a dict whatever the transport gave (dict, JSON string, URL-encoded JSON string)."""
    if isinstance(v, dict):
        return v
    if isinstance(v, str) and v:
        for s in (v, unquote(v)):
            try:
                d = json.loads(s)
                if isinstance(d, dict):
                    return d
            except ValueError:
                continue
    return None


# ------------------------------------------------------------------ principals
ACCT_RE = re.compile(r"^\d{12}$")
ARN_ACCT_RE = re.compile(r"^arn:aws[a-z-]*:(?:iam|sts)::(\d{12}):(.*)$")


def org_accounts(index) -> dict:
    """account id -> Organizations::Account record (the org's member accounts)."""
    return {r.provider_id: r for r in index.by_type("AWS::Organizations::Account")}


def scanned_accounts(index) -> set:
    return index.accounts - {"aws"}


def placeholder(rtype, acct, region, pid, reason, name=None, part=PART) -> dict:
    return {"uid": mkuid(rtype, acct, region, pid, part=part), "type": rtype, "account": acct, "region": region, "provider_id": pid,
            "reason": reason, "name": name or pid}


def principal_node(index, kind: str, value: str, owner_account: str):
    """Resolve one policy principal to (uid, placeholder_or_None, info). None uid -> no edge (self account root,
    wildcard, unknown form). info: {"principal": value, "account": id or None, "outside": bool}."""
    orgs = org_accounts(index)
    known = set(orgs) | scanned_accounts(index)
    if kind == "Service":
        ph = placeholder("AWS::ServicePrincipal", "aws", G, value, "service_principal", name=value, part=index.partition)
        return ph["uid"], ph, {"principal": value, "account": None, "outside": False, "service": True}
    if kind == "Federated":
        r = index.by_arn(value)
        if r is not None:
            return r.uid, None, {"principal": value, "account": r.account, "outside": False}
        if value.endswith(".amazonaws.com") or value == "cognito-identity.amazonaws.com":
            ph = placeholder("AWS::ServicePrincipal", "aws", G, value, "service_principal", name=value, part=index.partition)
            return ph["uid"], ph, {"principal": value, "account": None, "outside": False, "service": True}
        m = ARN_ACCT_RE.match(value)
        return None, None, {"principal": value, "account": m.group(1) if m else None, "outside": False}
    if kind != "AWS" or value == "*":
        return None, None, {"principal": value, "account": None, "outside": False}
    if ACCT_RE.match(value):
        acct, rest = value, "root"
    else:
        m = ARN_ACCT_RE.match(value)
        if not m:
            return None, None, {"principal": value, "account": None, "outside": False}
        acct, rest = m.group(1), m.group(2)
    info = {"principal": value, "account": acct, "outside": acct not in known}
    if rest == "root":
        if acct == owner_account:
            return None, None, info          # same-account root: delegation to the account's own IAM policies
        if acct in orgs:
            return orgs[acct].uid, None, info
        if acct in known:                    # scanned but no org row: fall back to an account placeholder
            ph = placeholder("AWS::Account", acct, G, acct, "other_account_unscanned", part=index.partition)
            return ph["uid"], ph, info
        ph = placeholder("AWS::Account", acct, G, acct, "outside_org", part=index.partition)
        return ph["uid"], ph, info
    r = index.by_arn(value)
    if r is not None:
        return r.uid, None, info
    if acct in known:
        return None, None, info              # an in-org principal that is not in the inventory: unresolved
    ph = placeholder("AWS::Account", acct, G, acct, "outside_org", part=index.partition)
    return ph["uid"], ph, info


def iter_principals(principal):
    """Yield (kind, value, pointer_suffix) for a statement's Principal (pointer relative to .../Principal)."""
    if principal == "*":
        yield "AWS", "*", ""
        return
    if not isinstance(principal, dict):
        return
    for kind in sorted(principal):
        v = principal[kind]
        if isinstance(v, list):
            for j, x in enumerate(v):
                yield kind, x, f"/{kind}/{j}"
        else:
            yield kind, v, f"/{kind}"


def statements(doc):
    st = (doc or {}).get("Statement")
    return st if isinstance(st, list) else ([st] if isinstance(st, dict) else [])
