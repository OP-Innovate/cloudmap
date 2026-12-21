"""Edge extractor interfaces (SCANNER_CONTRACT.md). Fields may be ADDED, never renamed.

Extractors run after collection over a ResourceIndex and yield EdgeOut. `rel` must exist in
edge_kind (schema seeds) or in NEW_EDGE_KINDS below (the writer inserts these).
evidence_pointer: "<json pointer into the src resource configuration>" (e.g. "/VpcId"), or a
list of (side, uid, pointer) for multi-sided evidence. The writer maps a pointer on a resource
to the api_call that produced that resource.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field, replace
from fnmatch import fnmatchcase
from typing import Iterable, Iterator, Protocol, runtime_checkable

# (rel, category, traversable, description) - kinds not seeded by POC/inventory/schema.sql.
# Extractor authors: append here (or in a module-level NEW_EDGE_KINDS in your extractor module).
NEW_EDGE_KINDS: list[tuple[str, str, int, str]] = [
    ("references", "reference", 0, "generic reference found by the model-driven reference extractor"),
]


@dataclass(frozen=True)
class EdgeOut:
    src_uid: str
    rel: str
    dst_uid: str
    evidence_pointer: object = ""          # str pointer on the src config, or list[(side, uid, pointer)]
    props: dict = field(default_factory=dict, hash=False, compare=False)
    basis: str = "api"                     # api | inferred
    certainty: str = "definite"            # definite | conditional | unknown
    # ADDED (optional):
    rule_id: str | None = None             # inference rule id when basis == "inferred"
    dst_class: str | None = None           # None -> writer derives (in_inventory / other_account / dangling / ...)
    confirmed_by: str | None = None        # None -> "src"


# One relation stated twice (two statements naming one party, or two extractors) is one edge row: the weakest way in wins.
# A protection or narrowing survives only where every statement has it...
ALL_OF = {"conditions", "constrained_by", "constraints", "external_id", "not_actions", "satisfiable"}
# ...what is allowed, and a weakness, from any of them. Other keys describe the two ends and agree: the first value stays
# (grant_id too: a key holds up to 50,000 grants, and the evidence pointers name every one).
ANY_OF = {"action", "actions", "audience_only", "missing_conditions", "permissions", "port", "resource", "sid",
          "takeover_candidate", "value"}


def _common(x, y):
    """The part of a protection both statements have; None drops it."""
    if type(x) is not type(y):
        return None
    if isinstance(x, dict):         # an IAM condition block {operator: {key: value}}, or grant constraints: the entries both have
        out = {}
        for op, kv in x.items():
            if isinstance(kv, dict) and isinstance(y.get(op), dict) and op != "EncryptionContextEquals":     # exact: a part is no weaker
                if c := {k: v for k, v in kv.items() if y[op].get(k) == v}:
                    out[op] = c
            elif op in y and y[op] == kv:       # a plain member (a grant's SourceArn)
                out[op] = kv
        return out
    if isinstance(x, list):
        return [v for v in x if v in y] or None
    return x and y if isinstance(x, bool) else x if x == y else None


def _union(x, y):
    if isinstance(x, bool) and isinstance(y, bool):
        return x or y
    xs = [*(x if isinstance(x, list) else [x]), *(y if isinstance(y, list) else [y])]
    try:
        u = list(dict.fromkeys(xs))         # first-seen order: a single statement's props stay as they were
    except TypeError:                       # an unhashable value (a dict)
        u = [v for i, v in enumerate(xs) if v not in xs[:i]]
    return u if len(u) > 1 or isinstance(x, list) or isinstance(y, list) else u[0]


def _meet(a, b):
    """Some action fits both IAM patterns. Two wildcards are compared by their literal ends, so a pair that shares no action
    can pass (s3:*Get*, s3:*Put*): that errs towards access."""
    x, y = re.split(r"[*?]", a), re.split(r"[*?]", b)
    if len(x) == 1 or len(y) == 1:
        return fnmatchcase(a, b) if len(x) == 1 else fnmatchcase(b, a)
    return (x[0].startswith(y[0]) or y[0].startswith(x[0])) and (x[-1].endswith(y[-1]) or y[-1].endswith(x[-1]))


def _spared(nots, other: dict):
    """What a NotAction list still leaves out next to a statement without one: the items none of that statement's actions
    match (IAM wildcards either way, any case). None when it names no actions."""
    acts = [a.lower() for k in ("action", "actions") for a in (other[k] if isinstance(other.get(k), list) else [other.get(k)])
            if isinstance(a, str)]
    keep = [n for n in (nots if isinstance(nots, list) else [nots]) if isinstance(n, str) and not any(_meet(a, n.lower()) for a in acts)]
    return (keep or None) if acts else None


def merge_props(a: dict, b: dict) -> dict:
    """Never changes a or b: their values can be the scanned policy document itself."""
    out = {}
    for k in dict.fromkeys([*a, *b]):
        if k in ALL_OF:
            if k not in a or k not in b:
                v = (_spared(a[k], b) if k in a else _spared(b[k], a)) if k == "not_actions" else None
            elif k == "constrained_by":         # every way in is held back, whichever Deny holds it
                v = _union(a[k], b[k])
            elif k == "satisfiable":            # two different requirements: the generic word policy.py also uses
                v = a[k] if a[k] == b[k] else "constrained"
            else:
                v = _common(a[k], b[k])
            if v is not None:
                out[k] = v
        elif k in a and k in b and k in ANY_OF and a[k] != b[k]:
            out[k] = _union(a[k], b[k])
        else:
            out[k] = a[k] if k in a else b[k]
    return out


def merge_edge(a: EdgeOut, b: EdgeOut) -> EdgeOut:
    """The first edge with props keeps its other fields (as before); props merge; certainty is definite if either is."""
    base = a if a.props or not b.props else b
    return replace(base, props=merge_props(a.props or {}, b.props or {}),
                   certainty="definite" if "definite" in (a.certainty, b.certainty) else base.certainty)


class ResourceIndex:
    """Read-only lookup over everything collected. Items are engine ResourceRecord objects with
    attributes: uid, type, account, region, provider_id, arn, name, tags, configuration,
    supplementary, res (the collector's Res), call_ids."""

    def __init__(self, records: Iterable = ()):  # records: objects with the attributes above
        self._by_uid: dict = {}
        self._by_type: dict = {}
        self._by_pid: dict = {}
        self._by_pid_any: dict = {}
        self._by_arn: dict = {}
        self.coverage = None      # callable(account, region|None, service, operation) -> bool; None = nothing known
        self.partition = "aws"    # the scan's partition (set by the scan, like coverage): placeholder uids, built ARNs
        self.accounts: set = set()    # kept on add: principal lookups ask for it once per principal
        for r in records:
            self.add(r)

    def add(self, r) -> None:
        self._by_uid[r.uid] = r
        self.accounts.add(r.account)
        self._by_type.setdefault(r.type, []).append(r)
        self._by_pid[(r.account, r.region, r.provider_id)] = r
        self._by_pid_any.setdefault(r.provider_id, []).append(r)
        if r.arn:
            self._by_arn[r.arn] = r

    @property
    def by_uid(self) -> dict:
        return self._by_uid

    def by_type(self, rtype: str) -> list:
        return list(self._by_type.get(rtype, []))

    def by_provider_id(self, account: str | None, region: str | None, pid: str):
        """Exact (account, region, id); account/region None -> any match (first, deterministic)."""
        if account is not None and region is not None:
            return self._by_pid.get((account, region, pid))
        for r in sorted(self._by_pid_any.get(pid, []), key=lambda x: x.uid):
            if (account is None or r.account == account) and (region is None or r.region == region):
                return r
        return None

    def by_arn(self, arn: str):
        return self._by_arn.get(arn)

    def listed(self, account, region, service: str, op: str) -> bool:
        """True only when that listing completed in full. Unknown (no coverage supplied) is False: absence is never inferred."""
        return bool(self.coverage and self.coverage(account, region, service, op))

    def all(self) -> Iterator:
        return iter(sorted(self._by_uid.values(), key=lambda x: x.uid))


def ledger_coverage(ledger):
    """Coverage from the engine's operation ledger (what audit/completeness.py rolls up): a listing is complete when it
    has units and every one is done and ok. region None = every Region the account was asked in."""
    def ok(account, region, service, op):
        us = [u for u in ledger.values() if u.account_id == account and u.service == service and u.operation == op
              and (region is None or u.region == region)]
        return bool(us) and all(u.state == "done" and (u.outcome == "ok" or u.absent)
                                and not any(a.get("truncated") for a in u.attempts or ()) for u in us)
    return ok


@runtime_checkable
class EdgeExtractor(Protocol):
    name: str

    def extract(self, index: ResourceIndex) -> Iterable[EdgeOut]: ...


def load_extractors() -> list:
    import importlib
    import pkgutil
    import cloudmap.scan.edges as pkg
    out, errors = [], []
    for m in sorted(x.name for x in pkgutil.iter_modules(pkg.__path__)):
        if m == "base":
            continue
        try:
            mod = importlib.import_module(f"cloudmap.scan.edges.{m}")
        except Exception as e:  # noqa: BLE001
            errors.append((m, repr(e)))
            continue
        out.extend(getattr(mod, "EXTRACTORS", []) or [])
        for k in getattr(mod, "NEW_EDGE_KINDS", []) or []:
            if k[0] not in {x[0] for x in NEW_EDGE_KINDS}:
                NEW_EDGE_KINDS.append(tuple(k))
    try:
        from importlib.metadata import entry_points
        for ep in entry_points(group="cloudmap.edges"):
            try:
                obj = ep.load()
                out.extend(obj() if callable(obj) and not isinstance(obj, (list, tuple)) else obj)
            except Exception as e:  # noqa: BLE001
                errors.append((f"ep:{ep.name}", repr(e)))
    except Exception:  # noqa: BLE001
        pass
    load_extractors.errors = errors
    return out
