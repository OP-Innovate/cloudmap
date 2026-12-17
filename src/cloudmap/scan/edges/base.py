"""Edge extractor interfaces (SCANNER_CONTRACT.md). Fields may be ADDED, never renamed.

Extractors run after collection over a ResourceIndex and yield EdgeOut. `rel` must exist in
edge_kind (schema seeds) or in NEW_EDGE_KINDS below (the writer inserts these).
evidence_pointer: "<json pointer into the src resource configuration>" (e.g. "/VpcId"), or a
list of (side, uid, pointer) for multi-sided evidence. The writer maps a pointer on a resource
to the api_call that produced that resource.
"""
from __future__ import annotations

from dataclasses import dataclass, field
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
        for r in records:
            self.add(r)

    def add(self, r) -> None:
        self._by_uid[r.uid] = r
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
