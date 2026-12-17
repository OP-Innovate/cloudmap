"""Edges declared in collector specs (`edges:` in collectors/curated/specs/<service>/<type>.yaml).

- `from_policy: <pointer>`  the pointer holds a resource policy document (dict or JSON string). The document is parsed
  by the policy extractor's own resource-policy logic (edges/policy.py, reused through a subclass that only changes
  where documents come from): `grants_access` (principal -> resource) and `perimeter_allows`.
- `ref: <pointer>, rel: <rel>[, dst_type: <type>]`  the value (a string or a list of strings: ARN or id) becomes an
  edge `rel` from the resource to the resource it names, with `evidence_pointer` = the pointer. A value that does not
  resolve to a resource in the index yields no edge (same as generic_ref; dangling handling belongs to the writer).

Pointers start at "/configuration", "/supplementary/<role>/value" or "/tags". A string met half way along a pointer
is parsed as JSON (SQS RedrivePolicy, policies) so `/configuration/Attributes/RedrivePolicy/deadLetterTargetArn` works.
Specs come from collectors/curated/specs by default; pass `specs=` (parsed `Spec` objects) to use others.
"""
from __future__ import annotations

import json

from ._common import as_list, edge, find, policy_doc
from .policy import PolicyExtractor

_MISSING = object()


def resolve_pointer(root: dict, pointer: str):
    """Value at a JSON pointer ("~1" = "/", "~0" = "~"), parsing JSON strings met on the way; _MISSING if absent."""
    cur = root
    for tok in [t for t in pointer.split("/")[1:]]:
        tok = tok.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, str):
            try:
                cur = json.loads(cur)
            except ValueError:
                return _MISSING
        if isinstance(cur, dict) and tok in cur:
            cur = cur[tok]
        elif isinstance(cur, list) and tok.isdigit() and int(tok) < len(cur):
            cur = cur[int(tok)]
        else:
            return _MISSING
    return cur


def _root(r) -> dict:
    return {"configuration": r.configuration or {}, "supplementary": r.supplementary or {}, "tags": r.tags or {}}


def _evidence(r, pointer: str):
    """Plain pointer into the configuration, else the multi-sided (side, uid, pointer) form."""
    if pointer.startswith("/configuration/"):
        return pointer[len("/configuration"):]
    return [("src", r.uid, pointer)]


class _DeclaredPolicy(PolicyExtractor):
    name = "declared_policy"

    def __init__(self, targets):
        self.targets = targets          # [(resource type, pointer)]

    def _resource_docs(self, ix):
        for rtype, ptr in self.targets:
            for r in ix.by_type(rtype):
                v = resolve_pointer(_root(r), ptr)
                d = policy_doc(v) if v is not _MISSING else None
                if d:
                    yield r, d, ptr, "declared_policy"

    def extract(self, index):
        return list(self._resource_policies(index))


class DeclaredEdgeExtractor:
    name = "declared"

    def __init__(self, specs=None):
        self._specs = specs

    def specs(self):
        if self._specs is None:
            from cloudmap.scan.collectors.curated.spec_loader import build_collectors
            self._specs = build_collectors()[1]
        return self._specs

    def extract(self, index):
        out, policies = [], []
        for spec in sorted(self.specs(), key=lambda s: s.type):
            for e in spec.edges:
                if "from_policy" in e:
                    policies.append((spec.type, e["from_policy"]))
                elif "ref" in e:
                    out.extend(self._ref(index, spec.type, e))
        if policies:
            out.extend(_DeclaredPolicy(policies).extract(index))
        return out

    @staticmethod
    def _ref(index, rtype, e):
        ptr, rel, dst_type = e["ref"], e["rel"], e.get("dst_type")
        for r in index.by_type(rtype):
            v = resolve_pointer(_root(r), ptr)
            if v is _MISSING:
                continue
            for i, val in enumerate(as_list(v)):
                if not isinstance(val, str) or not val:
                    continue
                dst = index.by_arn(val) or find(index, dst_type, val, r.account)
                if dst is None or dst.uid == r.uid:
                    continue
                p = ptr if not isinstance(v, list) else f"{ptr}/{i}"
                yield edge(r.uid, rel, dst.uid, _evidence(r, p), {"declared": True},
                           rule_id=e.get("rule_id"), basis="api")


EXTRACTORS = [DeclaredEdgeExtractor()]
