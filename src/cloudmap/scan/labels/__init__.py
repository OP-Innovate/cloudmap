"""Find and label (links.md §2 item 5). `compute(index, org)` is pure over the ResourceIndex (plus the organization
discovery state) and deterministic; `apply(scan)` stores the result where the writer reads it."""
from __future__ import annotations

from dataclasses import dataclass, field

from .attribution import attribute
from .defaults import defaults
from .fingerprints import fingerprints
from .managed_by import managed_by
from .organization import landing_zone, tag_policies


@dataclass
class Labels:
    labels: dict = field(default_factory=dict)     # uid -> [(label, strength, rule_id, evidence)]
    channels: dict = field(default_factory=dict)   # uid -> creator channel (provenance)
    marks: dict = field(default_factory=dict)      # uid -> {pointer: field_status kind}


def compute(ix, org=None) -> Labels:
    out = Labels()
    fps = fingerprints(ix)
    dl, out.marks = defaults(ix)
    extra = {}
    for src in (tag_policies(ix), landing_zone(ix, org)):
        for uid, ls in src.items():
            extra.setdefault(uid, []).extend(ls)
    for r in ix.all():
        ls = managed_by(r)
        if not any(s == "definitive" for _, s, *_ in ls):     # a definitive engine rules out the console
            ls += fps.get(r.uid, [])
        ls += dl.get(r.uid, []) + extra.get(r.uid, [])
        ch, more = attribute(r, ls)
        ls += more
        if ls:
            out.labels[r.uid] = sorted(ls, key=lambda x: (x[0], x[2]))
        if ch:
            out.channels[r.uid] = ch
    return out


def apply(scan) -> None:
    res = compute(scan.index, scan.org)
    scan.labels, scan.channels = res.labels, res.channels
    for uid, marks in res.marks.items():
        r = scan.records[uid].res
        r.field_status = {**(r.field_status or {}), **marks}
    from ..edges import observed
    observed.apply(scan)                 # CloudTrail events, when the CloudTrail phase kept any
