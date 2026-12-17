"""Shared bits of the label passes. A label is (label, strength, rule_id, evidence); strength is 'hint' or 'definitive'.
Evidence always names where it came from ("pointer" into the resource, or "source") so the label can be checked."""
from __future__ import annotations

from ..edges._common import cfg, supp


def lab(label, strength, rule_id, **evidence):
    assert strength in ("hint", "definitive")
    return (label, strength, rule_id, evidence)


def tags_of(r) -> dict:
    """Tags as the writer will store them: the collector's tags, else the Tags/TagList list in the configuration."""
    t = getattr(r, "tags", None)
    if t:
        return dict(t)
    c = cfg(r)
    for k in ("Tags", "TagList"):
        tl = c.get(k)
        if isinstance(tl, list) and all(isinstance(x, dict) and "Key" in x for x in tl):
            return {x["Key"]: x.get("Value") for x in tl}
    return {}


def tag_ptr(r, key: str) -> str:
    """Pointer to a tag: /tags/<key> when the tags are stored as such, else its place in the configuration list."""
    if getattr(r, "tags", None):
        return "/tags/" + key.replace("~", "~0").replace("/", "~1")
    c = cfg(r)
    for k in ("Tags", "TagList"):
        for i, x in enumerate(c.get(k) or []):
            if isinstance(x, dict) and x.get("Key") == key:
                return f"/configuration/{k}/{i}/Value"
    return "/tags"


def absent(r, role: str) -> bool:
    """The role was asked and AWS said 'nothing configured' (not denied, not an error)."""
    ent = (r.supplementary or {}).get(role)
    if isinstance(ent, dict) and ent.get("status") == "absent":
        return True
    f = (getattr(r, "failed", None) or {}).get(role)
    return bool(f) and f[1] == "absent"


__all__ = ["lab", "tags_of", "tag_ptr", "absent", "cfg", "supp"]
