"""Cross-account joins, run on the collected records before the edges are built (links.md §2 items 2 and 3).

* AZ ID join. AZ names (us-east-1a) are shuffled per account; only the AZ ID (use1-az1) names a physical zone. A
  resource that has only a zone name gets its AZ ID from its OWN account's name -> ID map (built from that account's
  subnets); a name is never matched across accounts, and no map means no ID. The ID lands in attrs["az_id"].
* Owner precedence. A resource seen by several accounts (RAM-shared subnet, ...) keeps one canonical row: the one the
  owner account collected (owner = the account in its ARN, else OwnerId; a row whose owner is another account is a view). The other accounts' rows become
  observations, with the fields that differ kept next to the owner's value. No owner row: every view stays.
"""
from __future__ import annotations

import re

from ._common import cfg

ACCT = re.compile(r"^\d{12}$")


def _az_name(r):
    c = cfg(r)
    return c.get("AvailabilityZone") or (c.get("Placement") or {}).get("AvailabilityZone") \
        or getattr(getattr(r, "res", None), "availability_zone", None)


def az_ids(ix) -> dict:
    """uid -> AZ ID for every resource whose zone can be named by ID (its own, or its account's name -> ID map)."""
    mp: dict = {}
    for r in ix.all():
        c = cfg(r)
        if c.get("AvailabilityZone") and c.get("AvailabilityZoneId"):
            k = (r.account, r.region, c["AvailabilityZone"])
            mp[k] = c["AvailabilityZoneId"] if mp.get(k, c["AvailabilityZoneId"]) == c["AvailabilityZoneId"] else None
    out = {}
    for r in ix.all():
        zid = cfg(r).get("AvailabilityZoneId")
        if not zid and _az_name(r):
            zid = mp.get((r.account, r.region, _az_name(r)))
        if zid:
            out[r.uid] = zid
    return out


def az_join(ix) -> dict:
    """AZ ID -> sorted uids across accounts."""
    j: dict = {}
    for uid, z in az_ids(ix).items():
        j.setdefault(z, []).append(uid)
    return {z: sorted(v) for z, v in sorted(j.items())}


def owner_of(r):
    a = (r.arn or "").split(":")
    if len(a) > 4 and ACCT.match(a[4]):
        return a[4]
    o = cfg(r).get("OwnerId")
    return o if isinstance(o, str) and ACCT.match(o) else None


def split(records: dict):
    """(kept records, observations). Observation: canonical uid, observer account/region, the observer's record, its
    configuration and the conflicts with the owner's."""
    by_key = {(r.type, r.region, r.provider_id, r.account): r for r in records.values()}
    kept, obs = dict(records), []
    for uid in sorted(records):
        r = records[uid]
        own = owner_of(r)
        owner = by_key.get((r.type, r.region, r.provider_id, own)) if own and own != r.account else None
        if owner is None:      # its own row, or the owner was not scanned: every view stays
            continue
        oc, c = cfg(owner), cfg(r)
        conflicts = {k: {"owner": oc[k], "observer": c[k]} for k in sorted(c) if k in oc and oc[k] != c[k]}
        obs.append({"uid": owner.uid, "observer_account": r.account, "observer_region": r.region, "observer_uid": r.uid,
                    "view_kind": "shared", "fields": c, "conflicts": conflicts or None,
                    "call": r.src_ukey, "pointer": r.src_ptr or ""})
        del kept[uid]
    return kept, obs


def apply(scan) -> None:
    """Wiring: prune scan.records to the canonical rows, keep the other views in scan.observations, set AZ IDs."""
    scan.records, scan.observations = split(scan.records)
    from .base import ResourceIndex
    ix = ResourceIndex(scan.records.values())
    for uid, z in az_ids(ix).items():
        res = scan.records[uid].res
        res.attrs = {**(res.attrs or {}), "az_id": z}
