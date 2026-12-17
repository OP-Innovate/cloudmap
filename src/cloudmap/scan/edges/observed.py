"""Observed edges and CloudTrail attribution (links.md §4). Pure over the events the CloudTrail sources kept.

`keep()` reduces one CloudTrail record to the only fields that are ever stored (never the request parameters, which can hold
secrets). `apply(scan)` runs inside the labels pass: observed `assumed` / `called` edges (basis "observed", event ids as
evidence) and creator channel for resources W2 left "unknown". No events (CloudTrail off, denied, over budget): nothing changes.
"""
from __future__ import annotations

import json
import re

from .base import EdgeOut
from ..labels._base import lab

NEW_EDGE_KINDS = [("assumed", "identity", 1, "principal was seen assuming the role (CloudTrail, observed)"),
                  ("called", "identity", 1, "principal was seen changing the resource (CloudTrail write event, observed)")]
ASSUME = ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML")
CREATE = re.compile(r"^(Create|RunInstances|Allocate)")


def creates(event_name: str, rtype: str) -> bool:
    """The event creates a resource of this type (CreateSecurityGroup -> AWS::EC2::SecurityGroup, RunInstances -> Instance,
    CreateFunction20150331 -> Function). The other resources an event names (subnet, AMI, tagged resource) were not created."""
    noun = "Instance" if event_name == "RunInstances" else re.sub(r"\d+$", "", CREATE.sub("", event_name))
    return bool(noun) and rtype.rsplit("::", 1)[-1].lower() == noun.lower()     # CreateVpc -> AWS::EC2::VPC
MAX_IDS = 5            # event ids kept per edge as evidence


def channel_of(rec: dict) -> str | None:
    """Creator channel from userIdentity / userAgent. Only the derived word is kept, never the user agent."""
    ui, ua = rec.get("userIdentity") or {}, (rec.get("userAgent") or "").lower()
    inv = (ui.get("invokedBy") or "").lower()
    if ui.get("type") == "Root":
        return "root"
    if "cloudformation" in inv or any(x in ua for x in ("terraform", "cloudformation", "pulumi", "aws-cdk")):
        return "iac"
    if ui.get("type") == "AWSService" or inv.endswith(".amazonaws.com"):
        return "service"
    if "console.amazonaws.com" in ua or ua.startswith("mozilla"):
        return "console"
    if "aws-cli/" in ua:
        return "cli"
    if any(x in ua for x in ("boto", "aws-sdk", "botocore")):
        return "sdk"
    return None


def keep(rec: dict, extra_resources=None, redact=lambda s: s) -> dict:
    """One CloudTrail record -> the kept fields (eventTime, eventID, eventSource, eventName, awsRegion, recipientAccountId,
    readOnly, resources, userIdentity type/arn) plus the derived channel."""
    res = [{"type": r.get("type") or r.get("ResourceType"), "name": r.get("ARN") or r.get("ResourceName")}
           for r in (extra_resources or rec.get("resources") or [])]
    ui = rec.get("userIdentity") or {}
    return {"eventTime": str(rec.get("eventTime", "")), "eventID": rec.get("eventID"), "eventSource": rec.get("eventSource"),
            "eventName": rec.get("eventName"), "awsRegion": rec.get("awsRegion"),
            "recipientAccountId": rec.get("recipientAccountId") or ui.get("accountId"), "readOnly": rec.get("readOnly"),
            "resources": [{"type": r["type"], "name": redact(r["name"])} for r in res if r["name"]],
            "userIdentity": {"type": ui.get("type"), "arn": redact(ui.get("arn"))},
            "channel": channel_of(rec) or rec.get("channel")}      # a record the engine already reduced keeps its channel


def parse_lookup(result: dict, account: str, redact=lambda s: s) -> list[dict]:
    """A LookupEvents response -> kept events (the full CloudTrailEvent JSON is parsed here and dropped)."""
    out = []
    for e in (result or {}).get("Events") or []:
        try:
            rec = json.loads(e.get("CloudTrailEvent") or "{}")
        except ValueError:
            rec = {}
        for k, v in (("eventID", e.get("EventId")), ("eventName", e.get("EventName")), ("eventSource", e.get("EventSource")),
                     ("eventTime", e.get("EventTime")), ("recipientAccountId", account)):
            rec[k] = rec.get(k) or v          # the engine's reduced record holds these keys as None when CloudTrail left them out
        out.append(keep(rec, e.get("Resources"), redact))
    return out


# ------------------------------------------------------------------ resolution against the inventory
def _principals(ix) -> dict:
    return {(r.account, r.type, r.provider_id): r.uid for t in ("AWS::IAM::Role", "AWS::IAM::User") for r in ix.by_type(t)}


def _principal_uid(ix, by_name, arn):
    r = ix.by_arn(arn) if arn else None
    if r:
        return r.uid
    m = re.match(r"arn:[^:]*:(?:sts|iam)::(\d+):(assumed-role|role|user)/(?:.*/)?([^/]+)(?:/[^/]+)?$", arn or "")
    if not m:
        return None
    acct, kind, name = m.groups()
    return by_name.get((acct, "AWS::IAM::User" if kind == "user" else "AWS::IAM::Role", name))


def _resource_uid(ix, ev, r):
    name = r["name"]
    hit = ix.by_arn(name)
    if hit is None:
        tail = re.split(r"[/:]", name)[-1]
        hit = ix.by_provider_id(ev.get("recipientAccountId"), ev.get("awsRegion"), tail) or \
            ix.by_provider_id(ev.get("recipientAccountId"), None, tail)
    return hit.uid if hit else None


def compute(ix, events, unknown_channel=()):
    """(edges, creators): creators maps uid -> (channel, eventID, eventTime) for the earliest Create* event of a uid in `unknown_channel`."""
    by_name, agg, creators = _principals(ix), {}, {}
    for ev in sorted(events, key=lambda e: (e["eventTime"], str(e["eventID"]))):
        src = _principal_uid(ix, by_name, (ev.get("userIdentity") or {}).get("arn"))
        if ev.get("eventName") in ASSUME:
            rel, dsts = "assumed", [_resource_uid(ix, ev, r) for r in ev["resources"] if r["type"] == "AWS::IAM::Role"]
        elif ev.get("readOnly") in (False, "false"):
            rel, dsts = "called", [_resource_uid(ix, ev, r) for r in ev["resources"]]
        else:
            continue
        for dst in sorted({d for d in dsts if d}):
            if dst in unknown_channel and ev.get("channel") and CREATE.match(ev.get("eventName") or "") and dst not in creators \
                    and creates(ev["eventName"], ix.by_uid[dst].type):
                creators[dst] = (ev["channel"], ev["eventID"], ev["eventTime"])
            if src and src != dst:
                a = agg.setdefault((src, rel, dst), {"names": set(), "ids": [], "n": 0, "first": ev["eventTime"]})
                a["names"].add(ev["eventName"])
                a["n"] += 1
                a["last"] = ev["eventTime"]
                a["ids"] = (a["ids"] + [ev["eventID"]])[:MAX_IDS]
    edges = [EdgeOut(s, rel, d, [("src", s, "/configuration"), ("dst", d, "/configuration")],
                     props={"basis": "observed", "event_names": sorted(a["names"]), "event_ids": a["ids"], "events": a["n"],
                            "first_seen": a["first"], "last_seen": a["last"]},
                     basis="observed", certainty="definite", rule_id="observed.cloudtrail")
             for (s, rel, d), a in sorted(agg.items())]
    return edges, creators


def apply(scan) -> None:
    events = getattr(scan, "cloudtrail_events", None)
    if not events:
        return
    unknown = {u for u, c in scan.channels.items() if c == "unknown"}
    edges, creators = compute(scan.index, list(events.values()), unknown)
    for e in edges:
        k = (e.src_uid, e.rel, e.dst_uid)
        if k not in scan.edges:
            scan.edges[k] = {"edge": e, "evidence": [e.evidence_pointer], "extractor": "observed"}
    for uid, (ch, eid, when) in sorted(creators.items()):
        scan.channels[uid] = ch
        scan.__dict__.setdefault("created_ct", {})[uid] = when
        scan.labels[uid] = [x for x in scan.labels.get(uid, []) if x[0] != "channel:unknown"] + \
            [lab(f"channel:{ch}", "definitive", "attr.cloudtrail_create", event_id=eid, source="cloudtrail_90d")]
