"""Change feed (links.md §4): which resources changed since the last scan, so only those are re-collected.

Source 1, the org trail in S3: `read_org_trail` does everything up to the download against an injected `fetch`
(`list_objects(bucket, prefix) -> [(key, size)]`, `get_object(bucket, key) -> iterable of gzip bytes`; either raises `Denied`
with the missing IAM action). Size is summed first and nothing is downloaded over the byte budget. Objects are gunzipped
and parsed as a stream; only `observed.keep()` fields of write and assume-role events survive, after redaction. Raw log
objects are never stored.
`org_trail_via_scan` runs it through the engine (sweeps/orgtrail.py), where the guard allows only that trail's log keys.
Source 2, LookupEvents: the CloudTrail sweep (`lookup_via_scan`). Source 3: Config history (`config_via_scan`).
The feed never trusts itself: `scheduler.reconcile` measures what it missed. cloudmap creates no trails, rules or targets.
"""
from __future__ import annotations

import codecs
import datetime as _dt
import json
import zlib
from dataclasses import dataclass, field

from ..collectors.base import make_gap
from ..edges.observed import ASSUME, keep
from ..engine.budget import human_bytes


class Denied(Exception):
    def __init__(self, action: str):
        super().__init__(action)
        self.action = action


@dataclass
class Feed:
    source: str
    events: dict = field(default_factory=dict)     # eventID -> kept event
    notices: list = field(default_factory=list)
    gaps: list = field(default_factory=list)
    complete: bool = True                          # False: over budget or unavailable, the next source is tried


def pick_trail(trails) -> dict | None:
    """From the stored DescribeTrails trailList: an organization trail first, then by name; it must log to S3."""
    ok = [t for t in trails or [] if t.get("S3BucketName")]
    return min(ok, key=lambda t: (not t.get("IsOrganizationTrail"), t.get("Name") or ""), default=None)


def prefixes(trail, org_id, accounts, regions, days) -> list[str]:
    """Key prefixes of the window: <prefix>/AWSLogs/[<org>/]<account>/CloudTrail/<region>/YYYY/MM/DD/ (the guard's pattern)."""
    pre = (trail.get("S3KeyPrefix") or "").strip("/")
    pre = pre + "/" if pre else ""
    org = f"{org_id}/" if trail.get("IsOrganizationTrail") and org_id else ""
    return [f"{pre}AWSLogs/{org}{a}/CloudTrail/{r}/{d:%Y/%m/%d}/" for a in sorted(accounts) for r in sorted(regions) for d in days]


def iter_records(chunks):
    """Stream the Records of one gzipped CloudTrail object; memory is one chunk plus one record."""
    gz, utf, dec, buf, started = zlib.decompressobj(31), codecs.getincrementaldecoder("utf-8")("replace"), json.JSONDecoder(), "", False
    for ch in chunks:
        buf += utf.decode(gz.decompress(ch))
        if not started:
            i = buf.find("[")
            if i < 0:
                continue
            buf, started = buf[i + 1:], True
        while True:
            buf = buf.lstrip(" \n\r\t,")
            if not buf or buf[0] == "]":
                break
            try:
                rec, n = dec.raw_decode(buf)
            except ValueError:
                break                                  # the record is not complete yet
            yield rec
            buf = buf[n:]


def read_org_trail(trails, org_id, accounts, regions, since, now, fetch, max_bytes, redact=lambda s: s, bucket_account=None) -> Feed:
    f = Feed("org-trail")
    t = pick_trail(trails)
    if t is None:
        return Feed("org-trail", complete=False, notices=["org trail: no S3 trail in the stored DescribeTrails response"])
    bucket, kms = t["S3BucketName"], t.get("KmsKeyId")
    days = [since.date() + _dt.timedelta(days=i) for i in range((now.date() - since.date()).days + 1)]
    acct = bucket_account or (t.get("TrailARN") or "::::").split(":")[4] or "?"
    part = (t.get("TrailARN") or "arn:aws").split(":")[1] or "aws"
    pre = (t.get("S3KeyPrefix") or "").strip("/")
    window = f"{since:%Y-%m-%d %H:%M}–{now:%Y-%m-%d %H:%M}"

    def unavailable(action):
        need = [f"s3:ListBucket on arn:{part}:s3:::{bucket} (prefix {pre or '*'})",
                f"s3:GetObject on arn:{part}:s3:::{bucket}/{pre + '/' if pre else ''}AWSLogs/*"] + \
               ([f"kms:Decrypt on {kms}"] if kms else [])
        f.complete = False
        f.notices.append(f"PERMISSION REQUIRED: org trail logs not readable ({action} denied): grant {'; '.join(need)} "
                         f"in account {acct}")
        f.gaps.append(make_gap("source_unavailable", f"{acct}|*|source:org-trail", account=acct, severity="major",
                               detail={"source": "org-trail", "bucket": bucket, "denied_action": action, "verdict": "unknown"}))
        return f

    try:
        objs = [o for p in prefixes(t, org_id, accounts, regions, days) for o in fetch.list_objects(bucket, p)]
    except Denied as e:
        return unavailable(e.action)
    total = sum(size for _, size in objs)
    if total > max_bytes:                              # nothing is downloaded
        f.complete = False
        f.notices.append(f"TOO LARGE: org trail window {window} is {human_bytes(total)}, over {human_bytes(max_bytes)}; "
                         f"current configuration is unaffected; raise --trail-max-bytes to read it")
        f.gaps.append(make_gap("source_over_budget", f"{acct}|*|source:org-trail", account=acct, severity="minor",
                               detail={"source": "org-trail", "budget": "bytes", "limit": {"max_bytes": max_bytes},
                                       "covered": f"0 of {total} bytes, window {window}"}))
        return f
    try:
        for key, _ in sorted(objs):
            for rec in iter_records(fetch.get_object(bucket, key)):
                if rec.get("readOnly") is False or rec.get("eventName") in ASSUME:
                    e = keep(rec, redact=redact)
                    f.events[e["eventID"]] = e
    except Denied as e:                                # GetObject, or kms:Decrypt on an SSE-KMS trail
        f.events.clear()
        return unavailable(e.action)
    return f


def _scan_feed(opts, source, done=None, **kw) -> Feed:
    import shutil
    import tempfile
    from dataclasses import replace
    from ..engine.scan import run_scan
    work = tempfile.mkdtemp(prefix="cmap-feed-")           # fresh work DB: a feed must never replay an earlier run's answers
    try:
        code, res = run_scan(replace(opts, collectors=[], plan=False, work=f"{work}/w", resume=False, **kw))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    s = res.get("scan")
    ev = dict(getattr(s, "cloudtrail_events", {}) or {})
    gaps = [g for g in (s.coverage["gaps"] if s else []) if g["kind"] in ("source_unavailable", "source_over_budget")]
    notices = [n["text"] if isinstance(n, dict) else n for n in (s.notices if s else [])]
    if any(g["kind"] == "source_over_budget" for g in gaps):          # name the window the stored events cover
        back = min((e["eventTime"] for e in ev.values()), default=None)
        notices.append(f"TOO LARGE: {source} read events back to {back}; older changes are unknown, not absent"
                       if back else f"TOO LARGE: {source} read no events before its budget ended; the window is unknown")
    cut = s is not None and any(a.get("truncated") for u in s.engine.ledger.values() for a in u.attempts or ())
    return Feed(source, ev, notices, gaps, complete=not gaps and not cut and code == 0 and (done is None or done()))


def org_trail_via_scan(opts, since, now) -> Feed:
    """Source 1 through the normal engine: the trail and bucket collectors (to know the trail and who owns its bucket), then
    the org-trail sweep in the CloudTrail phase, where the guard opens exactly that trail's log keys (D7)."""
    from ..collectors.curated.data import Trail
    from ..collectors.curated.s3 import Bucket
    from ..sweeps.orgtrail import OrgTrailSweep
    sw = OrgTrailSweep(since, now)
    return _scan_feed(opts, "org-trail", done=sw.complete, sweeps=[], extra_sweeps=[sw], extra_collectors=[Trail(), Bucket()])


def lookup_via_scan(opts) -> Feed:
    """Source 2 through the normal engine: a scan that runs only the CloudTrail sweep (budgets, guard, redaction apply)."""
    return _scan_feed(opts, "lookup-events", sweeps=["cloudtrail"])


def config_via_scan(opts, targets, since) -> Feed:
    """Source 3 through the normal engine: Config history of `targets` {(account, Region): [(type, id)]}, only where a
    recorder is already recording."""
    from ..sweeps.cloudtrail import ConfigHistorySweep
    return _scan_feed(opts, "config-history", sweeps=[], extra_sweeps=[ConfigHistorySweep(targets, since)])


def touched_scopes(events) -> dict:
    """Write events -> {(account, Region, resource type): [event ids]}. Events that name no resource type are not mappable:
    the feed cannot see them, and reconciliation will say so when they changed something."""
    out = {}
    for e in events.values():
        if e.get("readOnly") in (False, "false"):
            for r in e["resources"]:
                if r["type"] and e.get("recipientAccountId"):
                    out.setdefault((e["recipientAccountId"], e["awsRegion"], r["type"]), []).append(e["eventID"])
    return {k: sorted(v) for k, v in sorted(out.items())}


def run_feed(cat, org_trail=None, lookup=None, recollect=None, config_history=None) -> dict:
    """One feed pass after the last snapshot. `org_trail` / `lookup`: callables returning a Feed (source 1, then source 2
    when source 1 is not complete); `config_history` adds source 3 (it complements, it is not a fallback).
    `recollect(scopes)`: re-collects (account, Region, type) scopes through the engine and returns those that failed; they
    are recorded as stale in the catalog (their old data stays, marked, never removed)."""
    feeds = []
    for src in (org_trail, lookup):
        if src and (not feeds or not feeds[-1].complete):
            feeds.append(src())
    complete = bool(feeds) and feeds[-1].complete       # the last source tried decides: a fallback runs only after a failure
    if config_history:
        feeds.append(config_history())
    events = {k: v for f in feeds for k, v in f.events.items()}
    scopes = touched_scopes(events)
    base = cat.resolve("latest")
    with cat.con:
        cat.con.executemany("INSERT OR IGNORE INTO feed VALUES (?,?,?,?,?)",
                            [(base, i, a, r, t) for (a, r, t), ids in scopes.items() for i in ids])
    stale = sorted(recollect(sorted(scopes)) or []) if recollect and scopes else []
    if not complete:                                  # no source read the whole window: every scope may have changed
        stale = sorted(set(stale) | {("*", "*", "*")})
    with cat.con:
        cat.con.executemany("INSERT OR REPLACE INTO stale VALUES (?,?,?,?)", [(base, *k) for k in stale])
    return {"base": base, "complete": complete, "stale": stale, "sources": [f.source for f in feeds], "events": len(events),
            "scopes": sorted(scopes),
            "notices": [n for f in feeds for n in f.notices], "gaps": [g for f in feeds for g in f.gaps]}
