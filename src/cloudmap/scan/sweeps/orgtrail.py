"""Feed source 1 (links.md §4, D7): the organization trail's log objects in S3, read in the CloudTrail phase through the guard's
trail scopes (engine/trail.py). Size first: every day prefix of the window is listed, and nothing is downloaded when the sum
is over --trail-max-bytes (a `source_over_budget` gap, which the notices turn into TOO LARGE). A denied list or object is the
engine's gap and PERMISSION REQUIRED notice, and marks the source incomplete. Only write and assume-role events are kept,
already reduced and redacted by the engine; raw objects are never stored. Built by the change feed, not in SWEEPS."""
from __future__ import annotations

import datetime as _dt
import threading

from ..collectors.base import SweepRows, make_gap
from ..edges.observed import ASSUME
from ..engine.trail import TRAIL_OPS


class OrgTrailSweep:
    name, version, phase, scope, service = "org-trail", "1", "cloudtrail", "global", "s3"
    ops = TRAIL_OPS

    def __init__(self, since, now):
        self.days = [since.date() + _dt.timedelta(days=i) for i in range((now.date() - since.date()).days + 1)]
        self.window = f"{since:%Y-%m-%d %H:%M}–{now:%Y-%m-%d %H:%M}"
        self.lock = threading.Lock()
        self.pending, self.sizes, self.failed = {}, {}, set()     # trail ARN -> lists outstanding / [(key, size)]

    def plan(self, ctx):
        regions = sorted({r for rs in ctx.run.regions_for.values() for r in rs})
        calls = []
        for t in ctx.trails:
            if not t.org or t.account != ctx.account:
                continue
            org = f"{ctx.org_id}/" if ctx.org_id and ctx.org_id != "standalone" else ""
            mine = [t.list_call(f"{t.base}{org}{a}/CloudTrail/{r}/{d:%Y/%m/%d}/")
                    for a in ctx.accounts for r in regions for d in self.days]
            with self.lock:
                self.pending[t.trail_arn], self.sizes[t.trail_arn] = len(mine), []
            calls += mine
            break                           # one organization trail is the whole organization's history
        return calls

    def _trail(self, ctx, bucket):
        return next(t for t in ctx.trails if t.bucket == bucket and t.trail_arn in self.pending)

    def on_result(self, ctx, call, result):
        t = self._trail(ctx, call.params["Bucket"])
        if call.op == "GetObject":
            if isinstance(result, dict):
                kept = [e for e in result.get("Records") or []
                        if e.get("readOnly") is False or e.get("eventName") in ASSUME]
                with ctx.run.sweep_lock:
                    ctx.run.__dict__.setdefault("cloudtrail_events", {}).update({e["eventID"]: e for e in kept if e.get("eventID")})
            else:
                self.failed.add(t.trail_arn)          # the engine records the gap and the notice
            return SweepRows()
        with self.lock:
            if isinstance(result, dict):
                self.sizes[t.trail_arn] += [(o["Key"], int(o.get("Size") or 0)) for o in result.get("Contents") or []]
            else:
                self.failed.add(t.trail_arn)
            self.pending[t.trail_arn] -= 1
            if self.pending[t.trail_arn] or t.trail_arn in self.failed:
                return SweepRows()
            objs = sorted(self.sizes[t.trail_arn])
        total, limit = sum(s for _, s in objs), ctx.opts.trail_max_bytes
        if total > limit:                             # size first: nothing is downloaded
            self.failed.add(t.trail_arn)
            ctx.run.add_gap(make_gap("source_over_budget", f"{ctx.account}|*|source:org-trail", account=ctx.account,
                                     severity="minor", detail={"source": "org-trail", "budget": "bytes",
                                                               "limit": {"max_bytes": limit},
                                                               "covered": f"0 of {total} bytes, window {self.window}",
                                                               "meaning": "org trail window over --trail-max-bytes; current "
                                                                          "configuration is unaffected"}))
            return SweepRows()
        return SweepRows(calls=[t.get_call(k) for k, _ in objs])

    def complete(self) -> bool:
        return bool(self.pending) and not self.failed and not any(self.pending.values())
