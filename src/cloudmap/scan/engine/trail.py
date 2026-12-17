"""CloudTrail log objects in S3: the one s3:GetObject exception (user decision D7, core.md §3).

A TrailScope is built only from a stored cloudtrail:DescribeTrails response. The guard holds the scopes during the
CloudTrail phase and refuses every other bucket, prefix or key before signing. A sweep (phase = "cloudtrail", ops with
("s3", "ListObjectsV2") and ("s3", "GetObject")) uses them through its context:

    for t in ctx.trails:                         # organization trails first; [] outside the CloudTrail phase
        if t.account == ctx.account:             # the account to read from: the bucket's owner when it is scanned
            yield t.list_call(f"{t.base}{ctx.org_id}/{account}/CloudTrail/{region}/{yyyy}/{mm}/{dd}/")
    ...
    t.get_call(key)   ->  {"ContentLength": compressed bytes, "Records": [reduced events]} or a CallError

The engine gunzips each object in memory and keeps only the fields below, so a raw log object is never stored.
"""
from __future__ import annotations

import contextlib
import gzip
import json
import re
from dataclasses import dataclass

from ..collectors.base import Call

TRAIL_OPS = (("s3", "GetObject"), ("s3", "ListObjectsV2"))
# request members each call may carry: anything else (VersionId, Range, ...) is refused
PARAMS = {"GetObject": {"Bucket", "Key"},
          "ListObjectsV2": {"Bucket", "Prefix", "Delimiter", "StartAfter", "ContinuationToken", "MaxKeys"}}
BUCKET = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{1,254}")
REGION = r"[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}"
MAX_RAW = 256 * 1024 * 1024        # one log object, uncompressed (CloudTrail writes far smaller ones)
KEEP = ("eventTime", "eventID", "eventSource", "eventName", "awsRegion", "recipientAccountId", "readOnly",
        "errorCode")               # errorCode: a refused call must not read as one that happened
SESSION = re.compile(r"(:assumed-role/[^/]+/)(.+)")      # any session name: e-mails, user names, free text


@dataclass(frozen=True)
class TrailScope:
    trail_arn: str
    bucket: str
    prefix: str                    # S3KeyPrefix ("" when the trail has none)
    kms_key_id: str | None
    org: bool                      # IsOrganizationTrail
    owner: str                     # the trail's account
    account: str                   # where to read from: the bucket's account when scanned, else the trail's
    bucket_account: str | None     # None: no scanned account lists the bucket

    @property
    def base(self) -> str:
        return f"{self.prefix}/AWSLogs/" if self.prefix else "AWSLogs/"

    def _root(self) -> str:
        who = r"(?:o-[a-z0-9]{10,32}/)?[0-9]{12}" if self.org else re.escape(self.owner)
        return re.escape(self.base) + who + "/CloudTrail/"

    def allows_key(self, key) -> bool:
        return isinstance(key, str) and re.fullmatch(
            self._root() + REGION + r"/[0-9]{4}/[0-9]{2}/[0-9]{2}/[A-Za-z0-9_.-]+\.json\.gz", key) is not None

    def allows_prefix(self, prefix) -> bool:
        return isinstance(prefix, str) and re.fullmatch(
            self._root() + f"(?:{REGION}/(?:[0-9]{{4}}/(?:[0-9]{{2}}/(?:[0-9]{{2}}/)?)?)?)?", prefix) is not None

    def list_call(self, prefix: str, **params) -> Call:
        return Call("s3", "ListObjectsV2", {"Bucket": self.bucket, "Prefix": prefix, **params}, budget="trail_logs")

    def get_call(self, key: str) -> Call:
        return Call("s3", "GetObject", {"Bucket": self.bucket, "Key": key}, paginate=False, budget="trail_logs")


def trail_scopes(units, bucket_account: dict, scanned) -> list[TrailScope]:
    """Scopes from the ledger's DescribeTrails answers, organization trails first."""
    out = {}
    for u in units:
        if (u.service, u.operation, u.outcome) != ("cloudtrail", "DescribeTrails", "ok"):
            continue
        for t in (u.body or {}).get("trailList") or []:
            bucket, prefix, arn = t.get("S3BucketName"), t.get("S3KeyPrefix") or "", t.get("TrailARN") or ""
            owner = (arn.split(":") + [""] * 5)[4]
            if not (isinstance(bucket, str) and BUCKET.fullmatch(bucket) and re.fullmatch(r"[0-9]{12}", owner)):
                continue
            if prefix and {"", ".", ".."} & set(prefix.split("/")):
                continue           # an HTTP client may rewrite such a path: never sign one
            at = bucket_account.get(bucket)
            out[arn] = TrailScope(arn, bucket, prefix, t.get("KmsKeyId"), bool(t.get("IsOrganizationTrail")), owner,
                                  at if at in scanned else owner, at)
    return sorted(out.values(), key=lambda s: (not s.org, s.trail_arn))


def refusal(scopes, op: str, params: dict | None) -> str | None:
    """Why this S3 request is not a read of a stored trail's logs, or None."""
    if not scopes:
        return "CloudTrail log objects only (D7), in the CloudTrail phase, for a trail DescribeTrails returned"
    p = params or {}
    if set(p) <= PARAMS[op]:
        for t in scopes:
            if t.bucket == p.get("Bucket") and (t.allows_key(p.get("Key")) if op == "GetObject"
                                                else t.allows_prefix(p.get("Prefix"))):
                return None
    return "not a CloudTrail log object of a stored trail (D7: exact bucket, prefix and log key)"


def fp_session(v, redactor):
    """An ARN with its role session name (often an e-mail address) replaced by a keyed fingerprint."""
    return SESSION.sub(lambda m: f"{m[1]}cmap-fp-{redactor.fp(m[2])}", v) if isinstance(v, str) else None


def reduce_lookup(resp: dict, redactor) -> dict:
    """A LookupEvents answer with each CloudTrailEvent reduced to observed.keep() (never request parameters, user agent,
    source IP or session names) and Username / AccessKeyId dropped, before it is redacted and stored."""
    from ..edges.observed import keep
    out = []
    for e in resp.get("Events") or []:
        try:
            rec = json.loads(e.get("CloudTrailEvent") or "{}")
        except ValueError:
            rec = {}
        out.append({**{k: e[k] for k in ("EventId", "EventName", "EventSource", "EventTime", "ReadOnly", "Resources") if k in e},
                    "CloudTrailEvent": json.dumps(keep(rec, redact=lambda v: fp_session(v, redactor)), default=str)})
    return {**{k: v for k, v in resp.items() if k != "Events"}, "Events": out}


def reduce_log(resp: dict, redactor) -> dict:
    """The events of one log object, reduced to KEEP + resources + userIdentity type and ARN. Role session names
    become keyed fingerprints."""
    def arn(v):
        return fp_session(v, redactor)

    with contextlib.closing(resp["Body"]) as body:
        raw = gzip.GzipFile(fileobj=body).read(MAX_RAW + 1)
    if len(raw) > MAX_RAW:
        raise ValueError(f"log object larger than {MAX_RAW} bytes uncompressed")
    records = []
    for e in json.loads(raw)["Records"]:
        who = e.get("userIdentity") or {}
        records.append({**{k: e[k] for k in KEEP if k in e},
                        "userIdentity": {"type": who.get("type"), "arn": arn(who.get("arn"))},
                        "resources": [{"ARN": arn(r.get("ARN")), "accountId": r.get("accountId"), "type": r.get("type")}
                                      for r in e.get("resources") or []]})
    return {"ContentLength": resp.get("ContentLength") or 0, "Records": records}
