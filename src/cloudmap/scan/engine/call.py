"""The one call wrapper. Every AWS call of a scan goes through CallEngine.execute():

  memoised lookup in the work queue -> circuit breaker -> time budget -> per-principal attempts (planner order)
  -> token bucket -> botocore paginator (pages merged) -> outcome classification -> outer retries on
  throttling -> capture-time redaction -> one idempotent commit -> operation ledger.

It never raises for AWS-side problems: the collector receives a dict (ok) or a CallError.

W1 batch 2: an SCP Region deny confirmed by a probe (`engine.scp`, discovery/regions.py) skips the calls it covers in
that (account, Region) before any principal is tried (unit skipped, skip reason scp_denied_region).
A denial is about the exact request only: every other Region, bucket, key or parameter is still asked.
A role session that cannot be renewed (SessionRenewalFailed) is not a denial of the operation: that principal
leaves the account's reach and the call moves on to the next principal, or ends as an error unit (a gap).
"""
from __future__ import annotations

import datetime as dt
import os
import re
import threading
import time
from dataclasses import dataclass, field

from botocore import xform_name
from botocore.exceptions import (BotoCoreError, ClientError, ConnectTimeoutError, EndpointConnectionError,
                                 NoCredentialsError, ParamValidationError, ReadTimeoutError, UnknownServiceError)
from botocore.paginate import PageIterator

from ..collectors.base import Call, CallError
from . import secretscan
from .guard import ReadOnlyViolation
from .offline import OfflineViolation
from .queue import WriterDied, canon_dumps, unit_key
from .sessions import SessionRenewalFailed
from .trail import reduce_log, reduce_lookup

RENEWAL_FAILED = "SessionRenewalFailed"
RENEWAL_RETRY = "SessionRenewalRetry"        # transient: this call moves on, the principal stays

DENIED = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError",
          "UnauthorizedException", "Forbidden", "AuthorizationErrorException", "NotAuthorized",
          "AccessDeniedForDependencyException", "InsufficientPermissionsException"}
THROTTLED = {"Throttling", "ThrottlingException", "ThrottledException", "RequestLimitExceeded", "TooManyRequestsException",
             "SlowDown", "RequestThrottled", "RequestThrottledException", "ProvisionedThroughputExceededException",
             "BandwidthLimitExceeded", "LimitExceededException", "PriorRequestNotComplete", "EC2ThrottledException"}
OPTED_OUT = {"OptInRequired", "RegionDisabledException", "InvalidClientTokenId", "UnrecognizedClientException",
             "AuthFailure"}
NOT_ENABLED = {"AWSOrganizationsNotInUseException", "SubscriptionRequiredException", "InvalidAccessException",
               "NoSuchConfigurationRecorderException", "BadRequestException", "ServiceNotEnabledException",
               "OrganizationNotInUseException", "AccessNotEnabled", "NotSubscribed", "ResourceNotReadyException",
               "OrganizationAccessDeniedException", "ServiceAccessNotEnabledException"}
UNAVAILABLE = {"UnsupportedOperation", "InvalidAction", "UnknownOperationException", "NotImplemented",
               "ServiceUnavailable", "ServiceUnavailableException", "InternalFailure", "InternalError",
               "InternalServerError", "InternalServiceError", "InternalServerException", "UnsupportedOperationException"}
INVALID = {"ValidationError", "ValidationException", "InvalidParameter", "InvalidParameterValue",
           "InvalidParameterValueException", "InvalidParameterCombination", "MissingParameter", "InvalidInput",
           "InvalidRequest", "InvalidRequestException", "InvalidArgument", "MalformedPolicyDocument", "SerializationException"}
EXPIRED = {"ExpiredToken", "ExpiredTokenException", "RequestExpired", "TokenRefreshRequired"}
# error codes that mean "this setting is not configured" (counted clean; api_call.error_kind = 'absent')
ABSENT_CODES = {"NoSuchBucketPolicy", "NoSuchTagSet", "NoSuchTagSetError", "ServerSideEncryptionConfigurationNotFoundError",
                "NoSuchPublicAccessBlockConfiguration", "ReplicationConfigurationNotFoundError", "NoSuchLifecycleConfiguration",
                "NoSuchCORSConfiguration", "NoSuchWebsiteConfiguration", "OwnershipControlsNotFoundError",
                "ObjectLockConfigurationNotFoundError", "NoSuchEntity", "NoSuchAccessPointPolicy",
                "NoSuchBucketMetricsConfiguration", "PolicyNotFound", "PolicyNotFoundException"}

ERROR_KIND = {"denied": "access_denied", "throttled": "throttled", "not_enabled": "not_enabled", "opted_out": "opt_in_required",
              "unavailable": "unsupported", "not_found": "not_found", "invalid": "validation", "error": "other"}


def classify_code(code: str, message: str = "", http: int | None = None) -> str:
    if code in DENIED or code.endswith("AccessDenied") or code.endswith("AccessDeniedException"):
        return "denied"
    if code in THROTTLED:
        return "throttled"
    if code in OPTED_OUT:
        return "opted_out"
    if code in NOT_ENABLED or "NotEnabled" in code or "NotInUse" in code or "NotSubscribed" in code:
        return "not_enabled"
    low = (message or "").lower()
    if code in UNAVAILABLE or "not yet implemented" in low or "not implemented" in low or code in ("404", "501"):
        return "unavailable"
    if code.startswith("NoSuch") or "NotFound" in code or code.endswith("NotFoundFault") or code.endswith("NotFoundException"):
        return "not_found"
    if code in INVALID or code.startswith("Invalid") or code.startswith("Malformed"):
        return "invalid"
    if code in EXPIRED:
        return "error"
    if http is not None and http >= 500:
        return "unavailable"
    if http == 403:
        return "denied"
    return "error"


def classify_exception(e: BaseException) -> dict:
    """-> {outcome, code, message, http_status, request_id, error_kind}"""
    if isinstance(e, ClientError):
        err = e.response.get("Error", {}) or {}
        md = e.response.get("ResponseMetadata", {}) or {}
        code = str(err.get("Code") or md.get("HTTPStatusCode") or "Unknown")
        msg = str(err.get("Message") or "")
        http = md.get("HTTPStatusCode")
        out = classify_code(code, msg, http)
        kind = ERROR_KIND[out]
        if code in EXPIRED:
            kind = "expired_token"
        elif out == "unavailable" and http and http >= 500 and code not in UNAVAILABLE:
            kind = "server"
        return {"outcome": out, "code": code, "message": msg, "http_status": http,
                "request_id": md.get("RequestId"), "error_kind": kind}
    if isinstance(e, (EndpointConnectionError, ConnectTimeoutError, ReadTimeoutError)):
        return {"outcome": "unavailable", "code": type(e).__name__, "message": str(e), "http_status": None,
                "request_id": None, "error_kind": "network"}
    if isinstance(e, UnknownServiceError):
        return {"outcome": "unavailable", "code": "UnknownService", "message": str(e), "http_status": None,
                "request_id": None, "error_kind": "unsupported"}
    if isinstance(e, ParamValidationError):
        return {"outcome": "invalid", "code": "ParamValidationError", "message": str(e), "http_status": None,
                "request_id": None, "error_kind": "validation"}
    if isinstance(e, SessionRenewalFailed):
        return {"outcome": "error", "code": RENEWAL_FAILED if e.final else RENEWAL_RETRY, "message": str(e)[:500],
                "http_status": None, "request_id": None, "error_kind": "expired_token"}
    if isinstance(e, (ReadOnlyViolation, OfflineViolation)):
        return {"outcome": "error", "code": type(e).__name__, "message": str(e), "http_status": None,
                "request_id": None, "error_kind": "other"}
    if isinstance(e, NoCredentialsError):
        return {"outcome": "error", "code": "NoCredentials", "message": str(e), "http_status": None,
                "request_id": None, "error_kind": "other"}
    if type(e).__name__ == "ResponseParserError":     # unparseable body (an HTML 5xx page): the endpoint failed
        return {"outcome": "unavailable", "code": "ResponseParserError", "message": str(e)[:500], "http_status": None,
                "request_id": None, "error_kind": "server"}
    if isinstance(e, BotoCoreError):
        return {"outcome": "error", "code": type(e).__name__, "message": str(e), "http_status": None,
                "request_id": None, "error_kind": "other"}
    return {"outcome": "error", "code": type(e).__name__, "message": str(e), "http_status": None,
            "request_id": None, "error_kind": "other"}


_TOKEN = re.compile(r"(next_?(page_?)?)?(token|marker)|position", re.I)


def next_token(page, om) -> tuple[str | None, object] | None:
    """(input member, token) of the page after `page`, or None on the last page. The member is None when the request
    has no field for it: the next page exists but cannot be asked for."""
    if om is None or not isinstance(page, dict) or page.get("IsTruncated") is False:
        return None
    for k in getattr(om.output_shape, "members", ()):
        if _TOKEN.fullmatch(k) and page.get(k) and isinstance(page[k], str):
            names = {n.lower(): n for n in getattr(om.input_shape, "members", ())}
            low = k.lower()
            return names.get(low) or names.get(low.removeprefix("next")) or names.get(low.replace("page", "")), page[k]
    return None


class _Pages:
    """A botocore PageIterator that ends early when `stop(page)` says so; build_full_result merges what it yields."""

    def __init__(self, it, stop):
        self._it, self._stop = it, stop

    def __getattr__(self, name):
        return getattr(self._it, name)

    def __iter__(self):
        for page in self._it:
            yield page
            if self._stop(page):
                return


def merge_page(body: dict, page: dict) -> None:
    for k, v in page.items():
        if isinstance(v, list) and isinstance(body.get(k), list):
            body[k] = body[k] + v
        elif isinstance(v, dict) and isinstance(body.get(k), dict) and k != "ResponseMetadata":
            body[k] = {**body[k], **v}
        elif body.get(k) is None:
            body[k] = v


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


_CAPTURE = threading.local()


def capture_hook(client, **kw) -> None:
    """after-call: per-page http status / request id / retry count into a thread-local list."""
    def after_call(http_response=None, parsed=None, model=None, **kw):
        lst = getattr(_CAPTURE, "pages", None)
        if lst is not None and isinstance(parsed, dict):
            md = parsed.get("ResponseMetadata", {}) or {}
            lst.append({"http_status": md.get("HTTPStatusCode") or getattr(http_response, "status_code", None),
                        "request_id": md.get("RequestId"), "retries": md.get("RetryAttempts", 0)})
    client.meta.events.register("after-call.*.*", after_call, unique_id="cmap-capture-after-call")


def _jsonable(o):
    import base64
    from decimal import Decimal
    if isinstance(o, dict):
        return {k: _jsonable(v) for k, v in o.items() if k != "ResponseMetadata"}
    if isinstance(o, (list, tuple)):
        return [_jsonable(v) for v in o]
    if isinstance(o, dt.datetime):
        if o.tzinfo is None:
            o = o.replace(tzinfo=dt.timezone.utc)
        o = o.astimezone(dt.timezone.utc)
        return o.isoformat(timespec="microseconds" if o.microsecond else "seconds").replace("+00:00", "Z")
    if isinstance(o, (bytes, bytearray)):
        return base64.b64encode(bytes(o)).decode("ascii")
    if isinstance(o, Decimal):
        return int(o) if o == o.to_integral_value() else float(o)
    if hasattr(o, "read"):   # streaming body: never read (data plane)
        return None
    return o


@dataclass
class Unit:
    """One ledger entry (a memoised call) as the writer sees it."""
    ukey: str
    account_id: str
    region: str
    call_region: str
    service: str
    operation: str
    params: str
    collector: str
    collector_version: str
    state: str                     # done | skipped
    outcome: str
    body_sha256: str | None
    error_code: str | None
    error_message: str | None
    attempts: list
    pages: int
    absent: bool = False
    skip_reason: str | None = None
    from_cache: bool = False
    body: object = None


@dataclass
class EngineStats:
    executed: int = 0
    cached: int = 0
    skipped: int = 0
    throttled_retries: int = 0
    known_denied_skips: int = 0          # attempts saved: a role already denied for the operation in that account
    lock: threading.Lock = field(default_factory=threading.Lock)


class BudgetExhausted(Exception):
    pass


class CallEngine:
    def __init__(self, factory, planner, queue, redactor, limiter, breaker, *, partition="aws",
                 deadline: float | None = None, outer_retries: int = 4, backoff: float | None = None,
                 kill_after: int | None = None, budgets=None, clock=time.monotonic):
        self.factory, self.planner, self.queue, self.redactor = factory, planner, queue, redactor
        self.limiter, self.breaker, self.partition = limiter, breaker, partition
        self.deadline = deadline
        self.clock = clock
        self.budgets = budgets               # engine.budget.BudgetSet (source budgets); None = no source budgets
        self.scp = None                      # discovery.regions ScpGate once probes confirmed Region denies (W1 item 8)
        self._actions: dict = {}
        self.secret_scan = False             # --secret-scan: findings (pointer, rule) join the last attempt
        self.stopped: BaseException | None = None   # set when the work-DB writer died: no further AWS calls
        self.outer_retries = outer_retries
        self.backoff = backoff if backoff is not None else float(os.environ.get("CMAP_BACKOFF", "0.25"))
        self.ledger: dict[str, Unit] = {}
        self.ledger_lock = threading.Lock()
        self.stats = EngineStats()
        self.inflight: dict[int, tuple] = {}    # thread id -> (start, service, operation, pages so far): the progress line
        self.robust = False                  # --robust: every principal is tried on every request
        self.known_denied: set[tuple] = set()   # (account, principal id, service, operation) that answered "denied"
        self.kill_after = kill_after         # tests: os._exit after N fresh commits (simulated crash)
        factory.client_hooks.insert(0, capture_hook)
        self._models = {}

    # ---- helpers
    def _op_model(self, service, op):
        k = (service, op)
        if k not in self._models:
            try:
                sm = _SM_CACHE.get(service)
                if sm is None:
                    sm = _SM_CACHE[service] = _model_session().get_service_model(service)
                self._models[k] = sm.operation_model(op)
            except Exception:  # noqa: BLE001
                self._models[k] = None
        return self._models[k]

    def protocol(self, service: str) -> str:
        try:
            sm = _SM_CACHE.get(service) or _model_session().get_service_model(service)
            _SM_CACHE[service] = sm
            p = sm.metadata.get("protocol", "other")
        except Exception:  # noqa: BLE001
            return "other"
        return p if p in ("json", "rest-json", "rest-xml", "query", "ec2", "smithy-rpc-v2-cbor") else "other"

    def iam_action(self, service: str, op: str) -> str:
        return model_iam_action(service, op)

    def sar_action(self, service: str, op: str) -> str:
        """IAM action from the Service Authorization Reference (notices.iam_action), cached."""
        k = (service, op)
        a = self._actions.get(k)
        if a is None:
            from .notices import iam_action
            a = self._actions[k] = iam_action(service, op)
        return a

    def _record(self, u: Unit) -> None:
        with self.ledger_lock:
            if u.ukey not in self.ledger:
                self.ledger[u.ukey] = u

    @staticmethod
    def _to_error(u_outcome, code, msg, http=None, rid=None) -> CallError:
        return CallError(outcome=u_outcome, code=code or "", message=msg or "", http_status=http, request_id=rid)

    def _result_of(self, u: Unit):
        if u.outcome == "ok":
            return u.body if u.body is not None else {}
        last = u.attempts[-1] if u.attempts else {}
        return self._to_error(u.outcome if u.outcome != "skipped" else "error", u.error_code, u.error_message,
                              last.get("http_status"), (last.get("request_ids") or [None])[0])

    # ---- the wrapper
    def execute(self, ctx, call: Call, collector=None):
        if self.stopped is not None:
            raise WriterDied(f"scan stopped: {self.stopped!r}")
        svc, op = call.service, call.op
        coll_name = getattr(collector, "name", None) or getattr(collector, "service", None) or "cloudmap"
        coll_ver = str(getattr(collector, "version", None) or "0.1.0")
        absent_codes = ABSENT_CODES | set(getattr(collector, "absent_codes", None) or ())
        api_region = call.region or ctx.region
        client_region = self.factory.global_region() if api_region == "global" else api_region
        om = self._op_model(svc, op)
        params_red = self.redactor.redact(_jsonable(dict(call.params or {})), svc, op,
                                          om.input_shape if om is not None else None)
        pcanon = canon_dumps(params_red)
        ukey = unit_key(ctx.account, api_region, svc, op, pcanon)
        try:
            ctx.current_ukey = ukey
        except AttributeError:
            pass
        bkey_op = (ctx.account, api_region, svc, op)
        bkey_svc = (ctx.account, api_region, svc)

        def mk(state, outcome, body=None, code=None, msg=None, attempts=(), pages=0, skip=None, cached=False, sha=None):
            return Unit(ukey=ukey, account_id=ctx.account, region=api_region, call_region=client_region, service=svc,
                        operation=op, params=pcanon, collector=coll_name, collector_version=coll_ver, state=state,
                        outcome=outcome, body_sha256=sha, error_code=code, error_message=msg, attempts=list(attempts),
                        pages=pages, absent=bool(outcome == "not_found" and code in absent_codes), skip_reason=skip,
                        from_cache=cached, body=body)

        # 1. memoised (resume / duplicate call)
        with self.ledger_lock:
            seen = self.ledger.get(ukey)
        if seen is not None:
            return self._result_of(seen)
        cached = self.queue.lookup(ukey)
        if cached is not None:
            u = mk(cached["state"], cached["outcome"], cached["body"], cached["error_code"], cached["error_message"],
                   cached["attempts"], cached["pages"], cached=True, sha=cached["body_sha256"])
            u.collector = cached["collector"]
            self._feed_breaker(bkey_op, bkey_svc, u, call)
            self._record(u)
            with self.stats.lock:
                self.stats.cached += 1
            budget = self._budget(ctx, call, api_region)
            if budget is not None and u.state == "done":
                self._charge(budget, u)
            return self._result_of(u)

        # 2. circuit breaker
        for bk in (bkey_svc, bkey_op):
            tripped = self.breaker.is_open(bk)
            if tripped:
                u = mk("skipped", tripped[0], code="CircuitOpen", msg=f"circuit open after {tripped[0]} ({tripped[1]})",
                       skip="circuit_open")
                self._record(u)
                with self.stats.lock:
                    self.stats.skipped += 1
                return self._to_error(tripped[0], "CircuitOpen", u.error_message)

        # 2b. SCP Region deny confirmed by a probe: not called (it would be denied)
        scp = self.scp
        if scp is not None:
            why = scp.denies(ctx.account, client_region, self.sar_action(svc, op))
            if why:
                u = mk("skipped", "denied", code="SCPDeniedRegion", msg=why, skip="scp_denied_region")
                self._record(u)
                with self.stats.lock:
                    self.stats.skipped += 1
                return self._to_error("denied", "SCPDeniedRegion", why)

        # 3. time budget
        if self.deadline is not None and self.clock() > self.deadline:
            u = mk("skipped", "skipped", code="BudgetExhausted", msg="not reached (time budget)", skip="budget_exhausted")
            self._record(u)
            with self.stats.lock:
                self.stats.skipped += 1
            return self._to_error("error", "BudgetExhausted", "not reached (time budget)")

        # 3b. source budget (CloudTrail pages / bytes, Cost Explorer requests): over budget, the source stops
        budget = self._budget(ctx, call, api_region)
        if budget is not None and not budget.allows():
            u = mk("skipped", "skipped", code="SourceOverBudget",
                   msg=f"not read ({budget.source} over its {budget.exhausted_by} budget)", skip="source_over_budget")
            self._record(u)
            with self.stats.lock:
                self.stats.skipped += 1
            return self._to_error("error", "SourceOverBudget", u.error_message)

        # 4. attempts per principal
        attempts = []
        final = None
        body = None
        boot = getattr(ctx, "include_bootstrap", False)
        cands = list(self.planner.reach(ctx.account, boot))
        skipped = []
        if not self.robust and len(cands) > 1:
            # several roles in one account (SSO): one already denied for this operation is not asked again while another
            # is left; when all were, the best ranked one still gets this exact request
            with self.ledger_lock:
                known = [(p, s) for p, s in cands if (ctx.account, p.id, svc, op) in self.known_denied]
            fresh = [c for c in cands if c not in known]
            skipped = [p.id for p, _ in known] if fresh else [p.id for p, _ in known[1:]]
            cands = fresh or known[:1]
        if not cands:
            dropped = self.planner.dropped_in(ctx.account) if hasattr(self.planner, "dropped_in") else []
            if not dropped:
                final = {"outcome": "denied", "code": "NoPrincipal",
                         "message": "no principal reaches this account", "http_status": None, "request_id": None,
                         "error_kind": "access_denied"}
            else:
                final = {"outcome": "error", "code": RENEWAL_FAILED, "http_status": None, "request_id": None,
                         "message": "not read: the session of every principal for this account could not be renewed ("
                                    + ", ".join(f"{pid}: {d['code']}" for pid, d in dropped) + ")",
                         "error_kind": "expired_token"}
        for principal, session in cands:
            att, body = self._attempt(principal, session, svc, op, dict(call.params or {}), call.paginate, client_region,
                                      ctx.account, api_region, om, budget)
            attempts.append(att)
            final = att
            if att["outcome"] == "denied":
                with self.ledger_lock:
                    self.known_denied.add((ctx.account, principal.id, svc, op))
                continue
            if att.get("error_kind") == "expired_token":      # not a denial: this principal's session is gone
                if att["error_code"] in (RENEWAL_FAILED, "ExpiredToken", "ExpiredTokenException") \
                        and hasattr(self.planner, "drop"):
                    self.planner.drop(ctx.account, principal.id, att["error_code"], att.get("error_message") or "")
                continue
            break
        outcome = final["outcome"] if attempts else final["outcome"]
        code = (final.get("error_code") if attempts else final["code"])
        msg = (final.get("error_message") if attempts else final["message"])
        pages = final.get("pages", 0) if attempts else 0
        if skipped:
            with self.stats.lock:
                self.stats.known_denied_skips += len(skipped)
            if outcome != "ok":
                msg = f"{msg or ''} (not asked, already denied for {op} in this account: {', '.join(skipped)}; " \
                      f"--robust asks every role)"
        red_body = None
        if outcome == "ok":
            raw = _jsonable(body)
            red_body = self.redactor.redact(raw, svc, op, om.output_shape if om is not None else None)
            if red_body is None:
                red_body = {}
            if self.secret_scan:
                final["secrets"] = secretscan.scan(raw, red_body)
        u = mk("done", outcome, red_body, code, self.redactor.redact_text(msg), attempts, pages)
        if budget is not None:
            self._charge(budget, u)
        try:
            self._commit(u, red_body)
        except WriterDied as e:
            self.stopped = e
            raise
        if red_body is not None:
            import hashlib
            u.body_sha256 = hashlib.sha256(canon_dumps(red_body).encode("utf-8", "surrogatepass")).hexdigest()
        self._feed_breaker(bkey_op, bkey_svc, u, call)
        self._record(u)
        with self.stats.lock:
            self.stats.executed += 1
            n = self.stats.executed
        if self.kill_after is not None and n >= self.kill_after:
            os._exit(137)   # simulated crash (tests): committed units survive, nothing else is flushed
        return self._result_of(u)

    def _commit(self, u: Unit, red_body) -> None:
        self.queue.commit_unit({"ukey": u.ukey, "account_id": u.account_id, "region": u.region, "call_region": u.call_region,
                                "service": u.service, "operation": u.operation, "params": u.params,
                                "collector": u.collector, "state": "done", "outcome": u.outcome, "body": red_body,
                                "error_code": u.error_code, "error_message": u.error_message,
                                "attempts": u.attempts, "pages": u.pages})

    def _budget(self, ctx, call, api_region):
        if self.budgets is None:
            return None
        src = self.budgets.source_for(call)
        return self.budgets.get(src, ctx.account, api_region) if src else None

    @staticmethod
    def _body_len(body) -> int:
        return len(canon_dumps(body).encode("utf-8", "surrogatepass")) if body is not None else 0

    CONNECT_CODES = ("EndpointConnectionError", "UnknownService", "ConnectTimeoutError")

    def _charge(self, budget, u: Unit) -> None:
        stopped = (u.attempts[-1].get("truncated") or "") if u.attempts else ""
        size = u.body["ContentLength"] if u.operation == "GetObject" and u.body else self._body_len(u.body)
        budget.charge(u.pages, size, max(1, u.pages),
                      stopped=stopped.removeprefix("budget:") if stopped.startswith("budget:") else None)

    def _feed_breaker(self, bkey_op, bkey_svc, u: Unit, call: Call):
        outcome, code = u.outcome, u.error_code or ""
        last = u.attempts[-1] if u.attempts else {}
        if last.get("error_kind") == "expired_token" or (
                call.params and outcome in ("unavailable", "error") and 400 <= (last.get("http_status") or 0) < 500):
            return        # about this session, or this one resource (a 4xx): says nothing about the operation
        if outcome == "opted_out":
            self.breaker.record(bkey_svc, "opted_out", code)
        elif code in self.CONNECT_CODES:
            self.breaker.open_now(bkey_svc, "unavailable", code)
        self.breaker.record(bkey_op, outcome, code)

    def _attempt(self, principal, session, svc, op, params, paginate, client_region, account, api_region, om,
                 budget=None):
        started = now_iso()
        t0 = time.monotonic()
        att = {"principal": principal.id, "started_at": started, "retries": 0, "request_ids": [], "pages": 0}
        body = None
        bucket = self.limiter.bucket(account, api_region, svc)
        for n in range(self.outer_retries + 1):
            _CAPTURE.pages = []
            self.inflight[threading.get_ident()] = (time.monotonic(), svc, op, _CAPTURE.pages)
            cut = None                      # why the last page was not reached
            size = 0

            def over(page) -> bool:
                nonlocal cut, size
                if budget is None:
                    return False
                size += self._body_len(_jsonable(page))
                why = budget.would_exhaust(len(_CAPTURE.pages), size)
                if why and next_token(page, om):
                    cut = f"budget:{why}"
                return bool(why)
            try:
                client = self.factory.client(session, principal.id, svc, client_region, account=account)
                bucket.acquire()
                pyname = xform_name(op)
                if paginate and client.can_paginate(pyname):
                    body = PageIterator.build_full_result(_Pages(client.get_paginator(pyname).paginate(**params), over))
                else:
                    page = body = getattr(client, pyname)(**params)
                    if op == "GetObject":           # a CloudTrail log (D7): reduced in memory, never stored raw
                        page = body = reduce_log(body, self.redactor)
                    seen = set()
                    while (tok := next_token(page, om)) and not over(page):
                        name, value = tok
                        if client.can_paginate(pyname) or name is None or value in seen:
                            cut = "repeated page token" if value in seen else "next page not requested"
                            break
                        seen.add(value)
                        bucket.acquire()
                        page = getattr(client, pyname)(**{**params, name: value})
                        merge_page(body, page)
                    if seen and not cut:            # the first page's token: random, and no longer true
                        body = {k: v for k, v in body.items() if not _TOKEN.fullmatch(k)}
                if (svc, op) == ("cloudtrail", "LookupEvents"):     # free-form request data: reduced, never stored raw
                    body = reduce_lookup(body, self.redactor)
                pages = list(_CAPTURE.pages)
                att.update(outcome="ok", error_code=None, error_message=None, error_kind=None,
                           http_status=(pages[-1]["http_status"] if pages else 200),
                           pages=max(1, len(pages)))
                if cut:
                    att["truncated"] = cut
                att["request_ids"] = [p["request_id"] for p in pages if p.get("request_id")]
                att["retries"] += sum(int(p.get("retries") or 0) for p in pages)
                bucket.on_success()
                break
            except Exception as e:  # noqa: BLE001  (never stop: everything becomes an outcome)
                c = classify_exception(e)
                pages = list(_CAPTURE.pages)
                att.update(outcome=c["outcome"], error_code=c["code"],
                           error_message=self.redactor.redact_text(c["message"]),
                           error_kind=c["error_kind"], http_status=c["http_status"], pages=len(pages))
                if c["request_id"]:
                    att["request_ids"] = [c["request_id"]]
                body = None
                if c["outcome"] == "throttled" and n < self.outer_retries:
                    bucket.on_throttle()
                    att["retries"] += 1
                    with self.stats.lock:
                        self.stats.throttled_retries += 1
                    time.sleep(self.backoff * (2 ** n))
                    continue
                if c["code"] in EXPIRED and n == 0:
                    att["retries"] += 1
                    continue
                break
            finally:
                _CAPTURE.pages = None
                self.inflight.pop(threading.get_ident(), None)
        att["duration_ms"] = int((time.monotonic() - t0) * 1000)
        return att, body


_SM_CACHE: dict = {}
_MS = []


def model_iam_action(service: str, op: str) -> str:
    """IAM action from the botocore model's signing name (s3control -> s3, sso-admin -> sso). The Service
    Authorization Reference mapping (engine/actions.py) is authoritative where it exists."""
    try:
        sm = _SM_CACHE.get(service) or _model_session().get_service_model(service)
        _SM_CACHE[service] = sm
        prefix = sm.signing_name or sm.endpoint_prefix or service
    except Exception:  # noqa: BLE001
        prefix = service
    if service == "s3control":
        prefix = "s3"
    if service == "sso-admin":
        prefix = "sso"
    return f"{prefix}:{op}"


def _model_session():
    if not _MS:
        from .sessions import new_session
        _MS.append(new_session())
    return _MS[0]
