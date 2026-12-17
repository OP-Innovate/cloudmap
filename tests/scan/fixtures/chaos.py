"""Fault injection for scanner tests: botocore `before-call` hooks that fail chosen calls, plus a kill switch.

HOW THE CORE ENGINE USES IT (contract with engine/sessions.py)
-------------------------------------------------------------
Every time the engine's session factory creates a boto3 Session (or a client) for an account, it calls

    from fixtures import chaos
    chaos.maybe_attach(session_or_client, account="222200000005")   # no-op unless CMAP_CHAOS / CMAP_CHAOS_KILL_AFTER set

Register it AFTER the offline switch and the read-only guard (those raise in before-call; chaos returns a
response, which short-circuits handlers registered after it). Region and service come from the request.

Environment
    CMAP_CHAOS=path/to/rules.json   rules (format below); loaded once per process
    CMAP_CHAOS_KILL_AFTER=N         let N API calls through (across all attached sessions), kill on call N+1
    CMAP_CHAOS_KILL_MODE=sigkill|exit|raise   default sigkill (os.kill SIGKILL); exit = os._exit(137);
                                    raise = raise ChaosKill (a BaseException) for in-process tests
    CMAP_CHAOS_LOG=path.jsonl       optional: append one JSON line per injected fault / kill

rules.json
    {"rules": [
       {"account": "222200000005", "region": "*", "service": "ec2", "op": "DescribeInstances",
        "error": "AccessDenied", "times": 2},
       {"account": "222200000007", "service": "sts", "op": "AssumeRole", "error": "AccessDenied", "times": null}
    ], "kill_after": null}
  * account / region / service / op: exact value or "*" (default "*"). service is the botocore service name
    (ec2, elbv2, sso-admin, ...); the endpoint prefix and signing name also match.
  * For sts:AssumeRole (and AssumeRoleWithWebIdentity/SAML) `account` matches the TARGET account in the
    RoleArn parameter, so "make account X unreachable" is one rule. attach() captures RoleArn from the API
    params in a before-parameter-build.sts.* hook (stored in the request context); the serialized body and
    API params passed in by a caller are fallbacks. Use "caller_account" to match on the
    caller's account instead (any op).
  * error: AccessDenied | Throttling | OptInRequired | SubscriptionRequired (aliases below); optional "code",
    "message", "status" override the wire values (e.g. code "UnauthorizedOperation" for ec2).
  * times: how many matching calls fail; null / omitted / -1 = every matching call. First matching rule with
    times left wins. Injected faults are returned before signing / sending, so botocore never retries them.
  * param (optional): the rule matches only when the request carries this API parameter, e.g. "SourceIdentity"
    on sts:AssumeRole (a trust policy without sts:SetSourceIdentity). Parameter names are captured at
    before-parameter-build (any service); the serialized body is the fallback.

Python API: Chaos(rules, kill_after=None, kill_mode="raise"); chaos.attach(session_or_client, account);
chaos.fired (list of dicts); install(chaos) makes it the process-wide injector used by maybe_attach.
"""
from __future__ import annotations

import json
import os
import signal
import threading
from dataclasses import dataclass, field

from botocore.awsrequest import AWSResponse

ERRORS = {   # error -> (code, http status, message)
    "AccessDenied": ("AccessDenied", 403, "User is not authorized to perform this operation (cmap chaos)"),
    "Throttling": ("Throttling", 400, "Rate exceeded (cmap chaos)"),
    "OptInRequired": ("OptInRequired", 403, "You are not subscribed to this service / region (cmap chaos)"),
    "SubscriptionRequired": ("SubscriptionRequiredException", 400, "The AWS Access Key Id needs a subscription for the service (cmap chaos)"),
}
ASSUME_OPS = ("AssumeRole", "AssumeRoleWithWebIdentity", "AssumeRoleWithSAML")


class ChaosKill(BaseException):
    """Raised on the kill-after call when kill_mode == 'raise' (BaseException so `except Exception` won't eat it)."""


@dataclass
class Rule:
    account: str = "*"
    region: str = "*"
    service: str = "*"
    op: str = "*"
    error: str = "AccessDenied"
    times: int | None = None
    caller_account: str = "*"
    code: str | None = None
    message: str | None = None
    status: int | None = None
    param: str | None = None
    fired: int = 0

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        unknown = set(d) - {"account", "region", "service", "op", "error", "times", "caller_account", "code",
                            "message", "status", "param"}
        if unknown:
            raise ValueError(f"chaos rule: unknown keys {sorted(unknown)}")
        if d.get("error", "AccessDenied") not in ERRORS and not d.get("code"):
            raise ValueError(f"chaos rule: error must be one of {sorted(ERRORS)} (or give 'code')")
        t = d.get("times")
        return cls(**{k: v for k, v in d.items() if k != "times"}, times=None if t is None or t < 0 else int(t))

    def left(self) -> bool:
        return self.times is None or self.fired < self.times

    def wire(self) -> tuple[str, int, str]:
        code, status, msg = ERRORS.get(self.error, (self.error, 400, "cmap chaos"))
        return self.code or code, self.status or status, self.message or msg


CTX_KEY = "cmap_chaos_role_arn"
CTX_PARAMS = "cmap_chaos_param_names"


def _capture_role_arn(params=None, context=None, **_):
    """before-parameter-build.sts.*: API params are available here; stash RoleArn in the request context,
    which botocore passes on to before-call."""
    if isinstance(params, dict) and isinstance(context, dict) and params.get("RoleArn"):
        context[CTX_KEY] = str(params["RoleArn"])


def _capture_param_names(params=None, context=None, **_):
    """before-parameter-build.*.*: the API parameter names of the request (for rules with `param`)."""
    if isinstance(params, dict) and isinstance(context, dict):
        context[CTX_PARAMS] = sorted(params)


def register_param_capture(events) -> None:
    """Register the RoleArn and parameter-name captures on an event emitter (idempotent). attach() does this; an
    engine that registers its own before-call handler can call it on client.meta.events too."""
    events.register("before-parameter-build.sts.*", _capture_role_arn, unique_id="cmap-chaos-capture-rolearn")
    events.register("before-parameter-build.*.*", _capture_param_names, unique_id="cmap-chaos-capture-params")


def _has_param(name: str, context, request_dict) -> bool:
    if isinstance(context, dict) and CTX_PARAMS in context:
        return name in context[CTX_PARAMS]
    body = request_dict.get("body") if isinstance(request_dict, dict) else None
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if isinstance(body, str):
        from urllib.parse import parse_qs
        body = {k: v[0] for k, v in parse_qs(body).items()}
    if isinstance(body, dict):
        return name in body
    return isinstance(request_dict, dict) and name in request_dict


def _role_arn(request_dict) -> str:
    """RoleArn from before-call's (already serialized) request dict: sts is a query protocol, so the body is
    a dict or an urlencoded string."""
    if not isinstance(request_dict, dict):
        return ""
    body = request_dict.get("body")
    if isinstance(body, (bytes, bytearray)):
        body = body.decode("utf-8", "replace")
    if isinstance(body, str):
        from urllib.parse import parse_qs
        body = {k: v[0] for k, v in parse_qs(body).items()}
    if isinstance(body, dict):
        return str(body.get("RoleArn", ""))
    return str(request_dict.get("RoleArn", ""))


def _m(pattern: str, *values) -> bool:
    return pattern == "*" or pattern in values


@dataclass
class Chaos:
    rules: list[Rule] = field(default_factory=list)
    kill_after: int | None = None
    kill_mode: str = "raise"
    log_path: str | None = None
    calls: int = 0
    fired: list = field(default_factory=list)

    def __post_init__(self):
        self.rules = [r if isinstance(r, Rule) else Rule.from_dict(r) for r in self.rules]
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, path: str, **kw) -> "Chaos":
        with open(path) as f:
            d = json.load(f)
        if isinstance(d, list):
            d = {"rules": d}
        return cls(rules=d.get("rules", []), kill_after=d.get("kill_after"), **kw)

    # ---------------------------------------------------------------- hook
    def attach(self, target, account: str) -> None:
        """target: a boto3 Session, a botocore Session or a client. Clients created from a session after
        this call inherit the handler. `account` is the account the credentials belong to."""
        events = getattr(getattr(target, "meta", None), "events", None)       # client
        if events is None:
            events = getattr(target, "events", None)                          # boto3 Session
        if events is None and hasattr(target, "get_component"):
            events = target.get_component("event_emitter")                    # botocore Session
        if events is None:
            raise TypeError(f"chaos.attach: cannot find an event emitter on {type(target).__name__}")
        register_param_capture(events)
        handler = lambda **kw: self._before_call(account, **kw)  # noqa: E731
        handler.__name__ = f"cmap_chaos_{account}"
        events.register("before-call.*.*", handler, unique_id=f"cmap-chaos-{id(self)}-{account}")

    def _before_call(self, account: str, model=None, params=None, request_signer=None, context=None, **_):
        sm = model.service_model
        services = {sm.service_name, sm.endpoint_prefix, sm.signing_name}
        op = model.name
        region = getattr(request_signer, "_region_name", None) or "*"
        target = account
        if op in ASSUME_OPS:
            # 1) API-level RoleArn captured at before-parameter-build (works from the event hook alone);
            # 2) fallbacks: the serialized request body, or API params handed in by a caller (core workaround)
            arn = (context or {}).get(CTX_KEY) if isinstance(context, dict) else None
            arn = arn or _role_arn(params)
            if arn.count(":") >= 4:
                target = arn.split(":")[4]
        with self._lock:
            self.calls += 1
            n = self.calls
            if self.kill_after is not None and n > self.kill_after:
                self._log({"event": "kill", "call": n, "account": account, "region": region, "service": sm.service_name, "op": op})
                self._kill()
            for i, r in enumerate(self.rules):
                if not r.left():
                    continue
                if (_m(r.account, target) and _m(r.caller_account, account) and _m(r.region, region)
                        and (r.service == "*" or r.service in services) and _m(r.op, op)
                        and (r.param is None or _has_param(r.param, context, params))):
                    r.fired += 1
                    code, status, msg = r.wire()
                    ev = {"event": "fault", "rule": i, "account": target, "caller_account": account, "region": region,
                          "service": sm.service_name, "op": op, "code": code, "call": n}
                    self.fired.append(ev)
                    self._log(ev)
                    return self._response(code, status, msg)
        return None

    @staticmethod
    def _response(code: str, status: int, msg: str):
        http = AWSResponse("https://cmap-chaos.invalid/", status, {"x-amzn-requestid": "cmap-chaos"}, None)
        parsed = {"Error": {"Code": code, "Message": msg},
                  "ResponseMetadata": {"HTTPStatusCode": status, "RequestId": "cmap-chaos", "HTTPHeaders": {}}}
        return http, parsed

    def _log(self, ev: dict) -> None:
        if self.log_path:
            with open(self.log_path, "a") as f:
                f.write(json.dumps(ev, sort_keys=True) + "\n")

    def _kill(self) -> None:
        if self.kill_mode == "raise":
            raise ChaosKill(f"cmap chaos: killed after {self.kill_after} calls")
        if self.kill_mode == "exit":
            os._exit(137)
        os.kill(os.getpid(), signal.SIGKILL)

    def summary(self) -> dict:
        return {"calls": self.calls, "faults": len(self.fired), "per_rule": [r.fired for r in self.rules]}


# ---------------------------------------------------------------- process-wide injector (env driven)
_INSTALLED: Chaos | None = None
_LOADED = False
_GLOBAL_LOCK = threading.Lock()


def install(c: Chaos | None) -> None:
    """Make `c` the process-wide injector (None removes it). Overrides the environment."""
    global _INSTALLED, _LOADED
    with _GLOBAL_LOCK:
        _INSTALLED, _LOADED = c, True


def from_env() -> Chaos | None:
    path = os.environ.get("CMAP_CHAOS")
    kill = os.environ.get("CMAP_CHAOS_KILL_AFTER")
    if not path and not kill:
        return None
    kw = {"kill_mode": os.environ.get("CMAP_CHAOS_KILL_MODE", "sigkill"), "log_path": os.environ.get("CMAP_CHAOS_LOG")}
    c = Chaos.from_file(path, **kw) if path else Chaos(**kw)
    if kill:
        c.kill_after = int(kill)
    return c


def get() -> Chaos | None:
    global _INSTALLED, _LOADED
    with _GLOBAL_LOCK:
        if not _LOADED:
            _INSTALLED, _LOADED = from_env(), True
        return _INSTALLED


def maybe_attach(target, account: str) -> Chaos | None:
    """The engine's hook: attach the process-wide injector to a new session/client, if there is one."""
    c = get()
    if c is not None:
        c.attach(target, account)
    return c


def reset() -> None:
    """Forget the process-wide injector; the next get() re-reads the environment (tests)."""
    global _INSTALLED, _LOADED
    with _GLOBAL_LOCK:
        _INSTALLED, _LOADED = None, False
