"""Sessions: botocore sessions per principal, AssumeRole with read-only session policies, renewal before expiry,
and hardened client creation (guard + offline switch on every client, bound to the account it acts in).

W1 batch 2:
  * SourceIdentity `cloudmap-<operator>-<run>` on every AssumeRole. A trust policy that does not allow
    sts:SetSourceIdentity answers AccessDenied: the call is retried once without it (sticky for that session's
    renewals) and recorded (`source_identity_events`, the issued row's `source_identity`). A missing tag never
    costs an account.
  * Renewal: botocore renews a role session when less than 15 minutes are left (about 45 minutes into a one-hour
    chained session); `time_fetcher` injects the clock (tests). A failed renewal raises SessionRenewalFailed (never a
    denial of the operation being signed), is recorded in `renewal_failures`, and every listener in
    `renewal_listeners` is told, so the planner moves that principal's remaining calls to the next principal. Later
    refreshes of a refused session fail at once, without calling AWS again; after a transient failure (network,
    throttling) the principal stays and the renewal is tried again."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import threading
import time

import botocore.session
from botocore.config import Config
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import ClientError

from .guard import Guard, harden_client

READONLY_POLICY_ARNS = ("arn:{partition}:iam::aws:policy/ReadOnlyAccess", "arn:{partition}:iam::aws:policy/SecurityAudit")
# D7: S3 decrypts an SSE-KMS trail's logs with the caller's permission, and ReadOnlyAccess has no kms:Decrypt. The
# session policy must leave room for exactly that: through S3, with CloudTrail's encryption context. It grants nothing.
VIA_S3 = ["s3.*.amazonaws.com", "s3.*.amazonaws.com.cn"]
TRAIL_CONTEXT = "kms:EncryptionContext:aws:cloudtrail:arn"
TRAIL_DECRYPT_POLICY = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "kms:Decrypt", "Resource": "*",
     "Condition": {"StringLike": {"kms:ViaService": VIA_S3}, "Null": {TRAIL_CONTEXT: "false"}}}]}, separators=(",", ":"))
GLOBAL_REGION = {"aws": "us-east-1", "aws-cn": "cn-north-1", "aws-us-gov": "us-gov-west-1"}


_LOADERS: dict = {}


def new_session(profile: str | None = None, extra_data_paths=()) -> botocore.session.Session:
    """A botocore session whose data loader uses only botocore's bundled models (never ~/.aws/models), plus explicit
    `extra_data_paths` that win over them (Tier B model loading; it never builds a client). One loader per set of paths
    is shared by every session: a loader per session re-parses the service models (MBs of JSON) for every account."""
    from botocore.loaders import Loader
    s = botocore.session.Session(profile=profile) if profile else botocore.session.Session()
    key = tuple(map(str, extra_data_paths))
    if key not in _LOADERS:
        _LOADERS[key] = Loader(extra_search_paths=[*key, Loader.BUILTIN_DATA_PATH], include_default_search_paths=False)
    s.register_component("data_loader", _LOADERS[key])
    return s


def configured_partition(profile: str | None = None, region: str | None = None) -> str:
    """Partition of the configured Region (AWS_DEFAULT_REGION or the profile's region, then AWS_REGION, then `region`,
    then the SSO profile's sso_region): the first call, sts:GetCallerIdentity, must already reach the credentials'
    partition. 'aws' when none is set."""
    try:
        from ..access.profile import sso_settings
        s = new_session(profile)
        # env keys win over a profile botocore was not given by name: its SSO Region then says nothing
        sso = None if os.environ.get("AWS_ACCESS_KEY_ID") and not profile else (sso_settings(s.full_config, s.profile or "default") or {}).get("region")
        return s.get_partition_for_region(s.get_config_variable("region") or os.environ.get("AWS_REGION") or region
                                          or sso or GLOBAL_REGION["aws"])
    except Exception:  # noqa: BLE001  (unknown profile or Region: the identity call reports it)
        return "aws"


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso(ts) -> str:
    if isinstance(ts, dt.datetime):
        return ts.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return str(ts)


class SessionRenewalFailed(Exception):
    """A role session could not be renewed. Raised from the credential refresh (botocore keeps the old credentials in
    the advisory window, and propagates this in the mandatory one); the engine never records it as a denial."""

    def __init__(self, account: str, role_arn: str, code: str, message: str = "",
                 final: bool = True):
        super().__init__(f"session renewal failed for {role_arn} in {account}: {code} {message}".strip())
        self.account, self.role_arn, self.code, self.message = account, role_arn, code, message
        self.final = final            # False: a transient failure, the session is renewed later


SOURCE_IDENTITY_DENIED = ("AccessDenied", "AccessDeniedException")
RENEWAL_FINAL = SOURCE_IDENTITY_DENIED + ("ExpiredToken", "ExpiredTokenException")   # trying again cannot succeed
RENEWAL_RETRY_S = 30.0         # after any other failure (network, throttling), STS is asked again this much later


_SI_BAD = re.compile(r"[^\w+=,.@-]")


def source_identity(operator: str | None, run: str) -> str:
    """`cloudmap-<operator>-<run>`, within STS limits (2-64 characters of [\\w+=,.@-])."""
    op = _SI_BAD.sub("-", (operator or "unknown").strip())[:40] or "unknown"
    rid = _SI_BAD.sub("", run)[:12]
    return f"cloudmap-{op}-{rid}"[:64]


def _now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def session_policy_arns(partition: str = "aws") -> list[dict]:
    return [{"arn": a.format(partition=partition)} for a in READONLY_POLICY_ARNS]


def session_policy_sha256(partition: str = "aws") -> str:
    return hashlib.sha256(json.dumps([session_policy_arns(partition), TRAIL_DECRYPT_POLICY], sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class SessionFactory:
    """Creates hardened botocore sessions and clients. One instance per scan."""

    def __init__(self, guard: Guard, endpoint_url: str | None = None, partition: str = "aws",
                 max_attempts: int = 3, retry_mode: str = "standard", scan_tag: str = "cloudmap",
                 source_identity: str | None = None, time_fetcher=None):
        self.guard = guard
        self.source_identity = source_identity    # sts SourceIdentity on every AssumeRole (None: not sent)
        self.time_fetcher = time_fetcher or _now   # aware datetime; tests inject a clock (renewal at ~45 minutes)
        self.source_identity_events: list[dict] = []   # AssumeRole retried without SourceIdentity
        self.si_status: dict[tuple, dict] = {}    # (account, role_arn) -> {"SourceIdentity": "set" | "dropped", ...}
        self.renewal_failures: list[dict] = []
        self.renewal_listeners: list = []         # callables(failure dict)
        self.endpoint_url = endpoint_url
        self.partition = partition
        self.retry_mode = retry_mode
        self.max_attempts = max_attempts
        self.scan_tag = scan_tag
        self.lock = threading.RLock()
        self.clients: dict[tuple, object] = {}
        self.issued: list[dict] = []          # access_session rows (AssumeRole issues and refreshes)
        self._seq: dict[str, int] = {}
        self.caller_account: str | None = None
        self.client_hooks: list = []          # callables(client): capture hooks, test chaos hooks (offline only)
        from .ratelimit import ASSUME_LIMIT
        self.assume_limit = ASSUME_LIMIT      # sts:AssumeRole token bucket shared by the whole scan

    def config(self) -> Config:
        return Config(retries={"mode": self.retry_mode, "max_attempts": self.max_attempts},
                      user_agent_appid="cloudmap-ro", user_agent_extra="cloudmap/0.1.0 read-only",
                      connect_timeout=10, read_timeout=60)

    def base_session(self, profile: str | None = None) -> botocore.session.Session:
        return new_session(profile)

    def static_session(self, ak: str, sk: str, token: str | None) -> botocore.session.Session:
        s = new_session()
        s.set_credentials(ak, sk, token)
        return s

    def refreshable_session(self, fetch, method: str) -> botocore.session.Session:
        """fetch() -> {access_key, secret_key, token, expiry_time}; called again before the credentials expire."""
        s = new_session()
        s._credentials = RefreshableCredentials.create_from_metadata(fetch(), refresh_using=fetch, method=method)
        s._credentials._time_fetcher = self.time_fetcher
        return s

    def client(self, session, owner_id: str, service: str, region: str, account: str | None = None):
        key = (owner_id, id(session), service, region)
        with self.lock:
            c = self.clients.get(key)
            if c is None:
                c = session.create_client(service, region_name=region, endpoint_url=self.endpoint_url, config=self.config())
                harden_client(c, self.guard, account=account or self.caller_account)   # per-account gates (RE index)
                for h in self.client_hooks:
                    h(c, account=account or self.caller_account or "", owner=owner_id)
                self.clients[key] = c
            return c

    def global_region(self) -> str:
        return GLOBAL_REGION.get(self.partition, "us-east-1")

    def note_source_identity_dropped(self, account: str, role_arn: str, kind: str, code: str, via: str = "") -> None:
        ev = {"account_id": account, "role_arn": role_arn, "kind": kind, "error_code": code}
        if via:
            ev["via"] = via
        with self.lock:
            self.source_identity_events.append(ev)
            self.si_status[(account, role_arn)] = {"SourceIdentity": "dropped", "error_code": code}

    # ---- AssumeRole
    def assume(self, source_session, owner_id: str, role_arn: str, account: str, kind: str = "acct",
               external_id: str | None = None, session_policy: bool = True, duration: int = 3600,
               with_source_identity: bool = True):
        """Returns a botocore session whose credentials renew themselves by re-assuming (chained roles last 1h).
        Raises botocore ClientError on failure (the caller classifies it)."""
        self.guard.plan_assume([role_arn])
        src_acct = owner_id.split(":")[4] if owner_id.startswith("hub:arn:") else self.caller_account
        sts = self.client(source_session, owner_id, "sts", self.global_region(), account=src_acct)
        name = f"{self.scan_tag}"[:64]
        if len(name) < 2:
            name = "cloudmap"
        state = {"si": bool(self.source_identity and with_source_identity), "renewals": 0, "failed": None, "retry_at": 0.0}

        def call(si: bool):
            self.assume_limit.acquire()          # 50/s across the scan (W1)
            kw = {"RoleArn": role_arn, "RoleSessionName": name, "DurationSeconds": duration}
            if session_policy:
                kw["PolicyArns"] = session_policy_arns(self.partition)
                kw["Policy"] = TRAIL_DECRYPT_POLICY
            if external_id:
                kw["ExternalId"] = external_id
            if si:
                kw["SourceIdentity"] = self.source_identity
            return sts.assume_role(**kw)

        def fetch():
            try:
                r = call(state["si"])
            except ClientError as e:
                code = (e.response.get("Error") or {}).get("Code", "")
                if not (state["si"] and code in SOURCE_IDENTITY_DENIED):
                    raise
                r = call(False)                  # trust without sts:SetSourceIdentity: retry once without it
                state["si"] = False
                self.note_source_identity_dropped(account, role_arn, kind, code)
            c = r["Credentials"]
            with self.lock:
                if state["si"]:
                    self.si_status.setdefault((account, role_arn), {"SourceIdentity": "set"})
                seq = self._seq.get(account, -1) + 1
                self._seq[account] = seq
                self.issued.append({"account_id": account, "seq": seq, "kind": kind, "role_arn": role_arn,
                                    "session_name": name, "access_key_id": c["AccessKeyId"], "issued_at": utcnow(),
                                    "expires_at": _iso(c["Expiration"]),
                                    "sts_endpoint": self.endpoint_url or sts.meta.endpoint_url.split("://", 1)[-1],
                                    "request_id": r.get("ResponseMetadata", {}).get("RequestId"),
                                    "session_policy_sha256": session_policy_sha256(self.partition) if session_policy else None,
                                    "source_identity": "set" if state["si"] else ("dropped" if self.source_identity
                                                                                   else None),
                                    "renewal": state["renewals"]})
            return {"access_key": c["AccessKeyId"], "secret_key": c["SecretAccessKey"], "token": c["SessionToken"],
                    "expiry_time": _iso(c["Expiration"])}

        def renew():
            if state["failed"] is not None and (state["failed"].final or time.monotonic() < state["retry_at"]):
                # never storm STS: a refused session stays failed
                raise state["failed"]
            state["renewals"] += 1
            try:
                md = fetch()
                state["failed"] = None
                return md
            except Exception as e:  # noqa: BLE001  (any failure: the session cannot be renewed)
                code, msg = type(e).__name__, str(e)[:300]
                if isinstance(e, ClientError):
                    err = e.response.get("Error") or {}
                    code, msg = err.get("Code") or code, (err.get("Message") or "")[:300]
                elif isinstance(e, SessionRenewalFailed):
                    code, msg = e.code, e.message
                final = e.final if isinstance(e, SessionRenewalFailed) else code in RENEWAL_FINAL
                fail = SessionRenewalFailed(account, role_arn, code, msg, final)
                state["failed"], state["retry_at"] = fail, time.monotonic() + RENEWAL_RETRY_S
                if not final:
                    raise fail from None
                rec = {"account_id": account, "role_arn": role_arn, "kind": kind, "owner": owner_id,
                       "error_code": code, "error_message": msg, "renewal": state["renewals"]}
                with self.lock:
                    self.renewal_failures.append(rec)
                    listeners = list(self.renewal_listeners)
                for fn in listeners:
                    try:
                        fn(rec)
                    except Exception:  # noqa: BLE001  (a listener never breaks signing)
                        pass
                raise fail from None

        md = fetch()
        creds = RefreshableCredentials(access_key=md["access_key"], secret_key=md["secret_key"], token=md["token"],
                                       expiry_time=RefreshableCredentials._expiry_datetime(md["expiry_time"]),
                                       refresh_using=renew, method="cloudmap-assume-role",
                                       time_fetcher=self.time_fetcher)
        s = new_session()
        s._credentials = creds   # botocore has no public setter for refreshable credentials
        return s
