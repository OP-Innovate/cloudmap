"""Sessions: botocore sessions per principal, AssumeRole with read-only session policies, renewal before expiry,
and hardened client creation (guard + offline switch on every client)."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import threading
import time

import botocore.session
from botocore.config import Config
from botocore.credentials import RefreshableCredentials

from .guard import Guard, harden_client

READONLY_POLICY_ARNS = ("arn:{partition}:iam::aws:policy/ReadOnlyAccess", "arn:{partition}:iam::aws:policy/SecurityAudit")
GLOBAL_REGION = {"aws": "us-east-1", "aws-cn": "cn-north-1", "aws-us-gov": "us-gov-west-1"}


def new_session(profile: str | None = None) -> botocore.session.Session:
    """A botocore session whose data loader uses only botocore's bundled models (never ~/.aws/models)."""
    from botocore.loaders import Loader
    s = botocore.session.Session(profile=profile) if profile else botocore.session.Session()
    s.register_component("data_loader", Loader(extra_search_paths=[Loader.BUILTIN_DATA_PATH],
                                               include_default_search_paths=False))
    return s


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso(ts) -> str:
    if isinstance(ts, dt.datetime):
        return ts.astimezone(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return str(ts)


def session_policy_arns(partition: str = "aws") -> list[dict]:
    return [{"arn": a.format(partition=partition)} for a in READONLY_POLICY_ARNS]


def session_policy_sha256(partition: str = "aws") -> str:
    return hashlib.sha256(json.dumps(session_policy_arns(partition), sort_keys=True, separators=(",", ":")).encode()).hexdigest()


class SessionFactory:
    """Creates hardened botocore sessions and clients. One instance per scan."""

    def __init__(self, guard: Guard, endpoint_url: str | None = None, partition: str = "aws",
                 max_attempts: int = 3, retry_mode: str = "standard", scan_tag: str = "cloudmap"):
        self.guard = guard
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

    def client(self, session, owner_id: str, service: str, region: str, account: str | None = None):
        key = (owner_id, id(session), service, region)
        with self.lock:
            c = self.clients.get(key)
            if c is None:
                c = session.create_client(service, region_name=region, endpoint_url=self.endpoint_url, config=self.config())
                harden_client(c, self.guard)
                for h in self.client_hooks:
                    h(c, account=account or self.caller_account or "", owner=owner_id)
                self.clients[key] = c
            return c

    def global_region(self) -> str:
        return GLOBAL_REGION.get(self.partition, "us-east-1")

    # ---- AssumeRole
    def assume(self, source_session, owner_id: str, role_arn: str, account: str, kind: str = "acct",
               external_id: str | None = None, session_policy: bool = True, duration: int = 3600):
        """Returns a botocore session whose credentials renew themselves by re-assuming (chained roles last 1h).
        Raises botocore ClientError on failure (the caller classifies it)."""
        self.guard.plan_assume([role_arn])
        src_acct = owner_id.split(":")[4] if owner_id.startswith("hub:arn:") else self.caller_account
        sts = self.client(source_session, owner_id, "sts", self.global_region(), account=src_acct)
        name = f"{self.scan_tag}"[:64]
        if len(name) < 2:
            name = "cloudmap"

        def fetch():
            self.assume_limit.acquire()          # 50/s across the scan (W1)
            kw = {"RoleArn": role_arn, "RoleSessionName": name, "DurationSeconds": duration}
            if session_policy:
                kw["PolicyArns"] = session_policy_arns(self.partition)
            if external_id:
                kw["ExternalId"] = external_id
            r = sts.assume_role(**kw)
            c = r["Credentials"]
            with self.lock:
                seq = self._seq.get(account, -1) + 1
                self._seq[account] = seq
                self.issued.append({"account_id": account, "seq": seq, "kind": kind, "role_arn": role_arn,
                                    "session_name": name, "access_key_id": c["AccessKeyId"], "issued_at": utcnow(),
                                    "expires_at": _iso(c["Expiration"]),
                                    "sts_endpoint": self.endpoint_url or f"sts.{self.global_region()}.amazonaws.com",
                                    "request_id": r.get("ResponseMetadata", {}).get("RequestId"),
                                    "session_policy_sha256": session_policy_sha256(self.partition) if session_policy else None})
            return {"access_key": c["AccessKeyId"], "secret_key": c["SecretAccessKey"], "token": c["SessionToken"],
                    "expiry_time": _iso(c["Expiration"])}

        md = fetch()
        creds = RefreshableCredentials.create_from_metadata(md, refresh_using=fetch, method="cloudmap-assume-role")
        s = new_session()
        s._credentials = creds   # botocore has no public setter for refreshable credentials
        return s
