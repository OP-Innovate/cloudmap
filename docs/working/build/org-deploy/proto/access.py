"""Prototype of cloudmap/scan/access.py (access plan, LZ-6) and the SessionBroker part of scan/session.py (LZ-7)."""
from __future__ import annotations

import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import boto3
from botocore.credentials import RefreshableCredentials
from botocore.exceptions import ClientError
from botocore.session import get_session

from names import session_name

# ---- AssumeRole failure classification (AWS access-denied message format, IAM troubleshooting guide) -------------
_POLICY_TYPE = re.compile(
    r"(?:with an explicit deny in (?:a|an|the) (?P<etype>service control|resource control|identity-based|"
    r"resource-based|session|permissions boundary|VPC endpoint|role trust) policy(?:: (?P<arn>arn:\S+))?)|"
    r"(?:because no (?P<itype>service control|resource control|identity-based|resource-based|session|"
    r"permissions boundary|VPC endpoint|role trust) policy allows)")


def classify_assume_error(err: ClientError) -> tuple[str, str | None, str | None]:
    """Map an AssumeRole failure to (status, policy_type, policy_arn). Never returns 'empty' or 'ok'."""
    code = err.response.get("Error", {}).get("Code", "")
    msg = err.response.get("Error", {}).get("Message", "")
    if code in ("ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "RequestExpired"):
        return "source_credentials_expired", None, None          # never classified as denied
    if code == "RegionDisabledException":
        return "sts_region_disabled", None, None
    if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
        return "throttled", None, None
    if code == "PackedPolicyTooLarge":
        return "session_token_too_large", None, None
    if code != "AccessDenied":
        return "error", None, None
    m = _POLICY_TYPE.search(msg)
    if not m:
        return "no_role_or_trust_mismatch", None, None             # AWS does not reveal whether the role exists
    ptype = m.group("etype") or m.group("itype")
    arn = m.group("arn")
    status = {
        "service control": "hub_scp_blocks_assume",
        "resource control": "member_rcp_blocks_assume",
        "identity-based": "hub_policy_missing_target",
        "role trust": "no_role_or_trust_mismatch",
        "permissions boundary": "hub_boundary_blocks_assume",
        "session": "session_policy_blocks_assume",
        "VPC endpoint": "vpce_policy_blocks_assume",
        "resource-based": "no_role_or_trust_mismatch",
    }[ptype]
    return status, ptype, arn


@dataclass
class AccessPath:
    account_id: str
    role_arn: str
    method: str                        # member_role | mgmt_role | hub_self | standalone_direct | bootstrap_fallback
    account_state: str = "ACTIVE"
    status: str = "planned"            # ok | planned | skipped_* | <classify_assume_error status>
    deny_policy_type: str | None = None
    deny_policy_arn: str | None = None
    stackset_instance: str | None = None   # CURRENT/OUTDATED/INOPERABLE + detailed status, from the mgmt role
    template_version: str | None = None    # role tag cloudmap:template-version
    trust_sha256: str | None = None
    session_policy_sha256: str | None = None
    attempts: list = field(default_factory=list)


def plan_access(accounts: list[dict], ctx, skip: set[str] = frozenset(), allow_bootstrap: bool = False) -> list[AccessPath]:
    """accounts: rows from ListAccounts (+parent path). Management account gets the mgmt role; others the member role."""
    plan = []
    for a in sorted(accounts, key=lambda r: r["Id"]):
        aid, state = a["Id"], a.get("State", a.get("Status", "ACTIVE"))
        if aid == ctx.management_account:
            p = AccessPath(aid, ctx.role_arn(aid, ctx.mgmt_role), "mgmt_role", state)
        elif aid == ctx.hub_account:
            p = AccessPath(aid, ctx.role_arn(aid, ctx.member_role), "hub_self", state)
        else:
            p = AccessPath(aid, ctx.role_arn(aid, ctx.member_role), "member_role", state)
        if state in ("SUSPENDED", "CLOSED", "PENDING_CLOSURE"):
            p.status = f"skipped_{state.lower()}"
        elif aid in skip:
            p.status = "skipped_by_config"
        plan.append(p)
    return plan


class SessionBroker:
    """One refreshable credential object per account (thread-safe in botocore), one boto3 Session per thread+account.

    Chained sessions are capped at 1 hour, so every session is requested for 3600 s and refreshed by botocore's
    advisory (15 min) / mandatory (10 min) windows, i.e. at about 45 minutes.
    """

    def __init__(self, source: boto3.Session, ctx, run: str, source_identity: str, tags: list[dict],
                 region: str, clock=lambda: datetime.now(timezone.utc)):
        self.source, self.ctx, self.run = source, ctx, run
        self.source_identity, self.tags, self.region, self.clock = source_identity, tags, region, clock
        self._creds: dict[str, RefreshableCredentials] = {}
        self._lock = threading.Lock()
        self._local = threading.local()
        self.assume_log: list[dict] = []
        self._hub = self._refreshable("hub", self.ctx.hub_account, self.ctx.hub_arn, parent=None)

    def _sts(self, parent):
        if parent is None:
            return self.source.client("sts", region_name=self.region)
        bs = get_session()
        bs._credentials = parent
        return boto3.Session(botocore_session=bs).client("sts", region_name=self.region)

    def _refreshable(self, kind: str, account: str, role_arn: str, parent):
        def fetch():
            kwargs = dict(RoleArn=role_arn, RoleSessionName=session_name(kind, account, self.run),
                          DurationSeconds=3600, Tags=self.tags)
            if parent is None:
                kwargs["SourceIdentity"] = self.source_identity   # set once at the first hop; inherited afterwards
            resp = self._sts(parent).assume_role(**kwargs)
            c = resp["Credentials"]
            self.assume_log.append({"account": account, "role": role_arn, "at": self.clock().isoformat(),
                                    "expires": c["Expiration"].isoformat() if hasattr(c["Expiration"], "isoformat")
                                    else str(c["Expiration"])})
            exp = c["Expiration"]
            if isinstance(exp, str):
                exp = datetime.fromisoformat(exp.replace("Z", "+00:00"))
            return {"access_key": c["AccessKeyId"], "secret_key": c["SecretAccessKey"],
                    "token": c["SessionToken"], "expiry_time": exp.isoformat()}

        md = fetch()
        rc = RefreshableCredentials.create_from_metadata(md, fetch, method=f"cloudmap-{kind}")
        rc._time_fetcher = self.clock          # fake clock in tests
        return rc

    def credentials(self, account: str, role_arn: str) -> RefreshableCredentials:
        with self._lock:
            if account not in self._creds:
                self._creds[account] = self._refreshable("acct", account, role_arn, parent=self._hub)
            return self._creds[account]

    def session(self, account: str, role_arn: str) -> boto3.Session:
        cache = getattr(self._local, "cache", None)
        if cache is None:
            cache = self._local.cache = {}
        if account not in cache:
            bs = get_session()
            bs._credentials = self.credentials(account, role_arn)
            # real tool: register the read-only guard + capture hooks on bs here (before-call / after-call)
            cache[account] = boto3.Session(botocore_session=bs, region_name=self.region)
        return cache[account]
