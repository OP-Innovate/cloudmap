"""Access providers turn configuration into principals. A principal can open a botocore session for an account
(or say it cannot reach it). Together the principals form the pool the planner ranks per account."""
from __future__ import annotations

from dataclasses import dataclass, field

from botocore.exceptions import BotoCoreError, ClientError


class AccessFailure(Exception):
    """A principal could not open a session for an account. status/reason use access_path's vocabulary."""

    def __init__(self, status: str, code: str = "", message: str = "", reason: str | None = None):
        super().__init__(f"{status}: {code} {message}".strip())
        self.status, self.code, self.message, self.reason = status, code, message, reason


class RefusedCredentials(Exception):
    """Unusable input (root credentials, unnamed profile...): the CLI exits 2."""


def classify_assume_error(e: Exception) -> AccessFailure:
    if isinstance(e, AccessFailure):
        return e
    if isinstance(e, ClientError):
        err = e.response.get("Error", {})
        code, msg = err.get("Code", ""), err.get("Message", "")
        if code in ("AccessDenied", "AccessDeniedException"):
            return AccessFailure("denied", code, msg, "role_trust_denies")
        if code in ("NoSuchEntity",):
            return AccessFailure("no_role", code, msg)
        if code in ("ExpiredToken", "ExpiredTokenException"):
            return AccessFailure("expired", code, msg, "source_credentials_expired")
        if code in ("Throttling", "ThrottlingException", "RequestLimitExceeded"):
            return AccessFailure("throttled", code, msg)
        if code in ("RegionDisabledException",):
            return AccessFailure("error", code, msg, "sts_region_disabled")
        if code == "PackedPolicyTooLarge":
            return AccessFailure("error", code, msg, "session_token_too_large")
        return AccessFailure("error", code, msg)
    if isinstance(e, BotoCoreError):
        return AccessFailure("error", type(e).__name__, str(e))
    return AccessFailure("error", type(e).__name__, str(e))


@dataclass
class Principal:
    id: str                       # stable: "caller", "role:<arn>", "sso:<account>:<role>", "profile:<name>", ...
    kind: str                     # caller | role | roleset | hub | sso | profile | ambient
    method: str                   # access_path.method: hub | member_role | mgmt_role | standalone_role | caller | ...
    rank: int = 100               # lower is tried first
    client_side_only: bool = False   # no server-side session policy possible (SSO credentials, plain profiles)
    note: str = ""
    collect: bool = True          # False: bootstrap principal used for discovery only
    meta: dict = field(default_factory=dict)

    def role_arn(self, account: str) -> str:
        return ""

    def hint(self, account: str) -> bool | None:
        """Static reach hint: False = certainly not, True/None = try."""
        return None

    def open(self, account: str, factory):
        """Return a botocore session for `account`, or raise AccessFailure."""
        raise NotImplementedError

    def hop(self) -> int:
        return 2


class CallerPrincipal(Principal):
    """The caller's own credentials (env, instance role, named profile). Reaches only its own account."""

    def __init__(self, session, account: str, arn: str, id: str = "caller", kind: str = "caller", rank: int = 50,
                 collect: bool = True, client_side_only: bool = True):
        super().__init__(id=id, kind=kind, method="caller", rank=rank, collect=collect, client_side_only=client_side_only)
        self.session, self.account, self.arn = session, account, arn

    def hint(self, account):
        return account == self.account

    def open(self, account, factory):
        if account != self.account:
            raise AccessFailure("not_attempted", "", "caller credentials belong to another account")
        return self.session

    def hop(self):
        return 0


def caller_identity(factory, session, owner: str = "caller") -> dict:
    sts = factory.client(session, owner, "sts", factory.global_region())
    r = sts.get_caller_identity()
    return {"Account": r["Account"], "Arn": r["Arn"], "UserId": r.get("UserId")}


def refuse_root(arn: str) -> None:
    if arn.endswith(":root"):
        raise RefusedCredentials("root credentials are refused; use a role or a named profile")
