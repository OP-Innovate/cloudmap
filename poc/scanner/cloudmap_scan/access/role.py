"""role: one role ARN, assumed from the source credentials with the read-only session policy."""
from __future__ import annotations

from .base import AccessFailure, Principal, classify_assume_error


class RolePrincipal(Principal):
    def __init__(self, source_session, arn: str, external_id: str | None = None, rank: int = 10,
                 method: str | None = None, id: str | None = None, kind: str = "role"):
        self.arn_ = arn
        self.account = arn.split(":")[4]
        super().__init__(id=id or f"role:{arn}", kind=kind, method=method or "member_role", rank=rank)
        self.source, self.external_id = source_session, external_id
        self._sessions = {}

    def role_arn(self, account):
        return self.arn_

    def hint(self, account):
        return account == self.account

    def open(self, account, factory):
        if account != self.account:
            raise AccessFailure("not_attempted", "", "role belongs to another account")
        if account not in self._sessions:
            try:
                self._sessions[account] = factory.assume(self.source, "source", self.arn_, account,
                                                         kind="acct", external_id=self.external_id)
            except Exception as e:  # noqa: BLE001
                raise classify_assume_error(e) from None
        return self._sessions[account]
