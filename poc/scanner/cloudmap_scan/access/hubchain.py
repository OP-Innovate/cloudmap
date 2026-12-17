"""hub-chain: source credentials -> hub role (e.g. in the audit account) -> spoke role name in every account.
Role chaining caps sessions at one hour; the session factory renews each hop before expiry."""
from __future__ import annotations

from .base import AccessFailure, Principal, classify_assume_error


class HubChainPrincipal(Principal):
    def __init__(self, source_session, hub_arn: str, spoke_role: str, partition: str = "aws",
                 external_id: str | None = None, rank: int = 10):
        super().__init__(id=f"hub:{hub_arn}>{spoke_role}", kind="hub", method="hub", rank=rank)
        self.source, self.hub_arn, self.spoke_role = source_session, hub_arn, spoke_role
        self.hub_account = hub_arn.split(":")[4]
        self.partition, self.external_id = partition, external_id
        self._hub = None
        self.hub_failure: AccessFailure | None = None
        self._sessions = {}

    def role_arn(self, account):
        if "/" in self.spoke_role or self.spoke_role.startswith("arn:"):
            return self.spoke_role.replace("{account}", account)
        return f"arn:{self.partition}:iam::{account}:role/{self.spoke_role}"

    def hub_session(self, factory):
        if self._hub is None and self.hub_failure is None:
            try:
                self._hub = factory.assume(self.source, "source", self.hub_arn, self.hub_account, kind="hub",
                                           external_id=self.external_id, session_policy=False)
            except Exception as e:  # noqa: BLE001
                self.hub_failure = classify_assume_error(e)
        if self.hub_failure:
            raise self.hub_failure
        return self._hub

    def open(self, account, factory):
        if account not in self._sessions:
            hub = self.hub_session(factory)
            try:
                self._sessions[account] = factory.assume(hub, f"hub:{self.hub_arn}", self.role_arn(account), account,
                                                         kind="acct")
            except Exception as e:  # noqa: BLE001
                raise classify_assume_error(e) from None
        return self._sessions[account]
