"""hub-chain: source credentials -> hub role (e.g. in the audit account) -> spoke role name in every account.
Role chaining caps sessions at one hour; the session factory renews each hop before expiry.

SourceIdentity (W1 item 7) set on the hub session is carried into every spoke session of the chain, so a spoke whose
trust policy does not allow sts:SetSourceIdentity refuses the chained AssumeRole even when the parameter is left out.
That spoke is retried once through a plain hub session (assumed without SourceIdentity), and the drop is recorded:
a missing tag never costs an account."""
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
        self._hub_plain = None
        self.hub_plain_failure: AccessFailure | None = None
        self._sessions = {}

    def role_arn(self, account):
        if "/" in self.spoke_role or self.spoke_role.startswith("arn:"):
            return self.spoke_role.replace("{account}", account)
        return f"arn:{self.partition}:iam::{account}:role/{self.spoke_role}"

    def hub_session(self, factory, plain: bool = False):
        if plain:
            if self._hub_plain is None and self.hub_plain_failure is None:
                try:
                    self._hub_plain = factory.assume(self.source, "source", self.hub_arn, self.hub_account, kind="hub",
                                                     external_id=self.external_id, session_policy=False,
                                                     with_source_identity=False)
                except Exception as e:  # noqa: BLE001
                    self.hub_plain_failure = classify_assume_error(e)
            if self.hub_plain_failure:
                raise self.hub_plain_failure
            return self._hub_plain
        if self._hub is None and self.hub_failure is None:
            try:
                self._hub = factory.assume(self.source, "source", self.hub_arn, self.hub_account, kind="hub",
                                           external_id=self.external_id, session_policy=False)
            except Exception as e:  # noqa: BLE001
                self.hub_failure = classify_assume_error(e)
        if self.hub_failure:
            raise self.hub_failure
        return self._hub

    def _hub_carries_source_identity(self, factory) -> bool:
        st = getattr(factory, "si_status", {}).get((self.hub_account, self.hub_arn)) or {}
        return bool(getattr(factory, "source_identity", None)) and st.get("SourceIdentity") == "set"

    def open(self, account, factory):
        if account not in self._sessions:
            hub = self.hub_session(factory)
            arn = self.role_arn(account)
            try:
                self._sessions[account] = factory.assume(hub, f"hub:{self.hub_arn}", arn, account, kind="acct")
            except Exception as e:  # noqa: BLE001
                f = classify_assume_error(e)
                if f.status != "denied" or not self._hub_carries_source_identity(factory):
                    raise f from None
                plain = self.hub_session(factory, plain=True)      # raises the hub's own failure, if any
                try:
                    self._sessions[account] = factory.assume(plain, f"hub:{self.hub_arn}", arn, account, kind="acct",
                                                             with_source_identity=False)
                except Exception as e2:  # noqa: BLE001
                    raise classify_assume_error(e2) from None
                factory.note_source_identity_dropped(account, arn, "acct", f.code or "AccessDenied",
                                                     via="plain hub session (SourceIdentity carried by the chain)")
        return self._sessions[account]
