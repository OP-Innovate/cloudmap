"""role-set: an ARN template expanded over the discovered accounts, plus an explicit list of extra roles."""
from __future__ import annotations

from .base import Principal, classify_assume_error


class RoleSetPrincipal(Principal):
    def __init__(self, source_session, template: str, partition: str = "aws", external_id: str | None = None,
                 rank: int = 10, management_account: str | None = None):
        super().__init__(id=f"roleset:{template}", kind="roleset", method="member_role", rank=rank)
        self.source, self.template, self.partition, self.external_id = source_session, template, partition, external_id
        self.management_account = management_account
        self._sessions = {}

    def role_arn(self, account):
        return self.template.replace("{account}", account).replace("{partition}", self.partition)

    def hint(self, account):
        return None

    def open(self, account, factory):
        if account not in self._sessions:
            try:
                kind = "mgmt" if account == self.management_account else "acct"
                self._sessions[account] = factory.assume(self.source, "source", self.role_arn(account), account,
                                                         kind=kind, external_id=self.external_id)
            except Exception as e:  # noqa: BLE001
                raise classify_assume_error(e) from None
        return self._sessions[account]


def explicit_roles(source_session, arns, rank: int = 20):
    from .role import RolePrincipal
    return [RolePrincipal(source_session, a, rank=rank + i) for i, a in enumerate(arns)]
