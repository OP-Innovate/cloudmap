"""sso (IAM Identity Center): token from the AWS CLI SSO cache, or the device-authorisation flow (sso-oidc);
sso:ListAccounts + ListAccountRoles list every account x permission set; GetRoleCredentials per pair.

GetRoleCredentials credentials cannot carry a session policy. Each principal therefore first tries to chain into the
read-only role (cloudmap-readonly, or --role-template) with the session policy. When that is refused it keeps the SSO
credentials and stays client_side_only: the read-only guard is the only enforcement and the scan banner says so. The
permission set's own role is not tried: AWS owns its trust policy, which admits only the SAML provider."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import time
from pathlib import Path

from botocore.exceptions import ClientError

from ..engine.sessions import SessionRenewalFailed
from .base import AccessFailure, Principal, classify_assume_error

SSO_OIDC_OPS = (("sso-oidc", "RegisterClient"), ("sso-oidc", "StartDeviceAuthorization"), ("sso-oidc", "CreateToken"))


def role_rank(role_name: str) -> int:
    n = role_name.lower()
    for i, k in enumerate(("admin", "readonly", "poweruser", "securityaudit", "viewonly")):
        if k in n:
            return i
    return 9


def cached_token(start_url: str, cache_dir: str | Path | None = None, session_name: str | None = None) -> str | None:
    """AWS CLI cache file: <cache>/<sha1(session name or start url)>.json with accessToken + expiresAt."""
    d = Path(cache_dir) if cache_dir else Path(os.path.expanduser("~/.aws/sso/cache"))
    for key in filter(None, (session_name, start_url)):
        p = d / (hashlib.sha1(key.encode()).hexdigest() + ".json")
        if p.is_file():
            try:
                tok = json.loads(p.read_text())
            except ValueError:
                continue
            exp = tok.get("expiresAt", "")
            try:
                when = dt.datetime.fromisoformat(exp.replace("Z", "+00:00").replace("UTC", "+00:00"))
                if when <= dt.datetime.now(dt.timezone.utc):
                    continue
            except ValueError:
                pass
            if tok.get("accessToken"):
                return tok["accessToken"]
    return None


def device_flow(factory, base_session, sso_region: str, start_url: str, prompt=print, timeout: int = 600) -> str:
    factory.guard.allow_access_ops(SSO_OIDC_OPS)
    oidc = factory.client(base_session, "sso-oidc", "sso-oidc", sso_region)
    reg = oidc.register_client(clientName="cloudmap", clientType="public")
    auth = oidc.start_device_authorization(clientId=reg["clientId"], clientSecret=reg["clientSecret"], startUrl=start_url)
    prompt(f"cloudmap: open {auth.get('verificationUriComplete') or auth['verificationUri']} and confirm code {auth['userCode']}")
    deadline = time.time() + min(timeout, auth.get("expiresIn", timeout))
    interval = auth.get("interval", 5)
    while time.time() < deadline:
        try:
            tok = oidc.create_token(clientId=reg["clientId"], clientSecret=reg["clientSecret"],
                                    grantType="urn:ietf:params:oauth:grant-type:device_code", deviceCode=auth["deviceCode"])
            return tok["accessToken"]
        except oidc.exceptions.AuthorizationPendingException:
            time.sleep(interval)
        except oidc.exceptions.SlowDownException:
            interval += 5
            time.sleep(interval)
    raise AccessFailure("expired", "DeviceFlowTimeout", "SSO device authorisation was not confirmed in time")


class SSOPrincipal(Principal):
    def __init__(self, provider, account: str, role_name: str):
        super().__init__(id=f"sso:{account}:{role_name}", kind="sso", method="caller", rank=40 + role_rank(role_name),
                         client_side_only=True, note="client-side read-only only (SSO credentials take no session policy)")
        self.provider, self.account, self.role_name = provider, account, role_name
        self._session = self._sso_session = None
        self.chain_arn = provider.readonly_role.replace("{account}", account).replace("{partition}", provider.partition)

    def role_arn(self, account):
        return f"sso:{self.role_name}"

    def hint(self, account):
        return account == self.account

    def _credentials(self, factory) -> dict:
        r = self.provider.client(factory).get_role_credentials(roleName=self.role_name, accountId=self.account,
                                                               accessToken=self.provider.access_token())
        c = r["roleCredentials"]
        when = dt.datetime.fromtimestamp(c["expiration"] / 1000, dt.timezone.utc).isoformat()
        return {"access_key": c["accessKeyId"], "secret_key": c["secretAccessKey"], "token": c["sessionToken"],
                "expiry_time": when}

    def _fetch(self, factory):
        """Role credentials last as long as the permission set's session (default 1 h): asked again before they expire."""
        if self._sso_session is None:
            return self._credentials(factory)
        try:
            return self._credentials(factory)
        except Exception as e:  # noqa: BLE001  (a failed renewal is never recorded as a denial)
            code = (e.response.get("Error") or {}).get("Code", "") if isinstance(e, ClientError) else type(e).__name__
            raise SessionRenewalFailed(self.account, self.role_arn(self.account), code, str(e)[:300],
                                       final=code in ("UnauthorizedException", "ForbiddenException")) from None

    def open(self, account, factory):
        if account != self.account:
            raise AccessFailure("not_attempted", "", "SSO role belongs to another account")
        if self._session is None:
            try:
                self._session = self._sso_session = factory.refreshable_session(lambda: self._fetch(factory), "cloudmap-sso")
            except Exception as e:  # noqa: BLE001
                raise classify_assume_error(e) from None
            try:
                self._session = factory.assume(self._sso_session, self.id, self.chain_arn, account)
                self.client_side_only = False
            except Exception:  # noqa: BLE001  (no such role, or it does not trust this one: scan with the SSO session)
                pass
        return self._session


class SSOProvider:
    def __init__(self, factory, base_session, start_url: str, sso_region: str, cache_dir=None, session_name=None,
                 permission_sets: list[str] | None = None, allow_device_flow: bool = True, token: str | None = None,
                 readonly_role: str | None = None):
        self.partition = factory.partition
        self.readonly_role = readonly_role or "arn:{partition}:iam::{account}:role/cloudmap-readonly"
        self.factory, self.base, self.start_url, self.region = factory, base_session, start_url, sso_region
        self.permission_sets = set(permission_sets or [])
        self.session_name, self.token = None if cache_dir else session_name, None
        self.token = token or self.access_token() or cached_token(start_url, cache_dir, session_name)
        if not self.token and allow_device_flow:
            self.token = device_flow(factory, base_session, sso_region, start_url)
        if not self.token:
            raise AccessFailure("expired", "NoSSOToken", "no cached SSO token and the device flow is disabled")

    def access_token(self) -> str | None:
        """The portal token. With an sso-session profile botocore renews it (it often lasts 1 h) from the refresh token in
        the AWS CLI cache and saves it there, as the CLI does; a new `aws sso login` during the scan is picked up too."""
        if self.session_name:
            try:
                return self.base.get_auth_token().get_frozen_token().token
            except Exception:  # noqa: BLE001  (no, expired or unrenewable cache entry: the token already held)
                pass
        return self.token

    def client(self, factory):
        return factory.client(self.base, "sso", "sso", self.region)

    def principals(self) -> list[SSOPrincipal]:
        sso = self.client(self.factory)
        out = []
        for page in sso.get_paginator("list_accounts").paginate(accessToken=self.token):
            for a in page.get("accountList", []):
                for rp in sso.get_paginator("list_account_roles").paginate(accessToken=self.token, accountId=a["accountId"]):
                    for r in rp.get("roleList", []):
                        if self.permission_sets and r["roleName"] not in self.permission_sets:
                            continue
                        out.append(SSOPrincipal(self, a["accountId"], r["roleName"]))
        return sorted(out, key=lambda p: (p.account, p.rank, p.role_name))
