"""profile: named profiles from the user's own config (never the default profile implicitly), and the opt-in
ambient principal (instance/task/web-identity role, or env credentials in CI)."""
from __future__ import annotations

from .base import CallerPrincipal, RefusedCredentials, caller_identity, refuse_root


def profile_principal(factory, name: str, rank: int = 30) -> CallerPrincipal:
    if not name or name == "default":
        raise RefusedCredentials("--profile needs an explicit, non-default profile name")
    s = factory.base_session(profile=name)
    ident = caller_identity(factory, s, owner=f"profile:{name}")
    refuse_root(ident["Arn"])
    p = CallerPrincipal(s, ident["Account"], ident["Arn"], id=f"profile:{name}", kind="profile", rank=rank)
    if ":assumed-role/" not in ident["Arn"]:
        p.note = "long-lived access keys via profile"
    return p


def ambient_principal(factory, session, rank: int = 60, collect: bool = True) -> CallerPrincipal:
    ident = caller_identity(factory, session)
    refuse_root(ident["Arn"])
    return CallerPrincipal(session, ident["Account"], ident["Arn"], id="ambient", kind="ambient", rank=rank,
                           collect=collect)
