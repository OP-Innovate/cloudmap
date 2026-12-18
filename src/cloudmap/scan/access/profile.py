"""profile: named profiles from the user's own config (never the default profile implicitly), and the opt-in
ambient principal (instance/task/web-identity role, or env credentials in CI)."""
from __future__ import annotations

from .base import CallerPrincipal, RefusedCredentials, caller_identity, refuse_root


def sso_settings(full_config: dict, name: str) -> dict | None:
    """The SSO settings of a config profile (an sso-session section or the legacy sso_* keys); None for a plain IAM
    user or role profile."""
    prof = (full_config.get("profiles") or {}).get(name) or {}
    if prof.get("sso_session"):
        sec = (full_config.get("sso_sessions") or {}).get(prof["sso_session"]) or {}
        return {"start_url": sec.get("sso_start_url"), "region": sec.get("sso_region"), "session_name": prof["sso_session"]}
    if prof.get("sso_start_url"):
        return {"start_url": prof["sso_start_url"], "region": prof.get("sso_region"), "session_name": None}
    return None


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
