"""Prototype of cloudmap/deploy/names.py: identifiers that end up in CloudTrail.

Verified constraints (STS AssumeRole API reference):
  RoleSessionName  2..64 chars, pattern [\\w+=,.@-]*
  SourceIdentity   2..64 chars, pattern [\\w+=,.@-]*, must not start with 'aws:'
  Tag key <=128, value <=256, at most 50 session tags
"""
from __future__ import annotations

import re
import secrets
import time

_ALLOWED = re.compile(r"[^\w+=,.@-]")
_SI_RE = re.compile(r"^[\w+=,.@-]{2,64}$")


def _clean(s: str) -> str:
    return _ALLOWED.sub("-", s)


def run_id(now: float | None = None) -> str:
    """UUIDv7-like, 32 hex: 48-bit ms timestamp + 80 random bits (sortable)."""
    ms = int((now if now is not None else time.time()) * 1000)
    return f"{ms:012x}{secrets.token_hex(10)}"


def source_identity(operator: str, run: str) -> str:
    """cloudmap-<operator>-<run8>; operator is truncated so the whole value fits 64 chars."""
    op = _clean(operator.lower())
    prefix, suffix = "cloudmap-", "-" + run[:8]
    op = op[: 64 - len(prefix) - len(suffix)] or "op"
    value = prefix + op + suffix
    if value.startswith("aws:") or not _SI_RE.match(value):
        raise ValueError(f"invalid SourceIdentity {value!r}")
    return value


def session_name(kind: str, account_id: str, run: str) -> str:
    """cm-<kind>-<account>-<run8>, visible in every CloudTrail event of the session (assumed-role ARN)."""
    value = f"cm-{kind}-{account_id}-{run[:8]}"
    assert 2 <= len(value) <= 64 and not _ALLOWED.search(value), value
    return value


def session_tags(run: str, version: str) -> list[dict]:
    tags = [{"Key": "cloudmap-run-id", "Value": run}, {"Key": "cloudmap-version", "Value": version}]
    for t in tags:
        assert len(t["Key"]) <= 128 and len(t["Value"]) <= 256
    return tags


def operator_from_caller_arn(arn: str) -> str:
    """Default operator handle: the role-session name of an SSO/assumed-role caller, local part only.

    arn:aws:sts::111:assumed-role/AWSReservedSSO_CloudmapOperator_ab12/jane.doe@example.com -> jane.doe
    """
    last = arn.rsplit("/", 1)[-1]
    return _clean(last.split("@", 1)[0])[:40] or "operator"
