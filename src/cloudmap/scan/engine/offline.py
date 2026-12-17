"""Offline switch: with CMAP_OFFLINE=1 a request may only go to 127.0.0.1/localhost or into an active moto mock.

Checked in `before-call` (before signing) and again in `before-send` (last line, after signing but before any
socket). The scanner never imports moto; it only looks at moto's stubber if a test already imported it.
"""
from __future__ import annotations

import os
import sys
from urllib.parse import urlsplit

LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


class OfflineViolation(Exception):
    """A request would have left the machine while CMAP_OFFLINE=1."""


def offline_enabled() -> bool:
    return os.environ.get("CMAP_OFFLINE", "").strip().lower() in ("1", "true", "yes", "on")


def in_moto_mock() -> bool:
    mod = sys.modules.get("moto.core.models")
    stub = getattr(mod, "botocore_stubber", None) if mod else None
    return bool(getattr(stub, "enabled", False))


def host_is_local(url: str) -> bool:
    return (urlsplit(url).hostname or "") in LOCAL_HOSTS


def check_url(url: str) -> None:
    if not offline_enabled():
        return
    if host_is_local(url) or in_moto_mock():
        return
    raise OfflineViolation(f"CMAP_OFFLINE=1: refusing request to {urlsplit(url).hostname!r} (not local, no moto mock)")


def on_before_call(params, model=None, **kw):
    check_url(params.get("url", ""))


def on_before_send(request, **kw):
    check_url(getattr(request, "url", "") or "")


def install(events) -> None:
    """Register on a client's (or session's) event emitter."""
    events.register("before-call.*.*", on_before_call, unique_id="cmap-offline-before-call")
    if hasattr(events, "register_first"):
        events.register_first("before-send.*.*", on_before_send, unique_id="cmap-offline-before-send")
    else:
        events.register("before-send.*.*", on_before_send, unique_id="cmap-offline-before-send")
