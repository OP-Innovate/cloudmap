"""Zero-egress guard for the recon stage (prototype of cloudmap/map/recon/guard.py).

A sys.addaudithook hook that aborts every network, name-resolution and
process-spawn event. It is a safety net against *accidental* egress (a new
import, a helper that resolves a hostname), not a sandbox: CPython documents
that audit hooks can be bypassed by malicious code, so CI also runs the stage
inside an empty network namespace (unshare -rn).
"""
from __future__ import annotations

import sys
import threading

# Audit events from https://docs.python.org/3/library/audit_events.html
BLOCKED_EVENTS = frozenset({
    "socket.connect", "socket.getaddrinfo", "socket.gethostbyname",
    "socket.gethostbyaddr", "socket.getnameinfo", "socket.sendto",
    "socket.sendmsg", "socket.bind",
    "http.client.connect", "http.client.send", "urllib.Request",
    "ftplib.connect", "smtplib.connect", "nntplib.connect", "imaplib.open",
    "poplib.connect", "telnetlib.Telnet.open", "webbrowser.open",
    "subprocess.Popen", "os.system", "os.exec", "os.posix_spawn",
    "os.spawn", "os.fork", "os.forkpty", "os.startfile",
})
# socket.__new__ is allowed for AF_UNIX only (nothing in recon needs it, but
# some stdlib modules probe socket availability at import time).
SELFTEST_EVENT = "cloudmap.recon.guard_selftest"


class EgressBlocked(RuntimeError):
    """Raised inside the audit hook; aborts the audited operation."""


_state = {"installed": False, "mode": None, "journal": None, "selftest_seen": False}
_lock = threading.Lock()


def _hook(event: str, args: tuple) -> None:
    if event == SELFTEST_EVENT:
        _state["selftest_seen"] = True
        return
    if event == "socket.__new__":
        # args = (self, family, type, proto); AF_UNIX == 1 on POSIX
        fam = args[1] if len(args) > 1 else None
        if fam not in (1, getattr(__import__("socket"), "AF_UNIX", 1)):
            _record_or_raise(event, ("family", fam))
        return
    if event in BLOCKED_EVENTS:
        _record_or_raise(event, args)


def _record_or_raise(event: str, args: tuple) -> None:
    journal = _state["journal"]
    if journal is not None:
        with _lock:
            journal.append((event, repr(args)[:200]))
    if _state["mode"] == "raise":
        raise EgressBlocked(f"cloudmap recon is offline: blocked audit event {event}")


def install_egress_guard(mode: str = "raise", journal: list | None = None) -> None:
    """Install once per process, before any dataset or inventory is opened.

    mode="raise": abort the operation (production default for `cloudmap map`).
    mode="record": only append to `journal` (used by the CI canary test).
    Hooks cannot be unregistered, so a second call only tightens the mode.
    """
    if mode not in ("raise", "record"):
        raise ValueError(mode)
    if _state["installed"]:
        if mode == "raise":
            _state["mode"] = "raise"
        if journal is not None:
            _state["journal"] = journal
        return
    _state.update(installed=True, mode=mode, journal=journal)
    sys.addaudithook(_hook)
    # Prove the hook is live without touching the network: a custom event.
    sys.audit(SELFTEST_EVENT)
    if not _state["selftest_seen"]:
        raise RuntimeError("egress guard not active (another audit hook refused it)")


def guard_status() -> dict:
    return {k: v for k, v in _state.items() if k != "journal"}
