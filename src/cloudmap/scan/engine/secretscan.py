"""--secret-scan (opt-in): look for secrets in the values redaction replaces (user data, environment values, stack
parameters, ...). It runs in memory between the response and its redaction. A finding is a JSON pointer and a rule id;
the value is never returned, logged or stored. Function code and objects are never fetched."""
from __future__ import annotations

import base64
import re
import zlib

from .redact import AKID, MARKER_PREFIX, PEM, URL_CREDS, _esc

RULES = (
    ("aws_access_key_id", AKID), ("private_key", PEM), ("url_credentials", URL_CREDS),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("stripe_key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}")),
    ("google_api_key", re.compile(r"\bAIza[\w-]{35}")),
    ("jwt", re.compile(r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]+")),
    ("assigned_secret", re.compile(r"(?i)(?:password|passwd|secret|token|api_?key)\w*[\"']?\s*[=:]\s*[\"']?[^\s\"'$<{]{6,}")),
)
SECRET_NAME = re.compile(r"(?i)password|passwd|secret|token|api_?key|private_?key")
REFERENCE = re.compile(r"(?i)arn:|/|\{\{|\$|https?://[^@]*$|(?:true|false|none|null|\d*)$")   # points at a secret, or is none
MAX_TEXT = 4 * 1024 * 1024


def _texts(v: str):
    yield v
    try:                                       # user data is base64, sometimes gzip inside
        raw = base64.b64decode(v, validate=True)
        if raw[:2] == b"\x1f\x8b":
            raw = zlib.decompressobj(31).decompress(raw, MAX_TEXT)
        yield raw.decode("utf-8")
    except (ValueError, zlib.error):
        pass


def _rules(v: str, name: str) -> set[str]:
    hits = {rule for t in _texts(v) for rule, rx in RULES if rx.search(t)}
    if SECRET_NAME.search(name) and len(v) >= 6 and not REFERENCE.match(v):
        hits.add("secret_named_value")
    return hits


def scan(raw, red, ptr: str = "", name: str = "") -> list[dict]:
    """Findings in `raw` wherever its redacted copy `red` holds a marker (or, below one, has no counterpart)."""
    hidden = red is None or (isinstance(red, str) and red.startswith(MARKER_PREFIX))
    if isinstance(raw, dict):
        label = next((v for k, v in raw.items() if k.lower() in ("name", "key", "parameterkey", "optionname")
                      and isinstance(v, str)), "")
        return [f for k, v in raw.items()
                for f in scan(v, None if hidden else red.get(k), f"{ptr}/{_esc(k)}",
                              label if label and k.lower().endswith("value") else k)]
    if isinstance(raw, list):
        return [f for i, v in enumerate(raw) for f in scan(v, None if hidden else red[i], f"{ptr}/{i}", name)]
    if hidden and isinstance(raw, str):
        return [{"pointer": ptr, "rule": r} for r in sorted(_rules(raw, name))]
    return []
