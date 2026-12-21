"""The page: one HTML file that holds the model, the 3D renderer (web/*.js), its styles and its icons. It works offline
from file:// and its Content-Security-Policy admits no request and no script but the one below, by hash."""
from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from pathlib import Path

WEB = Path(__file__).with_name("web")


def _read(name):
    return (WEB / name).read_text(encoding="utf-8")


def render(m: dict) -> str:
    js = _read("shell.js") + _read("stack3d.js") + "CM.boot();\n"
    digest = base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
    parts = {"{{CSP}}": f"default-src 'none'; script-src 'sha256-{digest}'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'",
             "{{TITLE}}": html.escape(f"cloudmap · {m['scan']['org_id']}"),
             "{{STYLE}}": _read("tokens.css") + _read("shell.css") + _read("stack3d.css"),
             "{{ICONS}}": _read("icons-sprite.svg"),
             # names and tags come from the scanned accounts: with every "<" escaped they cannot end the data block
             "{{DATA}}": json.dumps(m, separators=(",", ":")).replace("<", "\\u003c"),
             "{{SCRIPT}}": js}
    # one pass, so that nothing in the data is taken for a placeholder
    return re.sub("|".join(map(re.escape, parts)), lambda k: parts[k[0]], _read("shell.html"))
