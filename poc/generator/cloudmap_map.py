#!/usr/bin/env python3
"""cloudmap map (PoC): render a cmap-view/1 file into one offline HTML page.

    python3 cloudmap_map.py --from view.json --views stack3d,explorer,matrix -o out.html [--default stack3d]
    python3 cloudmap_map.py --from view.json --check
    python3 cloudmap_map.py --list-views

Standard library only. JSON Schema validation uses `jsonschema` when it can be
imported, or the PoC venv (../../motoenv/bin/python) when that exists; it always
runs a built-in structural check plus a referential-integrity check as well.
Exit codes: 0 ok, 2 invalid input or bad arguments.
It never reads AWS, ~/.aws or the inventory, and the output makes no network requests.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
DESIGN = os.path.join(os.path.dirname(POC), "design")
SCHEMA_PATH = os.path.join(POC, "schema", "cmap-view-1.schema.json")
VENV_PY = os.path.join(os.path.dirname(POC), "motoenv", "bin", "python")
DEFAULT_VIEWS_DIR = os.path.join(POC, "views")
ASSETS = os.path.join(HERE, "assets")   # bundled copies, so the generator is self-contained
SPRITE_PATH = os.path.join(ASSETS, "icons-sprite.svg") if os.path.exists(os.path.join(ASSETS, "icons-sprite.svg")) else os.path.join(DESIGN, "icons", "icons-sprite.svg")
TOKENS_PATH = os.path.join(ASSETS, "tokens.css") if os.path.exists(os.path.join(ASSETS, "tokens.css")) else os.path.join(DESIGN, "tokens.css")
VIEW_ORDER = ["stack3d", "explorer", "matrix"]  # preferred tab order; others follow alphabetically

# Icons the views draw for groups and frames even when no node uses them.
GROUP_ICONS = [
    "aws-cloud", "organization", "ou", "account", "management-account", "account-group",
    "region-group", "vpc-group", "private-subnet", "public-subnet", "datacenter-group",
    "globe", "internet", "internet-dark", "users", "users-dark",
]
CSP = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'"


class Invalid(Exception):
    pass


# --------------------------------------------------------------------------- validation
def _type_ok(v, t):
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "number":
        return isinstance(v, (int, float)) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "null":
        return v is None
    return True


def builtin_validate(v, s, path="$", errs=None):
    """Covers the keywords the cmap-view/1 schema uses: type, required, properties, items, enum, const, minimum."""
    if errs is None:
        errs = []
    if not isinstance(s, dict):
        return errs
    if "const" in s and v != s["const"]:
        errs.append((path, "must be %r" % (s["const"],)))
    if "enum" in s and v not in s["enum"]:
        errs.append((path, "%r is not one of %s" % (v, s["enum"])))
    t = s.get("type")
    if t and not _type_ok(v, t):
        errs.append((path, "expected %s, got %s" % (t, type(v).__name__)))
        return errs
    if "minimum" in s and isinstance(v, (int, float)) and v < s["minimum"]:
        errs.append((path, "%r is below the minimum %r" % (v, s["minimum"])))
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                errs.append((path, "missing required property '%s'" % k))
        for k, sub in s.get("properties", {}).items():
            if k in v:
                builtin_validate(v[k], sub, "%s.%s" % (path, k), errs)
    if isinstance(v, list) and "items" in s:
        for i, it in enumerate(v):
            builtin_validate(it, s["items"], "%s[%d]" % (path, i), errs)
    return errs


_JS_CHECK = r"""
import json, sys, jsonschema
schema = json.load(open(sys.argv[1])); doc = json.load(open(sys.argv[2]))
v = jsonschema.Draft202012Validator(schema)
out = []
for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path))):
    out.append(["$" + "".join("[%d]" % p if isinstance(p, int) else "." + str(p) for p in e.absolute_path), e.message])
print(json.dumps(out))
"""


def jsonschema_validate(doc, schema, src_path):
    """Returns (engine, errors). errors is a list of (path, message)."""
    try:
        import jsonschema  # noqa: F401
        v = jsonschema.Draft202012Validator(schema)
        errs = []
        for e in sorted(v.iter_errors(doc), key=lambda e: list(map(str, e.absolute_path))):
            p = "$" + "".join("[%d]" % x if isinstance(x, int) else "." + str(x) for x in e.absolute_path)
            errs.append((p, e.message))
        return "jsonschema", errs
    except ImportError:
        pass
    if os.path.exists(VENV_PY):
        try:
            r = subprocess.run([VENV_PY, "-I", "-c", _JS_CHECK, SCHEMA_PATH, os.path.abspath(src_path)],
                               capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                return "jsonschema (venv)", [tuple(x) for x in json.loads(r.stdout)]
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
    return "built-in", []


def integrity(m):
    """Referential integrity. Returns (errors, warnings), each a list of (path, message)."""
    errs, warns = [], []

    def uniq(items, label, path):
        seen = {}
        for i, it in enumerate(items):
            k = it.get("id")
            if k in seen:
                errs.append(("%s[%d].id" % (path, i), "duplicate %s id '%s' (first at index %d)" % (label, k, seen[k])))
            else:
                seen[k] = i
        return set(seen)

    org = m["org"]
    root_id = org["root"]["id"]
    node_ids = uniq(m["nodes"], "node", "$.nodes")
    edge_ids = uniq(m["edges"], "edge", "$.edges")
    region_ids = uniq(m["globe"]["regions"], "region", "$.globe.regions")
    ou_ids = uniq(org["ous"], "OU", "$.org.ous")
    acct_ids = uniq(org["accounts"], "account", "$.org.accounts")
    finding_ids = uniq(m["findings"], "finding", "$.findings")
    path_ids = uniq(m["paths"], "path", "$.paths")
    decision_ids = uniq(m["decisions"], "decision", "$.decisions")
    row_ids = uniq(m["matrix"]["rows"], "matrix row", "$.matrix.rows")
    col_ids = uniq(m["matrix"]["cols"], "matrix col", "$.matrix.cols")
    plane_ids = {p["id"] for p in m["planes"]}
    onprem_id = m["onprem"]["id"]
    ou_or_root = ou_ids | {root_id}
    # Anything an edge, path or finding may point at. The globe itself ("the internet") may carry an id too.
    entity = node_ids | region_ids | acct_ids | ou_or_root | {onprem_id}
    if isinstance(m["globe"].get("id"), str):
        entity.add(m["globe"]["id"])

    # Accounts, OUs and the root may also exist as accounts-plane nodes with the SAME id (by design).

    def need(val, pool, path, what):
        if val not in pool:
            errs.append((path, "'%s' does not match any %s" % (val, what)))

    for i, o in enumerate(org["ous"]):
        need(o["parent"], ou_or_root, "$.org.ous[%d].parent" % i, "OU or the root")
    for i, a in enumerate(org["accounts"]):
        need(a["ou"], ou_or_root, "$.org.accounts[%d].ou" % i, "OU or the root")
    for i, n in enumerate(m["nodes"]):
        p = "$.nodes[%d]" % i
        need(n["plane"], plane_ids, p + ".plane", "plane in $.planes")
        if "account" in n:
            need(n["account"], acct_ids, p + ".account", "account")
        for k in ("vpc", "subnet"):
            if k in n and n[k] not in node_ids:
                warns.append((p + "." + k, "'%s' is not a node id; shown as plain text" % n[k]))
    for i, e in enumerate(m["edges"]):
        need(e["from"], entity, "$.edges[%d].from" % i, "node, region, account, OU, on-prem or globe id")
        need(e["to"], entity, "$.edges[%d].to" % i, "node, region, account, OU, on-prem or globe id")
    for i, v in enumerate(m["onprem"].get("vpn", [])):
        if "to_node" in v:
            need(v["to_node"], node_ids, "$.onprem.vpn[%d].to_node" % i, "node")
    for i, f in enumerate(m["findings"]):
        need(f["node"], entity, "$.findings[%d].node" % i, "node, region, account, OU, on-prem or globe id")
    for i, pth in enumerate(m["paths"]):
        for j, s in enumerate(pth["steps"]):
            need(s, entity, "$.paths[%d].steps[%d]" % (i, j), "node, region, account, OU, on-prem or globe id")
        for j, s in enumerate(pth["edges"]):
            need(s, edge_ids, "$.paths[%d].edges[%d]" % (i, j), "edge")
    for i, d in enumerate(m["decisions"]):
        for setname, ids in sorted(d.get("sets", {}).items()):
            for j, s in enumerate(ids):
                need(s, entity | edge_ids, "$.decisions[%d].sets.%s[%d]" % (i, setname, j), "node, region, account, OU, on-prem, globe or edge id")
        for setname, ids in sorted((d.get("edge_sets") or {}).items()):
            for j, s in enumerate(ids):
                need(s, edge_ids, "$.decisions[%d].edge_sets.%s[%d]" % (i, setname, j), "edge")
        for k in sorted(d.get("notes") or {}):
            if k not in entity and k not in edge_ids:
                warns.append(("$.decisions[%d].notes.%s" % (i, k), "note key is not a known id"))
    mx = m["matrix"]
    for i, r in enumerate(mx["rows"]):
        for j, f in enumerate(r.get("findings") or []):
            need(f, finding_ids, "$.matrix.rows[%d].findings[%d]" % (i, j), "finding")
        for k in sorted(r.get("decision_lens") or {}):
            need(k, decision_ids, "$.matrix.rows[%d].decision_lens.%s" % (i, k), "decision")
        need(r["ref"], entity, "$.matrix.rows[%d].ref" % i, "node, region, account, OU, on-prem or globe id")
    for i, c in enumerate(mx["cols"]):
        need(c["ref"], entity, "$.matrix.cols[%d].ref" % i, "node, region, account, OU, on-prem or globe id")
        if "ou" in c:
            need(c["ou"], ou_or_root, "$.matrix.cols[%d].ou" % i, "OU or the root")
    seen_cells = set()
    for i, c in enumerate(mx["cells"]):
        p = "$.matrix.cells[%d]" % i
        need(c["row"], row_ids, p + ".row", "matrix row")
        need(c["col"], col_ids, p + ".col", "matrix col")
        if (c["row"], c["col"]) in seen_cells:
            errs.append((p, "duplicate cell %s|%s" % (c["row"], c["col"])))
        seen_cells.add((c["row"], c["col"]))
        if c.get("decision") is not None:
            need(c["decision"], decision_ids, p + ".decision", "decision")
        for j, s in enumerate(c.get("paths", [])):
            need(s, path_ids, "%s.paths[%d]" % (p, j), "path")
    for i, fr in enumerate(m["scan"].get("fallback_roles", [])):
        if fr.get("account_id") not in acct_ids:
            warns.append(("$.scan.fallback_roles[%d].account_id" % i, "'%s' is not an account in $.org.accounts" % fr.get("account_id")))
    return errs, warns


def used_icons(m):
    keys = set(GROUP_ICONS)
    keys.update(n["icon"] for n in m["nodes"] if n.get("icon"))
    keys.update(r["icon"] for r in m["globe"]["regions"] if r.get("icon"))
    if m["onprem"].get("icon"):
        keys.add(m["onprem"]["icon"])
    if isinstance(m["globe"].get("icon"), str):
        keys.add(m["globe"]["icon"])
    return keys


DARK_INKS = {"#232F3D", "#242F3E", "#000", "#000000", "#1A1A1A", "#111", "#111111", "#16191F", "BLACK"}
_COLOR_RE = re.compile(r'((?:fill|stroke)\s*[=:]\s*"?\s*)(#[0-9a-fA-F]{3,8}|black|white)', re.I)


def theme_symbol(key, sym):
    """Make monochrome "general" icons follow the ink token (currentColor) so they stay visible on dark pages.

    A symbol is rewritten only when every colour it uses is a near-black ink (or white, for the *-dark variants);
    official AWS category colours (any symbol with a hue, or a dark tile plus white glyph like aws-cloud) are kept.
    Shapes with no fill at all inherit currentColor from the <symbol> instead of the SVG default black.
    """
    cols = {c.upper() for _, c in _COLOR_RE.findall(sym)}
    dark_only = bool(cols) and cols <= DARK_INKS
    white_only = key.endswith("-dark") and cols == {"#FFFFFF"} or (key.endswith("-dark") and cols == {"WHITE"})
    if dark_only or white_only:
        sym = _COLOR_RE.sub(lambda mt: mt.group(1) + "currentColor", sym)
    head = sym[:sym.index(">") + 1]
    if not re.search(r"\sfill\s*=", head):
        sym = head[:-1] + ' fill="currentColor">' + sym[len(head):]
    return sym


def load_sprite():
    with open(SPRITE_PATH, encoding="utf-8") as f:
        txt = f.read()
    syms = {}
    for mt in re.finditer(r'<symbol id="ic-([^"]+)".*?</symbol>', txt, re.S):
        syms[mt.group(1)] = theme_symbol(mt.group(1), mt.group(0))
    return syms


def validate(path):
    """Loads and validates. Returns (model, report lines). Raises Invalid with a list of (path, msg)."""
    try:
        with open(path, encoding="utf-8") as f:
            m = json.load(f)
    except OSError as e:
        raise Invalid([("$", "cannot read %s: %s" % (path, e.strerror))])
    except ValueError as e:
        raise Invalid([("$", "not valid JSON: %s" % e)])
    if not isinstance(m, dict) or m.get("schema") != "cmap-view/1":
        got = m.get("schema") if isinstance(m, dict) else type(m).__name__
        raise Invalid([("$.schema", "expected \"cmap-view/1\", got %r" % (got,))])
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        schema = json.load(f)
    engine, errs = jsonschema_validate(m, schema, path)
    if engine == "built-in":
        errs = builtin_validate(m, schema)
    if errs:
        raise Invalid(errs)
    ierrs, warns = integrity(m)
    sprite = load_sprite()
    for i, n in enumerate(m["nodes"]):
        if n["icon"] not in sprite:
            ierrs.append(("$.nodes[%d].icon" % i, "unknown icon key '%s' (see design/icons/icons.json)" % n["icon"]))
    for i, r in enumerate(m["globe"]["regions"]):
        if r.get("icon") and r["icon"] not in sprite:
            ierrs.append(("$.globe.regions[%d].icon" % i, "unknown icon key '%s'" % r["icon"]))
    if isinstance(m["globe"].get("icon"), str) and m["globe"]["icon"] not in sprite:
        ierrs.append(("$.globe.icon", "unknown icon key '%s'" % m["globe"]["icon"]))
    if m["onprem"].get("icon") and m["onprem"]["icon"] not in sprite:
        ierrs.append(("$.onprem.icon", "unknown icon key '%s'" % m["onprem"]["icon"]))
    if ierrs:
        raise Invalid(ierrs)
    return m, engine, warns


# --------------------------------------------------------------------------- views
def discover_views(views_dir):
    out = {}
    if os.path.isdir(views_dir):
        for name in sorted(os.listdir(views_dir)):
            js = os.path.join(views_dir, name, "view.js")
            if os.path.isfile(js):
                css = os.path.join(views_dir, name, "view.css")
                out[name] = {"js": js, "css": css if os.path.isfile(css) else None}
    return out


def ordered(names):
    return sorted(names, key=lambda n: (VIEW_ORDER.index(n) if n in VIEW_ORDER else len(VIEW_ORDER), n))


def read(p):
    with open(p, encoding="utf-8") as f:
        return f.read().replace("\r\n", "\n")


def view_icons(js):
    """A view may ask for extra sprite symbols with a comment line: // @cmap-icons: key1, key2"""
    keys = set()
    for mt in re.finditer(r"@cmap-icons:\s*([A-Za-z0-9_,\- ]+)", js):
        keys.update(k.strip() for k in mt.group(1).split(",") if k.strip())
    return keys


def safe_inline(text, what, closer):
    if re.search(r"</%s" % closer, text, re.I):
        raise Invalid([(what, "contains '</%s', which would end the inline block; split the string (for example '<\\/%s')" % (closer, closer))])
    return text


def esc_attr(s):
    return (str(s).replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;"))


def build(m, views, avail, default):
    shell = read(os.path.join(HERE, "shell.html"))
    css = [read(TOKENS_PATH).strip(), read(os.path.join(HERE, "shell.css")).strip()]
    for name in views:
        if avail[name]["css"]:
            css.append("/* view: %s */\n%s" % (name, safe_inline(read(avail[name]["css"]).strip(), "views/%s/view.css" % name, "style")))
    sprite = load_sprite()
    view_js = {name: read(avail[name]["js"]) for name in views}
    keys = used_icons(m)
    for js in view_js.values():
        keys |= view_icons(js)
    symbols = "".join(sprite[k] for k in sorted(keys) if k in sprite)
    sprite_svg = ('<svg xmlns="http://www.w3.org/2000/svg" id="cm-sprite" aria-hidden="true" focusable="false" '
                  'style="position:absolute;width:0;height:0;overflow:hidden">' + symbols + "</svg>")
    data = json.dumps(m, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/").replace("<!--", "\\u003c!--")
    scripts = ["<script>\n%s\n</script>" % safe_inline(read(os.path.join(HERE, "shell.js")), "generator/shell.js", "script")]
    for name in views:
        js = safe_inline(view_js[name], "views/%s/view.js" % name, "script")
        # Each view runs in its own function scope; a throw at load time is reported in its tab, not fatal.
        scripts.append('<script data-view="%s">\n(function(){CM._loading(%s);try{(function(){\n%s\n})();}catch(e){CM._loadError(%s,e);}finally{CM._loading(null);}})();\n</script>'
                       % (esc_attr(name), json.dumps(name), js, json.dumps(name)))
    boot = {"views": views, "default": default}
    scripts.append("<script>CM._boot(%s);</script>" % json.dumps(boot, separators=(",", ":")))
    title = "cloudmap map · %s" % m["scan"].get("org_id", "")
    repl = {"{{CSP}}": esc_attr(CSP), "{{TITLE}}": esc_attr(title), "/*{{STYLE}}*/": "\n".join(css),
            "<!--{{SPRITE}}-->": sprite_svg, "{{DATA}}": data, "<!--{{SCRIPTS}}-->": "\n".join(scripts)}
    for k in repl:
        if shell.count(k) != 1:
            raise SystemExit("shell.html must contain the placeholder %s exactly once" % k)
    # One pass, so inlined content can never be mistaken for a placeholder.
    out = re.sub("|".join(re.escape(k) for k in repl), lambda mt: repl[mt.group(0)], shell)
    return out, sorted(k for k in keys if k in sprite), sorted(k for k in keys if k not in sprite)


# --------------------------------------------------------------------------- CLI
def fail(errs, src):
    print("cloudmap map: %s is not a valid cmap-view/1 file:" % src, file=sys.stderr)
    for p, msg in errs[:50]:
        print("  %s: %s" % (p, msg), file=sys.stderr)
    if len(errs) > 50:
        print("  ... and %d more" % (len(errs) - 50), file=sys.stderr)
    sys.exit(2)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="cloudmap_map.py", description="Render a cmap-view/1 file into one offline HTML map.")
    ap.add_argument("--from", dest="src", help="path to view.json (schema cmap-view/1)")
    ap.add_argument("--views", default=None, help="comma list of views (default: every discovered view)")
    ap.add_argument("-o", "--out", help="output HTML path")
    ap.add_argument("--default", help="view shown first (default: stack3d when present, else the first)")
    ap.add_argument("--views-dir", default=DEFAULT_VIEWS_DIR, help="where views live: <dir>/<name>/view.js (default: POC/views)")
    ap.add_argument("--check", action="store_true", help="validate only; print a summary and exit")
    ap.add_argument("--list-views", action="store_true", help="list the discovered views and exit")
    a = ap.parse_args(argv)

    avail = discover_views(a.views_dir)
    if a.list_views:
        if not avail:
            print("no views found in %s" % a.views_dir)
        for name in ordered(avail):
            v = avail[name]
            print("%-10s %s%s" % (name, v["js"], ("  + " + os.path.basename(v["css"])) if v["css"] else ""))
        return 0
    if not a.src:
        ap.error("--from is required")
    try:
        m, engine, warns = validate(a.src)
    except Invalid as e:
        fail(e.args[0], a.src)
    for p, msg in warns:
        print("warning: %s: %s" % (p, msg), file=sys.stderr)
    if a.check:
        print("ok: %s is valid cmap-view/1 (schema check: %s; referential integrity: ok)" % (a.src, engine))
        print("  %d nodes, %d edges, %d regions, %d findings, %d paths, %d decisions, matrix %dx%d (%d cells), %d accounts, %d OUs"
              % (len(m["nodes"]), len(m["edges"]), len(m["globe"]["regions"]), len(m["findings"]), len(m["paths"]),
                 len(m["decisions"]), len(m["matrix"]["rows"]), len(m["matrix"]["cols"]), len(m["matrix"]["cells"]),
                 len(m["org"]["accounts"]), len(m["org"]["ous"])))
        return 0
    if not a.out:
        ap.error("-o/--out is required unless --check or --list-views")
    views = [v.strip() for v in a.views.split(",") if v.strip()] if a.views else ordered(avail)
    missing = [v for v in views if v not in avail]
    if missing:
        print("cloudmap map: unknown view(s): %s (found: %s in %s)" % (", ".join(missing), ", ".join(ordered(avail)) or "none", a.views_dir), file=sys.stderr)
        return 2
    if not views:
        print("cloudmap map: no views to render", file=sys.stderr)
        return 2
    if len(set(views)) != len(views):
        print("cloudmap map: a view is listed twice", file=sys.stderr)
        return 2
    default = a.default or ("stack3d" if "stack3d" in views else views[0])
    if default not in views:
        print("cloudmap map: --default %s is not in --views" % default, file=sys.stderr)
        return 2
    try:
        html, icons, unknown = build(m, views, avail, default)
    except Invalid as e:
        print("cloudmap map: cannot inline a file:", file=sys.stderr)
        for p, msg in e.args[0]:
            print("  %s: %s" % (p, msg), file=sys.stderr)
        return 2
    for k in unknown:
        print("warning: icon '%s' requested but not in the sprite" % k, file=sys.stderr)
    if re.search(r"""(?:src|href)\s*=\s*["']?(?:https?:)?//""", html):
        print("warning: the output contains an external URL in src/href; the CSP blocks it", file=sys.stderr)
    od = os.path.dirname(os.path.abspath(a.out))
    os.makedirs(od, exist_ok=True)
    data = html.encode("utf-8")
    with open(a.out, "wb") as f:
        f.write(data)
    print("wrote %s (%d bytes, sha256 %s); views: %s (default %s); %d icons"
          % (a.out, len(data), hashlib.sha256(data).hexdigest()[:16], ",".join(views), default, len(icons)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
