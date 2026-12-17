"""fmt-canonical HCL writer for cloudmap tfgen (copied from build/terraform-repro/e2_hcl/minihcl.py, proven in E2).
already `terraform fmt`-canonical (so `fmt -check` is a test, never a post-processing step).

It reproduces hclwrite's line-level rules:
  * one indent level (2 spaces) per line that opens brackets, whatever the bracket count;
  * a line gets an "assign cell" only if the text after its first '=' has net-zero brackets;
  * consecutive lines that have an assign cell form a chain whose '=' are aligned at
    max(lead width)+1; any other line (block header, multi-line opener, comment, blank) ends the chain;
  * consecutive lines with trailing comments have the comments aligned the same way.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any

IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
KEYWORDS = {"true", "false", "null", "for", "in", "if", "else", "endif", "endfor"}
MAX_INLINE = 100  # an object/list is written on one line only if it fits and has no nested object


@dataclass(frozen=True)
class Raw:
    """An HCL expression written verbatim: a reference, a function call, var.x ..."""
    text: str


@dataclass(frozen=True)
class Ref:
    """A reference to another block's attribute, e.g. aws_vpc.prod_3f9a1c.id."""
    address: str
    attr: str

    @property
    def text(self) -> str:
        return f"{self.address}.{self.attr}"


@dataclass(frozen=True)
class Tmpl:
    """A string template made of literal parts and Refs: "${aws_s3_bucket.b.arn}/*"."""
    parts: tuple


@dataclass(frozen=True)
class JsonEncode:
    """jsonencode(<HCL object>) for policy documents."""
    value: Any


@dataclass
class Attr:
    name: str
    value: Any
    comment: str | None = None        # trailing comment
    lead_comments: tuple = ()         # own-line comments above the attribute


@dataclass
class Block:
    type: str                          # resource | data | import | variable | provider | moved | terraform | lifecycle | ...
    labels: tuple = ()
    body: list = field(default_factory=list)   # Attr | Block
    lead_comments: tuple = ()
    inline: bool = False               # write `lifecycle { prevent_destroy = true }` on one line


def esc(s: str) -> str:
    out = []
    for ch in s:
        o = ord(ch)
        if ch == "\\": out.append("\\\\")
        elif ch == '"': out.append('\\"')
        elif ch == "\n": out.append("\\n")
        elif ch == "\r": out.append("\\r")
        elif ch == "\t": out.append("\\t")
        elif o < 0x20 or o == 0x7f: out.append("\\u%04x" % o)
        else: out.append(ch)
    s2 = "".join(out)
    # literal ${ and %{ must not start an interpolation or directive
    return s2.replace("${", "$${").replace("%{", "%%{")


def key(k: str) -> str:
    return k if IDENT.match(k) and k not in KEYWORDS else '"' + esc(k) + '"'


def inline_expr(v: Any) -> str | None:
    """Single-line rendering, or None if the value must be multi-line."""
    if v is None: return "null"
    if isinstance(v, bool): return "true" if v else "false"
    if isinstance(v, int): return str(v)
    if isinstance(v, float): return json.dumps(v)
    if isinstance(v, str): return '"' + esc(v) + '"'
    if isinstance(v, (Raw, Ref)): return v.text
    if isinstance(v, Tmpl):
        return '"' + "".join(p.text.join(("${", "}")) if isinstance(p, (Ref, Raw)) else esc(p) for p in v.parts) + '"'
    if isinstance(v, JsonEncode):
        inner = inline_expr(v.value)
        return None if inner is None else f"jsonencode({inner})"
    if isinstance(v, list):
        if any(isinstance(x, dict) for x in v): return None
        parts = [inline_expr(x) for x in v]
        if any(p is None for p in parts): return None
        s = "[" + ", ".join(parts) + "]"
        return s if len(s) <= MAX_INLINE else None
    if isinstance(v, dict):
        if not v: return "{}"
        if any(isinstance(x, (dict, list)) and x for x in v.values()): return None
        parts = []
        for k2, x in v.items():
            p = inline_expr(x)
            if p is None: return None
            parts.append(f"{key(k2)} = {p}")
        s = "{ " + ", ".join(parts) + " }"
        return s if len(s) <= MAX_INLINE else None
    raise TypeError(type(v))


class Writer:
    def __init__(self):
        self.lines: list[list] = []   # [indent, lead, assign|None, comment|None]

    def emit(self, indent, lead, assign=None, comment=None):
        self.lines.append([indent, lead, assign, comment])

    def value_lines(self, indent: int, lead: str, v: Any, comment=None, closer_suffix="", pre="", post=""):
        """Write `lead = <v>` (lead == "" for list elements). pre/post wrap the value, e.g. jsonencode( )."""
        s = inline_expr(v)
        if s is not None:
            if lead:
                self.emit(indent, lead, "= " + pre + s + post + closer_suffix, comment)
            else:
                self.emit(indent, pre + s + post + closer_suffix, None, comment)
            return
        opener = (lead + " = " if lead else "") + pre
        if isinstance(v, JsonEncode):
            self.value_lines(indent, lead, v.value, comment, closer_suffix, pre + "jsonencode(", ")" + post)
            return
        if isinstance(v, dict):
            self.emit(indent, opener + "{", None, comment)
            for k2, x in v.items():
                self.value_lines(indent + 1, key(k2), x)
            self.emit(indent, "}" + post + closer_suffix)
            return
        if isinstance(v, list):
            if len(v) == 1 and isinstance(v[0], dict):
                self.emit(indent, opener + "[{", None, comment)
                for k2, x in v[0].items():
                    self.value_lines(indent + 1, key(k2), x)
                self.emit(indent, "}]" + post + closer_suffix)
                return
            self.emit(indent, opener + "[", None, comment)
            for x in v:
                self.value_lines(indent + 1, "", x, closer_suffix=",")
            self.emit(indent, "]" + post + closer_suffix)
            return
        raise TypeError(type(v))

    def block(self, b: Block, indent: int = 0):
        for c in b.lead_comments:
            self.emit(indent, "# " + c if c else "#")
        hdr = b.type + "".join(' "' + esc(l) + '"' for l in b.labels)
        if b.inline and len(b.body) == 1 and isinstance(b.body[0], Attr) and inline_expr(b.body[0].value):
            a = b.body[0]
            self.emit(indent, f"{hdr} {{ {a.name} = {inline_expr(a.value)} }}")
            return
        self.emit(indent, hdr + " {")
        for item in b.body:
            if isinstance(item, Block):
                self.block(item, indent + 1)
            else:
                for c in item.lead_comments:
                    self.emit(indent + 1, "# " + c)
                self.value_lines(indent + 1, item.name, item.value, item.comment)
        self.emit(indent, "}")

    def blank(self):
        self.lines.append(None)

    def render(self) -> str:
        lines = self.lines
        # assign chains
        def widths(ln): return 2 * ln[0] + len(ln[1])
        i = 0
        out_assign_col = {}
        while i < len(lines):
            if lines[i] is not None and lines[i][2] is not None:
                j = i
                while j < len(lines) and lines[j] is not None and lines[j][2] is not None:
                    j += 1
                col = max(widths(lines[k]) for k in range(i, j))
                for k in range(i, j):
                    out_assign_col[k] = col
                i = j
            else:
                i += 1
        texts = []
        for k, ln in enumerate(lines):
            if ln is None:
                texts.append(None); continue
            t = " " * (2 * ln[0]) + ln[1]
            if ln[2] is not None:
                t = t + " " * (out_assign_col[k] - widths(ln) + 1) + ln[2]
            texts.append(t)
        # comment chains
        i = 0
        while i < len(lines):
            if lines[i] is not None and lines[i][3] is not None:
                j = i
                while j < len(lines) and lines[j] is not None and lines[j][3] is not None:
                    j += 1
                col = max(len(texts[k]) for k in range(i, j))
                for k in range(i, j):
                    texts[k] = texts[k] + " " * (col - len(texts[k]) + 1) + "# " + lines[k][3]
                i = j
            else:
                i += 1
        return "\n".join("" if t is None else t for t in texts) + "\n"


def render_file(blocks: list[Block], header: tuple = ()) -> str:
    w = Writer()
    for c in header:
        w.emit(0, "# " + c)
    if header:
        w.blank()
    for n, b in enumerate(blocks):
        if n:
            w.blank()
        w.block(b)
    return w.render()
