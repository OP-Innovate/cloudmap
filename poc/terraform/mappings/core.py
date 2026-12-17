"""Mapping registry and the per-resource mapping context (MapCtx) for cloudmap tfgen.

A mapping is a function `fn(ctx, r)` registered for one or more inventory resource types
(CloudFormation names, e.g. AWS::EC2::VPC). Through `ctx` it:
  * emits Terraform resource blocks           ctx.res(tf_type, hint, file, attrs, import_id=...)
  * marks foreign keys to resolve later       ctx.fk(literal)   -> reference / cross-module variable / literal
  * publishes values other blocks may refer to ctx.publish(block, attr, literal)
  * records what it could not express          ctx.miss(pointer, reason, gap_class)
  * records approximations                     ctx.approx(pointer, text)
Sensitive values need no work in a mapping: every redaction marker that reaches a block is turned into a
sensitive variable by the resolver in tfgen.py, so a marker can never be written as a literal.

Everything the mapping reads through ctx.get / ctx.supp is recorded as consumed; any captured top-level
configuration key or supplementary entry that is neither consumed nor declared read-only becomes a
`missing` ledger item automatically, so the ledger cannot silently under-report.
"""
from __future__ import annotations

import json
import re
import urllib.parse
from dataclasses import dataclass, field
from typing import Any

from .hcl import Attr, Block, JsonEncode, Raw, Ref, Tmpl  # noqa: F401  (re-exported for mappings)

REGISTRY: dict[str, Any] = {}
NOT_SET = {"absent", "not_applicable", "skipped", "not_requested"}   # read fine, setting simply not configured


def read_failed(status) -> bool:
    """A supplementary read that did not return the value (denied, error, unavailable, throttled, ...)."""
    return status not in (None, "ok") and status not in NOT_SET


def mapping(*cfn_types: str):
    def deco(fn):
        for t in cfn_types:
            REGISTRY[t] = fn
        return fn
    return deco


# ------------------------------------------------------------------ IR
@dataclass(frozen=True)
class FK:
    """A foreign-key literal (an id / ARN / name of another inventory object) to resolve after naming."""
    value: str
    attr: str | None = None      # preferred attribute on the target (id, arn, name); None = whatever was published


@dataclass(frozen=True)
class Var:
    """A module input variable (declared in the module and in the root, wired root -> module)."""
    name: str
    description: str
    sensitive: bool = False
    optional: bool = False       # optional argument -> default = null (plans work without a value)
    default: Any = "\0none"      # explicit default (e.g. name_suffix = "")


@dataclass(eq=False)
class TfRes:
    tf_type: str
    hint: str
    file: str                    # network | compute | data | iam | security | dns | org
    body: list                   # Attr | Block (nested blocks); values may contain FK / JsonEncode / markers
    uid: str
    part: str = ""
    import_id: str | None = None
    account: str = ""
    region: str = ""
    module: str = ""             # filled by tfgen
    name: str = ""               # filled by tfgen (naming pass)
    prevent_destroy: bool = False
    ignore_changes: list = field(default_factory=list)
    import_only: bool = False
    comments: tuple = ()
    kind: str = "resource"       # resource | data
    no_import: str | None = None  # reason when no import exists (applied as an idempotent in-place update)
    import_identity: dict | None = None  # import by resource identity (Terraform >= 1.12) instead of id
    clone_import: bool = False   # clone: object auto-created by AWS with a deterministic id -> adopt by import

    @property
    def address(self) -> str:
        return (f"data.{self.tf_type}.{self.name}" if self.kind == "data" else f"{self.tf_type}.{self.name}")


# Keys never expressed because they are read-only / observed facts (case-insensitive, any resource type).
GLOBAL_READONLY = {k.lower() for k in (
    "State", "Status", "OwnerId", "CreationDate", "CreateDate", "CreatedTime", "CreateTime", "CreationTime",
    "LaunchTime", "LastModified", "LastModifiedDate", "LastUpdatedTime", "Arn", "Tags", "TagSet", "TagList", "IsDefault",
    "RequesterManaged", "RoleLastUsed", "ResourceOwnerId", "OwnerAccountId", "AccountId", "Region",
)}


def ci_get(d: Any, key: str):
    """Case-insensitive dict lookup (Config items use camelCase, API responses PascalCase)."""
    if not isinstance(d, dict):
        return None, None
    if key in d:
        return key, d[key]
    lk = key.lower()
    for k in d:
        if k.lower() == lk:
            return k, d[k]
    return None, None


def path_get(d: Any, path: str):
    cur = d
    for part in path.split("."):
        if isinstance(cur, list):
            try:
                cur = cur[int(part)]
            except (ValueError, IndexError):
                return None
            continue
        _, cur = ci_get(cur, part)
        if cur is None:
            return None
    return cur


def parse_policy(v: Any):
    """Policy documents arrive as objects, JSON strings or URL-encoded JSON strings (IAM)."""
    if v is None or isinstance(v, (dict, list)):
        return v
    if isinstance(v, str):
        s = v.strip()
        for cand in (s, urllib.parse.unquote(s)):
            try:
                return json.loads(cand)
            except ValueError:
                continue
    return v


_SLUG = re.compile(r"[^a-z0-9]+")


def slug(hint: str, maxlen: int = 48) -> str:
    s = _SLUG.sub("_", (hint or "").lower()).strip("_")
    if not s:
        s = "r"
    if not s[0].isalpha():
        s = "r_" + s
    return s[:maxlen].rstrip("_")


def tags_dict(v: Any) -> dict:
    if isinstance(v, dict):
        return {str(k): str(x) for k, x in v.items()}
    out = {}
    if isinstance(v, list):
        for t in v:
            if isinstance(t, dict):
                _, k = ci_get(t, "Key")
                _, x = ci_get(t, "Value")
                if k is not None:
                    out[str(k)] = "" if x is None else str(x)
    return out


def bool_of(v):
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        if v.lower() in ("enable", "enabled", "true", "yes"):
            return True
        if v.lower() in ("disable", "disabled", "false", "no"):
            return False
    if isinstance(v, dict):
        _, x = ci_get(v, "Value")
        return bool_of(x)
    return v


EMIT_DEFAULTS = False   # repro mode: every captured value is written, even when it equals the provider default


def A(name: str, value: Any, default: Any = "\0nodefault") -> Attr | None:
    """Attribute, or None when the value is absent or (codify mode) equals the provider default."""
    if value is None:
        return None
    if EMIT_DEFAULTS:
        return Attr(name, value)
    if default != "\0nodefault" and value == default:
        return None
    if isinstance(value, (list, dict)) and not value and default != "\0nodefault":
        return None
    return Attr(name, value)


def B(type_: str, *items, labels: tuple = ()) -> Block | None:
    body = [i for i in items if i is not None]
    return Block(type_, labels, body) if body else None


def tmpl(*parts):
    """A string, or a template when some parts are expressions (Var / FK / Raw)."""
    if all(isinstance(p, str) for p in parts):
        return "".join(parts)
    return Tmpl(tuple(parts))


def body(*items) -> list:
    return [i for i in items if i is not None]


def _deep_find(v: Any, lkey: str, depth: int):
    if depth < 0:
        return None
    if isinstance(v, dict):
        for k in v:
            if k.lower() == lkey:
                return v[k]
        for k in sorted(v):
            r = _deep_find(v[k], lkey, depth - 1)
            if r is not None:
                return r
    return None


# ------------------------------------------------------------------ context
class MapCtx:
    def __init__(self, gen, r: dict):
        self.gen = gen
        self.r = r
        self.cfg = r.get("configuration") or {}
        self.supp_all = r.get("supplementary") or {}
        self.used: set[str] = set()          # lower-cased top-level config keys / supplementary keys consumed
        self.readonly: set[str] = set()
        self.blocks: list[TfRes] = []
        self.missing: list[dict] = []
        self.approximations: list[dict] = []
        self.status: str | None = None       # override: import_only | not_expressible
        self.reason: str | None = None
        self.publishes: list[tuple] = []     # (TfRes, attr, literal)
        self.operator_inputs: list[dict] = []
        self.fixed_reasons: dict[str, str] = {}   # lower-cased key -> why it is not an argument here
        self.inexact_fields: dict[str, str] = {}  # pointer -> why the value is approximated
        self.not_captured_items: list[dict] = []  # values whose read failed: never emitted, operator must verify

    # ---- reading -------------------------------------------------
    @property
    def uid(self) -> str:
        return self.r["uid"]

    @property
    def account(self) -> str:
        return self.r["account_id"]

    @property
    def region(self) -> str:
        return self.r["region"]

    def get(self, path: str, default=None):
        top = path.split(".")[0]
        k, _ = ci_get(self.cfg, top)
        if k is not None:
            self.used.add("c:" + k.lower())
        v = path_get(self.cfg, path)
        return default if v is None else v

    def deep(self, key: str):
        """Find a distinctive key anywhere in configuration, then in supplementary values (unwrapped)."""
        k, v = ci_get(self.cfg, key)
        if k is not None:
            self.used.add("c:" + k.lower())
            return v
        for sk in sorted(self.supp_all):
            e = self.supp_all[sk]
            wrapped = isinstance(e, dict) and "status" in e
            val = e.get("value") if wrapped else e
            found = _deep_find(val, key.lower(), 4)
            if found is not None:
                self.used.add("s:" + sk.lower())
                return found if (not wrapped or e.get("status") == "ok") else None
        return None

    def fixed(self, *keys: str, reason: str):
        """Keys that are settable in general but fixed by AWS for this object (e.g. default SG description)."""
        for k in keys:
            self.readonly.add(k.lower())
            self.fixed_reasons[k.lower()] = reason

    def inexact(self, pointer: str, reason: str):
        """A captured value that is expressed only approximately."""
        self.inexact_fields[pointer] = reason
        self.approx(pointer, reason)

    def not_captured(self, pointer: str, status, error_code=None):
        item = {"pointer": pointer, "status": status, "error_code": error_code,
                "reason": f"not captured: {status}" + (f"/{error_code}" if error_code else "")}
        if item not in self.not_captured_items:
            self.not_captured_items.append(item)

    def captured(self, key: str, op: str):
        """Configuration value `key` filled by supplementary read `op`, or None (recorded as not captured) when the
        read failed. Never returns a placeholder: a resource needing it must not be emitted."""
        k, st, _ = self.supp_entry(op)   # also marks the call consumed (it carries the same value)
        v = self.get(key)
        if v is not None:
            return v
        if k is None:
            self.not_captured(f"/configuration/{key}", "not_collected")
        elif not read_failed(st):
            self.not_captured(f"/configuration/{key}", st or "missing")
        return None

    def ignore(self, *keys: str):
        """Declare configuration keys as read-only/observed (not a gap)."""
        for k in keys:
            self.readonly.add(k.lower())

    def supp_entry(self, *names: str):
        """Find a supplementary entry by key ('s3:GetBucketPolicy') or operation / short name ('GetBucketPolicy',
        'BucketPolicy'). Returns (key, status, value) or (None, None, None)."""
        wanted = [n.lower() for n in names]
        for k in sorted(self.supp_all):
            kl = k.lower()
            short = kl.split(":", 1)[-1]
            op, _, frag = short.partition("#")
            cands = {kl, short, op, frag} - {""}
            for pre in ("get", "describe", "list"):
                if op.startswith(pre):
                    cands.add(op[len(pre):])
            if cands & set(wanted):
                e = self.supp_all[k]
                self.used.add("s:" + kl)
                if isinstance(e, dict) and "status" in e and set(e) <= {"status", "value", "error", "error_code", "call_id", "detail"}:
                    st = e.get("status")
                    if read_failed(st):
                        self.not_captured(f"/supplementary/{k}", st, e.get("error_code"))
                    return k, st, e.get("value")
                return k, "ok", e
        return None, None, None

    def supp(self, *names: str, inner: str | None = None):
        """Value of a supplementary entry (unwrapped), optionally a key inside it; falls back to configuration."""
        k, st, v = self.supp_entry(*names)
        if k is None:
            for n in names:
                ck, cv = ci_get(self.cfg, n)
                if ck is not None:
                    self.used.add("c:" + ck.lower())
                    k, st, v = ck, "ok", cv
                    break
        if st != "ok" or v is None:
            return None
        if inner:
            return path_get(v, inner)
        return v

    def tags(self) -> dict | None:
        t = tags_dict(self.r.get("tags"))
        if not t:
            t = tags_dict(self.get("Tags") or self.get("TagSet") or self.get("TagList"))
        out = {k: v for k, v in sorted(t.items()) if not k.startswith("aws:")}
        if len(out) != len(t):
            self.approx("/tags", "aws:* tags are reserved and set by AWS; not managed by Terraform")
        return out or None

    def name_hint(self, *fallbacks) -> str:
        t = tags_dict(self.r.get("tags")) or tags_dict(self.cfg.get("Tags") if isinstance(self.cfg, dict) else None)
        for c in (t.get("Name"), self.r.get("name"), *fallbacks, self.r.get("primary_id")):
            if c:
                return str(c)
        return "r"

    # ---- writing -------------------------------------------------
    def fk(self, v: Any, attr: str | None = None):
        if v is None:
            return None
        if isinstance(v, list):
            return [self.fk(x, attr) for x in v if x is not None]
        return FK(str(v), attr)

    def res(self, tf_type: str, hint: str, file: str, attrs: list, part: str = "", import_id: str | None = None,
            account: str | None = None, region: str | None = None, **kw) -> TfRes:
        b = TfRes(tf_type=tf_type, hint=hint, file=file, body=[a for a in attrs if a is not None], uid=self.uid,
                  part=part, import_id=import_id, account=account or self.account,
                  region=region or self.region, **kw)
        self.blocks.append(b)
        return b

    def publish(self, b: TfRes, attr: str, literal: Any):
        if literal:
            self.publishes.append((b, attr, str(literal)))

    def miss(self, pointer: str, reason: str, gap_class: str = "unmapped"):
        self.missing.append({"pointer": pointer, "reason": reason, "gap_class": gap_class})

    def approx(self, pointer: str, text: str):
        self.approximations.append({"pointer": pointer, "note": text})

    def var(self, name: str, description: str, sensitive: bool = False, optional: bool = False,
            pointer: str | None = None, default: Any = "\0none") -> Var:
        if default == "\0none":
            self.operator_inputs.append({"pointer": pointer or "/", "variable": name, "note": description})
        return Var(name, description, sensitive, optional, default)

    def raw(self, text: str):
        return Raw(text)

    def data(self, tf_type: str, name: str, attrs: list, account: str | None = None, region: str | None = None,
             file: str = "data_sources", comments: tuple = ()) -> TfRes:
        b = TfRes(tf_type=tf_type, hint=name, file=file, body=[a for a in attrs if a is not None],
                  uid=self.uid, part="data:" + tf_type + ":" + name, account=account or self.account,
                  region=region or self.region, kind="data", comments=comments)
        self.blocks.append(b)
        return b

    def reflected(self, reason: str):
        """Row reflected read-only (data source / AWS-owned object), not managed."""
        self.status = "reflected"
        self.reason = reason

    def not_expressible(self, reason: str):
        self.status = "not_expressible"
        self.reason = reason

    # ---- finishing -----------------------------------------------
    def unconsumed(self) -> list[dict]:
        out = []
        if isinstance(self.cfg, dict):
            for k in sorted(self.cfg):
                kl = k.lower()
                if "c:" + kl in self.used or kl in self.readonly or kl in GLOBAL_READONLY:
                    continue
                if kl.endswith("id") and str(self.cfg[k]) == str(self.r.get("primary_id")):
                    continue
                v = self.cfg[k]
                if v in (None, "", [], {}):
                    continue
                out.append({"pointer": f"/configuration/{k}", "reason": "captured but not expressed by this mapping",
                            "gap_class": "unmapped"})
        for k in sorted(self.supp_all):
            if "s:" + k.lower() in self.used or k.lower().split(":", 1)[-1] in self.readonly:
                continue
            if any(t in k.lower() for t in ("tagging", "listtagsforresource", "describetags", "listtags")):
                continue
            e = self.supp_all[k]
            st = e.get("status") if isinstance(e, dict) else "ok"
            if st in NOT_SET:
                continue
            if read_failed(st):
                self.not_captured(f"/supplementary/{k}", st, e.get("error_code") if isinstance(e, dict) else None)
                continue
            out.append({"pointer": f"/supplementary/{k}",
                        "reason": "supplementary read %s; not expressed by this mapping" % st,
                        "gap_class": "capture_gap" if st in ("denied", "error") else "unmapped"})
        return out
