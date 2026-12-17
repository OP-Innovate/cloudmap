"""Declarative collector specs: `specs/<service>/<type>.yaml` -> objects implementing the Collector protocol.

A spec is compiled by `SpecCollector`; the engine, guard and writer see an ordinary curated collector
(`type`, `service`, `scope`, `ops`, `absent_codes`, `enumerate`, `on_result`). Every spec is validated against the
botocore model at load time (op exists, read-type name accepted by the guard, params match the input shape, root
path exists in the output shape). A bad spec is skipped and reported in `LOAD_ERRORS`; it never raises.

Extensions beyond the brief's example (all optional):
  enumerate.as          key under which a non-dict item is stored in `configuration` (e.g. QueueUrl)
  enumerate.filter      jmespath predicate over the item (False -> the item is skipped)
  detail[].stage        int; stage N+1 calls are issued once every stage N call of that resource has returned
  detail[].capture      {var: jmespath over the response}; usable as {vars.var} in later calls (e.g. S3 region)
  detail[].select       jmespath applied to the response before it is stored
  detail[].region       template for Call(region=...) (per-call region routing, e.g. "{vars.region}")
  detail[].service      botocore service when it differs from the spec's
  detail[].each         jmespath over {item, vars, id} -> list; one call per value ("{each}" in params, stage >= 1 when it
                        reads vars); the answers are stored together as supplementary[role] = {"status":"ok","value":{value: answer}}
  detail[].role         supplementary key override (default "<svc>:<Op>")
  detail[].into         supplementary (default) | supplementary.<key> | configuration.<a.b> | tags
  detail[].on_error     {ErrorCode: partial|ignore|absent}   partial = field_status[role] = outcome (default)
  uid_parts             list of templates for the uid parts (default: the provider id)
  summarize: true       count-only mode: no rows, no detail calls; counts in `summary_counts`, gap kind "summarized"
Templates: "{id}", "{item.Field}", "{vars.x}", "{arn}", "{account}", "{region}", "{partition}" (a whole-string
template keeps the value's type).
"""
from __future__ import annotations

import copy
import importlib
import json
import importlib.util
import pkgutil
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import jmespath
import yaml

from cloudmap.scan.collectors.base import Call, CallError, Emit
from cloudmap.scan.engine.guard import Guard

from ._common import Curated, clean, failed, ok, tags_of

CURATED_DIR = Path(__file__).resolve().parent
SPEC_DIR = CURATED_DIR / "specs"
SCOPES = ("org", "global", "regional")
ON_ERROR = ("partial", "ignore", "absent")
LOAD_ERRORS: list[tuple[str, str]] = []      # (spec path, message) from the last load; the scan turns these into banner + capture_gap
GAP_SUMMARIZED = "summarized"                # gap kind (00-common); the engine owns the enum
_TPL = re.compile(r"\{([^{}]+)\}")


class SpecError(Exception):
    pass


@dataclass
class Detail:
    op: str
    service: str
    params: dict = field(default_factory=dict)
    into: str = "supplementary"
    optional: bool = True
    on_error: dict = field(default_factory=dict)
    paginate: bool = True
    region: str | None = None
    stage: int = 0
    capture: dict = field(default_factory=dict)
    select: str | None = None
    role: str | None = None
    each: str | None = None


@dataclass
class Spec:
    type: str
    service: str
    scope: str
    op: str
    items: str
    id: str
    params: dict
    paginate: bool
    as_key: str | None
    filter: str | None
    details: list
    absent_codes: tuple
    arn: str | None
    name: str | None
    tags: str | None
    uid_parts: list | None
    redact: list
    edges: list
    summarize: bool
    hooks: str | None
    path: str = ""


# ------------------------------------------------------------------ small helpers
def _jp(expr, data):
    return jmespath.search(expr, data)


def _render(v, env):
    if isinstance(v, str):
        m = _TPL.fullmatch(v)
        if m:
            return _jp(m.group(1), env)
        return _TPL.sub(lambda mm: "" if (x := _jp(mm.group(1), env)) is None else str(x), v)
    if isinstance(v, list):
        return [_render(x, env) for x in v]
    if isinstance(v, dict):
        return {k: _render(x, env) for k, x in v.items()}
    return v


def _set_path(obj: dict, dotted: str, value) -> None:
    parts = dotted.split(".")
    for p in parts[:-1]:
        nxt = obj.get(p)
        if not isinstance(nxt, dict):
            nxt = obj[p] = {}
        obj = nxt
    obj[parts[-1]] = value


def _tags(v) -> dict:
    return tags_of({"Tags": v}) if v is not None else {}


# ------------------------------------------------------------------ parsing + validation
def parse_spec(data: dict, path: str = "") -> Spec:
    if not isinstance(data, dict):
        raise SpecError("spec is not a mapping")
    for k in ("type", "service", "scope", "enumerate"):
        if k not in data:
            raise SpecError(f"missing key {k!r}")
    if data["scope"] not in SCOPES:
        raise SpecError(f"scope must be one of {SCOPES}")
    en = data["enumerate"]
    if not isinstance(en, dict) or "op" not in en:
        raise SpecError("enumerate needs op")
    if not data.get("summarize") and not (en.get("items") and en.get("id")):
        raise SpecError("enumerate needs items and id")
    svc = data["service"]
    details = []
    for d in data.get("detail") or []:
        if "op" not in d:
            raise SpecError("detail entry without op")
        oe = d.get("on_error") or {}
        for code, how in oe.items():
            if how not in ON_ERROR:
                raise SpecError(f"on_error {code}: {how!r} not in {ON_ERROR}")
        details.append(Detail(op=d["op"], service=d.get("service", svc), params=d.get("params") or {},
                              into=d.get("into", "supplementary"), optional=bool(d.get("optional", True)),
                              on_error=dict(oe), paginate=bool(d.get("paginate", True)), region=d.get("region"),
                              stage=int(d.get("stage", 0)), capture=dict(d.get("capture") or {}),
                              select=d.get("select"), role=d.get("role"), each=d.get("each")))
    return Spec(type=data["type"], service=svc, scope=data["scope"], op=en["op"], items=en.get("items", ""),
                id=en.get("id", "@"), params=en.get("params") or {}, paginate=bool(en.get("paginate", True)),
                as_key=en.get("as"), filter=en.get("filter"), details=details,
                absent_codes=tuple(data.get("absent_codes") or ()), arn=data.get("arn"), name=data.get("name"),
                tags=data.get("tags"), uid_parts=data.get("uid_parts"), redact=list(data.get("redact") or []),
                edges=list(data.get("edges") or []), summarize=bool(data.get("summarize", False)),
                hooks=data.get("hooks"), path=path)


_SESSION = None


def _model(service: str):
    global _SESSION
    if _SESSION is None:
        from cloudmap.scan.engine.sessions import new_session  # bundled models only; the one place sessions are made
        _SESSION = new_session()
    return _SESSION.get_service_model(service)


def _check_op(service: str, op: str, params: dict, errs: list, where: str, out_root: str | None = None) -> None:
    try:
        sm = _model(service)
    except Exception as e:  # noqa: BLE001
        errs.append(f"{where}: unknown service {service!r} ({type(e).__name__})")
        return
    if op not in sm.operation_names:
        errs.append(f"{where}: {service}:{op} is not an operation in the botocore model")
        return
    if not Guard(allow=[(service, op)]).is_allowed(service, op):
        errs.append(f"{where}: {service}:{op} is not a read-type operation the guard accepts")
        return
    om = sm.operation_model(op)
    shape = om.input_shape
    members = dict(getattr(shape, "members", {}) or {})
    for p in params:
        if p not in members:
            errs.append(f"{where}: param {p!r} is not in the input shape of {op}")
    for r in getattr(shape, "required_members", []) or []:
        if r not in params:
            errs.append(f"{where}: required param {r!r} of {op} is missing")
    if out_root:
        m = re.match(r"[A-Za-z_][A-Za-z0-9_]*", out_root)
        out = om.output_shape
        if m and out is not None and getattr(out, "members", None) and m.group(0) not in out.members:
            errs.append(f"{where}: path {out_root!r} does not start at a member of the {op} output")


def validate_spec(spec: Spec) -> list[str]:
    errs: list[str] = []
    _check_op(spec.service, spec.op, spec.params, errs, "enumerate", spec.items or None)
    exprs = [("enumerate.items", spec.items), ("enumerate.id", spec.id), ("enumerate.filter", spec.filter),
             ("arn", spec.arn if spec.arn and "{" not in spec.arn else None),
             ("name", spec.name if spec.name and "{" not in spec.name else None), ("tags", spec.tags)]
    for i, d in enumerate(spec.details):
        w = f"detail[{i}]"
        _check_op(d.service, d.op, d.params, errs, w)
        if d.each and d.into != "supplementary":
            errs.append(f"{w}: each stores into supplementary only")
        exprs += [(f"{w}.select", d.select), (f"{w}.each", d.each)] + [(f"{w}.capture.{k}", v) for k, v in d.capture.items()]
    for where, e in exprs:
        if e:
            try:
                jmespath.compile(e)
            except Exception as ex:  # noqa: BLE001
                errs.append(f"{where}: bad path {e!r} ({ex})")
    for i, e in enumerate(spec.edges):
        if not isinstance(e, dict) or not ({"from_policy", "ref"} & set(e)):
            errs.append(f"edges[{i}]: needs from_policy or ref")
        elif "ref" in e and not e.get("rel"):
            errs.append(f"edges[{i}]: ref needs rel")
    return errs


# ------------------------------------------------------------------ compiled collector
class SpecCollector(Curated):
    """A Collector compiled from a Spec. State per resource key is only what staged calls need."""
    tier = None

    def __init__(self, spec: Spec, hooks=None):
        self.spec = spec
        self.type, self.service, self.scope = spec.type, spec.service, spec.scope
        self.absent_codes = tuple(spec.absent_codes)
        self.summarize = spec.summarize
        self.redact = list(spec.redact)
        self.edges = list(spec.edges)
        self.summary_counts: dict[tuple, int] = {}      # (account, region) -> item count (summarize: true)
        self._hooks = hooks
        self._state: dict[str, dict] = {}
        self._lock = threading.Lock()
        ops: list = []
        for o in [(spec.service, spec.op)] + [(d.service, d.op) for d in spec.details]:
            v = o[1] if o[0] == spec.service else o
            if v not in ops:
                ops.append(v)
        self.ops = tuple(ops)

    # ---- enumerate
    def list_calls(self, ctx):
        s = self.spec
        return [Call(s.service, s.op, copy.deepcopy(s.params), paginate=s.paginate)]

    def is_detail(self, call):
        return call.key is not None

    def summary(self, ctx) -> dict | None:
        """For summarize specs: {"count": n, "gap": "summarized"} for (account, region); None if never listed."""
        n = self.summary_counts.get((ctx.account, self.region_of(ctx)))
        return None if n is None else {"count": n, "gap": GAP_SUMMARIZED}

    def on_list(self, ctx, call, body):
        s = self.spec
        items = _jp(s.items, body) if s.items else None
        items = items if isinstance(items, list) else ([] if items is None else [items])
        if s.summarize:
            with self._lock:
                self.summary_counts[(ctx.account, self.region_of(ctx))] = len(items)
            return Emit()
        em = Emit()
        for item in items:
            if s.filter and not _jp(s.filter, item):
                continue
            pid = _jp(s.id, item) if s.id != "@" else item
            if pid is None:
                continue
            pid = str(pid)
            cfg = copy.deepcopy(item) if isinstance(item, dict) else {s.as_key or "Id": item}
            env = self._env(ctx, pid, item, None, {})
            uid_parts = _render(s.uid_parts, env) if s.uid_parts else None
            k, res = self.new(ctx, pid, cfg, tags=_tags(_jp(s.tags, {"configuration": cfg, "item": item}))
                              if s.tags else None, uid_parts=uid_parts)
            self._refresh(res, ctx, pid)
            st = {"item": item, "id": pid, "vars": {}, "stage": None, "left": 0, "each": {}}
            with self._lock:
                self._state[k] = st
            em.resources.append((k, res))
            em.calls.extend(self._issue(ctx, k, res, st))
            if self._hooks and hasattr(self._hooks, "extra_calls"):
                em.calls.extend(self._hooks.extra_calls(res) or [])
        return em

    # ---- detail
    def _env(self, ctx, pid, item, res, vars_):
        return {"id": pid, "item": item, "vars": vars_, "arn": getattr(res, "arn", None), "account": ctx.account,
                "region": ctx.region, "partition": getattr(ctx, "partition", "aws") or "aws"}

    def _issue(self, ctx, key, res, st) -> list:
        """Calls of the next stage that has any; [] (and finalise) when none are left."""
        while True:
            done = st["stage"]
            stages = sorted({d.stage for d in self.spec.details if done is None or d.stage > done})
            if not stages:
                self._finish(res)
                return []
            st["stage"] = stages[0]
            env = self._env(ctx, st["id"], st["item"], res, st["vars"])
            calls = []
            for d in self.spec.details:
                if d.stage != st["stage"]:
                    continue
                for each in ([None] if not d.each else (_jp(d.each, env) or [])):
                    params = _render(copy.deepcopy(d.params), {**env, "each": each})
                    if d.each:
                        st["each"][(d.service, d.op, json.dumps(params, sort_keys=True))] = each
                    calls.append(Call(d.service, d.op, params, paginate=d.paginate, key=key, optional=d.optional,
                                      region=_render(d.region, env) if d.region else None))
            if calls:
                st["left"] = len(calls)
                return calls

    def _detail_of(self, call):
        for d in self.spec.details:
            if d.op == call.op and d.service == call.service:
                return d
        return None

    def role(self, call):
        d = self._detail_of(call)
        return (d.role if d and d.role else None) or super().role(call)

    def _refresh(self, res, ctx, pid):
        """(Re)derive arn (kept once set) and name (spec value wins over the Name tag) from the row so far."""
        s = self.spec
        row = {"configuration": res.configuration, "supplementary": res.supplementary, "tags": res.tags, "id": pid}
        env = self._env(ctx, pid, None, res, {})
        for attr, expr in (("arn", s.arn), ("name", s.name)):
            if not expr or (attr == "arn" and res.arn):
                continue
            v = _render(expr, {**env, **row}) if "{" in expr else _jp(expr, row)
            if isinstance(v, str) and v:
                setattr(res, attr, v)

    def _advance(self, ctx, call, res) -> Emit:
        with self._lock:
            st = self._state.get(call.key)
            if st is None:
                return Emit()
            st["left"] -= 1
            last = st["left"] <= 0
        self._refresh(res, ctx, st["id"])
        if not last:
            return Emit()
        return Emit(calls=self._issue(ctx, call.key, res, st))

    def _finish(self, res):
        if self._hooks and hasattr(self._hooks, "normalise"):
            self._hooks.normalise(res)

    def on_detail(self, ctx, call, res, body):
        d = self._detail_of(call)
        role = self.role(call)
        st = self._state.get(call.key)
        if d is None or st is None:
            res.supplementary[role] = ok(body)
            return None
        for var, expr in d.capture.items():
            st["vars"][var] = _jp(expr, body)
        value = _jp(d.select, body) if d.select else body
        into = d.into
        if d.each:
            cur = res.supplementary.setdefault(role, {"status": "ok", "value": {}})
            if cur["status"] == "ok":       # a failed sibling call keeps its failure status
                cur["value"][str(st["each"].get((d.service, d.op, json.dumps(call.params, sort_keys=True))))] = copy.deepcopy(value)
        elif into == "tags":
            res.tags = {**res.tags, **_tags(value if not isinstance(value, dict) or "Tags" not in value else value["Tags"])}
            res.supplementary[role] = {"status": "ok"}
        elif into.startswith("configuration"):
            path = into.split(".", 1)[1] if "." in into else ""
            if path:
                _set_path(res.configuration, path, copy.deepcopy(value))
            elif isinstance(value, dict):
                res.configuration.update(copy.deepcopy(value))
            res.supplementary[role] = {"status": "ok"}
        else:
            if into.startswith("supplementary."):
                role = into.split(".", 1)[1]
            res.supplementary[role] = ok(value)
        return self._advance(ctx, call, res)

    def on_detail_error(self, ctx, call, res, err):
        d = self._detail_of(call)
        role = self.role(call)
        how = (d.on_error.get(err.code) if d else None) or ("absent" if err.code in self.absent_codes else "partial")
        if how == "absent":
            res.supplementary[role] = {"status": "absent", "error_code": err.code}
            res.field_status.pop(role, None)
        elif how == "ignore":
            res.field_status.pop(role, None)
        else:
            res.supplementary[role] = failed(err)
            if res.supplementary[role]["status"] == "absent":
                res.field_status.pop(role, None)
            else:
                res.field_status[role] = err.outcome
        return self._advance(ctx, call, res)


# ------------------------------------------------------------------ discovery
def python_types() -> set[str]:
    """Types provided by the Python curated collectors (specs may not duplicate them)."""
    import cloudmap.scan.collectors.curated as pkg
    out = set()
    for m in pkgutil.iter_modules(pkg.__path__):
        if m.name.startswith("_") or m.name == "spec_loader":
            continue
        try:
            mod = importlib.import_module(f"{pkg.__name__}.{m.name}")
        except Exception:  # noqa: BLE001
            continue
        got = getattr(mod, "COLLECTORS", None)
        if callable(got) and not isinstance(got, (list, tuple)):
            continue
        for c in got or []:
            out.update(getattr(c, "types", None) or (getattr(c, "type", None),))
    return out - {None}


def _load_hooks(spec: Spec, base: Path):
    if not spec.hooks:
        return None
    for p in (Path(spec.path).parent / Path(spec.hooks).name, base / spec.hooks, CURATED_DIR / spec.hooks):
        if p.is_file():
            sp = importlib.util.spec_from_file_location(f"cmap_spec_hooks_{spec.type.replace('::', '_')}", p)
            mod = importlib.util.module_from_spec(sp)
            sp.loader.exec_module(mod)
            return mod
    raise SpecError(f"hooks file {spec.hooks!r} not found")


def load_specs(dirs=None, *, avoid_types=()) -> tuple[list[Spec], list[tuple[str, str]], dict]:
    """Parse + validate every `<dir>/<service>/<type>.yaml`. Returns (specs, errors, hooks by type)."""
    dirs = [Path(d) for d in (dirs if dirs is not None else [SPEC_DIR])]
    specs, errors, hooks, seen = [], [], {}, set(avoid_types)
    for base in dirs:
        for p in sorted(base.glob("*/*.yaml")) if base.is_dir() else []:
            try:
                spec = parse_spec(yaml.safe_load(p.read_text(encoding="utf-8")), str(p))
                errs = validate_spec(spec)
                if spec.type in seen:
                    errs.append(f"type {spec.type} is already provided (Python collector or another spec)")
                if errs:
                    errors.append((str(p), "; ".join(errs)))
                    continue
                hooks[spec.type] = _load_hooks(spec, base)
                seen.add(spec.type)
                specs.append(spec)
            except Exception as e:  # noqa: BLE001  (a bad spec is a reported error, never a crash)
                errors.append((str(p), f"{type(e).__name__}: {e}"))
    return specs, errors, hooks


def build_collectors(dirs=None) -> tuple[list, list, list]:
    """(collectors, specs, errors). Never raises."""
    try:
        avoid = python_types()
    except Exception:  # noqa: BLE001
        avoid = set()
    specs, errors, hooks = load_specs(dirs, avoid_types=avoid)
    return [SpecCollector(s, hooks.get(s.type)) for s in specs], specs, errors


def COLLECTORS():  # noqa: N802  -- discovered by collectors.base.load_collectors (callable form)
    cols, _specs, errors = build_collectors()
    LOAD_ERRORS[:] = errors
    return cols
