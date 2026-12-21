"""Tier B collector: one Collector per botocore service, built at runtime from graph.ServiceGraph.

No per-service code.  The collector implements the contract interface (collectors/base.py): it declares
every op it may call (``ops``, feeds the read-only allowlist), returns the root calls from ``enumerate``,
and turns each result into resources plus follow-up detail calls in ``on_result``.

Resource identity
-----------------
* ``uid`` source: an ARN field of the item (``TopicArn``), else an override ``arn_template``
  (SQS queues, DynamoDB tables), else an ARN found later in a detail output (``DescribeGlobalTable``) -- in
  that case the Res's ``arn``/``provider_id``/``uid_parts`` are updated in place when that detail result
  arrives, so **the engine must derive the uid when it seals the resource, not at register time**.
  Without any ARN: synthetic ``arn:cmap:<service>:<region>:<account>:<Kind>/<id>`` (region empty for
  global services), ``id`` from the kind's id field(s), else a 16-hex content hash of the item.
* ``type``: the known CloudFormation type (graph.CFN_TYPES, inventory type_map guesses, override) else
  ``botocore::<service>::<Kind>``.
* ``region``: ``"global"`` for global services, else the context's Region.

Configuration layout (documented contract for consumers)
--------------------------------------------------------
``Res.configuration`` is::

    { <every field of the list item, verbatim>,            # scalar items: {<SingularName>: value}
      "<DetailOp>": <that op's full response, verbatim>,   # one key per detail op that succeeded,
      ... }                                                # minus ResponseMetadata / pagination tokens

e.g. an SQS queue: ``{"QueueUrl": "...", "GetQueueAttributes": {"Attributes": {"QueueArn": ..., "Policy": ...}},
"ListQueueTags": {"Tags": {...}}, "ListDeadLetterSourceQueues": {"queueUrls": []}}``.
A child list op (``ListAliases``) is stored verbatim under the parent too, and each child item also
becomes its own resource.  A singleton root (``GetAccountSettings``) is a resource whose configuration
is ``{"<Op>": response}``.  Failed optional detail calls are recorded in ``Res.field_status[op]`` (outcome).
``Res.supplementary["modeldriven"]`` = ``{"kind", "list_op", "list_params", "parent_key", "id", "id_basename"}``
(provenance).
Tags (any detail op with ``Tag`` in its name returning ``Tags``/``tags``, or a ``Tags`` item field) are
normalised into ``Res.tags``; the raw form stays in configuration.

Selection and precedence
------------------------
``build_collectors`` picks services from (a) an explicit list, (b) evidence (active services the core
passes), (c) a rotating long-tail slice ``longtail_slice(services, i, n)`` (sha256(name) mod n == i:
deterministic, and adding a service never reshuffles the others).  ``exclude_services`` drops whole
services and ``exclude_types`` drops kinds whose type a curated collector owns (their ops leave the
allowlist too), unless listed in ``force_services`` / ``force_types``.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from dataclasses import dataclass, field

from ..base import Call, CallError, Emit, Res
from . import graph as G
from .classify import is_refused

_DROP = G.TOKEN_MEMBERS
_TAG_OP = re.compile(r"Tag")


# ----------------------------------------------------------------------------------------- small helpers
def _clean(out) -> dict:
    if not isinstance(out, dict):
        return {"Value": out}
    return {k: v for k, v in out.items() if k not in _DROP}


def _get(obj, path):
    cur = obj
    for p in path:
        if isinstance(cur, dict):
            cur = cur.get(p)
        else:
            return None
    return cur


def _hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()[:16]


def _norm_tags(t) -> dict:
    if isinstance(t, dict):
        return {str(k): v for k, v in t.items()}
    out = {}
    if isinstance(t, list):
        for e in t:
            if isinstance(e, dict):
                k = e.get("Key", e.get("key", e.get("TagKey")))
                if k is not None:
                    out[str(k)] = e.get("Value", e.get("value", e.get("TagValue")))
    return out


def _lenb(n: int) -> str:
    for lim, b in ((0, "0"), (7, "1-7"), (15, "8-15"), (31, "16-31"), (63, "32-63"), (127, "64-127")):
        if n <= lim:
            return b
    return "128+"


def _redact_pointer(obj, pointer: str, rule: str):
    """Fallback redaction for override-declared pointers (the engine redacts botocore-sensitive shapes
    before on_result; this guarantees override pointers are markers even if the engine does not know them).
    Supports '*' for every list element / dict value."""
    parts = [p.replace("~1", "/").replace("~0", "~") for p in pointer.strip("/").split("/") if p != ""]

    def walk(cur, i):
        if i == len(parts) - 1:
            keys = (range(len(cur)) if isinstance(cur, list) else list(cur)) if parts[i] == "*" else [parts[i]]
            for k in keys:
                try:
                    if isinstance(cur, list):
                        k = int(k)
                    v = cur[k]
                except (KeyError, IndexError, ValueError, TypeError):
                    continue
                if isinstance(v, str) and v.startswith("cmap:redacted:"):
                    continue
                s = v if isinstance(v, str) else json.dumps(v, default=str)
                cur[k] = f"cmap:redacted:v1:secret:fp=none:len={_lenb(len(s))}:rule={rule}"
            return
        nxt = (cur if isinstance(cur, list) else list(cur.values())) if parts[i] == "*" else None
        if nxt is None:
            try:
                nxt = [cur[int(parts[i])] if isinstance(cur, list) else cur[parts[i]]]
            except (KeyError, IndexError, ValueError, TypeError):
                return
        for n in nxt:
            if isinstance(n, (dict, list)):
                walk(n, i + 1)

    if parts and isinstance(obj, (dict, list)):
        walk(obj, 0)


# ----------------------------------------------------------------------------------------- the collector
class ModelDrivenCollector:
    """Contract Collector for one botocore service (see module docstring)."""

    tier = "modeldriven"

    def __init__(self, graph: G.ServiceGraph, exclude_types=(), force_types=()):
        self.graph = graph
        self.service = graph.service
        self.scope = graph.scope
        self.type = f"modeldriven::{graph.service}"
        ex = set(exclude_types) - set(force_types)
        self.excluded_kinds = {n for n, k in graph.kinds.items()
                               if k.type in ex or (k.parent and graph.kinds[k.parent].type in ex)}
        self.kinds = {n: k for n, k in graph.kinds.items() if n not in self.excluded_kinds}
        self.types = tuple(sorted({k.type for k in self.kinds.values()} |
                                  {m["type"] for m in graph.singletons.values()}))
        self.root_kind = {}
        for n, k in self.kinds.items():
            if k.hop == 0:
                for o in k.list_ops:
                    self.root_kind[o] = n
        self.detail = {(n, d.op): d for n, k in self.kinds.items() for d in k.details}
        ops = set(graph.singletons) | set(self.root_kind)
        ops |= {d.op for (n, _), d in self.detail.items()}
        self.ops = tuple(sorted(o for o in ops if not is_refused(self.service, o)))
        self.extra_sensitive = {op: list(v) for op, v in (graph.override.get("sensitive") or {}).items()}
        self._seen: dict[tuple, set] = {}
        self._lock = threading.Lock()
        self.scopes: set | None = None     # evidence-active: only these (account, Region) pairs (None = everywhere)

    def offered_in(self, ctx_region: str) -> bool:
        """botocore endpoint data: the service exists in this Region (the audit says region_not_offered otherwise)."""
        return self.graph.available_in(ctx_region)

    def reset(self):
        """Forget which resource keys were emitted (call between scans when reusing an instance)."""
        with self._lock:
            self._seen.clear()

    def __repr__(self):
        return f"<ModelDrivenCollector {self.service} kinds={len(self.kinds)} ops={len(self.ops)}>"

    # -- helpers
    def _region(self, ctx):
        return "global" if self.scope == "global" else ctx.region

    def _call_region(self):
        return self.graph.global_region if self.scope == "global" else None

    def _key(self, kind, pid):
        return f"tb|{self.service}|{kind}|{pid}"

    @staticmethod
    def _parse_key(key):
        _, svc, kind, pid = key.split("|", 3)
        return kind, pid

    def _mark_seen(self, ctx, key) -> bool:
        with self._lock:
            s = self._seen.setdefault((getattr(ctx, "principal", None), ctx.account, ctx.region), set())
            if key in s:
                return False
            s.add(key)
            return True

    def _sanitize(self, op, out: dict) -> dict:
        for ptr in self.extra_sensitive.get(op, ()):
            _redact_pointer(out, ptr, f"tierb.override.{self.service}")
        return out

    # -- contract
    def enumerate(self, ctx) -> list:
        if not self.graph.available_in(ctx.region):
            return []
        if self.scopes is not None and (ctx.account, "global" if self.scope == "global" else ctx.region) not in self.scopes:
            return []
        calls = []
        for o, meta in sorted(self.graph.singletons.items()):
            calls.append(Call(self.service, o, dict(meta.get("params") or {}), paginate=o in self.graph.paginated,
                              region=self._call_region()))
        for o, n in sorted(self.root_kind.items()):
            k = self.kinds[n]
            calls.append(Call(self.service, o, dict(k.list_params.get(o, {})), paginate=o in self.graph.paginated,
                              region=self._call_region()))
        return calls

    def on_result(self, ctx, call: Call, result) -> Emit:
        if call.key is None:
            if call.op in self.graph.singletons:
                return self._singleton(ctx, call, result)
            if call.op in self.root_kind:
                if isinstance(result, CallError):
                    return Emit()
                out = self._sanitize(call.op, _clean(result))
                return self._items(ctx, self.kinds[self.root_kind[call.op]], call.op, call.params, out, None)
            return Emit()
        kind, _ = self._parse_key(call.key)
        d = self.detail.get((kind, call.op))
        if d is None:
            return Emit()
        res = ctx.resource(call.key)
        if isinstance(result, CallError):
            res.field_status[call.op] = result.outcome
            for d2 in self.kinds[kind].details:
                if d2.after == call.op:
                    res.field_status[d2.op] = "skipped"
            return Emit()
        out = self._sanitize(call.op, _clean(result))
        res.configuration[call.op] = out
        if _TAG_OP.search(call.op):
            t = out.get("Tags", out.get("tags", out.get("TagList")))
            if t is not None:
                res.tags.update(_norm_tags(t))
        k = self.kinds[kind]
        emit = Emit()
        if k.arn is not None and k.arn.kind == "detail" and k.arn.op == call.op:
            arn = _get(out, k.arn.path)
            if isinstance(arn, str) and arn.startswith("arn:"):
                res.arn = arn
                res.provider_id = arn
                res.uid_parts = (arn,)
        if d.child_kind and d.child_kind in self.kinds:
            emit = self._items(ctx, self.kinds[d.child_kind], call.op, call.params, out, call.key)
        for d2 in k.details:
            if d2.after == call.op:
                c = self._detail_call(ctx, k, d2, call.key, res, self._parent_cfg(ctx, res))
                if c is not None:
                    emit.calls.append(c)
                else:
                    res.field_status.setdefault(d2.op, "not_applicable")
        return emit

    # -- builders
    def _singleton(self, ctx, call, result) -> Emit:
        if isinstance(result, CallError):
            return Emit()
        meta = self.graph.singletons[call.op]
        noun = meta["type"].rsplit("::", 1)[-1]
        region = self._region(ctx)
        pid = f"arn:cmap:{self.service}:{'' if region == 'global' else region}:{ctx.account}:{noun}/default"
        res = Res(type=meta["type"], provider_id=pid, configuration={call.op: self._sanitize(call.op, _clean(result))},
                  region="global" if self.scope == "global" else None, uid_parts=(pid,), tier="modeldriven",
                  attrs={"layer": "detail"},
                  supplementary={"modeldriven": {"kind": noun, "list_op": call.op, "singleton": True}})
        return Emit(resources=[(self._key(noun, pid), res)])

    def _parent_cfg(self, ctx, res):
        pk = (res.supplementary.get("modeldriven") or {}).get("parent_key")
        if not pk:
            return None
        try:
            return ctx.resource(pk).configuration
        except Exception:  # noqa: BLE001
            return None

    def _items(self, ctx, k: G.Kind, op, params, out, parent_key) -> Emit:
        emit = Emit()
        path = k.list_keys.get(op, k.list_key)
        items = _get(out, path) or []
        parent_cfg = None
        if parent_key:
            try:
                parent_cfg = ctx.resource(parent_key).configuration
            except Exception:  # noqa: BLE001
                parent_cfg = None
        region = self._region(ctx)
        for item in items:
            cfg = dict(item) if isinstance(item, dict) else {k.scalar_name or k.name: item}
            idv = self._eval_ident(k.id, k, cfg, params, parent_cfg)
            if idv is None or isinstance(idv, (dict, list)):
                idv = _hash(item)
            idv = str(idv)
            names = dict(id=idv, id_basename=idv.rstrip("/").rsplit("/", 1)[-1])
            arn = None
            if k.arn is not None and k.arn.kind != "detail":
                a = self._eval_ident(k.arn, k, cfg, params, parent_cfg, names)
                arn = a if isinstance(a, str) and a.startswith("arn:") else None
            if arn is None and k.arn_template:
                arn = k.arn_template.format(partition=getattr(ctx, "partition", "aws") or "aws",
                                            region="" if region == "global" else region,
                                            account=ctx.account, **names)
            name = self._eval_ident(k.name_src, k, cfg, params, parent_cfg, names) if k.name_src else None
            pid = arn or f"arn:cmap:{self.service}:{'' if region == 'global' else region}:{ctx.account}:{k.name}/{idv}"
            key = self._key(k.name, f"{k.name}/{idv}" if not arn else arn)
            tags = _norm_tags(cfg.get("Tags", cfg.get("tags"))) if ("Tags" in cfg or "tags" in cfg) else {}
            res = Res(type=k.type, provider_id=pid, configuration=cfg, arn=arn,
                      name=name if isinstance(name, str) else None, tags=tags,
                      region="global" if self.scope == "global" else None, uid_parts=(pid,), tier="modeldriven",
                      attrs={"layer": "detail"},      # scanner flag: the map shows Tier B rows in its detail layer only
                      supplementary={"modeldriven": {"kind": k.name, "list_op": op, "list_params": dict(params or {}),
                                                     "parent_key": parent_key, **names}})
            if not self._mark_seen(ctx, key):
                try:      # same resource seen again through another list op: merge item fields only
                    ctx.resource(key).configuration.update({a: b for a, b in cfg.items()})
                except Exception:  # noqa: BLE001
                    pass
                continue
            emit.resources.append((key, res))
            for d in k.details:
                if d.after is None:
                    c = self._detail_call(ctx, k, d, key, res, parent_cfg)
                    if c is not None:
                        emit.calls.append(c)
                    else:
                        res.field_status.setdefault(d.op, "not_applicable")
        return emit

    def _eval_ident(self, src, k, cfg, params, parent_cfg, names=None):
        if src is None:
            return None
        if src.kind == "composite":
            vals = [_get(cfg, p) for p in src.value]
            vals = [str(v) for v in vals if v is not None]
            return "/".join(vals) if vals else None
        if src.kind in ("id", "id_basename", "name") and names:
            return names.get(src.kind)
        return self._eval(src, k, cfg, params, parent_cfg, None)

    def _eval(self, src: G.Source, k, cfg, params, parent_cfg, res):
        if src.kind == "const":
            return src.value
        if src.kind == "item":
            if not src.path:
                return cfg.get(k.scalar_name or k.name)
            return _get(cfg, src.path)
        if src.kind == "params":
            return _get(params or {}, src.path)
        if src.kind == "parent":
            return _get(parent_cfg or {}, src.path)
        if src.kind == "detail":
            return _get(cfg.get(src.op) or {}, src.path)
        if src.kind == "arn":
            return res.arn if res is not None else None
        if src.kind in ("id", "id_basename"):
            return ((res.supplementary.get("modeldriven") or {}).get(src.kind)) if res is not None else None
        if src.kind == "name":
            return res.name if res is not None else None
        return None

    def _detail_call(self, ctx, k, d: G.DetailOp, key, res, parent_cfg):
        md = res.supplementary.get("modeldriven") or {}
        params = dict(d.params)
        for p, src in d.bind.items():
            v = self._eval(src, k, res.configuration, md.get("list_params"), parent_cfg, res)
            if v is None:
                return None
            params[p] = [v] if src.wrap_list and not isinstance(v, list) else v
        return Call(self.service, d.op, params, paginate=d.paginated, key=key, optional=True,
                    region=self._call_region())


# ----------------------------------------------------------------------------------------- selection
def longtail_slice(services, index: int, count: int) -> list:
    """Deterministic rotating slice: services whose sha256(name) mod count == index (sorted)."""
    if count <= 0:
        raise ValueError("count must be > 0")
    index %= count
    return sorted(s for s in services if int(hashlib.sha256(s.encode()).hexdigest(), 16) % count == index)


def select_services(available, explicit=None, evidence=None, slice_index=None, slice_count=None,
                    exclude_services=(), force_services=()) -> list:
    avail = set(available)
    chosen = set(explicit or ()) | set(evidence or ())
    if slice_count:
        chosen |= set(longtail_slice(sorted(avail - chosen), slice_index or 0, slice_count))
    chosen &= avail
    chosen -= set(exclude_services) - set(force_services)
    return sorted(chosen)


# Long-tail default when nothing else is given (services without a curated collector in this build).
DEFAULT_SERVICES = ("sqs", "sns", "dynamodb", "lambda", "secretsmanager", "ecr", "ecs", "eks", "efs",
                    "elasticache", "events", "kinesis", "firehose", "stepfunctions", "apigatewayv2",
                    "acm", "backup", "ssm", "logs", "cloudwatch")


def curated_types() -> set:
    """Types owned by curated collectors (Tier A wins over Tier B)."""
    try:
        from ..base import load_collectors
        cols = load_collectors(("curated",))
    except Exception:  # noqa: BLE001
        return set()
    out = set()
    for c in cols:
        out.add(getattr(c, "type", None))
        out.update(getattr(c, "types", ()) or ())
    out.discard(None)
    return out


def build_collectors(services=None, *, evidence=None, slice_index=None, slice_count=None,
                     exclude_types=(), exclude_services=(), force_types=(), force_services=(),
                     session=None, extra_data_paths=(), override_dir=None, known_types=frozenset(),
                     partition="aws", errors=None) -> list:
    """Build Tier B collectors.  ``services`` (explicit list), ``evidence`` (active services from the core)
    and the long-tail slice (``slice_index`` of ``slice_count``) are unioned.  With none of them,
    DEFAULT_SERVICES is used."""
    s = session or G.make_session(extra_data_paths)
    available = s.get_available_services()
    if services is None and evidence is None and not slice_count:
        services = DEFAULT_SERVICES
    chosen = select_services(available, services, evidence, slice_index, slice_count, exclude_services, force_services)
    out = []
    for svc in chosen:
        try:
            g = G.build_graph(svc, s, known_types=known_types, partition=partition, override_dir=override_dir)
        except Exception as e:  # noqa: BLE001
            if errors is not None:
                errors.append((svc, repr(e)))
            continue
        c = ModelDrivenCollector(g, exclude_types=exclude_types, force_types=force_types)
        if c.ops:
            out.append(c)
    return out


def allowlist(collectors) -> set:
    """(service, op) pairs the read-only guard must allow for these Tier B collectors."""
    out = set()
    for c in collectors:
        for o in c.ops:
            if is_refused(c.service, o):
                raise AssertionError(f"refused op in Tier B allowlist: {c.service}:{o}")
            out.add((c.service, o))
    return out


def COLLECTORS(partition="aws"):  # noqa: N802  -- discovered by collectors.base.load_collectors
    """Default Tier B set for the plugin loader.  Environment knobs:
    CMAP_TIERB=0 disables; CMAP_TIERB_SERVICES=a,b (explicit); CMAP_TIERB_EVIDENCE=a,b;
    CMAP_TIERB_SLICE=i/n; CMAP_TIERB_EXCLUDE_SERVICES=a,b; CMAP_TIERB_FORCE_TYPES=T1,T2;
    CMAP_TIERB_TYPE_MAP=<inventory.sqlite> (extra known CFN types).
    Curated collectors' types are excluded automatically (and count as known types for naming)."""
    if os.environ.get("CMAP_TIERB", "1") == "0":
        return []

    def lst(name):
        v = os.environ.get(name)
        return [x.strip() for x in v.split(",") if x.strip()] if v else None
    sl = os.environ.get("CMAP_TIERB_SLICE")
    si = sc = None
    if sl:
        a, b = sl.split("/")
        si, sc = int(a), int(b)
    cur = curated_types()
    known = set(cur)
    if os.environ.get("CMAP_TIERB_TYPE_MAP"):        # an inventory whose type_map names known CFN types
        try:
            known |= G.load_inventory_types(os.environ["CMAP_TIERB_TYPE_MAP"])
        except Exception:  # noqa: BLE001
            pass
    return build_collectors(lst("CMAP_TIERB_SERVICES"), evidence=lst("CMAP_TIERB_EVIDENCE"), slice_index=si,
                            slice_count=sc, exclude_types=cur, known_types=frozenset(known),
                            exclude_services=lst("CMAP_TIERB_EXCLUDE_SERVICES") or (),
                            force_types=lst("CMAP_TIERB_FORCE_TYPES") or (), partition=partition)


# ----------------------------------------------------------------------------------------- dev/test driver
@dataclass
class SimpleCtx:
    """Minimal Ctx for tests and local runs (the real one lives in engine/)."""
    account: str
    region: str
    partition: str = "aws"
    principal: str = "test"
    store: dict = field(default_factory=dict)

    def resource(self, key):
        return self.store[key]

    def register(self, key, res):
        self.store.setdefault(key, res)


_OUTCOME = {"AccessDenied": "denied", "AccessDeniedException": "denied", "UnauthorizedOperation": "denied",
            "Throttling": "throttled", "ThrottlingException": "throttled", "OptInRequired": "opted_out",
            "ResourceNotFoundException": "not_found", "NotFound": "not_found", "NoSuchEntity": "not_found",
            "ValidationException": "invalid", "InvalidParameterValue": "invalid",
            "UnknownOperationException": "unavailable", "InvalidAction": "unavailable"}


def drive(collector, ctx, client_for, max_calls: int = 5000):
    """Run one collector against clients from ``client_for(service, region)`` (moto or a Stubber).
    Not the engine: no guard, no redaction, no retries.  Returns the list of (call, outcome) executed."""
    from botocore.exceptions import ClientError
    from botocore import xform_name
    queue = list(collector.enumerate(ctx))
    log = []
    while queue and len(log) < max_calls:
        call = queue.pop(0)
        client = client_for(call.service, call.region or ctx.region)
        try:
            if call.paginate and client.can_paginate(xform_name(call.op)):
                result = client.get_paginator(xform_name(call.op)).paginate(**call.params).build_full_result()
            else:
                result = getattr(client, xform_name(call.op))(**call.params)
            outcome = "ok"
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            result = CallError(_OUTCOME.get(code, "error"), code, str(e)[:200])
            outcome = result.outcome
        except Exception as e:  # noqa: BLE001  (moto NotImplemented etc.)
            result = CallError("error", type(e).__name__, str(e)[:200])
            outcome = "error"
        log.append((call, outcome))
        emit = collector.on_result(ctx, call, result)
        for key, res in emit.resources:
            ctx.register(key, res)
        queue.extend(emit.calls)
    return log
