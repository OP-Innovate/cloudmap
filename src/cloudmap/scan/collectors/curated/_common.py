"""Shared machinery for the Tier A curated collectors.

Conventions (mirroring POC/inventory/build_sample.py, which tfgen consumes):
- `configuration` is the wire item verbatim (the list element, or the detail body / sub-object the sample stores).
- `supplementary` keys are "<botocore service>:<Op>" (optionally "#<qualifier>"), each value already in the
  inventory's stored shape: {"status": "ok", "value": <body or sub-object>} or
  {"status": "absent"|<outcome>, "error_code": <code>} when the detail call failed. The writer stores it verbatim.
- detail calls are follow-up Calls carrying the resource key; `optional=True` unless the configuration itself
  comes from that call.
- Org-placement facts that are not part of any wire item (OU / account parent) go on `res.attrs` (a plain dict
  attribute set on the Res instance; the writer may persist it into the `attr` table).
"""
from __future__ import annotations

import copy
from typing import Iterable

from cloudmap.scan.collectors.base import Call, CallError, Emit, Res

# error codes that mean "not configured" (recorded as status=absent, as build_sample does)
ABSENT_CODES = {
    "NoSuchBucketPolicy", "NoSuchPublicAccessBlockConfiguration", "ServerSideEncryptionConfigurationNotFoundError",
    "OwnershipControlsNotFoundError", "ObjectLockConfigurationNotFoundError", "NoSuchTagSet", "NoSuchTagSetError",
    "NoSuchEntity", "NoSuchLifecycleConfiguration", "ReplicationConfigurationNotFoundError", "NoSuchCORSConfiguration",
    "NoSuchWebsiteConfiguration", "ResourcePolicyNotFoundException",
}


def clean(body):
    """Drop transport metadata from a parsed response."""
    if isinstance(body, dict):
        return {k: v for k, v in body.items() if k not in ("ResponseMetadata", "NextToken", "Marker", "IsTruncated",
                                                           "nextToken", "NextMarker")}
    return body


def tags_of(item, *keys) -> dict:
    keys = keys or ("Tags", "TagList", "TagSet", "tags")
    for k in keys:
        v = item.get(k) if isinstance(item, dict) else None
        if isinstance(v, list):
            return {t.get("Key", t.get("key")): t.get("Value", t.get("value")) for t in v if isinstance(t, dict)}
        if isinstance(v, dict):
            return dict(v)
    return {}


def ok(value) -> dict:
    return {"status": "ok", "value": copy.deepcopy(value)}


def failed(err: CallError) -> dict:
    st = "absent" if err.code in ABSENT_CODES else err.outcome
    return {"status": st, "error_code": err.code}


def rkey(rtype: str, account: str, region: str, pid: str) -> str:
    return f"{rtype}|{account}|{region}|{pid}"


class Curated:
    """Base for curated collectors.

    Subclasses set type/service/scope/ops and implement:
      list_calls(ctx) -> [Call]                 initial (list) calls
      on_list(ctx, call, body) -> Emit          turn a list result into resources + detail calls
    Detail results with call.key are stored in supplementary under role(call) by default; override
    on_detail(ctx, call, res, body) to also reshape configuration.
    """
    type: str = ""
    service: str = ""
    scope: str = "regional"
    ops: tuple = ()
    global_region = "global"     # resource region for scope == "global" types

    # ---- protocol
    def enumerate(self, ctx) -> list[Call]:
        return list(self.list_calls(ctx))

    def on_result(self, ctx, call: Call, result) -> Emit:
        if call.key is not None and self.is_detail(call):
            try:
                res = ctx.resource(call.key)
            except Exception:  # noqa: BLE001
                res = None
            if res is None:
                return Emit()
            role = self.role(call)
            if isinstance(result, CallError):
                res.supplementary[role] = failed(result)
                if result.outcome == "not_found" and result.code in getattr(self, "absent_codes", ()):   # as the engine counts it
                    res.supplementary[role]["status"] = "absent"
                if res.supplementary[role]["status"] != "absent":
                    res.field_status[role] = result.outcome
                return self.on_detail_error(ctx, call, res, result) or Emit()
            return self.on_detail(ctx, call, res, clean(result)) or Emit()
        if isinstance(result, CallError):
            return self.on_list_error(ctx, call, result) or Emit()
        return self.on_list(ctx, call, clean(result)) or Emit()

    # ---- hooks
    def list_calls(self, ctx) -> Iterable[Call]:
        return []

    def is_detail(self, call: Call) -> bool:
        return True

    def on_list(self, ctx, call, body) -> Emit:
        return Emit()

    def on_list_error(self, ctx, call, err) -> Emit | None:
        return None

    def on_detail(self, ctx, call, res, body) -> Emit | None:
        res.supplementary[self.role(call)] = ok(body)
        return None

    def on_detail_error(self, ctx, call, res, err) -> Emit | None:
        return None

    def role(self, call: Call) -> str:
        return f"{call.service}:{call.op}"

    # ---- helpers
    def region_of(self, ctx) -> str:
        return self.global_region if self.scope in ("global", "org") else ctx.region

    def key(self, ctx, pid, region=None, account=None) -> str:
        return rkey(self.type, account or ctx.account, region or self.region_of(ctx), pid)

    def new(self, ctx, pid, cfg, *, arn=None, name=None, tags=None, region=None, uid_parts=None, account=None,
            supp=None) -> tuple[str, Res]:
        region = region or self.region_of(ctx)
        res = Res(type=self.type, provider_id=pid, configuration=cfg, arn=arn,
                  name=name if name is not None else (tags or tags_of(cfg)).get("Name"),
                  tags=tags if tags is not None else tags_of(cfg), supplementary=dict(supp or {}), region=region,
                  uid_parts=tuple(uid_parts) if uid_parts else None, account=account)
        if not isinstance(getattr(res, "attrs", None), dict):
            res.attrs = {}
        # returned in Emit.resources; the engine registers it under the key (ctx.register would add it twice)
        return rkey(self.type, account or ctx.account, region, pid), res

    def detail(self, op, params, key, optional=True, paginate=False, region=None, service=None) -> Call:
        return Call(service or self.service, op, params, paginate=paginate, key=key, optional=optional, region=region)


class ListThenDetail(Curated):
    """Common shape: one list op, items under list_key, optional per-item detail ops."""
    list_op: str = ""
    list_key: str = ""
    list_params: dict = {}
    id_field: str = ""

    def list_calls(self, ctx):
        return [Call(self.service, self.list_op, dict(self.list_params))]

    def is_detail(self, call):
        return call.op != self.list_op

    def items(self, body):
        return body.get(self.list_key) or []

    def keep(self, ctx, item) -> bool:
        return True

    def arn_of(self, ctx, item):
        return None

    def details(self, ctx, item, key, res) -> list[Call]:
        return []

    def labels_of(self, item) -> list:
        return []

    def on_list(self, ctx, call, body):
        em = Emit()
        for item in self.items(body):
            if not self.keep(ctx, item):
                continue
            pid = item[self.id_field]
            k, res = self.new(ctx, pid, item, arn=self.arn_of(ctx, item))
            res.labels += self.labels_of(item)
            em.resources.append((k, res))
            em.calls.extend(self.details(ctx, item, k, res))
        return em


def arn(ctx, service, rest, region=None, account=None):
    return f"arn:{getattr(ctx, 'partition', 'aws') or 'aws'}:{service}:{ctx.region if region is None else region}:" \
           f"{account or ctx.account}:{rest}"
