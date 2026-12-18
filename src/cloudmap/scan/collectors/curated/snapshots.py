"""EBS / RDS snapshots: count-only for the bulk, full rows only for snapshots that are public or shared (collectors.md s4).

The sharing posture of an owned snapshot is only readable per snapshot (DescribeSnapshotAttribute createVolumePermission,
DescribeDB[Cluster]SnapshotAttributes restore): every shareable snapshot is read, one call each (user decision 2026-12-18).
MAX_SHARE_CHECKS (None = no bound) can cap it per (account, Region, type), newest first. EBS adds one DescribeSnapshots(RestorableByUserIds=all), which lists exactly the owned public snapshots, so every
public EBS snapshot is read whatever its age. RDS automated snapshots cannot be shared and are never read. Snapshots
beyond a bound are counted in the `summarized` gap note. A denied attribute read yields a row with posture
Known=False (unknown, never "private"). IncludePublic is not used: it lists every public snapshot of every account.
"""
from __future__ import annotations

import threading

from cloudmap.scan.collectors.base import Call, CallError, Emit

from ._common import Curated, clean, failed, ok

MAX_SHARE_CHECKS = None
PUBLIC = ("public", "definitive", "snapshot.public")
_RDS_REDACT = [{"pointer": "/configuration/MasterUsername", "kind": "pii", "rule": "rds.master_username"}]


def _ebs_perms(body):
    p = body.get("CreateVolumePermissions") or []
    return any(x.get("Group") == "all" for x in p), {x["UserId"] for x in p if x.get("UserId")}


def _rds_perms(root):
    def parse(body):
        attrs = ((body.get(root + "Result") or {}).get(root) or [])
        vals = {v for a in attrs if a.get("AttributeName") == "restore" for v in a.get("AttributeValues") or []}
        return "all" in vals, vals - {"all"}
    return parse


class _Snapshot(Curated):
    scope = "regional"
    list_params: dict = {}
    public_first = False          # EBS: list the public snapshots first so none is missed beyond the check bound
    redact: list = []

    def __init__(self):
        self._lock = threading.Lock()
        self._items: dict[tuple, dict] = {}       # (account, region) -> {id: list item}
        self._public: dict[tuple, set] = {}
        self._summary: dict[tuple, dict] = {}
        self.ops = (self.list_op, self.attr_op)

    def candidate(self, item) -> bool:
        return True

    def list_calls(self, ctx):
        return [Call(self.service, self.list_op, dict(self.list_params, RestorableByUserIds=["all"]) if self.public_first
                     else dict(self.list_params))]

    def _full_list(self):
        return Call(self.service, self.list_op, dict(self.list_params))

    def on_list_error(self, ctx, call, err):
        # the public list failing must not hide the rest: the full list still runs, public ones are then only found
        # within the check bound (the denial itself is recorded by the engine)
        return Emit(calls=[self._full_list()]) if "RestorableByUserIds" in call.params else None

    def on_list(self, ctx, call, body):
        k = (ctx.account, ctx.region)
        # OwnerIds=self is honoured by AWS; the owner test also holds against a backend that ignores it (moto)
        items = [i for i in body.get(self.list_key) or [] if i.get("OwnerId", ctx.account) == ctx.account]
        if "RestorableByUserIds" in call.params:
            with self._lock:
                self._public[k] = {i[self.id_field] for i in items}
            return Emit(calls=[self._full_list()])
        items = sorted(items, key=lambda i: (str(i.get(self.time_field, "")), i[self.id_field]), reverse=True)
        pub = self._public.get(k, set())
        cand = [i for i in items if self.candidate(i)]
        targets = [i for i in cand if i[self.id_field] in pub] + [i for i in cand if i[self.id_field] not in pub][:MAX_SHARE_CHECKS]
        with self._lock:
            self._items[k] = {i[self.id_field]: i for i in targets}
            self._summary[k] = {"count": len(items), "gap": "summarized",
                                "note": f"{len(targets)} of {len(cand)} shareable snapshots read for sharing"
                                        + ("" if len(targets) == len(cand) else f"; the rest are not checked (bound {MAX_SHARE_CHECKS})")}
        return Emit(calls=[Call(self.service, self.attr_op, self.attr_params(i[self.id_field]), paginate=False,
                                key=self.key(ctx, i[self.id_field]), optional=True) for i in targets])

    def summary(self, ctx):
        return self._summary.get((ctx.account, ctx.region))

    def on_result(self, ctx, call, result):
        if call.key is None:
            return super().on_result(ctx, call, result)
        pid = call.key.rsplit("|", 1)[1]
        k = (ctx.account, ctx.region)
        item = self._items.get(k, {}).get(pid)
        if item is None:
            return Emit()
        public = pid in self._public.get(k, ())
        sharing = {"Public": public, "Accounts": [], "Known": False}
        role = self.role(call)
        supp = {}
        status = None
        if isinstance(result, CallError):
            supp[role] = failed(result)
            status = result.outcome
        else:
            body = clean(result)
            pub, accts = self.perms(body)
            sharing = {"Public": public or pub, "Accounts": sorted(accts), "Known": True}
            if not sharing["Public"] and not accts:
                return Emit()
            supp[role] = ok(body)
        key, res = self.new(ctx, pid, dict(item, Sharing=sharing), arn=self.arn_of(ctx, item), supp=supp)
        if status and supp[role]["status"] != "absent":
            res.field_status[role] = status
        if sharing["Public"]:
            res.labels.append(PUBLIC)
        return Emit(resources=[(key, res)])


class EbsSnapshot(_Snapshot):
    type, service = "AWS::EC2::Snapshot", "ec2"
    list_op, list_key, id_field, time_field = "DescribeSnapshots", "Snapshots", "SnapshotId", "StartTime"
    attr_op, public_first = "DescribeSnapshotAttribute", True
    list_params = {"OwnerIds": ["self"]}
    perms = staticmethod(_ebs_perms)

    def attr_params(self, pid):
        return {"SnapshotId": pid, "Attribute": "createVolumePermission"}

    def arn_of(self, ctx, item):
        return f"arn:{getattr(ctx, 'partition', 'aws') or 'aws'}:ec2:{ctx.region}::snapshot/{item['SnapshotId']}"


class _Rds(_Snapshot):
    service, redact = "rds", _RDS_REDACT
    time_field = "SnapshotCreateTime"

    def candidate(self, item):
        return item.get("SnapshotType") != "automated"

    def attr_params(self, pid):
        return {self.id_field: pid}

    def arn_of(self, ctx, item):
        return item.get(self.id_field.replace("Identifier", "Arn"))


class DbSnapshot(_Rds):
    type = "AWS::RDS::DBSnapshot"
    list_op, list_key, id_field = "DescribeDBSnapshots", "DBSnapshots", "DBSnapshotIdentifier"
    attr_op = "DescribeDBSnapshotAttributes"
    perms = staticmethod(_rds_perms("DBSnapshotAttributes"))


class DbClusterSnapshot(_Rds):
    type = "AWS::RDS::DBClusterSnapshot"
    list_op, list_key, id_field = "DescribeDBClusterSnapshots", "DBClusterSnapshots", "DBClusterSnapshotIdentifier"
    attr_op = "DescribeDBClusterSnapshotAttributes"
    perms = staticmethod(_rds_perms("DBClusterSnapshotAttributes"))


COLLECTORS = [EbsSnapshot(), DbSnapshot(), DbClusterSnapshot()]
