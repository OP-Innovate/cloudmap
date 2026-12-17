"""Tiny local driver for the curated collector tests (no tests in this module).

SAFETY: sets fake credentials and blanks every AWS config path BEFORE boto3 is imported; all calls run inside
moto's in-process `mock_aws`. A client created here refuses any op the collector did not declare, and any
non-read op name, before the request is built.
"""
from __future__ import annotations

import os

for _k, _v in {"AWS_ACCESS_KEY_ID": "testing", "AWS_SECRET_ACCESS_KEY": "testing", "AWS_SESSION_TOKEN": "testing",
               "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
               "AWS_EC2_METADATA_DISABLED": "true", "AWS_DEFAULT_REGION": "us-east-1", "CMAP_OFFLINE": "1"}.items():
    os.environ[_k] = _v
os.environ.pop("AWS_PROFILE", None)

import datetime as _dt  # noqa: E402
import json  # noqa: E402
import re  # noqa: E402
import sys  # noqa: E402
from pathlib import Path  # noqa: E402

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
SCANNER = REPO / "src"
POC = REPO / "poc"  # frozen reference (sample inventory)
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SCANNER))
sys.path.insert(0, str(SCANNER / "cloudmap" / "inventory"))

import boto3  # noqa: E402
from botocore.exceptions import ClientError  # noqa: E402

from cloudmap.scan.collectors.base import CallError  # noqa: E402

READ_PREFIXES = ("Describe", "Get", "List", "Search", "BatchGet", "Lookup")
OUTCOME = {"AccessDenied": "denied", "AccessDeniedException": "denied", "UnauthorizedOperation": "denied",
           "Throttling": "throttled", "ThrottlingException": "throttled", "OptInRequired": "opted_out",
           "InvalidAction": "unavailable", "NotImplemented": "unavailable"}


def _snake(op: str) -> str:
    return re.sub(r"(?<=[a-z0-9])([A-Z])", r"_\1", re.sub(r"([A-Z]+)([A-Z][a-z])", r"\1_\2", op)).lower()


def _norm(o):
    if isinstance(o, dict):
        return {k: _norm(v) for k, v in o.items() if k != "ResponseMetadata"}
    if isinstance(o, list):
        return [_norm(v) for v in o]
    if isinstance(o, _dt.datetime):
        return o.astimezone(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if isinstance(o, bytes):
        return o.decode("utf-8", "replace")
    return o


class Ctx:
    def __init__(self, account, region, partition="aws", principal="test"):
        self.account, self.region, self.partition, self.principal = account, region, partition, principal
        self.reg = {}

    def resource(self, key):
        return self.reg.get(key)

    def register(self, key, res):
        self.reg[key] = res


class Driver:
    def __init__(self, session=None, account="123456789012", region="us-east-1"):
        self.session = session or boto3.Session(region_name=region)
        self.account, self.region = account, region
        self.log = []          # (service, op, outcome or "ok")

    def call(self, collector, c):
        assert c.op in collector.ops or (c.service, c.op) in collector.ops, f"{type(collector).__name__} did not declare {c.op}"
        assert c.op.startswith(READ_PREFIXES), f"refusing non-read op {c.op}"
        assert c.op not in ("GetFunction", "GetSecretValue", "GetObject", "GetParameter"), c.op
        client = self.session.client(c.service, region_name=c.region or self.region)
        snake = _snake(c.op)
        try:
            if c.paginate and client.can_paginate(snake):
                out = client.get_paginator(snake).paginate(**c.params).build_full_result()
            else:
                out = getattr(client, snake)(**c.params)
            self.log.append((c.service, c.op, "ok"))
            return json.loads(json.dumps(_norm(out), default=str))
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "Error")
            self.log.append((c.service, c.op, code))
            return CallError(OUTCOME.get(code, "not_found" if "NotFound" in code or "NoSuch" in code else "error"),
                             code, str(e))
        except Exception as e:  # noqa: BLE001  (moto NotImplemented etc.)
            self.log.append((c.service, c.op, type(e).__name__))
            return CallError("unavailable", type(e).__name__, str(e)[:200])

    def run(self, collectors, account=None, region=None):
        ctx = Ctx(account or self.account, region or self.region)
        out = {}
        for col in collectors:
            queue = list(col.enumerate(ctx))
            n = 0
            while queue:
                c = queue.pop(0)
                n += 1
                assert n < 5000
                em = col.on_result(ctx, c, self.call(col, c))
                for k, r in em.resources:      # the engine registers emitted resources under their key
                    ctx.register(k, r)
                    out[k] = r
                queue.extend(em.calls)
        return out


# ------------------------------------------------------------------ shape comparison
def paths(o, base=""):
    """Key paths of a JSON value with list indices collapsed to []."""
    out = set()
    if isinstance(o, dict):
        for k, v in o.items():
            p = f"{base}/{k}"
            out.add(p)
            out |= paths(v, p)
    elif isinstance(o, list):
        for v in o:
            out |= paths(v, base + "/[]")
    return out


def shape_match(sample_cfg, ours):
    sp, op = paths(sample_cfg), paths(ours)
    if not sp:
        return 1.0, set(), op
    return len(sp & op) / len(sp), sp - op, op - sp


def sample_rows(rtype):
    from reader import open_inventory
    with open_inventory(POC / "inventory" / "sample.cmap.sqlite") as inv:
        return [r for r in inv.resources(type=rtype) if r["configuration"] is not None]


def merged_sample_shape(rtype):
    cfg_paths, supp_keys = set(), set()
    for r in sample_rows(rtype):
        cfg_paths |= paths(r["configuration"])
        supp_keys |= set(r["supplementary"] or {})
    return cfg_paths, supp_keys
