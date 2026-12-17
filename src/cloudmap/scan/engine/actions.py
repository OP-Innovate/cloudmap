"""botocore (service, operation) -> IAM action and access level, from a vendored subset of AWS's Service
Authorization Reference (``cloudmap/data/sar.json``, written by ``tools/fetch_sar.py``; never fetched at runtime).

* ``iam_action(service, op)``   -> ``"prefix:Action"``: the primary IAM action the call is authorised by
  (``elbv2:DescribeLoadBalancers`` -> ``elasticloadbalancing:DescribeLoadBalancers``,
  ``s3:ListBuckets`` -> ``s3:ListAllMyBuckets``). Always returns a string: an op outside the vendored subset falls
  back to the service's IAM prefix plus the op name.
* ``access_level(service, op)`` -> ``"List" | "Read" | "Write" | "Permissions management" | "Tagging"`` or None
  when SAR has no level for it.
* ``is_data_plane(service, op)`` -> SAR's ``IsDataPlane`` annotation of the primary action (None when unknown).

Pure lookups over a JSON file; no network, no botocore.
"""
from __future__ import annotations

import json
from functools import lru_cache
from importlib import resources

LEVELS = {"L": "List", "R": "Read", "W": "Write", "P": "Permissions management", "T": "Tagging"}
READ_LEVELS = frozenset({"List", "Read"})

# botocore service name -> IAM prefix, for the services whose names differ. The vendored file carries the
# complete table (derived from SAR's SDK mapping); this is the fallback when the data file is unavailable.
PREFIX_RENAMES: dict[str, str] = {
    "accessanalyzer": "access-analyzer", "apigatewayv2": "apigateway", "appconfigdata": "appconfig",
    "cloudcontrol": "cloudformation", "cloudhsmv2": "cloudhsm", "cloudsearchdomain": "cloudsearch",
    "configservice": "config", "docdb": "rds", "efs": "elasticfilesystem", "elb": "elasticloadbalancing",
    "elbv2": "elasticloadbalancing", "emr": "elasticmapreduce", "iot-data": "iot",
    "kinesisanalyticsv2": "kinesisanalytics", "lex-models": "lex", "lexv2-models": "lex", "location": "geo",
    "marketplace-catalog": "aws-marketplace", "mediastore-data": "mediastore",
    "meteringmarketplace": "aws-marketplace", "mwaa": "airflow", "neptune": "rds", "opensearch": "es",
    "opensearchserverless": "aoss", "pinpoint-email": "ses", "resourcegroupstaggingapi": "tag",
    "sagemaker-runtime": "sagemaker", "sesv2": "ses", "sso-admin": "sso", "sso-oidc": "sso-oauth",
    "stepfunctions": "states", "timestream-query": "timestream", "timestream-write": "timestream",
}

# calls that are not API operations (client-side presigners) or that SAR does not list, mapped by hand
OVERRIDES: dict[tuple[str, str], str] = {
    ("rds", "GenerateDbAuthToken"): "rds-db:connect",
}


@lru_cache(maxsize=1)
def _data() -> dict:
    try:
        raw = resources.files("cloudmap").joinpath("data/sar.json").read_text(encoding="utf-8")
        d = json.loads(raw)
        if not isinstance(d, dict) or d.get("format") != 1:
            return {}
        return d
    except Exception:  # noqa: BLE001 -- a missing data file degrades to the fallback mapping, never raises
        return {}


def sar_info() -> dict:
    """Provenance of the vendored subset ({} when the data file is unavailable)."""
    return dict(_data().get("source") or {})


def iam_prefix(service: str) -> str:
    return (_data().get("prefixes") or {}).get(service) or PREFIX_RENAMES.get(service) or service


def _entry(service: str, op: str) -> tuple[str, str | None] | None:
    """(action, level code or None) from the vendored subset; see sar.json source.encoding."""
    e = ((_data().get("ops") or {}).get(service) or {}).get(op)
    if not isinstance(e, str) or not e:
        return None
    action, _, code = e.rpartition(" ")
    if not action:
        action = f"{iam_prefix(service)}:{op}"
    return action, (None if code.startswith("?") else code)


def iam_action(service: str, op: str) -> str:
    """The primary IAM action authorising ``service:op`` (botocore names), e.g.
    ``iam_action("elbv2", "DescribeTags") == "elasticloadbalancing:DescribeTags"``. Never raises."""
    if (service, op) in OVERRIDES:
        return OVERRIDES[(service, op)]
    e = _entry(service, op)
    return e[0] if e else f"{iam_prefix(service)}:{op}"


@lru_cache(maxsize=1)
def _by_action() -> dict[str, str]:
    out: dict[str, str] = {}
    for svc, ops in sorted((_data().get("ops") or {}).items()):
        for op in sorted(ops):
            e = _entry(svc, op)
            if e and e[1]:
                out.setdefault(e[0], e[1])
    return out


def _code(service: str, op: str) -> str | None:
    e = _entry(service, op)
    return e[1] if e else None


def action_level(action: str) -> str | None:
    """Access level of an IAM action ("s3:ListAllMyBuckets" -> "List"), when the vendored subset has it."""
    c = _by_action().get(action)
    return LEVELS.get(c[0]) if c else None


def access_level(service: str, op: str) -> str | None:
    """SAR access level of the primary action, or None when SAR has none for it."""
    c = _code(service, op)
    return LEVELS.get(c[0]) if c else None


def is_data_plane(service: str, op: str) -> bool | None:
    """SAR's IsDataPlane annotation of the primary action, or None when unknown."""
    c = _code(service, op)
    return None if c is None else c.endswith("d")


def known(service: str, op: str) -> bool:
    """True when the vendored subset holds this (service, op)."""
    return _entry(service, op) is not None or (service, op) in OVERRIDES
