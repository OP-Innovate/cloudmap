"""Creator and channel from API fields only (CloudTrail adds more in W3). A channel is set only from a definitive
label; a console hint is never promoted. Otherwise the label says why it is unknown."""
from __future__ import annotations

from ..edges._common import cfg
from ._base import lab

UNKNOWN = "unknown: no creation field or creation event in what this scan read"
IAC = {"managed_by:cloudformation", "managed_by:control_tower"}


def attribute(r, labels) -> tuple:
    """(channel or None, extra labels)"""
    if r.type.startswith(("cloudmap::", "AWS::Organizations::")):
        return None, []
    defin = {l for l, s, *_ in labels if s == "definitive"}
    if defin & IAC:
        return "iac", []
    if any(l.startswith("managed_by:") for l in defin):
        return "service", []
    if r.type == "AWS::IAM::Role" and (cfg(r).get("Path") or "").startswith("/aws-service-role/"):
        return "service", [lab("aws_managed", "definitive", "attr.service_linked_role", pointer="/configuration/Path",
                               value=cfg(r)["Path"])]
    if any(l.startswith("clickops:") for l in defin):
        return "console", []
    return "unknown", [lab("channel:unknown", "hint", "attr.no_signal", reason=UNKNOWN)]
