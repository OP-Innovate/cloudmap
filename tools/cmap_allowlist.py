"""The compiled read-only allowlist, offline, for tools/fetch_sar.py, tools/gen_policy.py and the CI tests.

``universe()`` is everything any scan can enable: org/regions discovery, every curated collector, the FULL Tier B
universe (a model-driven collector for every botocore service, not just the default set), access, report and gated
ops. ``default()`` is what a scan with default options compiles (curated + the default Tier B set + discovery).
Both are built from botocore models only: no client, no credentials, no network.
"""
from __future__ import annotations

import os
import sys
from functools import lru_cache
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]


def _path() -> None:
    src = str(REPO / "src")
    if src not in sys.path:
        sys.path.insert(0, src)


def _base() -> set:
    _path()
    from cloudmap.scan.collectors.base import load_collectors
    from cloudmap.scan.discovery import regions as regions_mod
    from cloudmap.scan.discovery.org import OrgDiscovery
    out = {("organizations", op) for op in OrgDiscovery.ops} | set(regions_mod.OPS)
    for c in load_collectors(("curated",)):
        for op in getattr(c, "ops", ()) or ():
            out.add((c.service, op) if isinstance(op, str) else tuple(op))
    return out


@lru_cache(maxsize=1)
def universe() -> frozenset:
    _path()
    import botocore.session
    from cloudmap.scan.collectors.modeldriven import collector as MC
    from cloudmap.scan.engine import guard as G
    s = botocore.session.get_session()
    errs: list = []
    tb = MC.build_collectors(services=list(s.get_available_services()), known_types=frozenset(MC.curated_types()),
                             errors=errs)
    out = _base() | MC.allowlist(tb) | set(G.ACCESS_OPS) | set(G.REPORT_OPS) | set(G.GATED_OPS)
    return frozenset(out)


@lru_cache(maxsize=1)
def default() -> frozenset:
    _path()
    from cloudmap.scan.collectors.base import load_collectors
    from cloudmap.scan.engine import guard as G
    old = os.environ.pop("CMAP_TIERB_SERVICES", None)
    try:
        out = set(_base()) | set(G.ACCESS_OPS)
        for c in load_collectors(("modeldriven",)):
            for op in getattr(c, "ops", ()) or ():
                out.add((c.service, op) if isinstance(op, str) else tuple(op))
    finally:
        if old is not None:
            os.environ["CMAP_TIERB_SERVICES"] = old
    return frozenset(out)


def hard_pairs() -> frozenset:
    """Every (service, op) the guard or Tier B's census refuses outright."""
    _path()
    from cloudmap.scan.collectors.modeldriven.classify import DENY as TIERB_DENY
    from cloudmap.scan.engine import guard as G
    return frozenset(set(G.HARD_DENY) | set(TIERB_DENY))
