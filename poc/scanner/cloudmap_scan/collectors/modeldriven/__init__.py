"""Tier B: model-driven collectors for any botocore service (design §5, §6.2).

classify.py  read-op classification, deny list, review flags
graph.py     per-service operation graph (roots -> details, 1-2 hops) + overrides + census reference
collector.py Collector per service built at runtime; selection (explicit / evidence / long-tail slice),
             precedence (exclude_types / exclude_services), allowlist(); COLLECTORS() for the plugin loader
overrides/   data-only per-service fixes (README.yaml documents the format)
"""
