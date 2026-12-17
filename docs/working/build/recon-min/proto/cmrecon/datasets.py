"""Local range datasets (prototype of cloudmap/map/recon/datasets.py).

Every dataset is a file the user (or the catalog build) already has on disk.
Parsing is stdlib json/csv only; nothing is downloaded. Each dataset records a
sha256 (identity), the provider's own publication date, and an md5 for the AWS
file so it can be compared with the AmazonIpSpaceChanged SNS message.
"""
from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from .ipspace import Net, parse_net, subtract_intervals, merge_intervals

MAX_DATASET_BYTES = 64 * 1024 * 1024

# Tenancy of AWS service codes (design table, reviewed with each catalog release).
#   rentable        anyone can obtain an address here (EC2-exclusive space)
#   multi_tenant    any AWS customer can make this service originate traffic to you
#   provider        AWS service endpoints / infrastructure, not rentable
AWS_SERVICE_TENANCY = {
    "EC2": "rentable",
    "CLOUDFRONT_ORIGIN_FACING": "multi_tenant", "CLOUDFRONT": "multi_tenant",
    "ROUTE53_HEALTHCHECKS": "multi_tenant", "ROUTE53_HEALTHCHECKS_PUBLISHING": "multi_tenant",
    "API_GATEWAY": "multi_tenant", "CODEBUILD": "multi_tenant", "EC2_INSTANCE_CONNECT": "multi_tenant",
    "GLOBALACCELERATOR": "multi_tenant", "WORKSPACES_GATEWAYS": "multi_tenant",
    "AMAZON_APPFLOW": "multi_tenant", "AMAZON_CONNECT": "multi_tenant", "CLOUD9": "multi_tenant",
}


@dataclass
class Range:
    net: Net
    provider: str
    service: str
    region: str
    tenancy: str
    specificity: int = 0     # higher = more specific service attribution


@dataclass
class Dataset:
    dataset_id: str          # sha256 of the original bytes
    kind: str
    provider: str
    origin: str              # builtin | user
    published: str | None    # ISO date from the file itself
    sync_token: str | None
    md5: str
    byte_size: int
    ranges: list[Range] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def age_days(self, at: datetime) -> int | None:
        if not self.published:
            return None
        d = datetime.fromisoformat(self.published).replace(tzinfo=timezone.utc)
        return (at - d).days


class DatasetError(ValueError):
    pass


def _ids(raw: bytes) -> tuple[str, str]:
    return hashlib.sha256(raw).hexdigest(), hashlib.md5(raw, usedforsecurity=False).hexdigest()


def parse_aws_ip_ranges(raw: bytes, origin: str = "user") -> Dataset:
    """AWS ip-ranges.json. EC2-exclusive space = EC2 minus every other non-AMAZON
    service code, as AWS documents for S3 ('returned by EC2 but not S3')."""
    if len(raw) > MAX_DATASET_BYTES:
        raise DatasetError("file too large")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or "prefixes" not in doc or "createDate" not in doc:
        raise DatasetError("not an AWS ip-ranges.json document")
    sha, md5 = _ids(raw)
    cd = doc["createDate"]                         # YYYY-MM-DD-hh-mm-ss (UTC)
    published = datetime.strptime(cd, "%Y-%m-%d-%H-%M-%S").date().isoformat()
    ds = Dataset(sha, "aws-ip-ranges", "AWS", origin, published, str(doc.get("syncToken")), md5, len(raw))
    by_service: dict[tuple[int, str], list[tuple[int, int, str]]] = {}
    for key, fam_key in (("prefixes", "ip_prefix"), ("ipv6_prefixes", "ipv6_prefix")):
        for p in doc.get(key, []):
            try:
                net = parse_net(p[fam_key])
            except Exception:
                ds.warnings.append(f"bad prefix {p!r:.80}")
                continue
            svc = p.get("service", "AMAZON")
            by_service.setdefault((net.family, svc), []).append((net.start, net.end, p.get("region", "")))
            if svc != "EC2":
                ten = AWS_SERVICE_TENANCY.get(svc, "provider")
                spec = 1 if svc == "AMAZON" else 3
                ds.ranges.append(Range(net, "AWS", svc, p.get("region", ""), ten, spec))
    # EC2-exclusive (rentable) space per family and region.
    for fam in (4, 6):
        ec2 = by_service.get((fam, "EC2"), [])
        others = [(s, e) for (f, svc), lst in by_service.items()
                  if f == fam and svc not in ("EC2", "AMAZON") for (s, e, _r) in lst]
        regions: dict[str, list[tuple[int, int]]] = {}
        for s, e, r in ec2:
            regions.setdefault(r, []).append((s, e))
        for region, iv in sorted(regions.items()):
            for s, e in subtract_intervals(iv, others):
                ds.ranges.append(Range(_mknet(fam, s, e), "AWS", "EC2", region, "rentable", 2))
    return ds


def _mknet(fam: int, s: int, e: int) -> Net:
    # Interval may not be a single CIDR after subtraction; keep exact bounds.
    from .ipspace import int_to_hex
    return Net(fam, s, e, -1, f"{int_to_hex(fam, s)}-{int_to_hex(fam, e)}", False, s == e)


def parse_gcp_cloud_json(raw: bytes, origin: str = "user") -> Dataset:
    """Google Cloud cloud.json: customer-usable external ranges -> rentable."""
    doc = json.loads(raw)
    if "prefixes" not in doc or "creationTime" not in doc:
        raise DatasetError("not a Google cloud.json document")
    sha, md5 = _ids(raw)
    published = doc["creationTime"][:10]
    ds = Dataset(sha, "gcp-cloud-json", "Google Cloud", origin, published, str(doc.get("syncToken")), md5, len(raw))
    for p in doc["prefixes"]:
        cidr = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        try:
            net = parse_net(cidr)
        except Exception:
            ds.warnings.append(f"bad prefix {p!r:.80}")
            continue
        ds.ranges.append(Range(net, "Google Cloud", p.get("service", "Google Cloud"), p.get("scope", ""), "rentable", 2))
    return ds


def parse_azure_service_tags(raw: bytes, origin: str = "user") -> Dataset:
    """Azure ServiceTags_Public_*.json. AzureCloud(.region) -> rentable/multi-tenant
    (Microsoft: 'IPs used by other Azure customers are included')."""
    doc = json.loads(raw)
    if "values" not in doc or "changeNumber" not in doc:
        raise DatasetError("not an Azure service tags document")
    sha, md5 = _ids(raw)
    ds = Dataset(sha, "azure-service-tags", "Microsoft Azure", origin, None, str(doc["changeNumber"]), md5, len(raw))
    for v in doc["values"]:
        name = v.get("name", "")
        props = v.get("properties", {})
        if not name.startswith("AzureCloud"):
            continue  # service tags (Storage, FrontDoor...) could be added as multi_tenant
        region = props.get("region", "") or ""
        for cidr in props.get("addressPrefixes", []):
            try:
                net = parse_net(cidr)
            except Exception:
                continue
            ds.ranges.append(Range(net, "Microsoft Azure", name, region, "rentable", 2 if region else 1))
    return ds


def parse_generic_csv(raw: bytes, provider: str, tenancy: str, published: str, origin: str = "user") -> Dataset:
    """cidr[,service[,region]] lines, '#' comments. For providers without a JSON feed."""
    sha, md5 = _ids(raw)
    ds = Dataset(sha, "generic-cidr-csv", provider, origin, published, None, md5, len(raw))
    for row in csv.reader(io.StringIO(raw.decode("utf-8"))):
        if not row or row[0].startswith("#"):
            continue
        try:
            net = parse_net(row[0])
        except Exception:
            ds.warnings.append(f"bad row {row!r:.80}")
            continue
        ds.ranges.append(Range(net, provider, row[1] if len(row) > 1 else provider,
                               row[2] if len(row) > 2 else "", tenancy, 2))
    return ds


PARSERS = {
    "aws-ip-ranges": parse_aws_ip_ranges,
    "gcp-cloud-json": parse_gcp_cloud_json,
    "azure-service-tags": parse_azure_service_tags,
}


def load_dataset(path: str, kind: str, *, sha256_pin: str | None = None,
                 md5_pin: str | None = None, **kw) -> Dataset:
    with open(path, "rb") as f:
        raw = f.read(MAX_DATASET_BYTES + 1)
    if len(raw) > MAX_DATASET_BYTES:
        raise DatasetError("file too large")
    sha, md5 = _ids(raw)
    if sha256_pin and sha256_pin.lower() != sha:
        raise DatasetError(f"sha256 mismatch for {kind}: pinned {sha256_pin[:12]}..., file {sha[:12]}...")
    if md5_pin and md5_pin.lower() != md5:
        raise DatasetError(f"md5 mismatch for {kind} (compare with the AmazonIpSpaceChanged message)")
    if kind == "generic-cidr-csv":
        return parse_generic_csv(raw, **kw)
    return PARSERS[kind](raw)
