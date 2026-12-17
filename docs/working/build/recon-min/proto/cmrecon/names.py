"""Hostname canonicalisation and AWS service-name parsing (prototype of
cloudmap/map/recon/names.py). Pure string work: nothing here resolves a name.
"""
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

_OCTAL = re.compile(r"\\([0-7]{3})")
MAX_NAME = 255


def decode_route53(name: str) -> str:
    """Route 53 returns characters other than a-z 0-9 - _ as \\ooo escapes
    (e.g. \\052 for '*') and stores letters lowercase."""
    if len(name) > 4 * MAX_NAME:
        raise ValueError("name too long")
    return _OCTAL.sub(lambda m: chr(int(m.group(1), 8)), name)


def canon_host(name: str) -> str:
    """Lowercase, drop one trailing dot, keep punycode A-labels as given.
    No IDNA conversion (Python's idna codec is IDNA 2003 and would vary)."""
    n = decode_route53(name.strip()).lower()
    if n.endswith("."):
        n = n[:-1]
    if not n or len(n) > MAX_NAME:
        raise ValueError("bad hostname")
    return n


def is_subdomain(name: str, zone: str) -> bool:
    return name == zone or name.endswith("." + zone)


# --- AWS-generated names -------------------------------------------------
REGION = r"(?P<region>[a-z]{2}(?:-gov)?-[a-z]+-\d)"
AWSDNS_NS = re.compile(r"^ns-\d+\.awsdns-\d+\.(?:com|net|org|co\.uk)$")
PATTERNS = [
    # id, regex, claimable_by_anyone, key group
    ("s3-website", re.compile(rf"^(?P<key>.+)\.s3-website[-.]{REGION}\.amazonaws\.com$"), True),
    ("s3-website-alias", re.compile(rf"^s3-website[-.]{REGION}\.amazonaws\.com$"), True),
    ("s3-rest", re.compile(rf"^(?P<key>.+)\.s3[-.](?:dualstack\.)?{REGION}\.amazonaws\.com$"), True),
    ("s3-rest-global", re.compile(r"^(?P<key>.+)\.s3\.amazonaws\.com$"), True),
    ("elasticbeanstalk", re.compile(rf"^(?P<key>[a-z0-9-]+)\.{REGION}\.elasticbeanstalk\.com$"), True),
    ("elasticbeanstalk-legacy", re.compile(r"^(?P<key>[a-z0-9-]+)\.elasticbeanstalk\.com$"), True),
    ("cloudfront", re.compile(r"^(?P<key>d[a-z0-9]+)\.cloudfront\.net$"), False),
    ("elb", re.compile(rf"^(?:dualstack\.)?(?P<key>.+)\.{REGION}\.elb\.amazonaws\.com$"), False),
    ("apigw", re.compile(rf"^(?P<key>[a-z0-9]+)\.execute-api\.{REGION}\.amazonaws\.com$"), False),
    ("apigw-domain", re.compile(rf"^(?P<key>d-[a-z0-9]+)\.execute-api\.{REGION}\.amazonaws\.com$"), False),
    ("vpce", re.compile(r"^(?P<key>vpce-[a-z0-9-]+)\..*\.vpce\.amazonaws\.com$"), False),
    ("ec2-public-dns", re.compile(r"^ec2-(?P<key>\d+-\d+-\d+-\d+)\.(?:compute-1|[a-z0-9-]+\.compute)\.amazonaws\.com$"), False),
    ("globalaccelerator", re.compile(r"^(?P<key>[a-z0-9]+)\.awsglobalaccelerator\.com$"), False),
    ("acm-validation", re.compile(r"^(?P<key>_[a-z0-9]+\.[a-z0-9]+)\.acm-validations\.aws$"), False),
    ("route53-ns", AWSDNS_NS, False),
]


@dataclass(frozen=True, slots=True)
class AwsName:
    service: str
    key: str | None
    region: str | None
    claimable: bool


def parse_aws_name(host: str) -> AwsName | None:
    if len(host) > MAX_NAME:
        return None
    for sid, rx, claimable in PATTERNS:
        m = rx.match(host)
        if m:
            gd = m.groupdict()
            return AwsName(sid, gd.get("key"), gd.get("region"), claimable)
    return None


# --- S3 bucket names -----------------------------------------------------
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_ACCT_REGIONAL = re.compile(rf"-(?P<acct>\d{{12}})-{REGION}-an$")
_RESERVED_PREFIX = ("xn--", "sthree-", "amzn-s3-demo-")
_RESERVED_SUFFIX = ("-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3")


def bucket_name_status(name: str) -> tuple[str, str | None]:
    """Return (status, owner_account) with status one of
    'claimable' (shared global namespace), 'account_regional' (only the named
    account can ever create it), 'invalid' (cannot exist in the global namespace
    today; legacy pre-2018 us-east-1 names are reported as 'legacy_invalid')."""
    m = _ACCT_REGIONAL.search(name)
    if m and _BUCKET.match(name):
        return "account_regional", m.group("acct")
    if not _BUCKET.match(name) or ".." in name:
        if re.match(r"^[A-Za-z0-9._-]{3,255}$", name):
            return "legacy_invalid", None
        return "invalid", None
    try:
        ipaddress.IPv4Address(name)
        return "invalid", None
    except ValueError:
        pass
    if name.startswith(_RESERVED_PREFIX) or name.endswith(_RESERVED_SUFFIX):
        return "invalid", None
    return "claimable", None
