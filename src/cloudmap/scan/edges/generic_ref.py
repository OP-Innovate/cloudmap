"""Generic reference extractor: any string value (in configuration or an ok supplementary record) that is an ARN,
or an id with a known AWS pattern, and resolves to another resource in the index becomes a `references` edge
carrying the JSON pointer of the value.

It runs on every resource whose type the typed extractors do not cover (model-driven / Tier B rows, and any
curated type not in TYPED). For typed Tier A types the typed edges (network / policy / ...) are authoritative and
this extractor stays silent, so the same link is not drawn twice under two rels.
"""
from __future__ import annotations

import re

from ._common import edge, find, ptr_esc

ID_RE = re.compile(
    r"^(vpc|subnet|sg|eni|i|igw|eigw|nat|rtb|acl|tgw|tgw-attach|tgw-rtb|vpce|vgw|cgw|vpn|eipalloc|pcx|lt|ami|vol|snap|"
    r"dopt|pl|fl|lgw|cagw|ipam|ipam-pool)-[0-9a-f]{8,17}$")
ARN_RE = re.compile(r"^arn:aws[a-z-]*:[a-z0-9-]+:[a-z0-9-]*:(\d{12}|aws)?:.+")

TYPED = {
    "AWS::EC2::VPC", "AWS::EC2::Subnet", "AWS::EC2::RouteTable", "AWS::EC2::InternetGateway", "AWS::EC2::NatGateway",
    "AWS::EC2::EIP", "AWS::EC2::SecurityGroup", "AWS::EC2::NetworkAcl", "AWS::EC2::VPCEndpoint", "AWS::EC2::TransitGateway",
    "AWS::EC2::TransitGatewayAttachment", "AWS::EC2::TransitGatewayRouteTable", "AWS::EC2::CustomerGateway",
    "AWS::EC2::VPNConnection", "AWS::EC2::VPNGateway", "AWS::EC2::Instance", "AWS::EC2::EgressOnlyInternetGateway",
    "cloudmap::EC2::RegionalSettings", "AWS::ElasticLoadBalancingV2::LoadBalancer", "AWS::ElasticLoadBalancingV2::Listener",
    "AWS::ElasticLoadBalancingV2::TargetGroup", "AWS::RDS::DBInstance", "AWS::KMS::Key", "AWS::CloudTrail::Trail",
    "AWS::GuardDuty::Detector", "AWS::S3::Bucket", "cloudmap::S3::AccountPublicAccessBlock", "AWS::IAM::Role",
    "AWS::IAM::InstanceProfile", "AWS::IAM::OIDCProvider", "AWS::IAM::SAMLProvider", "cloudmap::IAM::AccountPasswordPolicy",
    "AWS::Route53::HostedZone", "AWS::Route53::RecordSet", "AWS::NetworkFirewall::Firewall",
    "AWS::NetworkFirewall::FirewallPolicy", "AWS::Organizations::OrganizationalUnit", "AWS::Organizations::Account",
    "AWS::Organizations::Policy", "AWS::SSO::PermissionSet", "AWS::SSO::Assignment", "AWS::RAM::ResourceShare",
}
MAX_DEPTH = 12


def _walk(o, base, depth=0):
    if depth > MAX_DEPTH:
        return
    if isinstance(o, dict):
        for k in sorted(o):
            yield from _walk(o[k], f"{base}/{ptr_esc(k)}", depth + 1)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _walk(v, f"{base}/{i}", depth + 1)
    elif isinstance(o, str):
        yield base, o


class GenericRefExtractor:
    name = "generic_ref"

    def __init__(self, typed=TYPED):
        self.typed = set(typed)
        self._spec_typed = None

    def _typed(self):
        """TYPED plus the YAML spec types that declare edges (edges/declared.py draws theirs)."""
        if self._spec_typed is None:
            try:
                from .declared import DeclaredEdgeExtractor
                self._spec_typed = {s.type for s in DeclaredEdgeExtractor().specs() if s.edges}
            except Exception:  # noqa: BLE001 -- no specs, no extra types
                self._spec_typed = set()
        return self.typed | self._spec_typed

    def resolve(self, ix, r, v):
        if ARN_RE.match(v):
            t = ix.by_arn(v)
            if t is None and ":s3:::" in v:
                t = ix.by_arn(v.split("/", 1)[0])
            return t
        if ID_RE.match(v):
            return find(ix, None, v, r.account, r.region)
        return None

    def extract(self, ix):
        out = []
        typed = self._typed()
        for r in ix.all():
            if r.type in typed or getattr(r, "configuration", None) is None:
                continue
            seen = set()
            sources = [("", r.configuration)]
            for role, ent in sorted((r.supplementary or {}).items()):
                if isinstance(ent, dict) and ent.get("status") == "ok":
                    sources.append((f"/supplementary/{ptr_esc(role)}/value", ent.get("value")))
            for prefix, obj in sources:
                for p, v in _walk(obj, prefix):
                    if v == r.provider_id or v == r.arn:
                        continue
                    t = self.resolve(ix, r, v)
                    if t is None or t.uid == r.uid or t.uid in seen:
                        continue
                    seen.add(t.uid)
                    ev = p if not prefix else [("src", r.uid, p)]
                    out.append(edge(r.uid, "references", t.uid, ev, {"value": v, "pointer": p}))
        return out


EXTRACTORS = [GenericRefExtractor()]
