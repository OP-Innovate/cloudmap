"""Sealed inventory writer: the scan's ledger + records -> src/cloudmap/inventory/schema.sql (schema 1.0), with the row shapes
POC/inventory/build_sample.py produces.

Deterministic: call ids follow the seal's canonical order (account, region, service, operation, params, attempt),
bodies are numbered in sha256 order, rows are inserted in primary-key order and indexes are built after the data.
Two scans that saw the same responses produce identical files except for scan ids, timestamps, request ids,
durations and retry counts (VOLATILE below lists them; `fingerprint()` hashes a file without them).
"""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import platform
import sqlite3
import sys
import zlib
from pathlib import Path

from .output import export_lines, write_output

HERE = Path(__file__).resolve()
INVENTORY_LIB = HERE.parents[2] / "inventory"  # src/cloudmap/inventory: schema.sql, canon.py, proto.py, reader.py, catalog.json
SCHEMA = Path(os.environ.get("CMAP_SCHEMA_SQL", INVENTORY_LIB / "schema.sql"))


def _load_libs():
    os.environ["CMAP_SCHEMA"] = str(SCHEMA)
    for d in (os.environ.get("CMAP_INVENTORY_LIB"), str(INVENTORY_LIB)):
        if d and Path(d, "canon.py").is_file() and d not in sys.path:
            sys.path.insert(0, d)
    import canon  # noqa: E402
    import proto  # noqa: E402
    from reader import find_markers, parse_marker  # noqa: E402
    return canon, proto, find_markers, parse_marker


canon, proto, find_markers, parse_marker = _load_libs()

# gap kinds the schema's CHECK accepts (parsed from schema.sql, so a schema that adds the W1 kinds is used as is).
# A kind it does not know yet is stored as its closest schema-1.0 kind, with the real kind in detail["gap_kind"].
def _schema_gap_kinds() -> frozenset:
    import re
    m = re.search(r"CREATE TABLE gap \((.*?)\) STRICT;", SCHEMA.read_text(), re.S)
    chk = re.search(r"kind\s+TEXT NOT NULL CHECK \(kind IN \((.*?)\)\)", m.group(1), re.S) if m else None
    return frozenset(re.findall(r"'([a-z_]+)'", chk.group(1))) if chk else frozenset()


SCHEMA_GAP_KINDS = _schema_gap_kinds()
GAP_STORAGE_FALLBACK = {   # new kind -> schema 1.0 kind (until the schema lists it; interface request to the lead)
    "seen_not_collected": "collector_missing_items", "missing_from_inventory": "collector_missing_items",
    "missed_by_change_feed": "collector_missing_items", "dangling_reference": "unresolved_reference",
    "scp_denied_region": "region_unscannable", "source_unavailable": "capture_gap",
    "source_over_budget": "capture_gap",
}


def storage_gap(kind: str, subject: str, detail) -> tuple[str, str, object]:
    """(stored kind, subject, detail) for a gap: identity when the schema knows the kind."""
    if not SCHEMA_GAP_KINDS or kind in SCHEMA_GAP_KINDS:
        return kind, subject, detail
    d = dict(detail or {})
    d["gap_kind"] = kind
    return GAP_STORAGE_FALLBACK.get(kind, "capture_gap"), f"{kind}:{subject}", d


# columns that legitimately differ between two scans of the same responses
VOLATILE = {
    "scan": {"scan_id", "started_at", "finished_at", "args", "tool", "caller_arn_fp", "plan_sha256",
             "source_identity_fp"},
    "meta": {"scan_id", "content_sha256", "table_sha256", "state_sha256", "chain_sha256", "row_counts", "sealed_by_sqlite"},
    "api_call": {"request_id", "started_at", "duration_ms", "retries", "parse_note"},
    "access_path": {"first_attempt_at", "assumed_at", "session_name", "assumed_n"},
    "access_session": {"access_key_id", "issued_at", "expires_at", "request_id", "session_name", "seq"},
    "resource": {"captured_at"},
    "collection_attempt": {"started_at", "duration_ms", "retries"},
}

# ---------------------------------------------------------------- catalog (vendored from build_sample.py TYPE_MAP)
TYPE_MAP = {  # resource_type: (terraform_type, config_type, owner collector, id_props, set_pointers, volatile_pointers, modeled)
    "AWS::EC2::VPC": ("aws_vpc", "AWS::EC2::VPC", "ec2", ["VpcId"], [], [], 1),
    "cloudmap::EC2::RegionalSettings": ("aws_ebs_encryption_by_default", None, "ec2", ["AccountId", "Region"], [], [], 1),
    "cloudmap::S3::AccountPublicAccessBlock": ("aws_s3_account_public_access_block", None, "s3control", ["AccountId"], [], [], 1),
    "cloudmap::IAM::AccountPasswordPolicy": ("aws_iam_account_password_policy", None, "iam", ["AccountId"], [], [], 1),
    "AWS::EC2::Subnet": ("aws_subnet", "AWS::EC2::Subnet", "ec2", ["SubnetId"], [], ["/configuration/AvailableIpAddressCount"], 1),
    "AWS::EC2::RouteTable": ("aws_route_table", "AWS::EC2::RouteTable", "ec2", ["RouteTableId"], ["/configuration/Routes", "/configuration/Associations"], [], 1),
    "AWS::EC2::InternetGateway": ("aws_internet_gateway", "AWS::EC2::InternetGateway", "ec2", ["InternetGatewayId"], [], [], 1),
    "AWS::EC2::NatGateway": ("aws_nat_gateway", "AWS::EC2::NatGateway", "ec2", ["NatGatewayId"], [], [], 1),
    "AWS::EC2::EIP": ("aws_eip", "AWS::EC2::EIP", "ec2", ["AllocationId"], [], [], 1),
    "AWS::EC2::TransitGateway": ("aws_ec2_transit_gateway", "AWS::EC2::TransitGateway", "ec2", ["TransitGatewayId"], [], [], 1),
    "AWS::EC2::TransitGatewayAttachment": ("aws_ec2_transit_gateway_vpc_attachment", "AWS::EC2::TransitGatewayAttachment", "ec2", ["TransitGatewayAttachmentId"], [], [], 1),
    "AWS::EC2::TransitGatewayRouteTable": ("aws_ec2_transit_gateway_route_table", "AWS::EC2::TransitGatewayRouteTable", "ec2", ["TransitGatewayRouteTableId"], [], [], 1),
    "AWS::EC2::VPCEndpoint": ("aws_vpc_endpoint", "AWS::EC2::VPCEndpoint", "ec2", ["VpcEndpointId"], ["/configuration/SubnetIds", "/configuration/NetworkInterfaceIds"], [], 1),
    "AWS::EC2::SecurityGroup": ("aws_security_group", "AWS::EC2::SecurityGroup", "ec2", ["GroupId"], ["/configuration/IpPermissions", "/configuration/IpPermissionsEgress"], [], 1),
    "AWS::EC2::NetworkAcl": ("aws_network_acl", "AWS::EC2::NetworkAcl", "ec2", ["NetworkAclId"], ["/configuration/Entries"], [], 1),
    "AWS::EC2::VPNConnection": ("aws_vpn_connection", "AWS::EC2::VPNConnection", "ec2", ["VpnConnectionId"], [], ["/configuration/VgwTelemetry"], 1),
    "AWS::EC2::CustomerGateway": ("aws_customer_gateway", "AWS::EC2::CustomerGateway", "ec2", ["CustomerGatewayId"], [], [], 1),
    "AWS::EC2::VPNGateway": ("aws_vpn_gateway", "AWS::EC2::VPNGateway", "ec2", ["VpnGatewayId"], [], [], 1),
    "AWS::EC2::Instance": ("aws_instance", "AWS::EC2::Instance", "ec2", ["InstanceId"], [], ["/configuration/State"], 1),
    "AWS::ElasticLoadBalancingV2::LoadBalancer": ("aws_lb", "AWS::ElasticLoadBalancingV2::LoadBalancer", "elbv2", ["LoadBalancerArn"], [], ["/configuration/State"], 1),
    "AWS::ElasticLoadBalancingV2::Listener": ("aws_lb_listener", "AWS::ElasticLoadBalancingV2::Listener", "elbv2", ["ListenerArn"], [], [], 1),
    "AWS::ElasticLoadBalancingV2::TargetGroup": ("aws_lb_target_group", "AWS::ElasticLoadBalancingV2::TargetGroup", "elbv2", ["TargetGroupArn"], [], ["/supplementary/elbv2:DescribeTargetHealth"], 1),
    "AWS::RDS::DBInstance": ("aws_db_instance", "AWS::RDS::DBInstance", "rds", ["DBInstanceIdentifier"], [], ["/configuration/DBInstanceStatus", "/configuration/LatestRestorableTime"], 1),
    "AWS::RDS::DBCluster": ("aws_rds_cluster", "AWS::RDS::DBCluster", "rds", ["DBClusterIdentifier"], [], ["/configuration/Status", "/configuration/LatestRestorableTime"], 1),
    "AWS::S3::Bucket": ("aws_s3_bucket", "AWS::S3::Bucket", "s3", ["BucketName"], [], [], 1),
    "AWS::IAM::Role": ("aws_iam_role", "AWS::IAM::Role", "iam", ["RoleName"], ["/configuration/AttachedManagedPolicies", "/configuration/RolePolicyList"], ["/configuration/RoleLastUsed"], 1),
    "AWS::IAM::InstanceProfile": ("aws_iam_instance_profile", None, "iam", ["InstanceProfileName"], [], [], 1),
    "AWS::IAM::OIDCProvider": ("aws_iam_openid_connect_provider", None, "iam", ["Arn"], ["/configuration/ThumbprintList"], [], 1),
    "AWS::IAM::SAMLProvider": ("aws_iam_saml_provider", None, "iam", ["Arn"], [], [], 1),
    "AWS::SSO::PermissionSet": ("aws_ssoadmin_permission_set", None, "sso-admin", ["InstanceArn", "PermissionSetArn"], [], [], 1),
    "AWS::SSO::Assignment": ("aws_ssoadmin_account_assignment", None, "sso-admin", ["InstanceArn", "PermissionSetArn", "TargetId", "PrincipalType", "PrincipalId"], [], [], 1),
    "AWS::Organizations::OrganizationalUnit": ("aws_organizations_organizational_unit", None, "organizations", ["Id"], [], [], 1),
    "AWS::Organizations::Account": ("aws_organizations_account", None, "organizations", ["AccountId"], [], [], 1),
    "AWS::Organizations::Policy": ("aws_organizations_policy", None, "organizations", ["Id"], [], [], 1),
    "AWS::CloudTrail::Trail": ("aws_cloudtrail", "AWS::CloudTrail::Trail", "cloudtrail", ["TrailName"], [], ["/supplementary/cloudtrail:GetTrailStatus"], 1),
    "AWS::GuardDuty::Detector": ("aws_guardduty_detector", "AWS::GuardDuty::Detector", "guardduty", ["Id"], ["/configuration/Features"], ["/configuration/UpdatedAt"], 1),
    "AWS::Route53::HostedZone": ("aws_route53_zone", "AWS::Route53::HostedZone", "route53", ["Id"], [], ["/configuration/ResourceRecordSetCount"], 1),
    "AWS::Route53::RecordSet": ("aws_route53_record", None, "route53", ["HostedZoneId", "Name", "Type"], ["/configuration/ResourceRecords"], [], 1),
    "AWS::NetworkFirewall::Firewall": ("aws_networkfirewall_firewall", "AWS::NetworkFirewall::Firewall", "network-firewall", ["FirewallArn"], [], ["/supplementary/network-firewall:DescribeFirewall#FirewallStatus"], 1),
    "AWS::NetworkFirewall::FirewallPolicy": ("aws_networkfirewall_firewall_policy", "AWS::NetworkFirewall::FirewallPolicy", "network-firewall", ["FirewallPolicyArn"], [], [], 1),
    "AWS::KMS::Key": ("aws_kms_key", "AWS::KMS::Key", "kms", ["KeyId"], [], [], 1),
    "AWS::Account": (None, None, None, ["AccountId"], [], [], 0),
    "AWS::ServicePrincipal": (None, None, None, ["Service"], [], [], 0),
    "cloudmap::IPAddress": (None, None, None, ["Address"], [], [], 0),
}
EDGE_KINDS = {
    "in_vpc": ("containment", 1, "resource is placed in the VPC"),
    "in_subnet": ("containment", 1, "resource has a network interface or mapping in the subnet"),
    "in_zone": ("containment", 0, "record set belongs to the hosted zone"),
    "listener_of": ("containment", 0, "listener belongs to the load balancer"),
    "attached_to": ("network", 1, "gateway / attachment / route table is attached to the VPC or transit gateway"),
    "attaches": ("network", 1, "transit gateway attachment connects this VPC or VPN"),
    "associated_with": ("network", 1, "route table / NACL / EIP / private zone association"),
    "routes_to": ("network", 1, "route table sends props.destinations to the target"),
    "tgw_associates": ("network", 1, "TGW route table is associated with the attachment"),
    "tgw_propagates": ("network", 0, "attachment propagates its routes into the TGW route table"),
    "connects_to": ("network", 1, "VPN connection terminates on the customer gateway"),
    "uses_sg": ("network", 0, "resource uses the security group"),
    "forwards_to": ("network", 1, "listener forwards to the target group"),
    "targets": ("network", 1, "target group sends traffic to the target"),
    "uses_policy": ("reference", 0, "firewall uses the firewall policy"),
    "perimeter_allows": ("data", 0, "network source satisfies the resource policy perimeter condition"),
    "dns_alias": ("reference", 1, "Route 53 alias record points at the resource"),
    "dns_points_to": ("reference", 1, "Route 53 record value points at the address"),
    "uses_profile": ("identity", 1, "instance runs with the instance profile"),
    "has_role": ("identity", 1, "instance profile carries the role"),
    "can_assume": ("identity", 1, "principal can assume the role (trust policy)"),
    "can_pass_role": ("identity", 1, "role may iam:PassRole the destination role"),
    "provisions": ("identity", 0, "Identity Center assignment provisions the reserved role"),
    "assigns": ("identity", 0, "assignment uses the permission set"),
    "sso_target": ("identity", 1, "assignment grants access in the account"),
    "grants_access": ("data", 1, "resource policy grants the principal access"),
    "data_access": ("data", 1, "identity policy grants access to the data store"),
    "delivers_to": ("data", 0, "trail delivers logs to the bucket"),
    "encrypted_by": ("data", 0, "data is encrypted with the KMS key"),
    "member_of": ("org", 0, "account is a member of the OU"),
    "policy_attached": ("org", 0, "organization policy is attached to the target"),
}
PH_CLASS = {"outside_org": "outside_org", "service_principal": "service_principal", "dangling": "dangling",
            "aws_managed": "aws_managed", "other_account_unscanned": "other_account", "other_account_not_found": "other_account",
            "deleted_principal_id": "deleted_principal_id", "not_enumerable": "dangling"}
PARENT_REL = {"AWS::EC2::Subnet": "in_vpc", "AWS::EC2::RouteTable": "in_vpc", "AWS::EC2::SecurityGroup": "in_vpc",
              "AWS::EC2::InternetGateway": "attached_to", "AWS::Route53::RecordSet": "in_zone",
              "AWS::ElasticLoadBalancingV2::Listener": "listener_of"}
CREATED_FIELDS = ("CreateTime", "CreationDate", "CreatedDate", "CreationTime", "CreatedTime", "CreateDate", "CreatedAt",
                  "LaunchTime", "InstanceCreateTime", "CreationTimestamp", "JoinedTimestamp", "createdAt")
ACCESS_REASONS = {"hub_scp_blocks_assume", "member_rcp_blocks_assume", "hub_policy_missing_target", "hub_boundary_blocks_assume",
                  "session_policy_blocks_assume", "vpce_policy_blocks_assume", "role_trust_denies", "sts_region_disabled",
                  "sts_region_token_invalid", "source_credentials_expired", "session_token_too_large", "skipped_suspended",
                  "skipped_closed", "skipped_pending_closure", "skipped_pending_activation", "skipped_by_config",
                  "skipped_by_tag", "not_in_scope", "mgmt_role_declined", "invited_without_role", "stackset_instance_failed",
                  "hub_recreated_trust_stale", "bootstrap_not_allowed"}
ACCESS_METHODS = {"hub", "member_role", "hub_self", "mgmt_role", "standalone_role", "caller", "bootstrap_fallback", "none"}
ACCESS_STATUS = {"ok", "denied", "no_role", "trust_mismatch", "no_role_or_trust_mismatch", "expired", "throttled", "error",
                 "not_attempted", "skipped"}
RES_EVIDENCE_STATUS = {"denied": "denied", "absent": "absent", "not_found": "absent", "skipped": "skipped"}


def _esc(tok: str) -> str:
    return tok.replace("~", "~0").replace("/", "~1")


def _jget(obj, ptr):
    if ptr in ("", None):
        return obj
    for tok in ptr.lstrip("/").split("/"):
        tok = tok.replace("~1", "/").replace("~0", "~")
        obj = obj[int(tok)] if isinstance(obj, list) else obj[tok]
    return obj


def _cj(o):
    """canonical JSON text of a value (None stays SQL NULL)."""
    return None if o is None else canon.dumps(o)


def _norm(o):
    """deep copy as plain JSON (drops non-JSON types deterministically)."""
    return json.loads(json.dumps(o, default=str)) if o is not None else None


def _hx(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def load_catalog():
    """type_map rows: vendored + the sample inventory's current catalog (other agents may have added types)."""
    tm = {k: {"terraform_type": v[0], "config_type": v[1], "owner_collector": v[2], "id_props": v[3], "set_pointers": v[4],
              "volatile_pointers": v[5], "modeled": v[6]} for k, v in TYPE_MAP.items()}
    ek = {k: v for k, v in EDGE_KINDS.items()}
    catalog = INVENTORY_LIB / "catalog.json"  # vendored from the sample inventory (was read from poc/ at runtime)
    if catalog.is_file():
        try:
            cat = json.loads(catalog.read_text(encoding="utf-8"))
            for r in cat["type_map"]:
                if r[0] not in tm:
                    tm[r[0]] = {"terraform_type": r[4], "config_type": r[3], "owner_collector": r[5],
                                "id_props": json.loads(r[2]), "set_pointers": json.loads(r[6]),
                                "volatile_pointers": json.loads(r[7]), "modeled": r[1]}
            for r in cat["edge_kind"]:
                ek.setdefault(r[0], (r[1], r[2], r[3]))
        except (OSError, ValueError, KeyError):
            pass
    return tm, ek


def _uid_split(uid: str):
    parts = uid.split("|")
    unesc = lambda p: p.replace("%7C", "|").replace("%25", "%")
    return parts[0], parts[1] if len(parts) > 1 else "aws", parts[2] if len(parts) > 2 else "", \
        parts[3] if len(parts) > 3 else "", [unesc(p) for p in parts[4:]]


def write_inventory(scan, out) -> dict:
    out = Path(out)
    ORG, PART = scan.org_id, scan.partition
    ledger = scan.engine.ledger
    redactor = scan.redactor
    tm, edge_kinds = load_catalog()
    for c in scan.collectors:
        for t, row in (getattr(c, "type_map", None) or {}).items():
            tm.setdefault(t, {"terraform_type": row.get("terraform_type"), "config_type": row.get("config_type"),
                              "owner_collector": row.get("owner_collector") or getattr(c, "name", None) or c.service,
                              "id_props": row.get("id_props") or ["Id"], "set_pointers": row.get("set_pointers") or [],
                              "volatile_pointers": row.get("volatile_pointers") or [], "modeled": int(row.get("modeled", 1))})
    from ..edges.base import NEW_EDGE_KINDS
    for rel, cat, trav, desc in NEW_EDGE_KINDS:
        edge_kinds.setdefault(rel, (cat, int(trav), desc))

    rows: dict[str, list[tuple]] = {}

    def add(t, *r):
        rows.setdefault(t, []).append(r)

    # ------------------------------------------------------------ calls (one api_call row per attempt)
    call_list = []
    for u in ledger.values():
        if u.state != "done":
            continue
        for i, a in enumerate(u.attempts):
            call_list.append(((u.account_id, u.region, u.service, u.operation, u.params, i), u, i, a))
    call_list.sort(key=lambda x: x[0])
    cid_final: dict[str, int] = {}
    cid_first: dict[str, int] = {}
    bodies: dict[str, bytes] = {}
    body_of: dict[str, str] = {}
    for n, (_, u, i, a) in enumerate(call_list, start=1):
        cid_first.setdefault(u.ukey, n)
        if i == len(u.attempts) - 1:
            cid_final[u.ukey] = n
    for u in ledger.values():
        if u.state == "done" and u.outcome == "ok":
            body = u.body if u.body is not None else (scan.queue.get_blob(u.body_sha256) if u.body_sha256 else {})
            txt = canon.dumps(body).encode("utf-8", "surrogatepass")
            sha = hashlib.sha256(txt).hexdigest()
            bodies.setdefault(sha, txt)
            body_of[u.ukey] = sha
    bid = {sha: i for i, sha in enumerate(sorted(bodies), start=1)}

    proto_cache = {}
    for n, (_, u, i, a) in enumerate(call_list, start=1):
        final = i == len(u.attempts) - 1
        ok = a.get("outcome") == "ok"
        svc = u.service
        if svc not in proto_cache:
            proto_cache[svc] = (scan.engine.protocol(svc), scan.engine.iam_action(svc, "X").split(":")[0])
        protocol, prefix = proto_cache[svc]
        err_kind = None
        if not ok:
            err_kind = "absent" if (final and u.absent) else (a.get("error_kind") or "other")
        sha = body_of.get(u.ukey) if (ok and final) else None
        body_form = ("wire_json" if protocol in ("json", "rest-json") else "parsed_xml" if protocol in ("query", "ec2", "rest-xml")
                     else "parsed_other") if sha else "empty"
        if body_form == "wire_json":
            body_form = "parsed_other"   # the scanner stores the botocore-parsed body (timestamps as RFC 3339)
        rid = (a.get("request_ids") or [None])[0]
        note = f"principal={a.get('principal')}" + (f"; pages={a.get('pages')}" if (a.get("pages") or 0) > 1 else "")
        add("api_call", n, "aws", ORG, u.account_id, PART, ORG, u.region, svc, u.operation, f"{prefix}:{u.operation}",
            protocol, u.params, None, None, 0, a.get("http_status"), rid, "ok" if ok else "error",
            None if ok else (a.get("error_code") or "Unknown"), err_kind,
            None if ok else redactor.redact_text((a.get("error_message") or "")[:1000]) or None, None, None,
            int(a.get("retries") or 0), a.get("started_at") or scan.started_at, int(a.get("duration_ms") or 0), body_form,
            bid[sha] if sha else None, None, note, u.collector, u.collector_version)
        if sha:
            for ptr, m in find_markers(json.loads(bodies[sha])):
                add("redaction", n, "body", ptr, m["rule_id"], m["kind"], m["fp"], m["len_bucket"])
        for ptr, m in find_markers(json.loads(u.params)):
            add("redaction", n, "params", ptr, m["rule_id"], m["kind"], m["fp"], m["len_bucket"])
    for sha in sorted(bodies):
        txt = bodies[sha]
        if len(txt) >= 512:
            add("body", bid[sha], sha, len(txt), "zlib", zlib.compress(txt, 6))
        else:
            add("body", bid[sha], sha, len(txt), "identity", txt)

    def cid(ukey):
        return cid_final.get(ukey) if ukey else None

    # ------------------------------------------------------------ resources
    records = scan.records
    # parent_uid when the collector left it empty: the containment edge build_sample uses for that type
    derived_parent = {}
    for (src_, rel_, dst_) in sorted(scan.edges):
        r_ = records.get(src_)
        if r_ is not None and PARENT_REL.get(r_.type) == rel_ and dst_ in records and src_ not in derived_parent:
            derived_parent[src_] = dst_
    org_accounts = set(scan.account_ids)
    captured_at = scan.finished_at
    res_rows = {}
    attrs = set()
    for uid in sorted(records):
        rec = records[uid]
        res = rec.res
        cfg = _norm(res.configuration)
        supp = {}
        for role, v in sorted((res.supplementary or {}).items()):
            v = _norm(v)
            if isinstance(v, dict) and "status" in v and set(v) <= {"status", "value", "error_code"}:
                supp[role] = v
            else:
                supp[role] = {"status": "ok", "value": v}
        for role, (uk, outcome, code) in sorted(rec.failed.items()):
            if role not in supp:
                supp[role] = {"status": RES_EVIDENCE_STATUS.get(outcome, "error"), "error_code": code}
        tags = _norm(res.tags) if res.tags else None
        if not tags and isinstance(cfg, dict):
            tl = cfg.get("Tags") or cfg.get("TagList")
            if isinstance(tl, list) and all(isinstance(t, dict) and "Key" in t for t in tl):
                tags = {t["Key"]: t.get("Value") for t in tl}
        tags = tags or {}
        name = res.name or (tags or {}).get("Name")
        partial = any(v[1] != "absent" for v in rec.failed.values())
        az = res.availability_zone or (cfg.get("AvailabilityZone") if isinstance(cfg, dict) and isinstance(cfg.get("AvailabilityZone"), str) else None)
        az_id = cfg.get("AvailabilityZoneId") if isinstance(cfg, dict) and isinstance(cfg.get("AvailabilityZoneId"), str) else None
        created = res.created_at
        if not created and isinstance(cfg, dict):
            created = next((cfg[f] for f in CREATED_FIELDS if isinstance(cfg.get(f), str)), None)
        whole = {"configuration": cfg, "supplementary": supp, "tags": tags}
        cfg_sha = canon.sha256_hex(whole)
        stable = copy.deepcopy(whole)
        for vp in (tm.get(rec.type) or {}).get("volatile_pointers") or []:
            parts = vp.lstrip("/").split("/")
            o = stable
            for p in parts[:-1]:
                o = o.get(p) if isinstance(o, dict) else None
                if o is None:
                    break
            if isinstance(o, dict):
                o.pop(parts[-1], None)
        disc = [f"collector:{rec.collector}"] + ([f"principal:{rec.principal}"] if rec.principal else [])
        if rec.tier and rec.tier != "curated":
            disc.append(f"tier:{rec.tier}")
        res_rows[uid] = (uid, "aws", ORG, PART, rec.account, ORG, rec.region, rec.type, canon.dumps([str(p) for p in rec.id_parts]),
                         str(rec.provider_id), res.arn, res.unique_id, name, res.parent_uid or derived_parent.get(uid),
                         "discovered_only" if rec.tier == "sweep" else "partial" if partial else "recorded",
                         None, "unknown", canon.dumps(disc), _cj(cfg), canon.dumps(supp), canon.dumps(tags), az, az_id, created,
                         captured_at, cfg_sha, canon.sha256_hex(stable), rec.collector, rec.collector_version,
                         cid(rec.src_ukey), rec.src_ptr)
        src = cid(rec.src_ukey)
        add("resource_evidence", uid, "primary", src, rec.src_ptr, "ok", None)
        for role, (uk, ptr) in sorted(rec.supp_src.items()):
            if role in rec.failed:
                continue
            add("resource_evidence", uid, role, cid(uk), ptr, "ok", None)
        for role, (uk, outcome, code) in sorted(rec.failed.items()):
            add("resource_evidence", uid, role, cid(uk), None, RES_EVIDENCE_STATUS.get(outcome, "error"), code)
        fs = {}
        for ptr, m in find_markers(cfg, "/configuration"):
            fs[ptr] = ("redacted", src, canon.dumps({"kind": m["kind"], "rule": m["rule_id"]}))
        for role, v in supp.items():
            if v.get("status") == "ok" and "value" in v:
                rp = "/supplementary/" + _esc(role) + "/value"
                for p2, m in find_markers(v["value"], rp):
                    fs[p2] = ("redacted", cid(rec.supp_src.get(role, (rec.src_ukey,))[0]),
                              canon.dumps({"kind": m["kind"], "rule": m["rule_id"]}))
        for role, (uk, outcome, code) in rec.failed.items():
            if outcome == "absent":
                continue
            fs["/supplementary/" + _esc(role)] = ("denied" if outcome == "denied" else "error", cid(uk),
                                                   canon.dumps({"outcome": outcome, "error_code": code}))
        for ptr, kind in sorted((res.field_status or {}).items()):
            p = ptr if ptr.startswith("/") else "/supplementary/" + _esc(ptr)
            k = kind if kind in ("denied", "error", "not_returned", "write_only", "inherited", "aws_default", "summarized",
                                 "redacted", "unmodeled") else "error"
            fs.setdefault(p, (k, src, None))
        for p, (k, c, d) in sorted(fs.items()):
            add("field_status", uid, p, k, c, d)
        if isinstance(cfg, dict):
            for ck, ak in (("VpcId", "vpc_id"), ("SubnetId", "subnet_id")):
                if isinstance(cfg.get(ck), str):
                    attrs.add((uid, ak, cfg[ck]))
        if az_id:
            attrs.add((uid, "az_id", az_id))
        for key, vals in (res.attrs or {}).items():
            for v in ([vals] if isinstance(vals, str) else (vals or [])):
                attrs.add((uid, key, str(v)))
        for lab in res.labels or []:
            lab, strength, rule = (tuple(lab) + ("definitive", "collector"))[:3]
            add("label", uid, lab, strength, rule, canon.dumps({"call_id": src, "pointer": rec.src_ptr, "rule_version": 1,
                                                               "source": "unverified"}))
        have = {tuple(x)[0] for x in res.labels or []}
        for lab, strength, rule, ev in getattr(scan, "labels", {}).get(uid, ()):
            if lab not in have:
                add("label", uid, lab, strength, rule, canon.dumps({"call_id": src, "pointer": rec.src_ptr, **ev}))
        ct = getattr(scan, "created_ct", {}).get(uid)          # creation time seen in CloudTrail (links W3)
        add("provenance", uid, created or ct, "api_field" if created else "cloudtrail_90d" if ct else "unknown", None,
            getattr(scan, "channels", {}).get(uid), None, None, None, None)

    # ------------------------------------------------------------ edges (+ placeholders for missing destinations)
    def placeholder(uid):
        rtype, part, acct, region, parts = _uid_split(uid)
        ph = (getattr(scan, "placeholders", None) or {}).get(uid)
        if ph and ph.get("reason") in PH_CLASS:
            reason = ph["reason"]
        elif rtype == "AWS::ServicePrincipal":
            reason = "service_principal"
        elif acct == "aws":
            reason = "aws_managed"
        elif rtype == "AWS::Account":
            reason = "other_account_unscanned" if acct in org_accounts else "outside_org"
        elif acct and acct not in org_accounts and acct.isdigit():
            reason = "outside_org"
        else:
            reason = "not_enumerable"      # nobody proved it is missing
        pid = parts[-1] if parts else uid
        whole = {"configuration": None, "supplementary": {}, "tags": None}
        sha = canon.sha256_hex(whole)
        res_rows[uid] = (uid, "aws", ORG, part or PART, acct or "aws", ORG, region or "global", rtype,
                         canon.dumps(parts or [pid]), pid, None, None, (ph or {}).get("name"), None, "referenced_only", reason, "unknown",
                         canon.dumps(["link"]), None, "{}", None, None, None, None, captured_at, sha, sha, None, None, None, None)
        return reason

    def ev_target(uid, ptr):
        """resource pointer -> (call_id, call json pointer) through the record's evidence."""
        rec = records.get(uid)
        if rec is None:
            return None
        ptr = ptr or ""
        if ptr.startswith("/configuration"):
            ptr = ptr[len("/configuration"):]
        if ptr.startswith("/supplementary/"):
            rest = ptr[len("/supplementary/"):]
            role_tok, _, tail = rest.partition("/")
            role = role_tok.replace("~1", "/").replace("~0", "~")
            if tail.startswith("value"):
                tail = tail[len("value"):]
            elif tail:
                tail = "/" + tail
            src = rec.supp_src.get(role)
            if src and cid(src[0]):
                return cid(src[0]), (src[1] or "") + tail
            return (cid(rec.src_ukey), rec.src_ptr) if cid(rec.src_ukey) else None
        if ptr.startswith("/tags"):
            ptr = ""
        c = cid(rec.src_ukey)
        return (c, (rec.src_ptr or "") + ptr) if c else None

    dst_reason = {}
    for (s, rel, d), e in sorted(scan.edges.items()):
        if s not in records and s not in res_rows:
            dst_reason[s] = placeholder(s)
        if d not in records and d not in res_rows:
            dst_reason[d] = placeholder(d)
    for (s, rel, d), item in sorted(scan.edges.items()):
        e = item["edge"]
        if rel not in edge_kinds:
            edge_kinds[rel] = ("reference", 0, f"relationship reported by the {item['extractor']} extractor")
        if e.dst_class:
            dcls = PH_CLASS.get(e.dst_class, e.dst_class)      # not_enumerable has no schema 1.0 class: stored as dangling
        elif d in records:
            dcls = "in_inventory"
        else:
            dcls = PH_CLASS.get(res_rows[d][15] or "dangling", "dangling")
        sa = res_rows[s][4]
        da = res_rows[d][4]
        cross = int(sa != da and da != "aws" and sa != "aws")
        evs, sides = set(), set()
        for evp in item["evidence"]:
            entries = evp if isinstance(evp, (list, tuple)) and evp and isinstance(evp[0], (list, tuple)) else [("src", s, evp)]
            for side, uid_, ptr in entries:
                t = ev_target(uid_, ptr if isinstance(ptr, str) else "")
                if t and t[0]:
                    evs.add((t[0], t[1], side if side in ("src", "dst", "third") else "third", e.rule_id or ""))
                    sides.add(side)
        conf = e.confirmed_by or ("both" if {"src", "dst"} <= sides else "src" if "src" in sides else "dst" if "dst" in sides else
                                  "src")
        add("edge", s, rel, d, e.basis if e.basis in ("api", "inferred") else "inferred",
            e.certainty if e.certainty in ("definite", "conditional", "unknown") else "unknown", dcls, cross, conf,
            _cj(_norm(e.props)) if e.props else None)
        for n, (c, ptr, side, rule) in enumerate(sorted(evs), start=1):
            add("edge_evidence", s, rel, d, n, side, c, ptr, rule or None)
        if dcls != "in_inventory" and d not in records:      # every placeholder class has a reason and a gap
            hard = dcls in ("dangling", "deleted_principal_id")
            scan.coverage["gaps"].append({"kind": "unresolved_reference" if hard else "foreign_reference", "subject": d,
                                          "account": res_rows[s][4], "region": res_rows[s][6], "rtype": res_rows[d][7],
                                          "severity": "minor" if hard else "info", "call": None,
                                          "detail": {"referenced_by": s, "rel": rel, "class": e.dst_class or dcls, "reason": res_rows[d][15],
                                                     **({"takeover_candidate": True} if (e.props or {}).get("takeover_candidate") else {})}})
    for o in getattr(scan, "observations", ()):
        if cid(o["call"]):
            add("observation", o["uid"], o["observer_account"], o["observer_region"], cid(o["call"]), o["pointer"], o["view_kind"],
                canon.dumps(_norm(o["fields"])), canon.dumps(_norm(o["conflicts"])) if o["conflicts"] else None)
    for uid in sorted(res_rows):
        add("resource", *res_rows[uid])
    for a in sorted(attrs):
        if a[0] in res_rows:
            add("attr", *a)

    # ------------------------------------------------------------ organization
    d = scan.org
    uid_of = lambda t, pid: (lambda u: u if u in records else None)(f"{t}|{PART}|{scan.management_account}|global|{pid}")
    if d is not None and d.org:
        for nrow in d.finalize_nodes(uid_of):
            add("org_node", nrow["node_id"], nrow["kind"], nrow["parent_id"], nrow["name"], nrow["arn"], nrow["path"],
                nrow["depth"], nrow["uid"], cid(nrow["call"]), nrow["ptr"])
        for pid, p in sorted(d.policies.items()):
            rs = p.get("read_status") or "ok"
            rs = rs if rs in ("ok", "denied", "error", "not_attempted") else "error"
            add("org_policy", pid, p["policy_type"], p["name"], p["aws_managed"], rs,
                canon.sha256_hex(p["content"]) if (p["content"] is not None and rs == "ok") else None,
                uid_of("AWS::Organizations::Policy", pid), cid(p["call"]))
        seen = set()
        for t in sorted(d.targets, key=lambda t: (t["policy_id"], t["target_id"])):
            if (t["policy_id"], t["target_id"]) in seen or t["policy_id"] not in d.policies:
                continue
            seen.add((t["policy_id"], t["target_id"]))
            kind = t["target_kind"] if t["target_kind"] in ("ROOT", "ORGANIZATIONAL_UNIT", "ACCOUNT") else "ACCOUNT"
            add("org_policy_target", t["policy_id"], t["target_id"], kind, cid(t["call"]))
        seen = set()
        for x in d.delegated:
            k = (x["account_id"], x["service_principal"])
            if k not in seen:
                seen.add(k)
                add("org_delegated_admin", x["account_id"], x["service_principal"], x["delegation_enabled_at"], cid(x["call"]))
        seen = set()
        for x in d.trusted:
            if x["service_principal"] not in seen:
                seen.add(x["service_principal"])
                add("org_trusted_service", x["service_principal"], x["enabled_at"], cid(x["call"]))
    delegated_accts = {x["account_id"] for x in (d.delegated if d else [])}

    # ------------------------------------------------------------ accounts, Regions, access
    for acct in sorted(scan.account_ids):
        info = (d.accounts.get(acct) if d else None) or {}
        item = info.get("item") or {}
        email = item.get("Email")
        m = parse_marker(email) if email else None
        path = d.account_path(acct) if (d and d.org and acct in d.accounts) else None
        state = item.get("State") or item.get("Status")
        state = state if state in ("PENDING_ACTIVATION", "ACTIVE", "SUSPENDED", "PENDING_CLOSURE", "CLOSED") else None
        jm = item.get("JoinedMethod") if item.get("JoinedMethod") in ("INVITED", "CREATED") else None
        in_scope = int(acct in scan.in_scope)
        reach = scan.planner.reachability(acct) if in_scope else "skipped"
        if reach not in ("ok", "no_role", "trust_mismatch", "denied", "suspended", "closed", "skipped", "not_attempted", "error"):
            reach = "error"
        if state == "SUSPENDED":
            reach = "suspended"
        elif state == "CLOSED":
            reach = "closed"
        add("account", acct, PART, ORG, "aws", ORG, item.get("Name"), m["fp"] if m else None,
            (m["attrs"].get("domain") if m else None), (m["attrs"].get("env") if m else None), state, jm,
            item.get("JoinedTimestamp"), (d.parent_of.get(acct) if d else None), canon.dumps([path]) if path else None,
            int(acct == scan.management_account), int(acct in delegated_accts), in_scope, reach,
            canon.dumps(info.get("tags") or {}) if info else None, uid_of("AWS::Organizations::Account", acct) if d else None)
        rinfo = scan.region_info.get(acct) or {"regions": {}, "source": "assumed", "skip": "not_scanned_account"}
        scanned = set(scan.regions_for.get(acct, []))
        for region, opt in sorted(rinfo["regions"].items()):
            opt = opt if opt in ("ENABLED_BY_DEFAULT", "ENABLED", "ENABLING", "DISABLING", "DISABLED", "UNKNOWN") else "UNKNOWN"
            if rinfo.get("skip") in ("not_scanned_account", "skipped_config") and not scanned:
                mode = "not_scanned_account" if rinfo.get("skip") == "not_scanned_account" else "skipped_config"
            elif region in scanned:
                mode = "full"
            elif opt in ("DISABLED", "DISABLING", "ENABLING"):
                mode = "blind_disabled"
            else:
                mode = "skipped_config"
            scp = (getattr(scan, "scp_status", None) or {}).get((acct, region)) or {}
            if mode == "full" and scp.get("scan_mode") in ("partial_scp", "blind_scp"):
                mode = scp["scan_mode"]
            den, alw, cond = scp.get("counts") or (0, 0, 0)
            add("region_status", acct, PART, ORG, region, opt, rinfo.get("source") or "assumed",
                int(mode in ("full", "partial_scp")), scp.get("scp_denied"), scp.get("prediction") or "UNKNOWN",
                scp.get("chain_key"), den, alw, cond, scp.get("probe_action"), scp.get("probe_status") or "not_probed",
                cid(scp.get("probe_ukey")), "service control" if scp.get("deny_policy_arn") else None,
                scp.get("deny_policy_arn"), mode, cid(rinfo.get("ukey")))
    for (acct, arn), r in sorted(scan.planner.paths.items()):
        if acct not in scan.account_ids or len(acct) != 12 or not acct.isdigit():
            continue
        st = r["status"] if r["status"] in ACCESS_STATUS else "error"
        reason = r["reason"] if r["reason"] in ACCESS_REASONS else None
        if st == "ok":
            reason = None
        if st == "skipped" and not (reason and (reason.startswith("skipped_") or reason in ("not_in_scope", "mgmt_role_declined",
                                                                                              "bootstrap_not_allowed"))):
            reason = "skipped_by_config"
        if st != "skipped" and reason and reason.startswith("skipped_"):
            reason = None
        method = r["method"] if r["method"] in ACCESS_METHODS else "none"
        if method == "member_role" and acct == scan.management_account:
            method = "mgmt_role"
        gap_kind = "unreachable_account" if (st not in ("ok", "skipped", "not_attempted") and
                                             scan.planner.reachability(acct) != "ok") else None
        si = (getattr(scan.factory, "si_status", None) or {}).get((acct, arn))   # SourceIdentity: set | dropped
        add("access_path", acct, PART, ORG, arn, r["hop"] if r["hop"] in (0, 1, 2) else 2, method, st, reason,
            r["error_code"], redactor.redact_text(r["error_message"]) if r["error_message"] else None, r["deny_policy_type"],
            None, r["sts_region"], r["session_name"], r["session_policy_sha256"], canon.dumps(si) if si else None,
            None, None, None,
            r["first_attempt_at"], r["assumed_at"], r["assumed_n"], None, gap_kind, acct if gap_kind else None)
    seen = set()
    for s in sorted(scan.factory.issued, key=lambda x: (x["account_id"], x["seq"])):
        if not str(s["access_key_id"]).startswith("ASIA") or (s["account_id"], s["seq"]) in seen:
            continue
        if not (len(s["account_id"]) == 12 and s["account_id"].isdigit()):
            continue
        seen.add((s["account_id"], s["seq"]))
        add("access_session", s["account_id"], PART, ORG, s["seq"], s["kind"] if s["kind"] in ("hub", "acct", "mgmt", "boot", "doc") else "acct",
            s["role_arn"], s["session_name"], s["access_key_id"], s["issued_at"], s["expires_at"], s["sts_endpoint"],
            s["request_id"], None, None)

    # ------------------------------------------------------------ coverage, gaps
    cov = scan.coverage
    for r in cov["operation_coverage"]:
        add("operation_coverage", r["account_id"], r["partition"], r["org_id"], r["region"], r["service"], r["operation"],
            r["status"], r["calls"], r["pages"], r["errors"], r["first_error_code"], r["skip_reason"])
    for r in cov["collection_attempt"]:
        add("collection_attempt", r["account_id"], r["partition"], r["org_id"], r["region"], r["collector"], r["resource_type"],
            r["status"], r["items"], r["pages"], r["calls"], r["truncated"], r["retries"], r["items_denied"], r["items_error"],
            r["items_absent"], r["error_code"], redactor.redact_text(r["error_message"]) if r["error_message"] else None,
            r["deny_policy_type"], r["deny_policy_arn"], r["skip_reason"], r["accepted_exception"], r["started_at"],
            r["duration_ms"], cid_first.get(r["first_call"]) if r["first_call"] else None,
            cid(r["last_call"]) if r["last_call"] else None)
    for t in ("reconciliation", "source_capability", "source_observation", "cost_signal"):    # breadth rows, in column order
        for r in cov.get(t, ()):
            add(t, *r)
    seen = set()
    for g in sorted(cov["gaps"], key=lambda g: (g["kind"], g["subject"])):
        kind, subject, detail = storage_gap(g["kind"], g["subject"], g.get("detail"))
        if (kind, subject) in seen:
            continue
        seen.add((kind, subject))
        add("gap", kind, subject, g.get("account"), PART, ORG, g.get("region"), g.get("rtype"), g["severity"],
            cid(g.get("call")), _cj(_norm(detail)))

    # ------------------------------------------------------------ self-description
    used_types = {r[7] for r in res_rows.values()}
    for t in sorted(used_types - set(tm)):
        owner = next((rec.collector for rec in records.values() if rec.type == t), None)
        tm[t] = {"terraform_type": None, "config_type": None, "owner_collector": owner, "id_props": ["Id"], "set_pointers": [],
                 "volatile_pointers": [], "modeled": 0}
    for rt, v in sorted(tm.items()):
        modeled = int(v["modeled"])
        add("type_map", rt, modeled, "cfn:primaryIdentifier" if modeled else "cloudmap:provider_id" if not rt.startswith(("AWS::Account", "AWS::ServicePrincipal", "cloudmap::IPAddress")) else "cloudmap:placeholder",
            canon.dumps(v["id_props"]), "direct" if modeled else "none", v["config_type"], rt if modeled else None, None, None, None,
            v["terraform_type"], rt if modeled and rt.startswith("AWS::") else None,
            rt.lower().replace("::", "_") if modeled else None, v["owner_collector"], canon.dumps(v["set_pointers"]),
            canon.dumps(v["volatile_pointers"]))
    for rel, (cat, trav, desc) in sorted(edge_kinds.items()):
        add("edge_kind", rel, cat, int(trav), desc)

    status = scan.status
    if any(g["kind"] == "unreachable_account" for g in cov["gaps"]) or any(g["severity"] == "blocking" for g in cov["gaps"]):
        status = "partial"
    caller_fp = "hmac-sha256:%s:%s" % (redactor.kid, redactor.fp(scan.caller.get("Arn", ""))) if scan.caller else None
    plan = {"principals": sorted(p.id for p in scan.planner.principals), "accounts": sorted(scan.account_ids),
            "in_scope": sorted(scan.in_scope), "regions": {a: v for a, v in sorted(scan.regions_for.items())},
            "collectors": sorted(f"{getattr(c, 'name', None) or c.service}:{c.type}" for c in scan.collectors)}
    import botocore
    tool = {"botocore": botocore.__version__, "cloudmap": "0.1.0-scanner", "python": platform.python_version(),
            "sqlite": sqlite3.sqlite_version,
            "collectors": sorted({f"{getattr(c, 'name', None) or c.service}@{getattr(c, 'version', None) or '0.1.0'}" for c in scan.collectors})}
    org_key = scan.opts.org_key or (ORG if ORG != "standalone" else f"acct-{scan.caller.get('Account', 'unknown')}")
    hub = next((p.hub_arn for p in scan.planner.principals if getattr(p, "hub_arn", None)), None)
    si = getattr(scan, "source_identity", None)
    si_fp = "hmac-sha256:%s:%s" % (redactor.kid, redactor.fp(si)) if si and scan.factory.issued else None
    add("scan", scan.scan_id, org_key, PART, ORG, "aws", ORG, scan.mode if scan.mode in ("organization", "standalone", "subset") else "organization",
        status, scan.started_at, scan.finished_at, scan.caller.get("Account"), caller_fp, hub, si_fp, canon.sha256_hex(plan),
        canon.sha256_hex(sorted(map(list, scan.guard.allow))), None, canon.dumps(tool),
        canon.dumps({"argv": list(scan.opts.argv)}), _budget_json(scan, canon),
        0.0, scan.exit_code, canon.dumps(sorted(set(scan.banners))))
    for k, v in (("format", "cloudmap-inventory"), ("schema_version", "1.0"), ("min_reader_version", "1.0"),
                 ("canon", canon.CANON_ID), ("scan_id", scan.scan_id), ("org_key", org_key), ("fp_key_id", redactor.kid),
                 ("redaction_policy_version", "1"),
                 ("marker_format", "cmap:redacted:v1:<kind>:hmac-sha256:<kid>:<32hex>:len=<bucket>:rule=<rule_id>"),
                 ("generator", "src/cloudmap/scan"), *((k, canon.dumps(v)) for k, v in sorted(cov.get("meta", {}).items()))):
        add("meta", k, v)

    # ------------------------------------------------------------ write + seal
    return _seal(rows, out, scan.scan_id, scan.recipients, scan.export_path)


def _budget_json(scan, canon):
    """The scan row's `budget`: time budget plus the source budgets in force (W1: trail pages / bytes, CE requests)."""
    b = getattr(scan, "budgets", None)
    if b is not None:
        return canon.dumps(b.describe())
    return canon.dumps({"time_budget_s": scan.opts.time_budget}) if scan.opts.time_budget else None


def _seal(rows, out: Path, scan_id: str, recipients=(), export: Path | None = None) -> dict:
    """With recipients the database is built in memory and only its ciphertext is written."""
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".building")
    if tmp.exists():
        tmp.unlink()
    con = sqlite3.connect(":memory:" if recipients else tmp, isolation_level=None)
    if recipients:
        con.execute("PRAGMA temp_store=MEMORY")     # index builds must not spill plaintext to a temp file
    else:
        try:
            os.chmod(tmp, 0o600)        # 0600 wherever the filesystem allows it (not on drvfs: banner warning)
        except OSError:
            pass
    con.execute("PRAGMA page_size=4096")
    con.execute("PRAGMA auto_vacuum=NONE")
    con.execute("PRAGMA journal_mode=DELETE")
    con.execute("PRAGMA application_id=1129136464")
    con.execute("PRAGMA user_version=1000")
    con.execute("BEGIN")
    for ddl in proto.TABLE_DDL:
        con.execute(ddl)
    for t in proto.REG:
        rs = rows.get(t["name"], [])
        if not rs:
            continue
        cols = t["cols"]
        bad = {len(r) for r in rs if len(r) != len(cols)}
        assert not bad, (t["name"], len(cols), bad)
        pk_idx = [cols.index(c) for c in t["pk"]]
        rs = sorted(rs, key=lambda r: tuple((0, "") if r[i] is None else (1, r[i]) for i in pk_idx))
        con.executemany(f"INSERT INTO {t['name']} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", rs)
    con.execute("COMMIT")
    con.execute("BEGIN")
    for ddl in proto.INDEX_DDL:
        con.execute(ddl)
    con.execute("COMMIT")
    content, digests, counts = proto.table_digests(con)
    state = hashlib.sha256()
    for uid, cs in con.execute("SELECT uid, config_sha256 FROM resource ORDER BY uid"):
        state.update(f"{uid}\t{cs}\n".encode())
    chain = canon.sha256_hex({"prev": None, "content_sha256": content, "scan_id": scan_id})
    con.execute("BEGIN")
    for k, v in (("content_sha256", content), ("table_sha256", canon.dumps(digests)), ("state_sha256", state.hexdigest()),
                 ("row_counts", canon.dumps(counts)), ("chain_sha256", chain), ("prev_content_sha256", ""),
                 ("sealed_by_sqlite", sqlite3.sqlite_version)):
        con.execute("INSERT INTO meta(key, value) VALUES (?, ?)", (k, v))
    con.execute("COMMIT")
    if recipients:
        write_output(out, [con.serialize()], recipients)
    else:
        con.close()
        os.replace(tmp, out)
        con = sqlite3.connect(f"{out.resolve().as_uri()}?mode=ro&immutable=1", uri=True)
    export_error = None
    if export:
        try:                            # the inventory is sealed already: a failed export must not lose it
            write_output(export, export_lines(con, proto.REG), recipients)
        except Exception as e:  # noqa: BLE001
            export_error = f"{type(e).__name__}: {e}"[:300]
    con.close()
    return {"content_sha256": content, "state_sha256": state.hexdigest(), "counts": counts, "path": str(out),
            "export_error": export_error}


def verify(path) -> list:
    """proto.verify: hardened open, integrity, schema allowlist, foreign keys, content hash."""
    return proto.verify(Path(path), full=True)


SEMANTIC_SKIP = {"body": None, "api_call": {"body_id"}, "resource": {"configuration", "supplementary", "config_sha256"}}


def fingerprint(path, ignore_volatile: bool = True, semantic: bool = False) -> str:
    """sha256 over every table's rows in primary-key order, minus VOLATILE columns (resume/determinism checks).
    semantic=True also drops raw bodies and the raw configuration (keeping stable_sha256, which excludes the
    type_map's volatile pointers such as RoleLastUsed): two scans of a live estate taken minutes apart compare
    equal unless something other than a volatile field changed."""
    con = sqlite3.connect(f"file:{Path(path).resolve()}?mode=ro&immutable=1", uri=True)
    h = hashlib.sha256()
    for t in proto.REG:
        if semantic and t["name"] in SEMANTIC_SKIP and SEMANTIC_SKIP[t["name"]] is None:
            continue
        cols = [c for c in t["cols"] if not (ignore_volatile and c in VOLATILE.get(t["name"], ()))
                and not (semantic and c in (SEMANTIC_SKIP.get(t["name"]) or ()))]
        q = f"SELECT {', '.join(cols)} FROM {t['name']}"
        if t["name"] == "meta" and ignore_volatile:
            q += " WHERE key NOT IN (%s)" % ",".join("'%s'" % k for k in VOLATILE["meta"])
        rows = [tuple(r) for r in con.execute(q)]
        rows.sort(key=lambda r: tuple((0, b"") if v is None else (1, v if isinstance(v, bytes) else str(v).encode()) for v in r))
        for r in rows:
            h.update((t["name"] + "\t" + repr(r) + "\n").encode())
    con.close()
    return h.hexdigest()
