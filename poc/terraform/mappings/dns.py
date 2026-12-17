"""Route 53 hosted zones and record sets."""
from __future__ import annotations

from .core import A, B, mapping

F = "dns"


def _zid(v):
    return str(v or "").rsplit("/", 1)[-1]


@mapping("AWS::Route53::HostedZone")
def zone(ctx, r):
    ctx.ignore("Id", "CallerReference", "ResourceRecordSetCount", "LinkedService", "DelegationSet", "Features")
    zid = _zid(ctx.get("Id") or r["primary_id"])
    name = str(ctx.get("Name") or r.get("name") or "").rstrip(".")
    cfg = ctx.get("Config") or {}
    vpcs = ctx.get("VPCs") or ctx.supp("GetHostedZone", "VPCs", inner="VPCs") or []
    attrs = [A("name", name), A("comment", cfg.get("Comment") or "")]
    for v in sorted((x for x in vpcs if isinstance(x, dict)), key=lambda x: str(x.get("VPCId"))):
        attrs.append(B("vpc", A("vpc_id", ctx.fk(v.get("VPCId"))), A("vpc_region", v.get("VPCRegion"))))
    attrs.append(A("tags", ctx.tags()))
    if cfg.get("PrivateZone") and not vpcs:
        ctx.miss("/configuration/VPCs", "private zone without captured VPC associations", "capture_gap")
    b = ctx.res("aws_route53_zone", name, F, attrs, import_id=zid, prevent_destroy=True)
    ctx.approx("/configuration/Config/Comment", "comment always written (the provider default is "
               "'Managed by Terraform')")
    ctx.publish(b, "id", zid)
    ctx.publish(b, "zone_id", zid)
    ctx.publish(b, "id", "/hostedzone/" + zid)


@mapping("AWS::Route53::RecordSet")
def record(ctx, r):
    ctx.ignore("HostedZoneId")
    name = str(ctx.get("Name") or "").rstrip(".").replace("\\052", "*")
    rtype = ctx.get("Type")
    zid = _zid(ctx.get("HostedZoneId") or ((r.get("parent_uid") or "").rsplit("|", 1)[-1]))
    zone_row = ctx.gen.find("AWS::Route53::HostedZone", zid) or ctx.gen.find("AWS::Route53::HostedZone", "/hostedzone/" + zid)
    zname = str(((zone_row or {}).get("configuration") or {}).get("Name") or (zone_row or {}).get("name") or "").rstrip(".")
    apex = rtype in ("NS", "SOA") and zname and name == zname
    if apex and ctx.gen.mode == "clone":
        ctx.reflected("apex NS/SOA: a new hosted zone gets its own name servers; copying the old values would break "
                      "it (registrar delegation must point at the new NS set)")
        return
    alias = ctx.get("AliasTarget") or {}
    recs = [x.get("Value") for x in (ctx.get("ResourceRecords") or []) if isinstance(x, dict)]
    sid = ctx.get("SetIdentifier")
    attrs = [A("zone_id", ctx.fk(zid, "zone_id")), A("name", name), A("type", rtype)]
    if alias:
        dns = str(alias.get("DNSName") or "").lower().rstrip(".")
        attrs.append(B("alias", A("name", ctx.fk(dns, "dns_name")),
                       A("zone_id", ctx.fk(alias.get("HostedZoneId"), "zone_id")),
                       A("evaluate_target_health", bool(alias.get("EvaluateTargetHealth")))))
    else:
        attrs += [A("ttl", ctx.get("TTL")), A("records", recs or None)]
    attrs += [A("set_identifier", sid), A("health_check_id", ctx.get("HealthCheckId"))]
    if ctx.get("Weight") is not None:
        attrs.append(B("weighted_routing_policy", A("weight", ctx.get("Weight"))))
    for k in ("Failover", "GeoLocation", "Region", "MultiValueAnswer", "CidrRoutingConfig", "GeoProximityLocation"):
        if ctx.get(k) is not None:
            ctx.miss(f"/configuration/{k}", f"{k} routing policy not generated in the PoC")
    iid = f"{zid}_{name}_{rtype}" + (f"_{sid}" if sid else "")
    if apex:
        # Apex NS/SOA exist from zone creation: imported (exact values, so no diff), allow_overwrite so a rebuild
        # takes over the zone-created record instead of failing, prevent_destroy because AWS refuses to delete them.
        attrs.append(A("allow_overwrite", True))
        ctx.approx("/configuration/Type", "apex record created with the zone: imported, allow_overwrite = true, "
                   "prevent_destroy (AWS refuses to delete apex NS/SOA)")
    ctx.res("aws_route53_record", f"{name}_{rtype}" + (f"_{sid}" if sid else ""), F, attrs, import_id=iid,
            prevent_destroy=bool(apex))
