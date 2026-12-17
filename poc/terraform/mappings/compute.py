"""EC2 instances and Elastic Load Balancing v2."""
from __future__ import annotations

from .core import A, B, mapping

F = "compute"

INSTANCE_RO = ("InstanceId", "VpcId", "PrivateDnsName", "PublicIpAddress", "PublicDnsName", "Architecture", "Hypervisor", "RootDeviceName", "RootDeviceType",
               "VirtualizationType", "AmiLaunchIndex", "ProductCodes", "StateTransitionReason", "StateReason",
               "ClientToken", "BootMode", "PlatformDetails", "UsageOperation", "UsageOperationUpdateTime",
               "CurrentInstanceBootMode", "NetworkPerformanceOptions", "Operator", "EnaSupport",
               "ElasticGpuAssociations", "ElasticInferenceAcceleratorAssociations", "Licenses", "Platform",
               "PlatformDetails", "SriovNetSupport", "InstanceLifecycle", "SpotInstanceRequestId", "TpmSupport")


@mapping("AWS::EC2::Instance")
def instance(ctx, r):
    ctx.ignore(*INSTANCE_RO)
    iid = ctx.get("InstanceId") or r["primary_id"]
    sgs = sorted({g.get("GroupId") for g in (ctx.get("SecurityGroups") or []) if isinstance(g, dict) and g.get("GroupId")})
    prof = ctx.get("IamInstanceProfile") or {}
    mo = ctx.get("MetadataOptions") or {}
    mon = (ctx.get("Monitoring") or {}).get("State")
    pl = ctx.get("Placement") or {}
    cpu = ctx.get("CpuOptions") or {}
    crs = ctx.get("CapacityReservationSpecification") or {}
    enc = ctx.get("EnclaveOptions") or {}
    mnt = ctx.get("MaintenanceOptions") or {}
    hib = ctx.get("HibernationOptions") or {}
    pdn = ctx.get("PrivateDnsNameOptions") or {}
    root = ctx.get("RootDeviceName")
    bdm = [b for b in ctx.get("BlockDeviceMappings") or [] if isinstance(b, dict)]
    rootdev = next((b for b in bdm if b.get("DeviceName") == root), None)
    vols = ctx.supp("DescribeVolumes#root", "root", inner="Volumes") or []
    rv = next((v for v in vols if isinstance(v, dict)), {})
    if ctx.get("NetworkInterfaces"):
        ctx.fixed("NetworkInterfaces", reason="primary ENI: expressed by subnet_id, vpc_security_group_ids and private_ip")
    attrs = [
        A("ami", ctx.get("ImageId")),
        A("instance_type", ctx.get("InstanceType")),
        A("subnet_id", ctx.fk(ctx.get("SubnetId"))),
        A("vpc_security_group_ids", ctx.fk(sgs) or None),
        A("iam_instance_profile", ctx.fk(prof.get("Arn"), "name") if prof.get("Arn") else None),
        A("key_name", ctx.get("KeyName")),
        A("private_ip", ctx.get("PrivateIpAddress")),
        A("ebs_optimized", ctx.get("EbsOptimized"), False),
        A("monitoring", mon in ("enabled", "pending") if mon else None),
        A("availability_zone", pl.get("AvailabilityZone")),
        A("tenancy", pl.get("Tenancy"), "default"),
        A("placement_group", pl.get("GroupName") or None),
        A("hibernation", hib.get("Configured") if hib else None, False),
        B("cpu_options", A("core_count", cpu.get("CoreCount")), A("threads_per_core", cpu.get("ThreadsPerCore"))) if cpu else None,
        B("capacity_reservation_specification",
          A("capacity_reservation_preference", crs.get("CapacityReservationPreference"))) if crs.get("CapacityReservationPreference") else None,
        B("enclave_options", A("enabled", enc.get("Enabled"))) if enc else None,
        B("maintenance_options", A("auto_recovery", mnt.get("AutoRecovery"))) if mnt else None,
        B("private_dns_name_options", A("hostname_type", pdn.get("HostnameType")),
          A("enable_resource_name_dns_a_record", pdn.get("EnableResourceNameDnsARecord")),
          A("enable_resource_name_dns_aaaa_record", pdn.get("EnableResourceNameDnsAAAARecord"))) if pdn else None,
        B("root_block_device",
          A("delete_on_termination", (rootdev.get("Ebs") or {}).get("DeleteOnTermination")),
          A("volume_size", rv.get("Size")), A("volume_type", rv.get("VolumeType")), A("iops", rv.get("Iops")),
          A("throughput", rv.get("Throughput")), A("encrypted", rv.get("Encrypted")),
          A("kms_key_id", None if str(rv.get("KmsKeyId", "")).endswith(":alias/aws/ebs") else ctx.fk(rv.get("KmsKeyId"), "arn"))
          ) if rootdev else None,
        A("source_dest_check", ctx.get("SourceDestCheck"), True),
        B("metadata_options",
          A("http_tokens", mo.get("HttpTokens")),
          A("http_endpoint", mo.get("HttpEndpoint"), "enabled"),
          A("http_put_response_hop_limit", mo.get("HttpPutResponseHopLimit")),
          A("instance_metadata_tags", mo.get("InstanceMetadataTags"), "disabled"),
          A("http_protocol_ipv6", mo.get("HttpProtocolIpv6"), "disabled")) if mo else None,
        A("tags", ctx.tags()),
    ]
    if ctx.get("KeyName"):
        ctx.approx("/configuration/KeyName", "key pair referenced by name; the key pair itself is not generated")
    if bdm and not rv:
        ctx.inexact("/configuration/BlockDeviceMappings", "only delete_on_termination is in the instance item; "
                    "volume size/type/encryption need ec2:DescribeVolumes (scanner must collect)")
    if len(bdm) > 1:
        ctx.inexact("/configuration/BlockDeviceMappings", "additional EBS volumes need aws_ebs_volume + attachment rows")
    ud = ctx.supp("userData", "DescribeInstanceAttribute", inner="UserData.Value")
    if ud is not None:
        attrs.append(A("user_data", ud))
        ctx.approx("/supplementary/ec2:DescribeInstanceAttribute#userData", "user data is redacted in the inventory: "
                   "fed from a sensitive variable, ignore_changes = [user_data]")
    ign = ["ami", "user_data"]
    b = ctx.res("aws_instance", ctx.name_hint(), F, attrs, import_id=iid, ignore_changes=ign)
    ctx.publish(b, "id", iid)
    ctx.publish(b, "private_ip", ctx.get("PrivateIpAddress"))


LB_ATTRS = {  # load balancer attribute key -> (terraform attr, type, default)
    "deletion_protection.enabled": ("enable_deletion_protection", bool, False),
    "idle_timeout.timeout_seconds": ("idle_timeout", int, 60),
    "routing.http.drop_invalid_header_fields.enabled": ("drop_invalid_header_fields", bool, False),
    "routing.http2.enabled": ("enable_http2", bool, True),
    "load_balancing.cross_zone.enabled": ("enable_cross_zone_load_balancing", bool, None),
    "routing.http.desync_mitigation_mode": ("desync_mitigation_mode", str, "defensive"),
    "waf.fail_open.enabled": ("enable_waf_fail_open", bool, False),
    "client_keep_alive.seconds": ("client_keep_alive", int, 3600),
}


def _conv(v, t):
    if t is bool:
        return str(v).lower() == "true"
    if t is int:
        try:
            return int(v)
        except (TypeError, ValueError):
            return v
    return v


@mapping("AWS::ElasticLoadBalancingV2::LoadBalancer")
def lb(ctx, r):
    ctx.ignore("LoadBalancerArn", "DNSName", "CanonicalHostedZoneId", "VpcId", "State", "CreatedTime",
               "AvailabilityZones", "EnforceSecurityGroupInboundRulesOnPrivateLinkTraffic", "LoadBalancerName")
    arn = ctx.get("LoadBalancerArn") or r.get("arn") or r["primary_id"]
    subnets = sorted({z.get("SubnetId") for z in (ctx.get("AvailabilityZones") or []) if isinstance(z, dict) and z.get("SubnetId")})
    attrs = [
        A("name", ctx.get("LoadBalancerName") or r.get("name")),
        A("internal", ctx.get("Scheme") == "internal" if ctx.get("Scheme") else None),
        A("load_balancer_type", ctx.get("Type"), "application"),
        A("ip_address_type", ctx.get("IpAddressType"), "ipv4"),
        A("subnets", ctx.fk(subnets) or None),
        A("security_groups", ctx.fk(sorted(ctx.get("SecurityGroups") or [])) or None),
    ]
    lattrs = ctx.supp("DescribeLoadBalancerAttributes", "LoadBalancerAttributes", "Attributes", inner="Attributes")
    kv = {}
    for a in lattrs or []:
        if isinstance(a, dict) and "Key" in a:
            kv[a["Key"]] = a.get("Value")
    for key, (tfa, t, d) in sorted(LB_ATTRS.items()):
        if key in kv:
            attrs.append(A(tfa, _conv(kv[key], t), d))
    if str(kv.get("access_logs.s3.enabled", "false")).lower() == "true":
        attrs.append(B("access_logs", A("bucket", ctx.fk(kv.get("access_logs.s3.bucket"))),
                       A("prefix", kv.get("access_logs.s3.prefix") or None), A("enabled", True)))
    unmapped = sorted(k for k in kv if k not in LB_ATTRS and not k.startswith("access_logs.s3."))
    if unmapped:
        ctx.approx("/supplementary/elbv2:DescribeLoadBalancerAttributes",
                   "attributes left to provider defaults: " + ", ".join(unmapped))
    attrs.append(A("tags", ctx.tags()))
    b = ctx.res("aws_lb", ctx.name_hint(ctx.get("LoadBalancerName")), F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "id", arn)
    if ctx.get("DNSName"):
        ctx.publish(b, "dns_name", str(ctx.get("DNSName")).lower().rstrip("."))
        ctx.publish(b, "dns_name", "dualstack." + str(ctx.get("DNSName")).lower().rstrip("."))
    ctx.publish(b, "zone_id", ctx.get("CanonicalHostedZoneId"))


def _action(ctx, a):
    t = a.get("Type")
    items = [A("type", t), A("order", a.get("Order")) if a.get("Order") not in (None, 1) else None]
    if t == "forward":
        fc = a.get("ForwardConfig") or {}
        tgs = fc.get("TargetGroups") or []
        if a.get("TargetGroupArn") or len(tgs) <= 1:
            items.append(A("target_group_arn", ctx.fk(a.get("TargetGroupArn") or (tgs[0].get("TargetGroupArn") if tgs else None), "arn")))
        else:
            items.append(B("forward", *[B("target_group", A("arn", ctx.fk(x.get("TargetGroupArn"), "arn")),
                                          A("weight", x.get("Weight"))) for x in tgs]))
    elif t == "redirect":
        rc = a.get("RedirectConfig") or {}
        items.append(B("redirect", A("protocol", rc.get("Protocol"), "#{protocol}"), A("port", rc.get("Port"), "#{port}"),
                       A("host", rc.get("Host"), "#{host}"), A("path", rc.get("Path"), "/#{path}"),
                       A("query", rc.get("Query"), "#{query}"), A("status_code", rc.get("StatusCode"))))
    elif t == "fixed-response":
        fr = a.get("FixedResponseConfig") or {}
        items.append(B("fixed_response", A("content_type", fr.get("ContentType")), A("message_body", fr.get("MessageBody")),
                       A("status_code", fr.get("StatusCode"))))
    else:
        ctx.miss("/configuration/DefaultActions", f"listener action type {t} not mapped in the PoC")
    return B("default_action", *items)


@mapping("AWS::ElasticLoadBalancingV2::Listener")
def listener(ctx, r):
    ctx.ignore("ListenerArn")
    arn = ctx.get("ListenerArn") or r.get("arn") or r["primary_id"]
    certs = [c.get("CertificateArn") for c in (ctx.get("Certificates") or []) if isinstance(c, dict)]
    attrs = [
        A("load_balancer_arn", ctx.fk(ctx.get("LoadBalancerArn"), "arn")),
        A("port", ctx.get("Port")),
        A("protocol", ctx.get("Protocol")),
        A("ssl_policy", ctx.get("SslPolicy")),
        A("certificate_arn", certs[0] if certs else None),
        A("alpn_policy", (ctx.get("AlpnPolicy") or [None])[0]),
    ]
    if certs:
        ctx.approx("/configuration/Certificates", "ACM certificate referenced by literal ARN (ACM is not in the PoC)")
    for a in sorted((x for x in ctx.get("DefaultActions") or [] if isinstance(x, dict)), key=lambda x: x.get("Order", 0)):
        attrs.append(_action(ctx, a))
    ctx.supp_entry("DescribeRules", "Rules")
    if any(not (x or {}).get("IsDefault") for x in (ctx.supp("DescribeRules", "Rules", inner="Rules") or [])):
        ctx.miss("/supplementary/elbv2:DescribeRules", "non-default listener rules need aws_lb_listener_rule "
                 "(not generated in the PoC)")
    hint = f"{ctx.get('Protocol') or ''}_{ctx.get('Port') or ''}"
    lb_row = ctx.gen.find_arn(ctx.get("LoadBalancerArn"))
    if lb_row:
        hint = f"{(lb_row.get('name') or 'lb')}_{hint}"
    b = ctx.res("aws_lb_listener", hint.lower(), F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "id", arn)


@mapping("AWS::ElasticLoadBalancingV2::TargetGroup")
def target_group(ctx, r):
    ctx.ignore("TargetGroupArn", "LoadBalancerArns", "TargetGroupName")
    arn = ctx.get("TargetGroupArn") or r.get("arn") or r["primary_id"]
    ttype = ctx.get("TargetType") or "instance"
    hc = B("health_check",
           A("enabled", ctx.get("HealthCheckEnabled"), True),
           A("path", ctx.get("HealthCheckPath")),
           A("port", ctx.get("HealthCheckPort"), "traffic-port"),
           A("protocol", ctx.get("HealthCheckProtocol")),
           A("interval", ctx.get("HealthCheckIntervalSeconds")),
           A("timeout", ctx.get("HealthCheckTimeoutSeconds")),
           A("healthy_threshold", ctx.get("HealthyThresholdCount")),
           A("unhealthy_threshold", ctx.get("UnhealthyThresholdCount")),
           A("matcher", (ctx.get("Matcher") or {}).get("HttpCode") or (ctx.get("Matcher") or {}).get("GrpcCode")))
    attrs = [
        A("name", ctx.get("TargetGroupName") or r.get("name")),
        A("port", ctx.get("Port")),
        A("protocol", ctx.get("Protocol")),
        A("protocol_version", ctx.get("ProtocolVersion"), "HTTP1"),
        A("vpc_id", ctx.fk(ctx.get("VpcId"))),
        A("target_type", ttype, "instance"),
        A("ip_address_type", ctx.get("IpAddressType"), "ipv4"),
        hc,
        A("tags", ctx.tags()),
    ]
    targets = ctx.supp("DescribeTargetHealth", "TargetHealthDescriptions", inner="TargetHealthDescriptions") or []
    if ctx.supp("DescribeTargetGroupAttributes", "TargetGroupAttributes"):
        ctx.approx("/supplementary/elbv2:DescribeTargetGroupAttributes", "target group attributes left to defaults")
    b = ctx.res("aws_lb_target_group", ctx.name_hint(ctx.get("TargetGroupName")), F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "id", arn)
    tgname = ctx.name_hint(ctx.get("TargetGroupName"))
    for t in sorted((x.get("Target") or {} for x in targets if isinstance(x, dict)),
                    key=lambda t: (str(t.get("Id")), t.get("Port") or 0)):
        tid, port = t.get("Id"), t.get("Port")
        ident = {"target_group_arn": arn, "target_id": tid}
        if port is not None:
            ident["port"] = port
        if t.get("AvailabilityZone"):
            ident["availability_zone"] = t["AvailabilityZone"]
        ctx.res("aws_lb_target_group_attachment", f"{tgname}_{tid}_{port}", F,
                [A("target_group_arn", ctx.fk(arn, "arn")), A("target_id", ctx.fk(tid)), A("port", port),
                 A("availability_zone", t.get("AvailabilityZone"))],
                part=f"target:{tid}:{port}", import_identity=ident)
