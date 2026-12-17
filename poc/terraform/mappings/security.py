"""Security groups (separate rule resources), CloudTrail, GuardDuty."""
from __future__ import annotations

from .core import A, B, mapping

F = "security"


def _perm_sources(p):
    """Expand one IpPermission into (kind, value, description) sources."""
    for x in p.get("IpRanges") or []:
        yield "cidr_ipv4", x.get("CidrIp"), x.get("Description")
    for x in p.get("Ipv6Ranges") or []:
        yield "cidr_ipv6", x.get("CidrIpv6"), x.get("Description")
    for x in p.get("PrefixListIds") or []:
        yield "prefix_list_id", x.get("PrefixListId"), x.get("Description")
    for x in p.get("UserIdGroupPairs") or []:
        yield "referenced_security_group_id", x.get("GroupId"), x.get("Description"), x.get("UserId")


def _inline(ctx, perms, egress, own_id, own_acct):
    out = []
    for p in perms or []:
        proto = str(p.get("IpProtocol", "-1"))
        allp = proto == "-1"
        cidrs, v6, pls, sgs, self_ = [], [], [], [], False
        for src in _perm_sources(p):
            kind, val = src[0], src[1]
            if kind == "cidr_ipv4":
                cidrs.append(val)
            elif kind == "cidr_ipv6":
                v6.append(val)
            elif kind == "prefix_list_id":
                pls.append(val)
            elif val == own_id:
                self_ = True
            else:
                owner = src[3] if len(src) > 3 else None
                sgs.append(ctx.fk(val) if not owner or owner == own_acct else f"{owner}/{val}")
        out.append(B("egress" if egress else "ingress",
                     A("protocol", proto),
                     A("from_port", 0 if allp else p.get("FromPort", 0)),
                     A("to_port", 0 if allp else p.get("ToPort", 0)),
                     A("cidr_blocks", sorted(cidrs) or None),
                     A("ipv6_cidr_blocks", sorted(v6) or None),
                     A("prefix_list_ids", sorted(pls) or None),
                     A("security_groups", sgs or None),
                     A("self", True if self_ else None)))
    return out


@mapping("AWS::EC2::SecurityGroup")
def security_group(ctx, r):
    ctx.ignore("GroupId", "SecurityGroupArn")
    gid = ctx.get("GroupId") or r["primary_id"]
    name = ctx.get("GroupName") or r.get("name")
    vpc = ctx.get("VpcId")
    hint = ctx.name_hint(name) if name != "default" else f"default_{vpc}"
    if name == "default":
        ctx.ignore("Description")  # fixed by AWS: "default VPC security group"
        tags = ctx.tags()
        ing = _inline(ctx, ctx.get("IpPermissions"), False, gid, r["account_id"])
        eg = _inline(ctx, ctx.get("IpPermissionsEgress"), True, gid, r["account_id"])
        ctx.supp_entry("DescribeSecurityGroupRules", "SecurityGroupRules")
        ctx.get("SecurityGroupRules")
        b = ctx.res("aws_default_security_group", hint, F, [A("vpc_id", ctx.fk(vpc)), *ing, *eg, A("tags", tags)],
                    import_id=gid)
        ctx.approx("/configuration/GroupName", "default security group adopted as aws_default_security_group "
                   "(inline rules; Terraform removes rules not listed)")
        ctx.publish(b, "id", gid)
        return
    b = ctx.res("aws_security_group", hint, F,
                [A("name", name), A("description", ctx.get("Description")), A("vpc_id", ctx.fk(vpc)),
                 A("tags", ctx.tags())], import_id=gid)
    ctx.publish(b, "id", gid)
    rules = ctx.get("SecurityGroupRules") or ctx.supp("DescribeSecurityGroupRules", "SecurityGroupRules",
                                                      inner="SecurityGroupRules")
    ctx.get("IpPermissions")
    ctx.get("IpPermissionsEgress")
    if isinstance(rules, list) and rules:
        for rule in sorted((x for x in rules if isinstance(x, dict)), key=lambda x: str(x.get("SecurityGroupRuleId"))):
            ref = rule.get("ReferencedGroupInfo") or {}
            src = (("cidr_ipv4", rule.get("CidrIpv4")) if rule.get("CidrIpv4") else
                   ("cidr_ipv6", rule.get("CidrIpv6")) if rule.get("CidrIpv6") else
                   ("prefix_list_id", rule.get("PrefixListId")) if rule.get("PrefixListId") else
                   ("referenced_security_group_id", ref.get("GroupId")))
            _rule(ctx, hint, gid, bool(rule.get("IsEgress")), rule.get("IpProtocol"), rule.get("FromPort"),
                  rule.get("ToPort"), src, rule.get("Description"), rule.get("SecurityGroupRuleId"),
                  ref.get("UserId"), r["account_id"])
    else:
        ctx.approx("/configuration/IpPermissions", "security group rule ids not captured "
                   "(DescribeSecurityGroupRules): rules are expanded from IpPermissions and have no import id")
        for egress, key in ((False, "IpPermissions"), (True, "IpPermissionsEgress")):
            for p in ctx.get(key) or []:
                for s in _perm_sources(p):
                    _rule(ctx, hint, gid, egress, p.get("IpProtocol"), p.get("FromPort"), p.get("ToPort"),
                          (s[0], s[1]), s[2], None, s[3] if len(s) > 3 else None, r["account_id"])


def _rule(ctx, hint, gid, egress, proto, fp, tp, src, desc, rid, ref_owner, own_acct):
    proto = str(proto if proto is not None else "-1")
    allp = proto == "-1"
    kind, val = src
    if kind == "referenced_security_group_id":
        v = ctx.fk(val) if (not ref_owner or ref_owner == own_acct) else f"{ref_owner}/{val}"
    else:
        v = val
    tf = "aws_vpc_security_group_egress_rule" if egress else "aws_vpc_security_group_ingress_rule"
    port = "all" if allp else (f"{fp}" if fp == tp else f"{fp}_{tp}")
    attrs = [A("security_group_id", ctx.fk(gid)), A("ip_protocol", proto),
             None if allp else A("from_port", fp), None if allp else A("to_port", tp),
             A(kind, v), A("description", desc)]
    part = "rule:" + (rid or f"{'e' if egress else 'i'}:{proto}:{fp}:{tp}:{val}")
    ctx.res(tf, f"{hint}_{'egress' if egress else 'ingress'}_{proto}_{port}_{val}", F, attrs, part=part,
            import_id=rid)


@mapping("AWS::CloudTrail::Trail")
def trail(ctx, r):
    ctx.ignore("TrailARN", "HomeRegion", "HasCustomEventSelectors", "HasInsightSelectors", "SnsTopicARN", "Name",
               "LatestDeliveryTime", "IsLogging")
    arn = ctx.get("TrailARN") or r.get("arn") or r["primary_id"]
    name = ctx.get("Name") or r.get("name")
    home = ctx.get("HomeRegion")
    owner = arn.split(":")[4] if arn.count(":") >= 5 else r["account_id"]
    if (home and home != r["region"] and r["region"] != "global") or owner != r["account_id"]:
        ctx.not_expressible(f"shadow copy of trail {arn} (home {home}, owner {owner}); generated where it lives")
        return
    status = ctx.supp("GetTrailStatus", "TrailStatus")
    logging = (status or {}).get("IsLogging") if isinstance(status, dict) else ctx.get("IsLogging")
    attrs = [
        A("name", name),
        A("s3_bucket_name", ctx.fk(ctx.get("S3BucketName"), "id")),
        A("s3_key_prefix", ctx.get("S3KeyPrefix")),
        A("include_global_service_events", ctx.get("IncludeGlobalServiceEvents"), True),
        A("is_multi_region_trail", ctx.get("IsMultiRegionTrail"), False),
        A("is_organization_trail", ctx.get("IsOrganizationTrail"), False),
        A("enable_log_file_validation", ctx.get("LogFileValidationEnabled"), False),
        A("enable_logging", logging, True),
        A("kms_key_id", ctx.fk(ctx.get("KmsKeyId"), "arn")),
        A("cloud_watch_logs_group_arn", ctx.get("CloudWatchLogsLogGroupArn")),
        A("cloud_watch_logs_role_arn", ctx.fk(ctx.get("CloudWatchLogsRoleArn"), "arn")),
        A("sns_topic_name", ctx.get("SnsTopicName")),
    ]
    sel = ctx.supp("GetEventSelectors", "EventSelectors", inner="EventSelectors")
    adv = ctx.supp("GetEventSelectors", "AdvancedEventSelectors", inner="AdvancedEventSelectors")
    for s in sel or []:
        attrs.append(B("event_selector",
                       A("read_write_type", s.get("ReadWriteType"), "All"),
                       A("include_management_events", s.get("IncludeManagementEvents"), True),
                       *[B("data_resource", A("type", d.get("Type")), A("values", sorted(d.get("Values") or [])))
                         for d in s.get("DataResources") or []]))
    if adv:
        ctx.miss("/supplementary/cloudtrail:GetEventSelectors", "advanced event selectors not generated in the PoC")
    if ctx.supp("GetInsightSelectors", "InsightSelectors"):
        ctx.miss("/supplementary/cloudtrail:GetInsightSelectors", "insight selectors not generated in the PoC")
    attrs.append(A("tags", ctx.tags()))
    b = ctx.res("aws_cloudtrail", name, F, attrs, import_id=arn)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "id", name)


FOUNDATIONAL = {"CLOUD_TRAIL", "DNS_LOGS", "FLOW_LOGS"}


@mapping("AWS::GuardDuty::Detector")
def guardduty(ctx, r):
    ctx.ignore("DetectorId", "ServiceRole", "CreatedAt", "UpdatedAt")
    did = ctx.get("DetectorId") or r["primary_id"]
    st = ctx.get("Status")
    attrs = [A("enable", st != "DISABLED", True),
             A("finding_publishing_frequency", ctx.get("FindingPublishingFrequency"), "SIX_HOURS"),
             A("tags", ctx.tags())]
    b = ctx.res("aws_guardduty_detector", f"guardduty_{r['region']}", F, attrs, import_id=did)
    ctx.publish(b, "id", did)
    for f in sorted((x for x in ctx.get("Features") or [] if isinstance(x, dict)), key=lambda x: str(x.get("Name"))):
        if f.get("Name") in FOUNDATIONAL:
            ctx.approx("/configuration/Features", f"{f.get('Name')}: foundational GuardDuty source, always enabled with "
                       "the detector (not a configurable feature)")
            continue
        extra = [B("additional_configuration", A("name", a.get("Name")), A("status", a.get("Status")))
                 for a in sorted(f.get("AdditionalConfiguration") or [], key=lambda a: str(a.get("Name")))]
        ctx.res("aws_guardduty_detector_feature", f"guardduty_{r['region']}_{f.get('Name')}", F,
                [A("detector_id", ctx.fk(did)), A("name", f.get("Name")), A("status", f.get("Status")), *extra],
                part="feature:" + str(f.get("Name")),
                no_import="aws_guardduty_detector_feature has no import; applying it is an idempotent in-place "
                          "update (UpdateDetector) of the existing detector")
    if ctx.get("DataSources"):
        ctx.approx("/configuration/DataSources", "legacy DataSources mirror Features; expressed through features")
    if ctx.supp("GetAdministratorAccount", "ListMembers", "Members"):
        ctx.miss("/supplementary", "member / administrator relationships not generated")


@mapping("AWS::KMS::Key")
def kms_key(ctx, r):
    ctx.ignore("AWSAccountId", "Arn", "KeyId", "KeyState", "EncryptionAlgorithms", "KeyManager", "SigningAlgorithms",
               "DeletionDate", "ValidTo", "CloudHsmClusterId", "CustomKeyStoreId", "ExpirationModel", "MacAlgorithms",
               "Origin")
    ctx.fixed("CustomerMasterKeySpec", reason="deprecated duplicate of KeySpec (expressed as customer_master_key_spec)")
    kid = ctx.get("KeyId") or r["primary_id"]
    arn = ctx.get("Arn") or r.get("arn")
    if ctx.get("KeyManager") == "AWS":
        ctx.not_expressible("AWS-managed KMS key: reference only")
        return
    pol = ctx.supp("GetKeyPolicy", inner="Policy")
    from .core import parse_policy, JsonEncode
    pol = parse_policy(pol)
    rot = ctx.supp("GetKeyRotationStatus", inner="KeyRotationEnabled")
    if ctx.get("Origin") not in (None, "AWS_KMS"):
        ctx.miss("/configuration/Origin", "imported / external key material cannot be reproduced", "kms_key_material")
    attrs = [A("description", ctx.get("Description")),
             A("key_usage", ctx.get("KeyUsage"), "ENCRYPT_DECRYPT"),
             A("customer_master_key_spec", ctx.get("KeySpec") or ctx.get("CustomerMasterKeySpec"), "SYMMETRIC_DEFAULT"),
             A("multi_region", ctx.get("MultiRegion"), False),
             A("is_enabled", ctx.get("Enabled"), True),
             A("enable_key_rotation", rot, False),
             A("rotation_period_in_days", ctx.supp("GetKeyRotationStatus", inner="RotationPeriodInDays"), 365),
             A("policy", JsonEncode(pol) if isinstance(pol, dict) else None),
             A("tags", ctx.tags())]
    al = ctx.supp("ListAliases")
    aliases = (al.get("Aliases") if isinstance(al, dict) and "Aliases" in al else [al] if isinstance(al, dict) else al) or []
    names = sorted(a.get("AliasName") for a in aliases if isinstance(a, dict) and a.get("AliasName"))
    b = ctx.res("aws_kms_key", names[0].split("/", 1)[-1] if names else kid, F, attrs, import_id=kid,
                prevent_destroy=True)
    ctx.publish(b, "arn", arn)
    ctx.publish(b, "key_id", kid)
    ctx.approx("/configuration", "key material is never copied: a rebuilt key is a new key")
    for n in names:
        if n.startswith("alias/aws/"):
            continue
        ctx.res("aws_kms_alias", n.split("/", 1)[-1], F, [A("name", n), A("target_key_id", ctx.fk(kid, "key_id"))],
                part="alias:" + n, import_id=n)
