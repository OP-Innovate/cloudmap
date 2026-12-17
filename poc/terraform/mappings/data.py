"""Data stores: S3 buckets (with policy, public access block, encryption, versioning, ownership controls) and RDS."""
from __future__ import annotations

from .core import A, B, JsonEncode, mapping, parse_policy, ci_get, slug, tmpl

F = "data"


@mapping("AWS::S3::Bucket")
def bucket(ctx, r):
    ctx.ignore("Name", "BucketName", "CreationDate", "BucketRegion", "BucketArn", "Owner", "LocationConstraint")
    name = ctx.get("Name") or ctx.get("BucketName") or r.get("name") or r["primary_id"]
    hint = ctx.name_hint(name) if not r.get("name") else name
    olc = ctx.supp("GetObjectLockConfiguration", "ObjectLockConfiguration", inner="ObjectLockConfiguration")
    lock_on = isinstance(olc, dict) and olc.get("ObjectLockEnabled") == "Enabled"
    bname = name
    if ctx.gen.mode == "clone":
        bname = tmpl(name, ctx.var("name_suffix", "Suffix appended to globally unique names (S3 buckets) in the clone",
                                   default=""))
        ctx.approx("/configuration/Name", "bucket names are global: the clone uses name + var.name_suffix")
    b = ctx.res("aws_s3_bucket", name, F, [A("bucket", bname), A("object_lock_enabled", True if lock_on else None),
                                           A("tags", ctx.tags())], import_id=name, prevent_destroy=True)
    ctx.publish(b, "id", name)
    ctx.publish(b, "arn", f"arn:aws:s3:::{name}")
    ctx.publish(b, "bucket", name)
    ref = ctx.fk(name, "id")

    # policy
    pol = ctx.supp("GetBucketPolicy", "BucketPolicy", "Policy")
    if isinstance(pol, dict):
        _, inner = ci_get(pol, "Policy")
        if inner is None:
            _, inner = ci_get(pol, "policyText")
        if inner is not None:
            pol = inner
    pol = parse_policy(pol)
    if isinstance(pol, dict) and pol.get("Statement") is not None:
        ctx.res("aws_s3_bucket_policy", hint, F, [A("bucket", ref), A("policy", JsonEncode(pol))], part="policy",
                import_id=name)

    # public access block
    pab = ctx.supp("GetPublicAccessBlock", "PublicAccessBlock", "PublicAccessBlockConfiguration")
    if isinstance(pab, dict):
        _, inner = ci_get(pab, "PublicAccessBlockConfiguration")
        pab = inner if isinstance(inner, dict) else pab
        g = lambda k: ci_get(pab, k)[1]
        ctx.res("aws_s3_bucket_public_access_block", hint, F,
                [A("bucket", ref), A("block_public_acls", g("BlockPublicAcls"), False),
                 A("block_public_policy", g("BlockPublicPolicy"), False),
                 A("ignore_public_acls", g("IgnorePublicAcls"), False),
                 A("restrict_public_buckets", g("RestrictPublicBuckets"), False)],
                part="pab", import_id=name)

    # encryption
    enc = ctx.supp("GetBucketEncryption", "BucketEncryption", "ServerSideEncryptionConfiguration")
    if isinstance(enc, dict):
        _, inner = ci_get(enc, "ServerSideEncryptionConfiguration")
        enc = inner if isinstance(inner, dict) else enc
        rules = ci_get(enc, "Rules")[1] or []
        blocks = []
        for rule in rules:
            d = ci_get(rule, "ApplyServerSideEncryptionByDefault")[1] or {}
            blocks.append(B("rule",
                            B("apply_server_side_encryption_by_default",
                              A("sse_algorithm", ci_get(d, "SSEAlgorithm")[1]),
                              A("kms_master_key_id", ctx.fk(ci_get(d, "KMSMasterKeyID")[1], "arn"))),
                            A("bucket_key_enabled", ci_get(rule, "BucketKeyEnabled")[1])))
        if blocks:
            ctx.res("aws_s3_bucket_server_side_encryption_configuration", hint, F, [A("bucket", ref), *blocks],
                    part="sse", import_id=name)

    # versioning
    ver = ctx.supp("GetBucketVersioning", "BucketVersioning", "Versioning", "BucketVersioningConfiguration")
    if isinstance(ver, dict):
        st = ci_get(ver, "Status")[1]
        mfa = ci_get(ver, "MFADelete")[1]
        if st:
            ctx.res("aws_s3_bucket_versioning", hint, F,
                    [A("bucket", ref), B("versioning_configuration", A("status", st), A("mfa_delete", mfa, "Disabled"))],
                    part="versioning", import_id=name)
            if mfa == "Enabled":
                ctx.approx("/supplementary/s3:GetBucketVersioning", "MFA delete can only be changed by the root "
                           "user with an MFA device (mfa argument); import only")

    # ownership controls
    own = ctx.supp("GetBucketOwnershipControls", "OwnershipControls", "BucketOwnershipControls")
    if isinstance(own, dict):
        _, inner = ci_get(own, "OwnershipControls")
        own = inner if isinstance(inner, dict) else own
        rules = ci_get(own, "Rules")[1] or []
        oo = ci_get(rules[0], "ObjectOwnership")[1] if rules else None
        if oo:
            ctx.res("aws_s3_bucket_ownership_controls", hint, F,
                    [A("bucket", ref), B("rule", A("object_ownership", oo))], part="ownership", import_id=name)
    if lock_on and isinstance(olc.get("Rule"), dict):
        dr = olc["Rule"].get("DefaultRetention") or {}
        ctx.res("aws_s3_bucket_object_lock_configuration", hint, F,
                [A("bucket", ref), B("rule", B("default_retention", A("mode", dr.get("Mode")), A("days", dr.get("Days")),
                                              A("years", dr.get("Years"))))],
                part="object_lock", import_id=name)
    if lock_on:
        ctx.approx("/supplementary/s3:GetObjectLockConfiguration", "object_lock_enabled is create-only: a rebuilt "
                   "bucket gets it at creation; COMPLIANCE retention cannot be shortened")
    ctx.approx("/configuration", "bucket contents (objects) are data and are never copied")


RDS_RO = ("DBInstanceIdentifier", "Endpoint", "DBInstanceStatus", "InstanceCreateTime", "LatestRestorableTime",
          "DbiResourceId", "DBInstanceArn", "PendingModifiedValues", "ReadReplicaDBInstanceIdentifiers",
          "ReadReplicaDBClusterIdentifiers", "StatusInfos", "DomainMemberships", "AssociatedRoles", "ActivityStreamStatus",
          "CertificateDetails", "DbInstancePort", "EngineLifecycleSupport", "SecondaryAvailabilityZone",
          "DBSecurityGroups", "DedicatedLogVolume",
          "IsStorageConfigUpgradeAvailable", "MultiTenant", "TagList", "MasterUserSecret", "DBParameterGroups",
          "OptionGroupMemberships", "PerformanceInsightsRetentionPeriod", "PerformanceInsightsKMSKeyId",
          "EnhancedMonitoringResourceArn", "MonitoringRoleArn", "MaxAllocatedStorage")


@mapping("AWS::RDS::DBInstance")
def db_instance(ctx, r):
    ctx.ignore(*RDS_RO)
    ident = ctx.get("DBInstanceIdentifier") or r["primary_id"]
    sgs = sorted({g.get("VpcSecurityGroupId") for g in (ctx.get("VpcSecurityGroups") or []) if isinstance(g, dict)} - {None})
    pg = [p.get("DBParameterGroupName") for p in (ctx.get("DBParameterGroups") or []) if isinstance(p, dict)]
    og = [o.get("OptionGroupName") for o in (ctx.get("OptionGroupMemberships") or []) if isinstance(o, dict)]
    sng = (ctx.get("DBSubnetGroup") or {}).get("DBSubnetGroupName")
    managed_pw = ctx.get("MasterUserSecret") is not None
    gp3_base = ctx.get("StorageType") == "gp3" and (ctx.get("AllocatedStorage") or 0) < 400
    if gp3_base:
        ctx.fixed("Iops", "StorageThroughput", reason="gp3 below 400 GiB: AWS sets the baseline 3000 IOPS / 125 MiB/s "
                  "and rejects explicit values")
    if not ctx.get("CustomerOwnedIpEnabled"):
        ctx.fixed("CustomerOwnedIpEnabled", reason="RDS on Outposts only; false elsewhere")
    attrs = [
        A("identifier", ident),
        A("engine", ctx.get("Engine")),
        A("engine_version", ctx.get("EngineVersion")),
        A("instance_class", ctx.get("DBInstanceClass")),
        A("allocated_storage", ctx.get("AllocatedStorage")),
        A("max_allocated_storage", ctx.get("MaxAllocatedStorage")),
        A("storage_type", ctx.get("StorageType")),
        None if gp3_base else A("iops", ctx.get("Iops")),
        None if gp3_base else A("storage_throughput", ctx.get("StorageThroughput")),
        A("backup_target", ctx.get("BackupTarget")),
        A("network_type", ctx.get("NetworkType")),
        A("storage_encrypted", ctx.get("StorageEncrypted"), False),
        A("kms_key_id", ctx.fk(ctx.get("KmsKeyId"), "arn")),
        A("db_name", ctx.get("DBName")),
        A("username", ctx.get("MasterUsername")),
        A("manage_master_user_password", True if managed_pw else None),
        A("port", ctx.get("Endpoint.Port") or ctx.get("DbInstancePort") or None),
        A("db_subnet_group_name", sng),
        A("vpc_security_group_ids", ctx.fk(sgs) or None),
        A("availability_zone", None if ctx.get("MultiAZ") else ctx.get("AvailabilityZone")),
        A("multi_az", ctx.get("MultiAZ"), False),
        A("publicly_accessible", ctx.get("PubliclyAccessible"), False),
        A("deletion_protection", ctx.get("DeletionProtection"), False),
        A("backup_retention_period", ctx.get("BackupRetentionPeriod")),
        A("backup_window", ctx.get("PreferredBackupWindow")),
        A("maintenance_window", ctx.get("PreferredMaintenanceWindow")),
        A("auto_minor_version_upgrade", ctx.get("AutoMinorVersionUpgrade"), True),
        A("copy_tags_to_snapshot", ctx.get("CopyTagsToSnapshot"), False),
        A("iam_database_authentication_enabled", ctx.get("IAMDatabaseAuthenticationEnabled"), False),
        A("performance_insights_enabled", ctx.get("PerformanceInsightsEnabled"), False),
        A("monitoring_interval", ctx.get("MonitoringInterval"), 0),
        A("ca_cert_identifier", ctx.get("CACertificateIdentifier")),
        A("license_model", ctx.get("LicenseModel")),
        A("parameter_group_name", pg[0] if pg and not str(pg[0]).startswith("default.") else None),
        A("option_group_name", og[0] if og and not str(og[0]).startswith("default:") else None),
        A("tags", ctx.tags()),
    ]
    if sng:
        ctx.approx("/configuration/DBSubnetGroup", "DB subnet group referenced by name (aws_db_subnet_group is not "
                   "generated in the PoC)")
    if not managed_pw:
        attrs.append(A("password", ctx.var(f"rds_master_password_{slug(ident, 40)}",
                                           f"Master password of RDS instance {ident}: value never readable from AWS; "
                                           "supplied by operator (ignored after import)", sensitive=True,
                                           optional=True, pointer="/configuration/MasterUserPassword")))
    if ctx.get("MonitoringRoleArn"):
        attrs.append(A("monitoring_role_arn", ctx.fk(ctx.get("MonitoringRoleArn"), "arn")))
    ctx.approx("/configuration", "database contents are data and are never copied")
    b = ctx.res("aws_db_instance", ident, F, attrs, import_id=ident, prevent_destroy=True,
                ignore_changes=["password"] if not managed_pw else [])
    ctx.publish(b, "id", ident)
    ctx.publish(b, "arn", ctx.get("DBInstanceArn") or r.get("arn"))
