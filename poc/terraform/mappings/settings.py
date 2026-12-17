"""Account- and Region-level settings that change behaviour: EBS default encryption and key, IMDS defaults,
serial console, image / snapshot block public access, S3 account public access block, IAM password policy."""
from __future__ import annotations

from .core import A, mapping

F = "settings"
IDEMPOTENT = "account-level setting with no import: applying it is an idempotent put of the captured value"


@mapping("cloudmap::EC2::RegionalSettings")
def regional(ctx, r):
    """Each setting is emitted only when its value was captured; a failed read is ledgered as not captured."""
    acct, reg = r["account_id"], r["region"]
    hint = f"{reg}"
    ebs = ctx.captured("EbsEncryptionByDefault", "GetEbsEncryptionByDefault")
    if ebs is not None:
        ctx.res("aws_ebs_encryption_by_default", hint, F, [A("enabled", ebs)], part="ebs_encryption",
                no_import=IDEMPOTENT)
    key = ctx.captured("EbsDefaultKmsKeyId", "GetEbsDefaultKmsKeyId")
    if key and key.endswith(":alias/aws/ebs"):
        ctx.fixed("EbsDefaultKmsKeyId", reason="AWS-managed default key alias/aws/ebs (the provider's reset value)")
    elif key:
        ctx.res("aws_ebs_default_kms_key", hint, F, [A("key_arn", ctx.fk(key, "arn"))], part="ebs_kms",
                no_import=IDEMPOTENT)
    imds = ctx.captured("InstanceMetadataDefaults", "GetInstanceMetadataDefaults")
    if imds is not None:
        ctx.res("aws_ec2_instance_metadata_defaults", hint, F,
                [A("http_tokens", imds.get("HttpTokens") or "no-preference"),
                 A("http_endpoint", imds.get("HttpEndpoint") or "no-preference"),
                 A("http_put_response_hop_limit", imds.get("HttpPutResponseHopLimit") or -1),
                 A("instance_metadata_tags", imds.get("InstanceMetadataTags") or "no-preference")],
                part="imds", no_import=IDEMPOTENT,
                comments=() if imds else ("No account-level IMDS preference: written explicitly as no-preference.",))
    ident = {"account_id": acct, "region": reg}
    for key_, op, tf, arg, part in (
            ("SerialConsoleAccessEnabled", "GetSerialConsoleAccessStatus", "aws_ec2_serial_console_access", "enabled",
             "serial_console"),
            ("ImageBlockPublicAccessState", "GetImageBlockPublicAccessState", "aws_ec2_image_block_public_access",
             "state", "image_bpa"),
            ("SnapshotBlockPublicAccessState", "GetSnapshotBlockPublicAccessState",
             "aws_ebs_snapshot_block_public_access", "state", "snapshot_bpa")):
        v = ctx.captured(key_, op)
        if v is not None:
            ctx.res(tf, hint, F, [A(arg, v)], part=part, import_identity=ident)


@mapping("cloudmap::S3::AccountPublicAccessBlock")
def s3_account_pab(ctx, r):
    _, st, _ = ctx.supp_entry("GetPublicAccessBlock")
    if not ctx.cfg:
        if st in ("absent",):
            ctx.reflected("no account-level public access block is set (recorded explicitly)")
        else:
            ctx.not_captured("/configuration", st or "not_collected")
        return
    ctx.res("aws_s3_account_public_access_block", "account", F,
            [A("block_public_acls", ctx.get("BlockPublicAcls")), A("block_public_policy", ctx.get("BlockPublicPolicy")),
             A("ignore_public_acls", ctx.get("IgnorePublicAcls")),
             A("restrict_public_buckets", ctx.get("RestrictPublicBuckets"))],
            import_identity={"account_id": r["account_id"]})


@mapping("cloudmap::IAM::AccountPasswordPolicy")
def password_policy(ctx, r):
    _, st, _ = ctx.supp_entry("GetAccountPasswordPolicy")
    if not ctx.cfg and st not in ("absent", None):
        ctx.not_captured("/configuration", st)
        return
    if not ctx.cfg or st == "absent":
        ctx.reflected("no password policy is set in this account (NoSuchEntity, recorded explicitly): nothing to "
                      "create; AWS defaults apply")
        return
    ctx.fixed("ExpirePasswords", reason="derived by AWS from max_password_age > 0")
    ctx.res("aws_iam_account_password_policy", "account", F,
            [A("allow_users_to_change_password", ctx.get("AllowUsersToChangePassword")),
             A("hard_expiry", ctx.get("HardExpiry")), A("max_password_age", ctx.get("MaxPasswordAge")),
             A("minimum_password_length", ctx.get("MinimumPasswordLength")),
             A("password_reuse_prevention", ctx.get("PasswordReusePrevention")),
             A("require_lowercase_characters", ctx.get("RequireLowercaseCharacters")),
             A("require_numbers", ctx.get("RequireNumbers")), A("require_symbols", ctx.get("RequireSymbols")),
             A("require_uppercase_characters", ctx.get("RequireUppercaseCharacters"))],
            import_id="iam-account-password-policy")
