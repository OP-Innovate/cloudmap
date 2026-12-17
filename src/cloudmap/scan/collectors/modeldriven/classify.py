"""Tier B read-operation classification (design §5 step 1, §11).

Rules, applied per botocore service model:

* ``read``     -- operation name starts with List|Describe|Get|BatchGet|Search|Lookup (the census heuristic).
* ``deny``     -- read-named calls that return data-plane content, mint credentials, or cost money.  Always
                  refused; never in any allowlist.  (Exactly the census's 52-op table, plus ``EXTRA_DENY``
                  for ops outside the census rule that we also never want, e.g. paid Cost Explorer reads
                  matched by name pattern; ``EXTRA_DENY`` does not change census counts because the census
                  only counts its own table.)
* ``flagged``  -- read-named, not denied, whose name hints at data or secrets (``DATA_HINT``).  Counted as
                  *usable* by the census (221 in botocore 1.44.6) but NOT called at runtime unless the
                  service override lists the op under ``allow`` (review list).
* ``streaming``-- outputs with a streaming/event-stream payload (blob bodies).  Never called at runtime.
* ``usable``   -- read - deny  (census definition; 8,372 in 1.44.6).
* ``runtime``  -- usable - flagged - streaming - EXTRA_DENY - override ``skip`` + override ``allow``.
                  Only ``runtime`` ops can reach the read-only allowlist.

Counts on botocore 1.44.6 (asserted by tests/test_tb_classify.py):
services 440, read 8,424, deny 52, flagged 221, usable 8,372.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

READ = re.compile(r"^(List|Describe|Get|BatchGet|Search|Lookup)")

# data-plane / credential-minting / paid reads that the scanner always refuses (service, op) -- census table
DENY: frozenset[tuple[str, str]] = frozenset({
    ('s3', 'GetObject'), ('s3', 'GetObjectTorrent'), ('s3', 'GetObjectAttributes'), ('s3', 'SelectObjectContent'),
    ('dynamodb', 'GetItem'), ('dynamodb', 'BatchGetItem'), ('dynamodb', 'Query'), ('dynamodb', 'Scan'),
    ('secretsmanager', 'GetSecretValue'), ('secretsmanager', 'BatchGetSecretValue'), ('secretsmanager', 'GetRandomPassword'),
    ('ssm', 'GetParameter'), ('ssm', 'GetParameters'), ('ssm', 'GetParametersByPath'), ('ssm', 'GetParameterHistory'),
    ('logs', 'GetLogEvents'), ('logs', 'GetLogRecord'), ('logs', 'GetQueryResults'), ('logs', 'FilterLogEvents'),
    ('kinesis', 'GetRecords'), ('kinesis', 'GetShardIterator'), ('dynamodbstreams', 'GetRecords'),
    ('dynamodbstreams', 'GetShardIterator'),
    ('sqs', 'ReceiveMessage'), ('ecr', 'GetAuthorizationToken'), ('ecr', 'GetDownloadUrlForLayer'),
    ('ecr-public', 'GetAuthorizationToken'),
    ('sts', 'GetSessionToken'), ('sts', 'GetFederationToken'), ('sts', 'GetWebIdentityToken'), ('rds', 'GenerateDbAuthToken'),
    ('codecommit', 'GetBlob'), ('codecommit', 'GetFile'), ('codecommit', 'GetFolder'), ('codecommit', 'GetDifferences'),
    ('athena', 'GetQueryResults'), ('redshift', 'GetClusterCredentials'), ('redshift', 'GetClusterCredentialsWithIAM'),
    ('redshift-serverless', 'GetCredentials'), ('codeartifact', 'GetAuthorizationToken'), ('eks', 'DescribeClusterVersions'),
    ('ce', 'GetCostAndUsage'), ('ce', 'GetCostForecast'), ('ce', 'GetDimensionValues'), ('ce', 'GetReservationUtilization'),
    ('sso', 'GetRoleCredentials'), ('cognito-identity', 'GetCredentialsForIdentity'), ('cognito-identity', 'GetOpenIdToken'),
    ('lambda', 'GetFunction'),  # returns a presigned code download URL; GetFunctionConfiguration is used instead
    ('glacier', 'GetJobOutput'), ('kms', 'GetParametersForImport'), ('iot-data', 'GetRetainedMessage'),
    ('kinesisvideo', 'GetDataEndpoint'),
    ('s3control', 'GetDataAccess'), ('lakeformation', 'GetTemporaryGlueTableCredentials'),
    ('lakeformation', 'GetTemporaryGluePartitionCredentials'),
    ('appsync', 'GetIntrospectionSchema'), ('cloudformation', 'GetTemplate'),
})

# Refused at runtime in addition to DENY (not part of the census's 52): whole services that are data
# planes or paid, and op-name patterns that are paid or data-returning regardless of service.
DENY_SERVICES: frozenset[str] = frozenset({
    'ce', 'cur', 'pricing', 'costexplorer', 'bcm-data-exports',          # paid / billing data
    'iot-data', 'kinesis-video-media', 'kinesis-video-archived-media', 'kinesis-video-signaling',
    'sagemaker-runtime', 'bedrock-runtime', 'bedrock-agent-runtime', 'lex-runtime', 'lexv2-runtime',
    'dynamodbstreams', 'timestream-query', 'rds-data', 'redshift-data', 'athena',   # query/data planes
    'sso', 'sso-oidc', 'sts', 'cognito-identity',                        # credential vending (access ops live in core)
    'mediastore-data', 'ebs', 's3outposts', 'qldb-session', 'connectparticipant', 'chime-sdk-messaging',
    'marketplace-entitlement', 'meteringmarketplace', 'personalize-runtime', 'forecastquery',
})
EXTRA_DENY_RE = re.compile(
    r"(Credential|Token|SecretValue|Password|Presigned|PreSigned|SignedUrl|Download|ExportedData|"
    r"GetObject(?!LockConfiguration)|Query(Results|Execution)?$|Scan$|GetCost|Usage$|UsageReport|Invoice)")

# names that hint at data or secrets: flagged for review (census rule)
DATA_HINT = re.compile(r"(Credential|Token|Secret|Password|Presigned|Download|Records$|Content$|Data$|Payload|Output$|Results$|Events$)")


def sing(n: str) -> str:
    """Singular of a member name (QueueUrls -> QueueUrl, Policies -> Policy, Addresses -> Address)."""
    for a, b in (('ies', 'y'), ('sses', 'ss'), ('ses', 's'), ('s', '')):
        if n.endswith(a) and len(n) > len(a) + 1:
            return n[:-len(a)] + b
    return n


def _streaming(op_model) -> bool:
    out = op_model.output_shape
    if out is None:
        return False
    if out.serialization.get('payload'):
        p = out.members.get(out.serialization['payload'])
        if p is not None and (p.type_name == 'blob' or p.serialization.get('eventstream')
                              or getattr(p, 'metadata', {}).get('eventstream')):
            return True
    return bool(getattr(op_model, 'has_streaming_output', False) or getattr(op_model, 'has_event_stream_output', False))


@dataclass
class ServiceOps:
    service: str
    read: list[str] = field(default_factory=list)
    deny: list[str] = field(default_factory=list)
    flagged: list[str] = field(default_factory=list)
    streaming: list[str] = field(default_factory=list)
    extra_deny: list[str] = field(default_factory=list)
    usable: list[str] = field(default_factory=list)     # census definition
    runtime: list[str] = field(default_factory=list)    # what Tier B may call

    @property
    def refused(self) -> set[str]:
        return set(self.deny) | set(self.extra_deny) | set(self.streaming)


def classify_service(service: str, model, override: dict | None = None) -> ServiceOps:
    """Classify a botocore ServiceModel's operations.  ``override`` (overrides/<svc>.yaml) may ``allow``
    flagged ops after review and ``skip`` ops; it can never re-enable a DENY / EXTRA_DENY / streaming op."""
    ov = override or {}
    allow = set(ov.get('allow', ()))
    skip = set(ov.get('skip', ()))
    so = ServiceOps(service)
    for o in model.operation_names:
        if not READ.match(o):
            continue
        so.read.append(o)
        if (service, o) in DENY:
            so.deny.append(o)
            continue
        so.usable.append(o)
        if DATA_HINT.search(o):
            so.flagged.append(o)
        om = model.operation_model(o)
        if _streaming(om):
            so.streaming.append(o)
        if service in DENY_SERVICES or EXTRA_DENY_RE.search(o) or guard_refuses(service, o):
            so.extra_deny.append(o)
    refused = so.refused
    for o in so.usable:
        if o in refused or o in skip:
            continue
        if o in so.flagged and o not in allow:
            continue
        so.runtime.append(o)
    return so


def guard_refuses(service: str, op: str) -> bool:
    """The guard refuses it whatever the allowlist says (hard deny list, or a gate that is not Tier B's to open):
    never plan a call that cannot be sent."""
    from ...engine.guard import gate_of, hard_denied
    return bool(hard_denied(service, op) or gate_of(service, op))


def is_refused(service: str, op: str) -> bool:
    """True for ops that may never be allowlisted by Tier B, whatever the override says."""
    return (service, op) in DENY or service in DENY_SERVICES or bool(EXTRA_DENY_RE.search(op)) \
        or guard_refuses(service, op)


def classify_all(session=None, overrides: dict | None = None) -> dict[str, ServiceOps]:
    from ...engine.sessions import new_session
    s = session or new_session()
    overrides = overrides or {}
    return {svc: classify_service(svc, s.get_service_model(svc), overrides.get(svc))
            for svc in sorted(s.get_available_services())}


def census_counts(session=None) -> dict:
    """Totals with the census rules (tierb_census.py): services, read, deny, flag, usable."""
    allc = classify_all(session)
    return dict(services=len(allc), read=sum(len(c.read) for c in allc.values()),
                deny=sum(len(c.deny) for c in allc.values()), flag=sum(len(c.flagged) for c in allc.values()),
                usable=sum(len(c.usable) for c in allc.values()),
                runtime=sum(len(c.runtime) for c in allc.values()))
