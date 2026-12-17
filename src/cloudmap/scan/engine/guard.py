"""Read-only guard: a compiled allowlist enforced by botocore hooks before the request is signed.

provide-client-params (earliest, before serialization) and before-call (after the URL is resolved, before signing)
both check (service, operation) against the allowlist. Writes raise ReadOnlyViolation; nothing reaches the wire.

Order of checks (the first that matches refuses):
  1. hard-deny: HARD_DENY pairs, HARD_DENY_SERVICES (pure data planes), and request params that ask for a secret
     in clear text (``WithDecryption=true`` on any operation);
  2. gates (core.md §3 "Gated calls"): GATED_OPS / GATED_SERVICES need their gate on; Resource Explorer
     ListResources needs an active index noted for that (account, Region); Cost Explorer has a request budget;
  3. the compiled allowlist (collector, sweep and provider ``ops`` + ACCESS_OPS);
  4. write verbs, except WRITE_EXCEPTIONS and report starters behind --allow-reports;
  5. sts:AssumeRole only into ARNs from plan_assume.

The one exception to 1 (D7): s3:GetObject and s3:ListObjectsV2 on the log objects of a stored trail, while
``trails`` is set (the CloudTrail phase). engine/trail.py decides, on the parameters and again on the final URL.
"""
from __future__ import annotations

import functools
import re
import threading
from urllib.parse import parse_qs, unquote, urlsplit

from . import offline, trail


class ReadOnlyViolation(Exception):
    """A call outside the compiled read-only allowlist was attempted (raised before signing)."""


WRITE_VERB = re.compile(
    r"^(Create|Delete|Put|Update|Modify|Attach|Detach|Associate|Disassociate|Enable|Disable|Start|Stop|Reboot|"
    r"Terminate|Run|Register|Deregister|Tag|Untag|Set|Add|Remove|Replace|Reset|Restore|Import|Export|Copy|Send|"
    r"Publish|Invoke|Execute|Accept|Reject|Cancel|Authorize|Revoke|Allocate|Release|Request|Issue|Generate|Sign|"
    r"Encrypt|Decrypt|Rotate|Purchase|Subscribe|Unsubscribe|Assume|Receive|Leave|Invite|Move|Apply|Provision|"
    r"Rebuild|Promote|Failover|Test|Simulate|Batch(?!Get)|Upload|Complete|Abort|Initiate|Lock|Unlock|Confirm|Opt)")

# Read-named calls that return data, mint credentials or have side effects: refused even if a collector declares
# them (00-common.md R1). Sources: R1's list; the Tier B census table (collectors/modeldriven/classify.DENY, except
# Cost Explorer, which is gated, and sso:GetRoleCredentials, an access op); and every allowlisted op whose primary
# IAM action the vendored SAR (data/sar.json) marks as not List/Read, or as data plane (test_core_sec_sar keeps
# this list complete).
HARD_DENY = frozenset({
    # --- R1 and the PoC list
    ("s3", "GetObject"), ("s3", "GetObjectTorrent"), ("s3", "SelectObjectContent"),
    ("secretsmanager", "GetSecretValue"), ("secretsmanager", "BatchGetSecretValue"),
    ("ssm", "GetParameter"), ("ssm", "GetParameters"), ("ssm", "GetParametersByPath"), ("ssm", "GetParameterHistory"),
    ("kms", "Decrypt"), ("kms", "GenerateDataKey"), ("lambda", "GetFunction"), ("ec2", "GetPasswordData"),
    ("ec2", "GetConsoleOutput"), ("ec2", "GetConsoleScreenshot"), ("cloudformation", "GetTemplate"),
    ("dynamodb", "Scan"), ("dynamodb", "Query"), ("dynamodb", "GetItem"), ("dynamodb", "BatchGetItem"),
    ("logs", "GetLogEvents"), ("logs", "FilterLogEvents"), ("kinesis", "GetRecords"), ("sqs", "ReceiveMessage"),
    ("ecr", "GetAuthorizationToken"), ("sts", "GetSessionToken"), ("sts", "GetFederationToken"),
    ("rds", "GenerateDbAuthToken"), ("codecommit", "GetFile"), ("codecommit", "GetBlob"),
    ("resource-explorer-2", "Search"), ("athena", "GetQueryResults"), ("glacier", "GetJobOutput"),
    ("iam", "GetCredentialReport"),
    # --- more data / credential reads of the same kind (R1 "data-plane or credential reads")
    ("s3", "GetObjectAttributes"), ("s3", "GetObjectAcl"), ("s3", "GetObjectTagging"), ("s3", "GetObjectRetention"),
    ("s3", "GetObjectLegalHold"), ("s3", "ListObjects"), ("s3", "ListObjectVersions"), ("s3", "ListMultipartUploads"),
    ("s3", "ListParts"), ("s3control", "GetDataAccess"),
    ("secretsmanager", "GetRandomPassword"), ("kms", "GenerateDataKeyWithoutPlaintext"), ("kms", "GenerateDataKeyPair"),
    ("kms", "GenerateDataKeyPairWithoutPlaintext"), ("kms", "GenerateRandom"), ("kms", "ReEncrypt"),
    ("kms", "GetParametersForImport"),
    ("logs", "GetLogRecord"), ("logs", "GetQueryResults"), ("logs", "StartLiveTail"),
    ("kinesis", "GetShardIterator"), ("kinesis", "SubscribeToShard"), ("kinesisvideo", "GetDataEndpoint"),
    ("ecr", "GetDownloadUrlForLayer"), ("ecr", "BatchGetImage"), ("ecr-public", "GetAuthorizationToken"),
    ("sts", "GetWebIdentityToken"), ("sts", "AssumeRoleWithSAML"), ("sts", "AssumeRoleWithWebIdentity"),
    ("sts", "AssumeRoot"),
    ("codecommit", "GetFolder"), ("codecommit", "GetDifferences"),
    ("redshift", "GetClusterCredentials"), ("redshift", "GetClusterCredentialsWithIAM"),
    ("redshift-serverless", "GetCredentials"), ("codeartifact", "GetAuthorizationToken"),
    ("codeartifact", "GetPackageVersionAsset"), ("eks", "DescribeClusterVersions"),
    ("cognito-identity", "GetCredentialsForIdentity"), ("cognito-identity", "GetOpenIdToken"),
    ("cognito-identity", "GetOpenIdTokenForDeveloperIdentity"),
    ("lakeformation", "GetTemporaryGlueTableCredentials"), ("lakeformation", "GetTemporaryGluePartitionCredentials"),
    ("appsync", "GetIntrospectionSchema"), ("iot-data", "GetRetainedMessage"),
    ("ec2", "GetLaunchTemplateData"),
    ("lambda", "GetLayerVersion"), ("lambda", "GetLayerVersionByArn"),   # presigned code URL, as GetFunction
    ("s3vectors", "GetVectors"), ("s3vectors", "ListVectors"),          # vector contents
    ("ssm", "GetCommandInvocation"),                 # command output from instances (as ec2:GetConsoleOutput)
    ("ssm", "GetDeployablePatchSnapshotForInstance"),   # presigned snapshot URL
    ("stepfunctions", "DescribeExecution"), ("stepfunctions", "GetExecutionHistory"),   # execution payloads
    ("gamelift", "GetInstanceAccess"), ("gamelift", "GetComputeAccess"),   # remote-access credentials
    ("appsync", "ListApiKeys"),                      # the key id is the API key itself
    ("mediaconnect", "DescribeFlowSourceThumbnail"),                     # a frame of the live source
    # --- review of every Tier B op name and output shape: run output, log lines, message bodies, records, customer
    # data, credentials and presigned URLs (configuration with one secret field is redacted instead, redact.py)
    ("amplify", "GetArtifactUrl"), ("amplifyuibuilder", "GetCodegenJob"), ("apigateway", "GetUsagePlanKey"),
    ("apigateway", "GetUsagePlanKeys"), ("application-insights", "DescribeObservation"),
    ("application-insights", "DescribeProblemObservations"), ("artifact", "GetReport"),
    ("artifact", "GetTermForReport"), ("auditmanager", "GetAssessmentReportUrl"),
    ("auditmanager", "GetEvidenceFileUploadUrl"), ("batch", "DescribeServiceJob"),
    ("bedrock-agentcore", "GetEvent"), ("bedrock-agentcore", "GetMemoryRecord"),
    ("bedrock-agentcore", "GetResourceApiKey"), ("clouddirectory", "ListObjectAttributes"),
    ("cloudfront-keyvaluestore", "GetKey"), ("cloudfront-keyvaluestore", "ListKeys"),
    ("codebuild", "BatchGetCommandExecutions"), ("codebuild", "ListCommandExecutionsForSandbox"),
    ("codecatalyst", "ListEventLogs"), ("codedeploy", "BatchGetDeploymentInstances"),
    ("codedeploy", "BatchGetDeploymentTargets"), ("codedeploy", "GetDeploymentInstance"),
    ("codedeploy", "GetDeploymentTarget"), ("codepipeline", "ListActionExecutions"),
    ("codepipeline", "ListRuleExecutions"), ("codepipeline", "GetJobDetails"),
    ("codepipeline", "GetThirdPartyJobDetails"), ("cognito-idp", "GetUserAttributeVerificationCode"),
    ("cognito-idp", "DescribeUserImportJob"), ("cognito-idp", "ListUserImportJobs"),
    ("connect", "ListRealtimeContactAnalysisSegmentsV2"), ("connect", "GetPromptFile"),
    ("connect", "GetAttachedFile"), ("connect-contact-lens", "ListRealtimeContactAnalysisSegments"),
    ("connectcases", "SearchAllRelatedItems"), ("connectcases", "SearchRelatedItems"),
    ("connecthealth", "GetMedicalCodingJob"), ("connecthealth", "GetMedicalScribeListeningSession"),
    ("connecthealth", "GetPatientInsightsJob"), ("continuum", "GetCodeIssueArtifact"),
    ("customer-profiles", "BatchGetProfile"), ("customer-profiles", "BatchGetCalculatedAttributeForProfile"),
    ("customer-profiles", "GetCalculatedAttributeForProfile"), ("customer-profiles", "GetProfileHistoryRecord"),
    ("customer-profiles", "GetProfileRecommendations"), ("customer-profiles", "GetSimilarProfiles"),
    ("customer-profiles", "ListCalculatedAttributesForProfile"), ("customer-profiles", "ListProfileObjects"),
    ("customer-profiles", "SearchProfiles"), ("dataexchange", "GetAsset"), ("dataexchange", "GetJob"),
    ("dataexchange", "ListJobs"), ("dataexchange", "ListRevisionAssets"), ("datazone", "GetIamPortalLoginUrl"),
    ("devicefarm", "ListArtifacts"), ("devops-agent", "ListPendingMessages"), ("devops-agent", "GetAssetFile"),
    ("ec2", "GetVpnConnectionDeviceSampleConfiguration"), ("emr-serverless", "GetSessionEndpoint"),
    ("evs", "GetDepotUrl"), ("gamelift", "GetGameSessionLogUrl"), ("gameliftstreams", "GetStreamUrl"),
    ("glue", "GetStatement"), ("glue", "ListStatements"), ("glue", "GetSessionEndpoint"),
    ("glue", "GetSystemLogsForSession"),
    ("glue", "GetDashboardUrl"), ("greengrassv2", "GetComponentVersionArtifact"),
    ("groundstation", "GetAgentTaskResponseUrl"), ("imagebuilder", "GetWorkflowStepExecution"),
    ("imagebuilder", "ListWorkflowStepExecutions"), ("iot", "GetCommandExecution"),
    ("iot", "GetRegistrationCode"), ("iotdeviceadvisor", "GetSuiteRunReport"), ("iotsitewise", "DescribeAction"),
    ("iotthingsgraph", "ListFlowExecutionMessages"), ("iotwireless", "ListQueuedMessages"),
    ("ivs", "GetStreamKey"), ("ivs", "BatchGetStreamKey"), ("ivs-realtime", "GetIngestConfiguration"),
    ("lambda", "GetDurableExecution"), ("lambda", "GetDurableExecutionHistory"),
    ("lambda", "GetDurableExecutionState"), ("lex-models", "GetUtterancesView"),
    ("lexv2-models", "ListAggregatedUtterances"), ("lexv2-models", "SearchAssociatedTranscripts"),
    ("lexv2-models", "ListTestExecutionResultItems"), ("lexv2-models", "DescribeExport"),
    ("lexv2-models", "GetTestExecutionArtifactsUrl"), ("lightsail", "GetContainerLog"),
    ("lightsail", "GetSetupHistory"), ("lightsail", "GetBucketAccessKeys"), ("location", "DescribeKey"),
    ("logs", "GetLookupTable"), ("logs", "ListAnomalies"), ("m2", "GetSignedBluinsightsUrl"),
    ("mailmanager", "GetArchiveMessage"), ("marketplace-reporting", "GetBuyerDashboard"),
    ("mediaconnect", "GetRouterInputThumbnail"), ("medialive", "DescribeThumbnails"),
    ("mturk", "GetFileUploadURL"), ("opensearchmemory", "GetEvent"), ("opensearchmemory", "BatchGetEvent"),
    ("proton", "ListComponentOutputs"), ("proton", "ListEnvironmentOutputs"),
    ("proton", "ListServiceInstanceOutputs"), ("proton", "ListServicePipelineOutputs"),
    ("qapps", "GetQAppSession"), ("qconnect", "ListMessages"), ("qconnect", "GetNextMessage"),
    ("quicksight", "DescribeDashboardSnapshotJobResult"), ("quicksight", "GetDashboardEmbedUrl"),
    ("quicksight", "GetSessionEmbedUrl"), ("s3", "ListObjectAnnotations"),
    ("sagemakertrainingsessionruntime", "GetTrainingOperationResult"),
    ("sagemakertrainingsessionruntime", "GetSamplingOperationResult"),
    ("security-ir", "GetCaseAttachmentUploadUrl"), ("securityagent", "GetArtifact"),
    ("securityagent", "ListActorMessages"), ("servicecatalog", "DescribeRecord"),
    ("servicecatalog", "GetProvisionedProductOutputs"), ("snowball", "GetJobUnlockCode"),
    ("socialmessaging", "GetWhatsAppMessageMedia"), ("ssm", "GetAutomationExecution"), ("ssm", "GetDocument"),
    ("ssm", "DescribeAutomationExecutions"), ("ssm", "DescribeAutomationStepExecutions"),
    ("ssm", "DescribeMaintenanceWindowExecutionTaskInvocations"), ("ssm", "GetMaintenanceWindowExecutionTask"),
    ("ssm", "GetMaintenanceWindowExecutionTaskInvocation"), ("supplychain", "GetDataIntegrationEvent"),
    ("support", "DescribeCases"), ("support", "DescribeCommunications"), ("swf", "GetWorkflowExecutionHistory"),
    ("transcribe", "GetTranscriptionJob"), ("transcribe", "GetCallAnalyticsJob"),
    ("transcribe", "GetMedicalVocabulary"), ("transcribe", "GetVocabulary"),
    ("transcribe", "GetVocabularyFilter"), ("transfer", "DescribeExecution"), ("waf", "GetSampledRequests"),
    ("waf-regional", "GetSampledRequests"), ("wafv2", "GetSampledRequests"), ("wafv2", "GetDecryptedAPIKey"),
    ("wafv2", "ListAPIKeys"), ("wickr", "GetOidcInfo"), ("workdocs", "DescribeDocumentVersions"),
    ("workdocs", "DescribeFolderContents"), ("workdocs", "GetDocument"), ("workdocs", "GetDocumentVersion"),
    ("workdocs", "GetResources"), ("workdocs", "SearchResources"),
    # --- SAR: primary action's access level is not List/Read (test_core_sec_sar)
    ("stepfunctions", "GetActivityTask"),   # worker long-poll: dequeues a real task (Write, data plane)
    ("emr", "GetSessionEndpoint"), ("glue", "DescribeConnectionType"), ("glue", "ListConnectionTypes"),
    ("glue", "ListEntities"), ("route53globalresolver", "ListTagsForResource"), ("ssm-sap", "GetResourcePermission"),
    # --- SAR: primary action is data plane (IsDataPlane), except DATA_PLANE_METADATA below
    ("abuse-signal", "GetAbuseReportStatus"), ("bedrock-agentcore", "GetABTest"),
    ("bedrock-agentcore", "GetAgentInsight"), ("bedrock-agentcore", "GetBatchEvaluation"),
    ("bedrock-agentcore", "ListABTests"), ("bedrock-agentcore", "ListAgentInsights"),
    ("bedrock-agentcore", "ListBatchEvaluations"), ("deadline", "ListJobs"), ("deadline", "ListWorkers"),
    ("devops-agent", "GetAgentSpace"), ("devops-agent", "GetAssociation"), ("devops-agent", "GetOperatorApp"),
    ("devops-agent", "GetService"), ("frauddetector", "GetEvent"), ("gameliftstreams", "ListStreamSessionsByAccount"),
    ("gameliftstreams", "ListStreamUrls"), ("geo-places", "GetPlace"), ("geo-places", "SearchText"),
    ("iotsitewise", "DescribeDatasetExportJob"), ("iotsitewise", "GetAssetPropertyValue"),
    ("iotsitewise", "GetAssetPropertyValueHistory"), ("iotsitewise", "ListDatasetExportJobs"),
    ("iotsitewise", "ListQueries"), ("location", "BatchGetDevicePosition"), ("location", "GetDevicePosition"),
    ("location", "GetDevicePositionHistory"), ("qbusiness", "ListAttachments"), ("qbusiness", "ListConversations"),
    ("qbusiness", "ListDocuments"), ("qbusiness", "ListMessages"), ("uxc", "GetAccountCustomizations"),
})

# Pure data-plane / credential-vending services: nothing in them is configuration.
HARD_DENY_SERVICES = frozenset({
    "appconfigdata", "bedrock-agent-runtime", "bedrock-runtime", "chime-sdk-messaging", "cloudsearchdomain",
    "connectparticipant", "dynamodbstreams", "ebs", "forecastquery", "iot-data", "iot-jobs-data",
    "kinesis-video-archived-media", "kinesis-video-media", "kinesis-video-signaling", "kinesis-video-webrtc-storage",
    "lex-runtime", "lexv2-runtime", "mediastore-data", "neptunedata", "personalize-runtime", "rds-data",
    "redshift-data", "sagemaker-a2i-runtime", "sagemaker-featurestore-runtime", "sagemaker-runtime",
    "timestream-query", "workmailmessageflow",
})

# The documented exceptions to the SAR rule (test_core_sec_sar): allowlisted ops whose primary IAM action is not
# List/Read, is data plane, or has no IAM action at all, and why each is still allowed.
SAR_EXCEPTIONS: dict[tuple[str, str], str] = {
    ("sts", "AssumeRole"): "access op; only into ARNs from plan_assume (Write)",
    ("sso", "GetRoleCredentials"): "access op; SSO portal API, bearer token, no IAM action",
    ("sso", "ListAccounts"): "access op; SSO portal API, bearer token, no IAM action",
    ("sso", "ListAccountRoles"): "access op; SSO portal API, bearer token, no IAM action",
    ("iam", "GenerateCredentialReport"): "report starter, only with --allow-reports (Write)",
    ("iam", "GenerateServiceLastAccessedDetails"): "report starter, only with --allow-reports (Read)",
    ("iam", "GenerateOrganizationsAccessReport"): "report starter, only with --allow-reports (Read)",
    ("accessanalyzer", "StartResourceScan"): "report starter, only with --allow-reports (Write)",
    ("s3", "ListObjectsV2"): "D7: CloudTrail log keys of a stored trail, CloudTrail phase only (data plane)",
}
# SAR marks these data plane, but they return names and endpoints only (no records, payloads or values)
DATA_PLANE_METADATA: dict[tuple[str, str], str] = {
    ("cloudwatch", "ListMetrics"): "metric names and dimensions; no datapoints",
    ("timestream-write", "DescribeEndpoints"): "endpoint discovery; endpoint addresses only",
}

# request parameters that turn a metadata read into a secret or data read: on any operation, and per operation
SECRET_PARAMS = ("WithDecryption",)
OP_SECRET_PARAMS: dict[tuple[str, str], tuple[str, ...]] = {
    ("ssm", "ListCommandInvocations"): ("Details",),     # Details=true adds command output
    ("apigateway", "GetApiKeys"): ("includeValues",), ("apigateway", "GetApiKey"): ("includeValue",),
}
# parameters a call must carry to stay a metadata read (refused when missing or false)
REQUIRED_PARAMS: dict[tuple[str, str], dict[str, bool]] = {
    ("glue", "GetConnection"): {"HidePassword": True}, ("glue", "GetConnections"): {"HidePassword": True},
}

# access operations every scan needs (sts:AssumeRole is additionally restricted to planned ARNs)
ACCESS_OPS = frozenset({("sts", "AssumeRole"), ("sts", "GetCallerIdentity"), ("sso", "ListAccounts"),
                        ("sso", "ListAccountRoles"), ("sso", "GetRoleCredentials")})
WRITE_EXCEPTIONS = frozenset({("sts", "AssumeRole"), ("sso", "GetRoleCredentials")})
# report starters (side effects: they start a server-side job) only with --allow-reports
REPORT_OPS = frozenset({("iam", "GenerateCredentialReport"), ("iam", "GenerateServiceLastAccessedDetails"),
                        ("iam", "GenerateOrganizationsAccessReport"), ("accessanalyzer", "StartResourceScan")})

# core.md §3 "Gated calls": (service, op) -> gate. A gate is off unless Guard(gates=...) turns it on.
GATES = ("allow_reports", "deep_cloudcontrol", "cost_evidence")
GATE_FLAGS = {"allow_reports": "--allow-reports", "deep_cloudcontrol": "--deep cloudcontrol",
              "cost_evidence": "--cost-evidence"}
GATED_OPS: dict[tuple[str, str], str] = {
    **{k: "allow_reports" for k in REPORT_OPS},
    ("cloudcontrol", "GetResource"): "deep_cloudcontrol",
    ("resource-explorer-2", "ListResources"): "active_index",     # needs note_active_index(account, region)
    **{k: "cloudtrail_logs" for k in trail.TRAIL_OPS},            # D7: only inside Guard.trails
}
GATED_SERVICES: dict[str, str] = {"ce": "cost_evidence"}
COST_BUDGET_DEFAULT = 10


def gate_of(service: str, op: str) -> str | None:
    return GATED_OPS.get((service, op)) or GATED_SERVICES.get(service)


def hard_denied(service: str, op: str, params: dict | None = None) -> str | None:
    """Why (service, op[, params]) is refused whatever the allowlist and gates say, or None.
    Tier B's classifier and the policy generator use this so they never plan or grant a refused call."""
    if (service, op) in HARD_DENY:
        return "hard-denied (returns data or mints credentials)"
    if service in HARD_DENY_SERVICES:
        return "hard-denied (data-plane service)"
    if params is not None:
        for p in SECRET_PARAMS + OP_SECRET_PARAMS.get((service, op), ()):
            if _truthy(params.get(p)):
                return f"hard-denied ({p}=true returns secrets or data)"
        for p, want in REQUIRED_PARAMS.get((service, op), {}).items():
            if _truthy(params.get(p)) != want:
                return f"hard-denied (needs {p}={str(want).lower()}: otherwise returns secrets)"
    return None


def _truthy(v) -> bool:
    return v is True or (isinstance(v, str) and v.strip().lower() == "true")


class Guard:
    def __init__(self, allow=(), allow_reports: bool = False,
                 aws_hosts=(".amazonaws.com", ".amazonaws.com.cn", ".api.aws"), gates: dict | None = None):
        gates = dict(gates or {})
        unknown = set(gates) - set(GATES) - {"cost_budget"}
        if unknown:
            raise ValueError(f"unknown guard gate(s): {sorted(unknown)}")
        self._lock = threading.Lock()
        self.gates = {g: bool(gates.get(g, False)) for g in GATES}
        if allow_reports:
            self.gates["allow_reports"] = True
        self.allow_reports = self.gates["allow_reports"]
        self.cost_budget = int(gates.get("cost_budget", COST_BUDGET_DEFAULT))
        self.cost_used = 0
        self.active_indexes: set[tuple[str, str]] = set()
        self.trails: tuple = ()      # engine.trail.TrailScope, set for the CloudTrail phase only
        self.allow = set(allow) | set(ACCESS_OPS)
        if self.allow_reports:
            self.allow |= set(REPORT_OPS)
        self.assume_arns: set[str] | None = None   # None = any planned ARN (set by the planner)
        self.aws_hosts = tuple(aws_hosts)
        self.blocked: list[tuple[str, str, str]] = []
        self.write_ok: set = set(WRITE_EXCEPTIONS)

    def enabled_gates(self) -> list[str]:
        """Command-line names of the gates that are on (for the banner and the scan table)."""
        return [GATE_FLAGS[g] for g in GATES if self.gates[g]]

    def note_active_index(self, account: str, region: str) -> None:
        """ListIndexes showed an active, user-owned Resource Explorer index for (account, region): ListResources
        may run there. Search stays refused."""
        if account and region:
            with self._lock:
                self.active_indexes.add((str(account), str(region)))

    def allow_access_ops(self, ops) -> None:
        """Access-plane calls a provider needs (e.g. the SSO device flow: sso-oidc RegisterClient,
        StartDeviceAuthorization, CreateToken). They mint the user's own token, never touch the estate."""
        with self._lock:
            self.allow |= set(ops)
            self.write_ok |= set(ops)

    def add_ops(self, ops) -> None:
        with self._lock:
            self.allow |= set(ops)

    def plan_assume(self, arns) -> None:
        with self._lock:
            self.assume_arns = set(self.assume_arns or ()) | set(arns)

    def is_allowed(self, service: str, op: str, account: str | None = None, region: str | None = None) -> bool:
        try:
            self.check(service, op, account=account, region=region)
            return True
        except ReadOnlyViolation:
            return False

    def _gate_refusal(self, service: str, op: str, account, region, consume: bool) -> str | None:
        gate = gate_of(service, op)
        if gate is None:
            return None
        if gate == "active_index":
            if (str(account or ""), str(region or "")) not in self.active_indexes:
                return f"no active Resource Explorer index noted for account {account or '?'} in {region or '?'}"
            return None
        if gate == "cloudtrail_logs":
            return None              # check() asked engine/trail.py, with the parameters
        if not self.gates.get(gate):
            return f"gated call needs {GATE_FLAGS[gate]}"
        if gate == "cost_evidence" and consume:
            with self._lock:
                if self.cost_used >= self.cost_budget:
                    return f"Cost Explorer request budget spent ({self.cost_budget})"
                self.cost_used += 1
        return None

    def check(self, service: str, op: str, params: dict | None = None, account: str | None = None,
              region: str | None = None, consume: bool = False) -> None:
        key = (service, op)
        if gate_of(service, op) == "cloudtrail_logs":
            why = trail.refusal(self.trails, op, params)
            why = why and f"{hard_denied(service, op) or 'gated'}; {why}"
        else:
            why = hard_denied(service, op, params)
        if why is None:
            why = self._gate_refusal(service, op, account, region, consume=False)
        if why is None and key not in self.allow:
            why = "not in the compiled read-only allowlist"
        if why is None and WRITE_VERB.match(op) and key not in self.write_ok \
                and not (self.allow_reports and key in REPORT_OPS):
            why = "write verb"
        if why is None and key == ("sts", "AssumeRole") and params is not None and self.assume_arns is not None \
                and params.get("RoleArn") not in self.assume_arns:
            why = f"AssumeRole into unplanned ARN {params.get('RoleArn')}"
        if why is None and consume:
            why = self._gate_refusal(service, op, account, region, consume=True)   # budgets count real calls only
        if why:
            with self._lock:
                self.blocked.append((service, op, why))
            raise ReadOnlyViolation(f"{service}:{op} refused: {why}")

    # ---- botocore hooks (bound per client: account and Region come from harden_client)
    def on_provide_params(self, params, model, _cmap_account=None, _cmap_region=None, **kw):
        self.check(model.service_model.service_name, model.name, params, account=_cmap_account,
                   region=_cmap_region, consume=True)

    def on_before_call(self, model, params, _cmap_account=None, _cmap_region=None, **kw):
        svc, url = model.service_model.service_name, params.get("url", "")
        self.check(svc, model.name, self._trail_request(url) if (svc, model.name) in trail.TRAIL_OPS else None,
                   account=_cmap_account, region=_cmap_region)
        host = urlsplit(url).hostname or ""
        if not host.endswith(self.aws_hosts):
            if not (offline.offline_enabled() and (offline.host_is_local(url) or offline.in_moto_mock())):
                raise ReadOnlyViolation(f"non-AWS host {host!r}")

    def _trail_request(self, url: str) -> dict:
        """Bucket and key (or prefix) of the final S3 URL, virtual-hosted or path style; {} for any other bucket."""
        u = urlsplit(url)
        path, query = unquote(u.path)[1:], parse_qs(u.query)
        for t in self.trails:
            b = t.bucket
            if (u.hostname or "").startswith(b + ".s3"):
                key = path
            elif (path + "/").startswith(b + "/"):
                key = path[len(b) + 1:]
            else:
                continue
            return {"Bucket": b, "Key": key} if key else {"Bucket": b, "Prefix": (query.get("prefix") or [""])[0]}
        return {}

    def install(self, events, account: str | None = None, region: str | None = None) -> None:
        bind = dict(_cmap_account=account, _cmap_region=region)
        events.register("provide-client-params.*.*", functools.partial(self.on_provide_params, **bind),
                        unique_id="cmap-guard-params")
        events.register("before-call.*.*", functools.partial(self.on_before_call, **bind),
                        unique_id="cmap-guard-before-call")


def harden_client(client, guard: Guard, account: str | None = None) -> None:
    """Every client the scanner creates goes through here: guard + offline switch on its own emitter
    (handlers registered on a session after a client exists do not reach that client). ``account`` is the
    account the client's credentials act in (needed by per-account gates such as Resource Explorer)."""
    guard.install(client.meta.events, account=account, region=getattr(client.meta, "region_name", None))
    offline.install(client.meta.events)
