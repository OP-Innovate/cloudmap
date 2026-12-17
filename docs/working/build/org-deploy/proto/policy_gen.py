"""Prototype of cloudmap/deploy/policy.py: SecurityAudit-based scanner policy with a computed deny closure.

Inputs (all pinned, offline):
  * collector manifests  -> required actions R (+ opt-in gated actions)
  * AWS managed policy snapshots (SecurityAudit vN, ViewOnlyAccess vN) -> effective allow set E
  * curated action-class catalog (secret/data/code/user-data/pii/billed/side-effect/report/chain)
  * AWS service reference flags (IsWrite / IsPermissionManagement / IsDataPlane) when the bundle is present
Outputs: supplement allow policies, base deny policy, opt-in deny policy, sizes, and a report.
"""
from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass, field

from trust import MANAGED_POLICY_LIMIT, iam_size

# ---- curated catalog (data/iam/action_classes.toml in the real tool) -------------------------------------------
CATALOG: dict[str, list[str]] = {
    "secret_read": ["secretsmanager:GetSecretValue", "secretsmanager:BatchGetSecretValue", "ssm:GetParameter",
                    "ssm:GetParameters", "ssm:GetParametersByPath", "ssm:GetParameterHistory", "kms:Decrypt",
                    "ec2:GetPasswordData", "cognito-idp:AdminGetUser", "aws-external-anthropic:GetKey",
                    "aws-external-anthropic:GetVault"],
    "data_read": ["s3:GetObject", "s3:GetObjectVersion", "s3:ListBucket", "s3:ListBucketVersions",
                  "dynamodb:GetItem", "dynamodb:BatchGetItem", "dynamodb:Query", "dynamodb:Scan",
                  "dynamodb:GetRecords", "logs:GetLogEvents", "logs:FilterLogEvents", "logs:StartQuery",
                  "logs:GetQueryResults", "logs:StartLiveTail", "sqs:ReceiveMessage", "kinesis:GetRecords",
                  "athena:GetQueryResults", "lex:GetUtterancesView", "redshift:ViewQueriesInConsole",
                  "rds:DownloadDBLogFilePortion", "rds:DownloadCompleteDBLogFile", "glue:GetJobRuns",
                  "bedrock:GetKnowledgeBaseDocuments", "bedrock:ListSessions", "bedrock:ListInvocations"],
    "code_read": ["lambda:GetFunction", "cloudfront:GetFunction", "cloudformation:GetTemplate",
                  "codecommit:GetFile", "codecommit:GetBlob", "ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"],
    "user_data": ["ec2:DescribeInstanceAttribute", "ec2:GetLaunchTemplateData", "ec2:GetConsoleOutput",
                  "ec2:GetConsoleScreenshot"],
    "pii_read": ["account:GetPrimaryEmail", "account:GetContactInformation", "sns:GetEndpointAttributes"],
    "billed": ["access-analyzer:CheckAccessNotGranted", "access-analyzer:CheckNoNewAccess",
               "access-analyzer:CheckNoPublicAccess", "cloudwatch:GetMetricData", "cloudwatch:GetMetricStatistics",
               "cloudwatch:GetMetricWidgetImage", "aws-external-anthropic:CallWithBearerToken",
               "bedrock-mantle:CallWithBearerToken"],
    "side_effect": ["iam:CreateServiceLinkedRole", "resource-explorer-2:Search", "resource-explorer-2:CreateIndex",
                    "cloudformation:StartResourceScan", "cloudformation:CreateGeneratedTemplate",
                    "config:DeliverConfigSnapshot", "ec2:GetFlowLogsIntegrationTemplate",
                    "controltower:ListLandingZones"],
    "report_job": ["iam:GenerateCredentialReport", "iam:GenerateServiceLastAccessedDetails",
                   "iam:GenerateOrganizationsAccessReport"],
    "chain": ["sts:AssumeRole", "sts:AssumeRoleWithSAML", "sts:AssumeRoleWithWebIdentity",
              "sts:GetFederationToken", "sts:AssumeRoot"],
}
# moved from the deny list to an allow list only in the opt-in variant, per flag
OPT_IN: dict[str, list[str]] = {
    "--secret-scan": ["ec2:DescribeInstanceAttribute", "lambda:GetFunction"],
    "--allow-reports": ["iam:GenerateCredentialReport", "iam:GenerateServiceLastAccessedDetails"],
    "--deep cloudcontrol": ["cloudformation:GetResource"],
}


def _norm(a: str) -> str:
    svc, _, name = a.partition(":")
    return f"{svc.lower()}:{name}"


def expand(patterns, universe: set[str]) -> set[str]:
    out = set()
    lowered = {u.lower(): u for u in universe}
    for p in patterns:
        pl = p.lower()
        if "*" in pl or "?" in pl:
            out |= {orig for low, orig in lowered.items() if fnmatch.fnmatchcase(low, pl)}
        elif pl in lowered:
            out.add(lowered[pl])
    return out


def allow_patterns(doc: dict) -> list[str]:
    pats = []
    for st in doc["Statement"]:
        if st["Effect"] != "Allow":
            continue
        acts = st.get("Action", [])
        pats += [acts] if isinstance(acts, str) else acts
    return pats


@dataclass
class Bundle:
    supplement: list[dict]
    deny_base: dict
    deny_optin: dict
    optin_allow: dict
    report: dict = field(default_factory=dict)


def compress(deny: set[str], required: set[str], allowed_not_risky: set[str], universe: set[str]) -> list[str]:
    """Greedy prefix compression for Deny. Over-denying is fail-closed, but a pattern must never match a
    required action, nor an allowed action that is not risky (that would silently shrink SecurityAudit breadth)."""
    forbidden = {a.lower() for a in required | allowed_not_risky}
    by_svc: dict[str, list[str]] = {}
    for a in universe:
        by_svc.setdefault(a.split(":")[0].lower(), []).append(a.split(":", 1)[1])
    remaining = sorted(deny, key=str.lower)
    covered: set[str] = set()
    patterns: list[str] = []
    for a in remaining:
        if a in covered:
            continue
        svc, name = a.split(":", 1)
        names = by_svc.get(svc.lower(), [])
        choice = a
        for cut in range(min(len(name), 6), len(name) + 1):
            prefix = name[:cut]
            matched = {f"{svc}:{n}" for n in names if n.startswith(prefix)}
            if not ({m.lower() for m in matched} & forbidden):
                choice = f"{svc}:{prefix}*" if len(matched) > 1 or prefix != name else a
                covered |= matched & deny
                break
        covered.add(a)
        patterns.append(choice)
    return sorted(set(patterns), key=str.lower)


def pack_allow(actions: list[str], base_name: str) -> list[dict]:
    """Split a sorted action list into managed policies of <= 6,144 non-whitespace characters."""
    policies, current = [], []
    for a in actions:
        trial = current + [a]
        doc = {"Version": "2012-10-17", "Statement": [{"Sid": "CollectorReads", "Effect": "Allow",
                                                      "Action": trial, "Resource": "*"}]}
        if iam_size(doc) > MANAGED_POLICY_LIMIT and current:
            policies.append(current)
            current = [a]
        else:
            current = trial
    if current:
        policies.append(current)
    return [{"PolicyName": f"{base_name}-{i + 1}",
             "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                 {"Sid": "CollectorReads", "Effect": "Allow", "Action": p, "Resource": "*"}]}}
            for i, p in enumerate(policies)]


def generate(required: set[str], managed: list[dict], sr_flags: dict[str, dict] | None = None,
             acknowledged: set[str] = frozenset()) -> Bundle:
    risky_explicit = {_norm(a) for v in CATALOG.values() for a in v}
    optin_actions = {_norm(a) for v in OPT_IN.values() for a in v}
    managed_pats = [p for d in managed for p in allow_patterns(d)]
    universe = {_norm(a) for a in required | risky_explicit | optin_actions}
    universe |= {_norm(p) for p in managed_pats if "*" not in p}
    if sr_flags:
        universe |= set(sr_flags)
    effective = expand(managed_pats, universe)
    supplement = sorted(required - effective, key=str.lower)
    flagged = set()
    if sr_flags:
        flagged = {a for a, f in sr_flags.items() if f.get("IsWrite") or f.get("IsPermissionManagement")
                   or f.get("IsDataPlane")}
    risky = risky_explicit | flagged
    conflicts = sorted((required & risky) - acknowledged)
    if conflicts:
        raise ValueError(f"required actions classified risky without acknowledgement: {conflicts}")
    deny = ((effective | set(supplement)) & risky) | (risky_explicit & optin_actions) | {_norm(a) for a in CATALOG["chain"]}
    allowed_not_risky = effective - risky
    deny_patterns = compress(deny, required, allowed_not_risky, universe)
    optin_patterns = compress(deny - optin_actions, required | optin_actions, allowed_not_risky, universe)
    deny_doc = {"Version": "2012-10-17", "Statement": [
        {"Sid": "NoDataSecretsSideEffectsOrChaining", "Effect": "Deny", "Action": deny_patterns, "Resource": "*"}]}
    optin_doc = {"Version": "2012-10-17", "Statement": [
        {"Sid": "NoDataSecretsSideEffectsOrChainingOptIn", "Effect": "Deny", "Action": optin_patterns,
         "Resource": "*"}]}
    optin_allow = {"Version": "2012-10-17", "Statement": [
        {"Sid": "OptInReads", "Effect": "Allow", "Action": sorted(optin_actions, key=str.lower), "Resource": "*"}]}
    supp = pack_allow(supplement, "cloudmap-readonly-supplement")
    for name, doc in (("deny", deny_doc), ("optin", optin_doc)):
        if iam_size(doc) > MANAGED_POLICY_LIMIT:
            raise ValueError(f"{name} policy exceeds {MANAGED_POLICY_LIMIT}")
    # safety invariants
    for p in deny_patterns:
        hit = expand([p], required)
        assert not hit, (p, hit)
    report = {
        "required": len(required), "effective_from_managed": len(effective), "supplement": len(supplement),
        "risky_in_effective": sorted(effective & risky, key=str.lower), "deny_patterns": len(deny_patterns),
        "deny_size": iam_size(deny_doc), "optin_deny_size": iam_size(optin_doc),
        "supplement_policies": [(p["PolicyName"], iam_size(p["PolicyDocument"])) for p in supp],
        "managed_policies_attached": len(managed) + len(supp) + 1,
    }
    return Bundle(supp, deny_doc, optin_doc, optin_allow, report)
