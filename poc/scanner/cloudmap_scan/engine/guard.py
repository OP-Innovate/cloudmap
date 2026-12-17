"""Read-only guard: a compiled allowlist enforced by botocore hooks before the request is signed.

provide-client-params (earliest, before serialization) and before-call (after the URL is resolved, before signing)
both check (service, operation) against the allowlist. Writes raise ReadOnlyViolation; nothing reaches the wire.
"""
from __future__ import annotations

import re
import threading
from urllib.parse import urlsplit

from . import offline


class ReadOnlyViolation(Exception):
    """A call outside the compiled read-only allowlist was attempted (raised before signing)."""


WRITE_VERB = re.compile(
    r"^(Create|Delete|Put|Update|Modify|Attach|Detach|Associate|Disassociate|Enable|Disable|Start|Stop|Reboot|"
    r"Terminate|Run|Register|Deregister|Tag|Untag|Set|Add|Remove|Replace|Reset|Restore|Import|Export|Copy|Send|"
    r"Publish|Invoke|Execute|Accept|Reject|Cancel|Authorize|Revoke|Allocate|Release|Request|Issue|Generate|Sign|"
    r"Encrypt|Decrypt|Rotate|Purchase|Subscribe|Unsubscribe|Assume|Receive|Leave|Invite|Move|Apply|Provision|"
    r"Rebuild|Promote|Failover|Test|Simulate|Batch(?!Get)|Upload|Complete|Abort|Initiate|Lock|Unlock|Confirm|Opt)")

# read-named calls that return data or mint credentials: refused even if a collector declares them
HARD_DENY = frozenset({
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
})

# access operations every scan needs (sts:AssumeRole is additionally restricted to planned ARNs)
ACCESS_OPS = frozenset({("sts", "AssumeRole"), ("sts", "GetCallerIdentity"), ("sso", "ListAccounts"),
                        ("sso", "ListAccountRoles"), ("sso", "GetRoleCredentials")})
WRITE_EXCEPTIONS = frozenset({("sts", "AssumeRole"), ("sso", "GetRoleCredentials")})
# report starters (side effects: they start a server-side job) only with --allow-reports
REPORT_OPS = frozenset({("iam", "GenerateCredentialReport"), ("iam", "GenerateServiceLastAccessedDetails"),
                        ("iam", "GenerateOrganizationsAccessReport"), ("accessanalyzer", "StartResourceScan")})


class Guard:
    def __init__(self, allow=(), allow_reports: bool = False, aws_hosts=(".amazonaws.com", ".amazonaws.com.cn", ".api.aws")):
        self._lock = threading.Lock()
        self.allow = set(allow) | set(ACCESS_OPS)
        self.allow_reports = allow_reports
        if allow_reports:
            self.allow |= set(REPORT_OPS)
        self.assume_arns: set[str] | None = None   # None = any planned ARN (set by the planner)
        self.aws_hosts = tuple(aws_hosts)
        self.blocked: list[tuple[str, str, str]] = []
        self.write_ok: set = set(WRITE_EXCEPTIONS)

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

    def is_allowed(self, service: str, op: str) -> bool:
        try:
            self.check(service, op)
            return True
        except ReadOnlyViolation:
            return False

    def check(self, service: str, op: str, params: dict | None = None) -> None:
        key = (service, op)
        why = None
        if key in HARD_DENY:
            why = "hard-denied (returns data or mints credentials)"
        elif key in REPORT_OPS and not self.allow_reports:
            why = "report starter needs --allow-reports"
        elif key not in self.allow:
            why = "not in the compiled read-only allowlist"
        elif WRITE_VERB.match(op) and key not in self.write_ok and not (self.allow_reports and key in REPORT_OPS):
            why = "write verb"
        elif key == ("sts", "AssumeRole") and params is not None and self.assume_arns is not None \
                and params.get("RoleArn") not in self.assume_arns:
            why = f"AssumeRole into unplanned ARN {params.get('RoleArn')}"
        if why:
            with self._lock:
                self.blocked.append((service, op, why))
            raise ReadOnlyViolation(f"{service}:{op} refused: {why}")

    # ---- botocore hooks
    def on_provide_params(self, params, model, **kw):
        self.check(model.service_model.service_name, model.name, params)

    def on_before_call(self, model, params, **kw):
        self.check(model.service_model.service_name, model.name)
        url = params.get("url", "")
        host = urlsplit(url).hostname or ""
        if not host.endswith(self.aws_hosts):
            if not (offline.offline_enabled() and (offline.host_is_local(url) or offline.in_moto_mock())):
                raise ReadOnlyViolation(f"non-AWS host {host!r}")

    def install(self, events) -> None:
        events.register("provide-client-params.*.*", self.on_provide_params, unique_id="cmap-guard-params")
        events.register("before-call.*.*", self.on_before_call, unique_id="cmap-guard-before-call")


def harden_client(client, guard: Guard) -> None:
    """Every client the scanner creates goes through here: guard + offline switch on its own emitter
    (handlers registered on a session after a client exists do not reach that client)."""
    guard.install(client.meta.events)
    offline.install(client.meta.events)
