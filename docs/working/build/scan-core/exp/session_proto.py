"""Prototype: base -> hub -> member chained sessions with refresh on a fake clock (moto, fake creds only)."""
import datetime as dt, json, os, threading
import boto3, botocore.session
from botocore.credentials import (AssumeRoleCredentialFetcher, DeferredRefreshableCredentials, CredentialProvider)
from botocore.config import Config
from moto import mock_aws

assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"

class FakeClock:
    def __init__(self): self.t = dt.datetime.now(dt.timezone.utc)
    def __call__(self): return self.t
    def advance(self, minutes): self.t += dt.timedelta(minutes=minutes)

class AssumeRoleProvider(CredentialProvider):
    """Inserted into a fresh botocore session's resolver (public API: CredentialResolver.insert_before)."""
    METHOD = "cloudmap-assume-role"; CANONICAL_NAME = "cloudmap-assume-role"
    def __init__(self, parent_session, role_arn, extra_args, clock):
        super().__init__()
        self._fetcher = AssumeRoleCredentialFetcher(
            client_creator=lambda *a, **k: parent_session.create_client(*a, **k),  # inherits parent's guard/capture hooks
            source_credentials=parent_session.get_credentials(), role_arn=role_arn, extra_args=extra_args,
            cache={},  # in-memory only: never persist credentials
        )
        self._clock = clock
        self.refreshes = 0
    def _refresh(self):
        self.refreshes += 1
        return self._fetcher.fetch_credentials()
    def load(self):
        return DeferredRefreshableCredentials(refresh_using=self._refresh, method=self.METHOD, time_fetcher=self._clock)

def make_session(region, provider=None, hooks=()):
    s = botocore.session.Session()
    s.set_config_variable("region", region)
    s.set_config_variable("sts_regional_endpoints", "regional")
    for ev, fn, uid in hooks:
        s.register(ev, fn, unique_id=uid)
    if provider:
        resolver = s.get_component("credential_provider")
        resolver.insert_before("env", provider)
    return s

def main():
    clock = FakeClock()
    calls = []
    hook = ("provide-client-params.sts.AssumeRole",
            lambda params, **kw: calls.append(params["RoleArn"]), "cm-trace")
    with mock_aws():
        base = make_session("eu-west-1", hooks=[hook])
        hub_p = AssumeRoleProvider(base, "arn:aws:iam::222200000002:role/cloudmap-hub",
                                   {"RoleSessionName": "cloudmap-0193a2f4-jdoe", "SourceIdentity": "cloudmap-jdoe-0193a2f4",
                                    "DurationSeconds": 3600, "Tags": [{"Key": "cloudmap-run-id", "Value": "0193a2f4"}]}, clock)
        hub = make_session("eu-west-1", hub_p, hooks=[hook])
        mem_p = AssumeRoleProvider(hub, "arn:aws:iam::111122223333:role/cloudmap-readonly",
                                   {"RoleSessionName": "cloudmap-0193a2f4-jdoe", "DurationSeconds": 3600}, clock)
        member = make_session("eu-west-1", mem_p, hooks=[hook])
        out = {}
        sts_m = member.create_client("sts", config=Config(retries={"mode": "standard"}))
        out["member_identity"] = sts_m.get_caller_identity()["Arn"]
        out["sts_endpoint"] = sts_m.meta.endpoint_url
        creds = member.get_credentials()
        out["expiry_minutes"] = round((creds._expiry_time - clock()).total_seconds() / 60)
        out["refreshes_after_first_call"] = {"hub": hub_p.refreshes, "member": mem_p.refreshes}
        clock.advance(44); sts_m.get_caller_identity()
        out["refreshes_at_44min"] = {"hub": hub_p.refreshes, "member": mem_p.refreshes}
        clock.advance(2); sts_m.get_caller_identity()   # 46 min: inside botocore's 15-min advisory window
        out["refreshes_at_46min"] = {"hub": hub_p.refreshes, "member": mem_p.refreshes}
        # concurrency: 16 threads sharing one client across a refresh boundary
        clock.advance(46)
        errs = []
        def worker():
            try: sts_m.get_caller_identity()
            except Exception as e: errs.append(repr(e))
        ts = [threading.Thread(target=worker) for _ in range(16)]
        [t.start() for t in ts]; [t.join() for t in ts]
        out["refreshes_after_16_threads_at_92min"] = {"hub": hub_p.refreshes, "member": mem_p.refreshes, "errors": errs}
        out["assume_role_arns_seen"] = calls
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
