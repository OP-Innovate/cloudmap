"""Prototype v2: own uncached AssumeRole fetcher + DeferredRefreshableCredentials on a fake clock.
Finding from v1: botocore's AssumeRoleCredentialFetcher caches by REAL clock, so a fake clock cannot drive it."""
import datetime as dt, json, os, threading
import botocore.session
from botocore.credentials import DeferredRefreshableCredentials, CredentialProvider
from botocore.config import Config
from moto import mock_aws

assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"

class FakeClock:
    def __init__(self): self.t = dt.datetime.now(dt.timezone.utc); self.lock = threading.Lock()
    def __call__(self):
        with self.lock: return self.t
    def advance(self, minutes):
        with self.lock: self.t += dt.timedelta(minutes=minutes)

class ChainedRoleFetcher:
    def __init__(self, parent, role_arn, extra, clock, region, test_expiry=False):
        self.parent, self.role_arn, self.extra, self.clock, self.region = parent, role_arn, extra, clock, region
        self.test_expiry = test_expiry; self.assume_calls = 0; self._client = None; self._lock = threading.Lock()
    def _sts(self):
        with self._lock:
            if self._client is None:   # one client, holds a reference to the parent's refreshable creds
                self._client = self.parent.create_client("sts", region_name=self.region,
                                                         config=Config(retries={"mode": "standard", "max_attempts": 3}))
            return self._client
    def __call__(self):
        resp = self._sts().assume_role(RoleArn=self.role_arn, **self.extra)
        self.assume_calls += 1
        c = resp["Credentials"]
        exp = (self.clock() + dt.timedelta(seconds=self.extra.get("DurationSeconds", 3600))) if self.test_expiry else c["Expiration"]
        return {"access_key": c["AccessKeyId"], "secret_key": c["SecretAccessKey"], "token": c["SessionToken"],
                "expiry_time": exp.isoformat()}

class Provider(CredentialProvider):
    METHOD = "cloudmap-assume-role"; CANONICAL_NAME = "cloudmap-assume-role"
    def __init__(self, fetcher, clock): super().__init__(); self.f, self.clock = fetcher, clock
    def load(self): return DeferredRefreshableCredentials(refresh_using=self.f, method=self.METHOD, time_fetcher=self.clock)

def session(region, provider=None):
    s = botocore.session.Session()
    s.set_config_variable("region", region)
    if provider: s.get_component("credential_provider").insert_before("env", provider)
    return s

def main():
    clock = FakeClock(); out = {}
    with mock_aws():
        base = session("eu-west-1")
        hub_f = ChainedRoleFetcher(base, "arn:aws:iam::222200000002:role/cloudmap-hub",
                                   {"RoleSessionName": "cloudmap-0193a2f4-jdoe", "SourceIdentity": "cloudmap-jdoe-0193a2f4", "DurationSeconds": 3600},
                                   clock, "eu-west-1", test_expiry=True)
        hub = session("eu-west-1", Provider(hub_f, clock))
        mem_f = ChainedRoleFetcher(hub, "arn:aws:iam::111122223333:role/cloudmap-readonly",
                                   {"RoleSessionName": "cloudmap-0193a2f4-jdoe", "DurationSeconds": 3600}, clock, "eu-west-1", test_expiry=True)
        member = session("eu-west-1", Provider(mem_f, clock))
        sts = member.create_client("sts")
        out["identity"] = sts.get_caller_identity()["Arn"]
        out["t0"] = {"hub": hub_f.assume_calls, "member": mem_f.assume_calls}
        clock.advance(44); sts.get_caller_identity(); out["t44"] = {"hub": hub_f.assume_calls, "member": mem_f.assume_calls}
        clock.advance(2);  sts.get_caller_identity(); out["t46"] = {"hub": hub_f.assume_calls, "member": mem_f.assume_calls}
        clock.advance(46)
        errs = []
        def w():
            try: sts.get_caller_identity()
            except Exception as e: errs.append(repr(e))
        ts = [threading.Thread(target=w) for _ in range(16)]; [t.start() for t in ts]; [t.join() for t in ts]
        out["t92_16threads"] = {"hub": hub_f.assume_calls, "member": mem_f.assume_calls, "errors": errs}
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
