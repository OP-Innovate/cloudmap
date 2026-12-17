"""W4 scale tool (not part of `make test`): N moto accounts through the real engine.

  python tools/scale_run.py [--accounts 200] [--regions 2] [--workers 32] [--collectors probes|curated,modeldriven]
        [--retry standard|adaptive] [--throttle 0.0] [--twice] [--resume-check]

Prints one JSON line: calls (engine executed), wall seconds, calls/s, the 1.4M/day projection, peak RSS, fingerprints.
`probes` (default) is the three test collectors (VPC, subnet, bucket): the scale dimensions (200 role assumptions, queue,
seal) without moto's per-account call volume; `curated,modeldriven` is the real catalogue (about 540 calls per account).
--twice seals the same estate twice (determinism); --resume-check kills a run half way and resumes it.
--throttle F answers a fraction F of EC2 HTTP requests with RequestLimitExceeded below botocore's retry layer.
"""
from __future__ import annotations

import argparse, json, os, resource, shutil, sys, tempfile, time
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "tests" / "scan"), str(HERE.parent / "src")]
import test_core__env  # noqa: E402,F401  (fake credentials, offline)  # isort: skip

from botocore.awsrequest import AWSResponse  # noqa: E402
from moto import mock_aws  # noqa: E402
import boto3  # noqa: E402

from cloudmap.scan.engine import sessions  # noqa: E402
from cloudmap.scan.engine.scan import ScanOptions, run_scan  # noqa: E402
from cloudmap.scan.store.writer import fingerprint, verify  # noqa: E402
from fixtures import chaos  # noqa: E402
from test_core_engine import VpcProbe  # noqa: E402
from test_core_w1_scan import BucketProbe, SubnetProbe  # noqa: E402

TEMPLATE = "arn:aws:iam::{account}:role/cloudmap-readonly"
DAY_TARGET = 1_400_000
WORKING_DAY_S = 8 * 3600


class _Throttle:
    """before-send hook: every k-th EC2 request is a throttle (deterministic), seen by botocore's retry handler."""
    def __init__(self, frac):
        self.k, self.n, self.sent = (round(1 / frac) if frac else 0), 0, 0

    def __call__(self, client, **_):
        if not self.k or client.meta.service_model.service_name != "ec2":
            return
        body = (b'<Response><Errors><Error><Code>RequestLimitExceeded</Code><Message>x</Message></Error></Errors>'
                b'<RequestID>t</RequestID></Response>')

        def hook(request=None, **_):
            self.n += 1
            if self.n % self.k:
                return None
            self.sent += 1
            class Raw:
                def __init__(s): s.b = body
                def read(s, *_): return s.b
                def stream(s, *_a, **_k): yield s.b
            return AWSResponse(request.url, 400, {"x-amzn-requestid": "t"}, Raw())
        client.meta.events.register_first("before-send.ec2.*", hook)


def estate(n, regions):
    s = boto3.Session(region_name="us-east-1")
    o = s.client("organizations")
    o.create_organization(FeatureSet="ALL")
    accts = [o.create_account(Email=f"aws+s{i}@example.com", AccountName=f"s{i:03d}")["CreateAccountStatus"]["AccountId"]
             for i in range(n)]
    for r in regions:
        s.client("ec2", region_name=r).create_vpc(CidrBlock="10.1.0.0/16")
    mgmt = s.client("sts").get_caller_identity()["Account"]
    return mgmt


def one_run(a, mgmt, regions, work, out, resume=False, kill_after=None, throttle=None):
    if kill_after:
        chaos.install(chaos.Chaos(rules=[], kill_after=kill_after, kill_mode="raise"))
        os.environ["CMAP_CHAOS_KILL_AFTER"] = "1"
    probes = a.collectors == "probes"
    opts = ScanOptions(out=str(out), work=str(work), resume=resume, role_template=TEMPLATE, regions=regions,
                       collectors=[] if probes else a.collectors.split(","), management_account=mgmt, workers=a.workers,
                       extra_collectors=[VpcProbe(), SubnetProbe(), BucketProbe()] if probes else [])
    t = time.perf_counter()
    try:
        code, res = run_scan(opts)
    finally:
        chaos.install(None); chaos.reset(); os.environ.pop("CMAP_CHAOS_KILL_AFTER", None)
    return code, res, time.perf_counter() - t


def args(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--accounts", type=int, default=200)
    p.add_argument("--regions", type=int, default=2)
    p.add_argument("--workers", type=int, default=32)
    p.add_argument("--collectors", default="probes")
    p.add_argument("--retry", default="standard")
    p.add_argument("--throttle", type=float, default=0.0)
    p.add_argument("--twice", action="store_true")
    p.add_argument("--resume-check", action="store_true")
    return p.parse_args(argv)


def measure(a):
    # moto preloads ~1000 IAM managed policies and ~1300 AMI snapshots per account: moto's memory, not the scanner's
    with mock.patch.dict(os.environ, {"MOTO_EC2_LOAD_DEFAULT_AMIS": "false"}):
        os.environ.pop("MOTO_IAM_LOAD_MANAGED_POLICIES", None)
        return _measure(a)


def _measure(a):
    regions = ["us-east-1", "eu-west-1", "us-west-2", "eu-central-1"][:a.regions]
    d = Path(tempfile.mkdtemp(prefix="cmap-scale-"))
    orig = sessions.SessionFactory.__init__
    th = _Throttle(a.throttle)

    def init(self, *args, **kw):
        kw["retry_mode"] = a.retry
        orig(self, *args, **kw)
        self.client_hooks.append(th)
    sessions.SessionFactory.__init__ = init
    out = {"accounts": a.accounts, "regions": regions, "workers": a.workers, "retry": a.retry, "throttle": a.throttle}
    try:
        with mock_aws():
            mgmt = estate(a.accounts, regions)
            code, res, wall = one_run(a, mgmt, regions, d / "1.work", d / "1.cmap.sqlite")
            calls = res["scan"].engine.stats.executed
            out.update(exit=code, calls=calls, wall_s=round(wall, 1), calls_per_s=round(calls / wall, 1),
                       throttles_injected=th.sent, http_requests=th.n,
                       peak_rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
                       sealed=all(r[1] == "PASS" for r in verify(d / "1.cmap.sqlite")),
                       fp1=fingerprint(d / "1.cmap.sqlite", semantic=True))
            rate = calls / wall
            out["projected_calls_per_working_day"] = round(rate * WORKING_DAY_S)
            out["hours_for_1_4M"] = round(DAY_TARGET / rate / 3600, 2)
            if a.twice:
                code, _, _ = one_run(a, mgmt, regions, d / "2.work", d / "2.cmap.sqlite")
                out["fp2"] = fingerprint(d / "2.cmap.sqlite", semantic=True)
                out["deterministic"] = out["fp1"] == out["fp2"]
            if a.resume_check:
                try:
                    one_run(a, mgmt, regions, d / "3.work", d / "3.cmap.sqlite", kill_after=calls // 2)
                    out["killed"] = False
                except chaos.ChaosKill:
                    out["killed"] = True
                code, res, _ = one_run(a, mgmt, regions, d / "3.work", d / "3.cmap.sqlite", resume=True)
                out["resume_cached"] = res["scan"].engine.stats.cached
                out["fp_resume"] = fingerprint(d / "3.cmap.sqlite", semantic=True)
                out["resume_same"] = out["fp_resume"] == out["fp1"]
    finally:
        shutil.rmtree(d, ignore_errors=True)
    return out


if __name__ == "__main__":
    print(json.dumps(measure(args())))
