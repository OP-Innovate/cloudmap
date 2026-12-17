"""E2: can an in-process moto world hold a 300-account organization, and how fast is a
read-only fan-out over it?  Fake credentials only; a socket guard refuses any non-loopback
connection, and HOME / AWS config files point at throwaway paths.

Usage: python -I exp_moto_scale.py <n_accounts> <regions_csv> [threads]
"""
import json, os, resource, socket, sys, time, threading
from concurrent.futures import ThreadPoolExecutor

# ---- hermetic fences (mirror tests/harness/hermetic.py) ---------------------------------
for k in list(os.environ):
    if k.startswith("AWS_"):
        del os.environ[k]
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_SESSION_TOKEN="testing",
                  AWS_DEFAULT_REGION="us-east-1", AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
                  AWS_EC2_METADATA_DISABLED="true")
HOME = os.path.join(os.path.dirname(os.path.abspath(__file__)), "exp_home")
os.makedirs(HOME, exist_ok=True)
os.environ["HOME"] = HOME
REAL_AWS_DIR = os.path.expanduser("~mrma/.aws")

def audit(event, args):
    if event == "open" and isinstance(args[0], (str, bytes)) and str(args[0]).startswith(REAL_AWS_DIR):
        raise PermissionError(f"hermetic: refused to open {args[0]}")
    if event == "socket.connect":
        addr = args[1]
        host = addr[0] if isinstance(addr, tuple) else addr
        if isinstance(host, str) and host not in ("127.0.0.1", "::1", "localhost") and not host.startswith("/"):
            raise PermissionError(f"hermetic: refused connect to {addr}")
sys.addaudithook(audit)

import boto3
from moto import mock_aws

N = int(sys.argv[1]) if len(sys.argv) > 1 else 300
REGIONS = (sys.argv[2] if len(sys.argv) > 2 else "us-east-1,eu-west-1").split(",")
THREADS = int(sys.argv[3]) if len(sys.argv) > 3 else 8
calls = 0
lock = threading.Lock()

def count(n=1):
    global calls
    with lock:
        calls += n

@mock_aws
def main():
    t0 = time.perf_counter()
    org = boto3.client("organizations", region_name="us-east-1")
    org.create_organization(FeatureSet="ALL")
    root = org.list_roots()["Roots"][0]["Id"]
    ous = [org.create_organizational_unit(ParentId=root, Name=f"ou-{i}")["OrganizationalUnit"]["Id"] for i in range(10)]
    accts = []
    for i in range(N):
        st = org.create_account(Email=f"aws+acct{i}@example.com", AccountName=f"acct-{i:03d}")["CreateAccountStatus"]
        accts.append(st["AccountId"])
        org.move_account(AccountId=st["AccountId"], SourceParentId=root, DestinationParentId=ous[i % 10])
    t_org = time.perf_counter() - t0

    # paginated discovery the way org.py would do it
    t1 = time.perf_counter()
    seen = []
    for ou in ous:
        for page in org.get_paginator("list_accounts_for_parent").paginate(ParentId=ou):
            count(); seen.extend(a["Id"] for a in page["Accounts"])
    t_disc = time.perf_counter() - t1

    sts = boto3.client("sts", region_name="us-east-1")

    def scan_account(acct):
        cred = sts.assume_role(RoleArn=f"arn:aws:iam::{acct}:role/cloudmap-readonly", RoleSessionName="cm",
                               SourceIdentity="cloudmap-test-run")["Credentials"]
        count()
        s = boto3.session.Session(aws_access_key_id=cred["AccessKeyId"], aws_secret_access_key=cred["SecretAccessKey"],
                                  aws_session_token=cred["SessionToken"])
        ident = s.client("sts", region_name="us-east-1").get_caller_identity()["Account"]; count()
        iam = s.client("iam", region_name="us-east-1")
        iam.get_account_authorization_details(); count()
        n_vpc = 0
        for r in REGIONS:
            ec2 = s.client("ec2", region_name=r)
            n_vpc += len(ec2.describe_vpcs()["Vpcs"]); count()
            ec2.describe_subnets(); ec2.describe_security_groups(); ec2.describe_network_acls(); ec2.describe_route_tables()
            count(4)
        return ident == acct, n_vpc

    t2 = time.perf_counter()
    with ThreadPoolExecutor(THREADS) as ex:
        results = list(ex.map(scan_account, accts))
    t_scan = time.perf_counter() - t2
    out = {
        "accounts": N, "regions": REGIONS, "threads": THREADS, "discovered": len(seen),
        "identity_matches_target_account": all(r[0] for r in results),
        "default_vpcs_per_account": sorted({r[1] for r in results}),
        "t_create_org_s": round(t_org, 1), "t_discovery_s": round(t_disc, 2), "t_fanout_s": round(t_scan, 1),
        "fanout_calls": calls, "calls_per_s": round(calls / (t_scan + t_disc), 1),
        "peak_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024),
    }
    print(json.dumps(out, indent=1))

if __name__ == "__main__":
    main()
