"""Throughput of the prototype decide(): realistic policy sizes, SCP chains of depth 3."""
import random, time, functools
from policy_engine import *

random.seed(7)
A = "111122223333"; MGMT = "999999999999"
def pol(*stmts, ref="p"): return parse_policy({"Version": "2012-10-17", "Statement": list(stmts)}, ref)
services = ["s3","ec2","iam","kms","lambda","sts","dynamodb","sqs","sns","logs","rds","ecr"]
verbs = ["Get","Put","List","Describe","Create","Delete","Update","Attach"]
def rand_stmt(i):
    s = random.choice(services)
    acts = [f"{s}:{random.choice(verbs)}*" for _ in range(random.randint(1,4))]
    res = random.choice(["*", f"arn:aws:{s}:*:{A}:*", f"arn:aws:s3:::bucket-{i}/*"])
    st = {"Effect": "Allow", "Action": acts, "Resource": res}
    if random.random() < 0.15:
        st["Condition"] = {"StringEquals": {"aws:ResourceTag/env": "prod"}}
    return st
identity = tuple(pol(*[rand_stmt(i) for i in range(20)], ref=f"pol{j}") for j in range(3))
full = pol({"Effect": "Allow", "Action": "*", "Resource": "*"}, ref="FullAWSAccess")
deny = pol({"Effect": "Deny", "Action": ["organizations:LeaveOrganization","cloudtrail:StopLogging","guardduty:DeleteDetector"], "Resource": "*"},
           {"Effect": "Deny", "NotAction": ["iam:*","sts:*","organizations:*"], "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1","us-east-1"]}}}, ref="guard")
org = OrgModel(MGMT, {A: [[full, deny], [full], [full]]})
p = Principal(f"arn:aws:iam::{A}:role/app", "role", A, "o-1")
c = RequestContext({"aws:resourcetag/env": ["dev"], "aws:principalorgid": ["o-1"]})
actions = [f"{s}:{v}{n}" for s in services for v in verbs for n in ("Object","Thing","Policy")]
resources = [Resource(f"arn:aws:s3:::bucket-{i}/k", A) for i in range(10)] + [Resource(f"arn:aws:kms:us-east-1:{A}:key/{i}", A) for i in range(5)]
N = 20000
t0 = time.perf_counter(); counts = {}
for i in range(N):
    d = decide(p, random.choice(actions), random.choice(resources), c, identity=identity, org=org)
    counts[d.effect] = counts.get(d.effect, 0) + 1
dt = time.perf_counter() - t0
print(f"uncached: {N} decisions in {dt:.2f}s = {N/dt:,.0f}/s  {counts}")
# memoised by (policy-set signature, action, resource) as planned (principals sharing policies share results)
@functools.lru_cache(maxsize=1_000_000)
def cached(sig, action, rarn):
    r = next(x for x in resources if x.arn == rarn)
    return decide(p, action, r, c, identity=identity, org=org).effect
t0 = time.perf_counter()
for i in range(N*5):
    cached("sig-1", random.choice(actions), random.choice(resources).arn)
dt = time.perf_counter() - t0
print(f"memoised: {N*5} lookups in {dt:.2f}s = {N*5/dt:,.0f}/s; cache {cached.cache_info()}")
