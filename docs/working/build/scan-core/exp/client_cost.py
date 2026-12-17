"""Marginal memory per client (shared loader, same session), to size the client LRU. No network."""
import os, resource, time, gc
import botocore.session, botocore.loaders
assert os.environ["AWS_ACCESS_KEY_ID"] == "testing"
s = botocore.session.Session(); s.register_component("data_loader", botocore.loaders.create_loader())
regions = ["us-east-1","us-east-2","us-west-1","us-west-2","eu-west-1","eu-west-2","eu-west-3","eu-central-1","eu-north-1","ap-south-1","ap-northeast-1","ap-northeast-2","ap-northeast-3","ap-southeast-1","ap-southeast-2","ca-central-1","sa-east-1"]
warm = [s.create_client(svc, region_name="us-east-1") for svc in ("ec2","iam","s3","lambda","rds")]
gc.collect(); r0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss; t0 = time.time()
cl = []
for i in range(40):
    for svc in ("ec2","lambda","rds"):
        for rg in regions[:5]:
            cl.append(s.create_client(svc, region_name=rg))
dt = time.time() - t0; gc.collect(); r1 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(f"clients={len(cl)} marginal_MB_per_client={(r1-r0)/1024/len(cl):.3f} create_ms_per_client={1000*dt/len(cl):.1f}")
