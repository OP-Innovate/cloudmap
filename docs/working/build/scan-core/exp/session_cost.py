"""Cost of N botocore sessions each creating ec2+iam+s3 clients: shared loader vs per-session loader. No network."""
import os, resource, sys, time
import botocore.session, botocore.loaders
assert os.environ["AWS_ACCESS_KEY_ID"] == "testing"
mode, n = sys.argv[1], int(sys.argv[2])
shared = botocore.loaders.create_loader()
t0 = time.time(); rss0 = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
clients = []
for i in range(n):
    s = botocore.session.Session()
    if mode == "shared":
        s.register_component("data_loader", shared)
    s.set_config_variable("region", "us-east-1")
    for svc in ("ec2", "iam", "s3", "organizations", "lambda"):
        clients.append(s.create_client(svc))
dt = time.time() - t0; rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
print(f"mode={mode} sessions={n} clients={len(clients)} wall_s={dt:.2f} per_session_ms={1000*dt/n:.0f} maxrss_MB={rss/1024:.0f} (start {rss0/1024:.0f})")
