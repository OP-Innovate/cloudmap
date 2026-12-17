import sys, time, hashlib, json, resource
sys.path.insert(0, sys.argv[1])
from minihcl import Attr, Block, JsonEncode, Raw, Ref, render_file
N = int(sys.argv[2])
t0 = time.time()
blocks = [Block("terraform", (), [Block("required_providers", (), [Attr("aws", {"source": "hashicorp/aws", "version": "6.73.0"})])]),
          Block("provider", ("aws",), [Attr("region", "us-east-1")])]
seen = {}; coll = 0
for i in range(N):
    h = hashlib.sha256(str(i).encode()).hexdigest()[:6]
    if h in seen:
        coll += 1; h = hashlib.sha256(str(i).encode()).hexdigest()[:10]   # escalate the colliding name
    seen[h] = i
    v = f"aws_vpc.v_{h}"
    blocks.append(Block("import", (), [Attr("to", Raw(v)), Attr("identity", {"account_id": "111122223333", "region": "us-east-1", "id": f"vpc-{h}"})]))
    blocks.append(Block("resource", ("aws_vpc", f"v_{h}"), [Attr("region", "us-east-1"), Attr("cidr_block", "10.0.0.0/16"), Attr("tags", {"Name": f"v{i}"}),
        Block("lifecycle", (), [Attr("prevent_destroy", True)], inline=True)], lead_comments=(f"uid AWS::EC2::VPC|aws|111122223333|us-east-1|vpc-{h}",)))
    blocks.append(Block("resource", ("aws_security_group", f"sg_{h}"), [Attr("region", "us-east-1"), Attr("name", f"sg{i}"), Attr("description", "x"), Attr("vpc_id", Ref(v, "id"))]))
    blocks.append(Block("resource", ("aws_vpc_security_group_ingress_rule", f"r_{h}"), [Attr("region", "us-east-1"), Attr("security_group_id", Ref(f"aws_security_group.sg_{h}", "id")),
        Attr("ip_protocol", "tcp"), Attr("from_port", 443), Attr("to_port", 443), Attr("cidr_ipv4", "10.0.0.0/8")]))
    blocks.append(Block("resource", ("aws_iam_role_policy", f"p_{h}"), [Attr("role", "r"), Attr("name", f"p{i}"), Attr("policy", JsonEncode({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": f"arn:aws:s3:::b{i}/*"}]}))]))
t1 = time.time()
txt = render_file(blocks, ("bench",))
t2 = time.time()
open("main.tf", "w").write(txt)
print(json.dumps({"objects": N, "blocks": len(blocks), "build_s": round(t1 - t0, 2), "render_s": round(t2 - t1, 2), "bytes": len(txt),
                  "bytes_per_block": round(len(txt) / len(blocks)), "collisions_6hex": coll, "maxrss_mb": resource.getrusage(resource.RUSAGE_SELF).ru_maxrss // 1024}))
