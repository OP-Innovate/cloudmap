"""E5: does one denied provider read abort the whole readback plan?
moto server with IAM enforcement (INITIAL_NO_AUTH_ACTION_COUNT), fake credentials only, no real AWS.
Case A: identity policy allows ec2:Describe* but denies ec2:DescribeInstanceAttribute (as cloudmap-readonly does).
        Module imports the default VPC (readable) and one instance (read needs DescribeInstanceAttribute).
Case B: same module minus the instance (the 'readback-safe' partition).
Case C: deny-only session-policy analogue is not testable on moto; documented from IAM docs instead."""
import json, os, pathlib, shutil, socket, subprocess, sys, time
SP = pathlib.Path("/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad")
B = SP / "build/terraform-repro/review/e5_readback_abort"
TF = str(SP / "tooleval/terraform-native/downloads/tofu/tofu")
R = SP / "build/terraform-repro/review"
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_SESSION_TOKEN="testing",
                  AWS_DEFAULT_REGION="us-east-1", AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
                  HOME=str(B / "home"), NO_PROXY="127.0.0.1,localhost")
(B / "home").mkdir(exist_ok=True)
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close()
URL = f"http://127.0.0.1:{PORT}"
srv = subprocess.Popen([str(SP / "motoenv/bin/moto_server"), "-H", "127.0.0.1", "-p", str(PORT)],
                       env={**os.environ, "INITIAL_NO_AUTH_ACTION_COUNT": "4"},
                       stdout=open(B / "moto.log", "w"), stderr=subprocess.STDOUT)
import boto3
for _ in range(100):
    try:
        socket.create_connection(("127.0.0.1", PORT), 0.2).close(); break
    except OSError: time.sleep(0.1)
iam = boto3.client("iam", endpoint_url=URL); ec2 = boto3.client("ec2", endpoint_url=URL, region_name="us-east-1")
iam.create_user(UserName="readback")                                                  # 1
iam.put_user_policy(UserName="readback", PolicyName="ro", PolicyDocument=json.dumps({  # 2
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*", "sts:GetCallerIdentity"], "Resource": "*"},
                  {"Effect": "Deny", "Action": "ec2:DescribeInstanceA*", "Resource": "*"}]}))
k = iam.create_access_key(UserName="readback")["AccessKey"]                            # 3
inst = ec2.run_instances(ImageId="ami-12c6146b", InstanceType="t2.micro", MinCount=1, MaxCount=1)["Instances"][0]  # 4
iid, vpc = inst["InstanceId"], inst["VpcId"]
ro = boto3.client("ec2", endpoint_url=URL, region_name="us-east-1", aws_access_key_id=k["AccessKeyId"],
                  aws_secret_access_key=k["SecretAccessKey"], aws_session_token=None)
try:
    ro.describe_instance_attribute(InstanceId=iid, Attribute="userData"); deny_ok = False
except Exception as e:
    deny_ok = type(e).__name__ + ": " + str(e)[:120]
print("boto3 DescribeInstanceAttribute under the deny ->", deny_ok)
print("boto3 DescribeVpcs under the deny ->", len(ro.describe_vpcs()["Vpcs"]), "vpcs")

def module(d: pathlib.Path, with_instance: bool):
    if d.exists(): shutil.rmtree(d)
    d.mkdir(parents=True)
    (d / "main.tf").write_text(f'''terraform {{
  required_version = ">= 1.12.0"
  required_providers {{
    aws = {{ source = "hashicorp/aws", version = "6.73.0" }}
  }}
}}
provider "aws" {{
  region                      = "us-east-1"
  access_key                  = "{k['AccessKeyId']}"
  secret_key                  = "{k['SecretAccessKey']}"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  max_retries                 = 1
  endpoints {{
    ec2 = "{URL}"
    sts = "{URL}"
  }}
}}
import {{
  to = aws_vpc.default
  id = "{vpc}"
}}
resource "aws_vpc" "default" {{
  cidr_block = "172.31.0.0/16"
  lifecycle {{ prevent_destroy = true }}
}}
''' + (f'''import {{
  to = aws_instance.web
  id = "{iid}"
}}
resource "aws_instance" "web" {{
  ami           = "ami-12c6146b"
  instance_type = "t2.micro"
  lifecycle {{
    prevent_destroy = true
    ignore_changes  = [user_data, user_data_base64]
  }}
}}
''' if with_instance else ""))

env = {"PATH": "/usr/bin:/bin", "HOME": str(B / "home"), "TF_CLI_CONFIG_FILE": str(R / "tofu.rc"), "TF_IN_AUTOMATION": "1",
       "TF_INPUT": "0", "CHECKPOINT_DISABLE": "1", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
       "AWS_EC2_METADATA_DISABLED": "true", "NO_PROXY": "127.0.0.1,localhost"}
def tf(d, *a):
    return subprocess.run([TF, *a, "-no-color"], cwd=d, env=env, capture_output=True, text=True)
out = {}
for case, wi in (("A_with_instance", True), ("B_readback_safe_partition", False)):
    d = B / ("tofu_" + case)
    module(d, wi)
    p = tf(d, "init", "-backend=false", "-input=false"); assert p.returncode == 0, p.stderr[-2000:]
    p = tf(d, "plan", "-input=false", "-parallelism=1", "-out=plan.bin")
    errs = [l for l in (p.stderr + p.stdout).splitlines() if l.startswith("Error") or "UnauthorizedOperation" in l or "getting attribute" in l]
    rec = {"plan_rc": p.returncode, "plan_file_written": (d / "plan.bin").exists(), "errors": errs[:6]}
    if (d / "plan.bin").exists():
        j = json.loads(tf(d, "show", "-json", "plan.bin").stdout)
        rec["resource_changes"] = [(rc["address"], rc["change"]["actions"], bool(rc["change"].get("importing"))) for rc in j.get("resource_changes", [])]
    out[case] = rec
    print(case, json.dumps(rec, indent=1))
srv.terminate()
json.dump({"boto3_deny": deny_ok, **out}, open(B / "result_tofu.json", "w"), indent=1)
