"""E10: providers authenticate through a profile whose credential_process is a cloudmap helper (fake creds, moto, no real AWS).
Checks: (1) the aws provider calls the helper and plans; (2) the helper is invoked with the profile's account;
(3) a helper refusal (non-allowlisted account) makes provider configuration fail closed."""
import json, os, pathlib, shutil, socket, stat, subprocess, sys, time
SP = pathlib.Path("/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad")
B = SP / "build/terraform-repro/review/e10_credproc"; R = SP / "build/terraform-repro/review"; TF = str(SP / "bin/terraform")
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION="us-east-1",
                  AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null", HOME=str(B / "home"), NO_PROXY="127.0.0.1,localhost")
(B / "home").mkdir(exist_ok=True)
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close(); URL = f"http://127.0.0.1:{PORT}"
srv = subprocess.Popen([str(SP / "motoenv/bin/moto_server"), "-H", "127.0.0.1", "-p", str(PORT)], stdout=open(B / "moto.log", "w"), stderr=subprocess.STDOUT)
for _ in range(100):
    try: socket.create_connection(("127.0.0.1", PORT), 0.2).close(); break
    except OSError: time.sleep(0.1)
helper = B / "fake-cloudmap-session"
helper.write_text(f"""#!/bin/sh
# stands in for: cloudmap terraform session --account $2 --purpose plan  (guard-checked; prints credential_process JSON)
echo "$@" >> {B}/helper_calls.log
case "$2" in
  123456789012) printf '{{"Version":1,"AccessKeyId":"testing","SecretAccessKey":"testing","SessionToken":"testing","Expiration":"2099-01-01T00:00:00Z"}}\\n' ;;
  *) echo "refused: account $2 is not in the access plan" >&2; exit 3 ;;
esac
""")
helper.chmod(0o700)
(B / "aws-config.cloudmap").write_text(f"""[profile cloudmap-123456789012]
credential_process = {helper} --account 123456789012 --purpose plan
region = us-east-1

[profile cloudmap-999999999999]
credential_process = {helper} --account 999999999999 --purpose plan
region = us-east-1
""")
def module(d, acct):
    if d.exists(): shutil.rmtree(d)
    d.mkdir(parents=True)
    (d / "main.tf").write_text(f'''terraform {{
  required_providers {{
    aws = {{ source = "hashicorp/aws", version = "6.73.0" }}
  }}
}}
provider "aws" {{
  region                   = "us-east-1"
  profile                  = "cloudmap-{acct}"
  shared_config_files      = ["{B}/aws-config.cloudmap"]
  shared_credentials_files = ["/dev/null"]
  allowed_account_ids      = ["{acct}"]
  skip_metadata_api_check  = true
  endpoints {{
    sts = "{URL}"
    ec2 = "{URL}"
  }}
}}
data "aws_caller_identity" "me" {{}}
data "aws_vpcs" "all" {{}}
output "acct" {{ value = data.aws_caller_identity.me.account_id }}
''')
env = {"PATH": "/usr/bin:/bin", "HOME": str(B / "home"), "TF_CLI_CONFIG_FILE": str(R / "tofu.rc"), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0",
       "CHECKPOINT_DISABLE": "1", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true",
       "NO_PROXY": "127.0.0.1,localhost"}
def tf(d, *a): return subprocess.run([TF, *a, "-no-color"], cwd=d, env=env, capture_output=True, text=True)
res = {}
for acct in ("123456789012", "999999999999"):
    d = B / f"m_{acct}"; module(d, acct)
    assert tf(d, "init", "-backend=false", "-input=false").returncode == 0
    p = tf(d, "plan", "-input=false", "-out=plan.bin")
    res[acct] = {"plan_rc": p.returncode, "msg": [l for l in (p.stdout + p.stderr).splitlines() if "Error" in l or "refused" in l or "account" in l.lower()][:4]}
    print(acct, json.dumps(res[acct], indent=1))
res["helper_calls"] = (B / "helper_calls.log").read_text().splitlines() if (B / "helper_calls.log").exists() else []
print("helper calls:", res["helper_calls"])
srv.terminate()
json.dump(res, open(B / "result.json", "w"), indent=1)
