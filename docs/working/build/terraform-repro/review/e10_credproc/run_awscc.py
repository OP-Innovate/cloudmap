import json, os, pathlib, shutil, socket, subprocess, time
SP = pathlib.Path("/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad")
B = SP / "build/terraform-repro/review/e10_credproc"; R = SP / "build/terraform-repro/review"; TF = str(SP / "bin/terraform")
os.environ.update(AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null", HOME=str(B / "home"), NO_PROXY="127.0.0.1,localhost")
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close(); URL = f"http://127.0.0.1:{PORT}"
srv = subprocess.Popen([str(SP / "motoenv/bin/moto_server"), "-H", "127.0.0.1", "-p", str(PORT)], stdout=open(B / "moto_awscc.log", "w"), stderr=subprocess.STDOUT)
for _ in range(100):
    try: socket.create_connection(("127.0.0.1", PORT), 0.2).close(); break
    except OSError: time.sleep(0.1)
d = B / "m_awscc"
if d.exists(): shutil.rmtree(d)
d.mkdir()
(d / "main.tf").write_text(f'''terraform {{
  required_providers {{
    awscc = {{ source = "hashicorp/awscc", version = "1.110.0" }}
  }}
}}
provider "awscc" {{
  region                  = "us-east-1"
  profile                 = "cloudmap-123456789012"
  shared_config_files     = ["{B}/aws-config.cloudmap"]
  skip_metadata_api_check = true
  endpoints = {{
    sts             = "{URL}"
    cloudcontrolapi = "{URL}"
  }}
}}
data "awscc_ec2_vpcs" "all" {{}}
''')
env = {"PATH": "/usr/bin:/bin", "HOME": str(B / "home"), "TF_CLI_CONFIG_FILE": str(R / "tofu.rc"), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0",
       "CHECKPOINT_DISABLE": "1", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true",
       "NO_PROXY": "127.0.0.1,localhost"}
def tf(*a): return subprocess.run([TF, *a, "-no-color"], cwd=d, env=env, capture_output=True, text=True)
p = tf("init", "-backend=false", "-input=false"); print("init", p.returncode, p.stderr[-500:])
p = tf("plan", "-input=false")
print("plan rc", p.returncode)
print("\n".join([l for l in (p.stdout + p.stderr).splitlines() if l.strip()][:12]))
srv.terminate()
