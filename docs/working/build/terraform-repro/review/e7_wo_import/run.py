"""E7: what does a plan show when an existing RDS instance is imported with password_wo + password_wo_version?
moto server (no IAM), fake credentials, no real AWS. Variant A: password_wo + version 1 (ephemeral var).
Variant B: no password arguments at all (adoption without managing the password)."""
import json, os, pathlib, shutil, socket, subprocess, time
SP = pathlib.Path("/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad")
B = SP / "build/terraform-repro/review/e7_wo_import"; R = SP / "build/terraform-repro/review"
TF = str(SP / "bin/terraform")
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_SESSION_TOKEN="testing",
                  AWS_DEFAULT_REGION="us-east-1", AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
                  HOME=str(B / "home"), NO_PROXY="127.0.0.1,localhost")
(B / "home").mkdir(exist_ok=True)
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close(); URL = f"http://127.0.0.1:{PORT}"
srv = subprocess.Popen([str(SP / "motoenv/bin/moto_server"), "-H", "127.0.0.1", "-p", str(PORT)], stdout=open(B / "moto.log", "w"), stderr=subprocess.STDOUT)
import boto3
for _ in range(100):
    try: socket.create_connection(("127.0.0.1", PORT), 0.2).close(); break
    except OSError: time.sleep(0.1)
rds = boto3.client("rds", endpoint_url=URL, region_name="us-east-1")
rds.create_db_instance(DBInstanceIdentifier="orders-db", Engine="postgres", EngineVersion="16.4", DBInstanceClass="db.t4g.micro",
                       AllocatedStorage=20, MasterUsername="orders_admin", MasterUserPassword="CanaryPw-0001!", StorageEncrypted=True,
                       PubliclyAccessible=False)
def module(d, variant):
    if d.exists(): shutil.rmtree(d)
    d.mkdir(parents=True)
    pw = '''  password_wo         = var.pw
  password_wo_version = 1
''' if variant == "A" else ""
    var = '''variable "pw" {
  type      = string
  sensitive = true
  ephemeral = true
}
''' if variant == "A" else ""
    (d / "main.tf").write_text(f'''terraform {{
  required_version = ">= 1.12.0"
  required_providers {{
    aws = {{ source = "hashicorp/aws", version = "6.73.0" }}
  }}
}}
provider "aws" {{
  region                      = "us-east-1"
  access_key                  = "testing"
  secret_key                  = "testing"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
  max_retries                 = 1
  endpoints {{
    rds = "{URL}"
    sts = "{URL}"
  }}
}}
{var}import {{
  to = aws_db_instance.orders
  id = "orders-db"
}}
resource "aws_db_instance" "orders" {{
  identifier          = "orders-db"
  engine              = "postgres"
  engine_version      = "16.4"
  instance_class      = "db.t4g.micro"
  allocated_storage   = 20
  username            = "orders_admin"
{pw}  storage_encrypted   = true
  publicly_accessible = false
  skip_final_snapshot = true
  lifecycle {{ prevent_destroy = true }}
}}
''')
env = {"PATH": "/usr/bin:/bin", "HOME": str(B / "home"), "TF_CLI_CONFIG_FILE": str(R / "tofu.rc"), "TF_IN_AUTOMATION": "1",
       "TF_INPUT": "0", "CHECKPOINT_DISABLE": "1", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
       "AWS_EC2_METADATA_DISABLED": "true", "NO_PROXY": "127.0.0.1,localhost", "TF_VAR_pw": "placeholder-not-the-real-one"}
def tf(d, *a): return subprocess.run([TF, *a, "-no-color"], cwd=d, env=env, capture_output=True, text=True)
res = {}
for v in ("A", "B"):
    d = B / f"variant_{v}"; module(d, v)
    p = tf(d, "init", "-backend=false", "-input=false"); assert p.returncode == 0, p.stderr[-1500:]
    p = tf(d, "plan", "-input=false", "-parallelism=1", "-out=plan.bin")
    rec = {"plan_rc": p.returncode, "tail": [l for l in p.stdout.splitlines() if "Plan:" in l or "password" in l or "Error" in l][:8]}
    if (d / "plan.bin").exists():
        j = json.loads(tf(d, "show", "-json", "plan.bin").stdout)
        for rc in j.get("resource_changes", []):
            b, a = rc["change"].get("before") or {}, rc["change"].get("after") or {}
            rec["actions"] = rc["change"]["actions"]; rec["importing"] = bool(rc["change"].get("importing"))
            rec["changed_attrs"] = sorted(k for k in set(b) | set(a) if b.get(k) != a.get(k) and not isinstance(a.get(k), (dict, list)))
        rec["canary_in_plan_json"] = "CanaryPw-0001!" in json.dumps(j) or "placeholder-not-the-real-one" in json.dumps(j)
    res[v] = rec; print(v, json.dumps(rec, indent=1))
srv.terminate()
json.dump(res, open(B / "result.json", "w"), indent=1)
