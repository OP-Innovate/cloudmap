"""E3 prototype of the Phase 6 CI loop (cloudmap repro), fully local:
moto server (fake creds, dead-proxy egress guard) -> seed source account A -> read-only mini scan ->
Config-item-shaped inventory -> static (predicted) ledger -> rewrite map A->B + safety transforms ->
repro HCL (one provider alias per sandbox account, default_tags run-id) -> preflight (two-key check,
plan JSON checks) -> apply saved plan -> rescan B -> ID map from state -> normalise + diff ->
fidelity + ledger reconciliation -> idempotency plan -> destroy + Tagging API sweep.
Usage: motoenv/bin/python roundtrip.py <scratchpad>
"""
import hashlib, json, os, pathlib, re, shutil, socket, subprocess, sys, time

SP = pathlib.Path(sys.argv[1]); B = SP / "build/terraform-repro"; W = B / "e3_roundtrip/work"
sys.path.insert(0, str(B / "e2_hcl"))
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_SESSION_TOKEN="testing",
                  AWS_DEFAULT_REGION="us-east-1", AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null",
                  HOME=str(B / "home"), MOTO_IAM_LOAD_MANAGED_POLICIES="true", NO_PROXY="")
import boto3
from botocore.config import Config
from moto.server import ThreadedMotoServer
from minihcl import Attr, Block, JsonEncode, Raw, Ref, Tmpl, render_file

A, BB, OUTSIDE, REGION = "111111111111", "222222222222", "999999999999", "us-east-1"
RUN = "r" + hashlib.sha256(b"demo-run-1").hexdigest()[:6]
TF = str(SP / "bin/terraform")
W.parent.mkdir(parents=True, exist_ok=True)
s = socket.socket(); s.bind(("127.0.0.1", 0)); PORT = s.getsockname()[1]; s.close()
EP = f"http://127.0.0.1:{PORT}"
CA = str(pathlib.Path(__import__("moto").__file__).parent / "moto_proxy/ca.crt")
PROXY = f"http://127.0.0.1:{PORT}"
proxy_proc = subprocess.Popen([str(pathlib.Path(sys.executable).parent / "moto_proxy"), "-H", "127.0.0.1", "-p", str(PORT)],
                              stdout=open(W.parent / "moto_proxy.log", "w"), stderr=subprocess.STDOUT, env={**os.environ, "HTTPS_PROXY": "", "HTTP_PROXY": ""})
for _ in range(100):
    try: socket.create_connection(("127.0.0.1", PORT), 0.2).close(); break
    except OSError: time.sleep(0.1)
class _Srv:
    def stop(self): proxy_proc.terminate()
srv = _Srv()
log = lambda *a: print(*a, flush=True)
CFG = Config(retries={"max_attempts": 1}, proxies={"https": PROXY, "http": PROXY})

def session_for(acct, role="cloudmap-seed"):
    sts = boto3.client("sts", region_name=REGION, config=CFG, verify=CA)
    c = sts.assume_role(RoleArn=f"arn:aws:iam::{acct}:role/{role}", RoleSessionName="cloudmap-session", SourceIdentity=f"cloudmap-{role}")["Credentials"]
    return boto3.Session(aws_access_key_id=c["AccessKeyId"], aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"], region_name=REGION)

# ------------------------------------------------------------------ 1. seed the source account (ClickOps stand-in)
src = session_for(A)
ec2 = src.client("ec2", config=CFG, verify=CA); iam = src.client("iam", config=CFG, verify=CA); s3 = src.client("s3", config=CFG, verify=CA)
vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": "prod"}]}])["Vpc"]["VpcId"]
ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
sub = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24", AvailabilityZone="us-east-1a",
                        TagSpecifications=[{"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": "app-a"}]}])["Subnet"]["SubnetId"]
sg = ec2.create_security_group(GroupName="web", Description="web tier", VpcId=vpc)["GroupId"]
ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[
    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8", "Description": "corp"}]},
    {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
trust = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"},
    {"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OUTSIDE}:root"}, "Action": "sts:AssumeRole"}]}
iam.create_role(RoleName="app", Path="/svc/", AssumeRolePolicyDocument=json.dumps(trust), MaxSessionDuration=7200, Description="app role",
                Tags=[{"Key": "env", "Value": "prod"}])
iam.put_role_policy(RoleName="app", PolicyName="q", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::acme-prod-logs/*"}]}))
iam.attach_role_policy(RoleName="app", PolicyArn="arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess")
s3.create_bucket(Bucket="acme-prod-logs")
s3.put_bucket_versioning(Bucket="acme-prod-logs", VersioningConfiguration={"Status": "Enabled"})
s3.put_public_access_block(Bucket="acme-prod-logs", PublicAccessBlockConfiguration={"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
s3.put_bucket_policy(Bucket="acme-prod-logs", Policy=json.dumps({"Version": "2012-10-17", "Statement": [
    {"Sid": "AppWrite", "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{A}:role/svc/app"}, "Action": "s3:PutObject", "Resource": "arn:aws:s3:::acme-prod-logs/*"}]}))
s3.put_bucket_tagging(Bucket="acme-prod-logs", Tagging={"TagSet": [{"Key": "env", "Value": "prod"}]})
# the sandbox owner (not cloudmap) puts the in-account marker: key 2 of the two-key check
sbx_owner = session_for(BB, "sandbox-admin")
sbx_owner.client("ssm", config=CFG, verify=CA).put_parameter(Name="/cloudmap/sandbox", Value="true", Type="String")
log("seeded source", A, "vpc", vpc, "subnet", sub, "sg", sg)

# ------------------------------------------------------------------ 2. read-only mini scanner (allowlist guard before signing)
ALLOW = {"ec2": {"DescribeVpcs", "DescribeVpcAttribute", "DescribeSubnets", "DescribeSecurityGroups", "DescribeSecurityGroupRules", "DescribeAvailabilityZones"},
         "iam": {"ListRoles", "GetRole", "ListRolePolicies", "GetRolePolicy", "ListAttachedRolePolicies"},
         "s3": {"ListBuckets", "GetBucketVersioning", "GetPublicAccessBlock", "GetBucketPolicy", "GetBucketTagging", "GetBucketLocation"},
         "sts": {"GetCallerIdentity"}}
class Blocked(Exception): pass
calls = []
def guard(model, params, **kw):
    svc = model.service_model.service_name
    if model.name not in ALLOW.get(svc, ()):
        raise Blocked(f"{svc}:{model.name} is not in the collector manifest")
    calls.append(f"{svc}:{model.name}")

def scan(sess):
    sess.events.register("before-call.*.*", guard)
    cl = lambda n: sess.client(n, config=CFG, verify=CA)
    e, i, s_ = cl("ec2"), cl("iam"), cl("s3")
    acct = cl("sts").get_caller_identity()["Account"]
    inv = []
    def row(t, ident, region, conf, supp=None):
        inv.append({"uid": f"{t}|aws|{acct}|{region}|{ident}", "type": t, "account": acct, "region": region, "id": ident, "configuration": conf, "supplementary": supp or {}})
    azs = {z["ZoneName"]: z["ZoneId"] for z in e.describe_availability_zones()["AvailabilityZones"]}
    for v in e.describe_vpcs()["Vpcs"]:
        supp = {}
        for a_ in ("enableDnsSupport", "enableDnsHostnames"):
            try:
                r = e.describe_vpc_attribute(VpcId=v["VpcId"], Attribute=a_)
                key = a_[0].upper() + a_[1:]
                supp[key] = {"status": "ok", "value": r[key]["Value"]}
            except Exception as ex:
                supp[a_[0].upper() + a_[1:]] = {"status": "error", "error": type(ex).__name__}
        row("AWS::EC2::VPC", v["VpcId"], REGION, v, supp)
    for sn in e.describe_subnets()["Subnets"]:
        sn = dict(sn); sn.setdefault("AvailabilityZoneId", azs.get(sn["AvailabilityZone"]))
        row("AWS::EC2::Subnet", sn["SubnetId"], REGION, sn)
    rules = e.describe_security_group_rules()["SecurityGroupRules"]
    for g in e.describe_security_groups()["SecurityGroups"]:
        g = dict(g); g["SecurityGroupRules"] = sorted([r for r in rules if r["GroupId"] == g["GroupId"]], key=lambda r: (r["IsEgress"], r.get("FromPort", -1), r.get("CidrIpv4", "")))
        row("AWS::EC2::SecurityGroup", g["GroupId"], REGION, g)
    for r in i.list_roles()["Roles"]:
        if r["RoleName"].startswith(("cloudmap-", "sandbox-")): continue      # scanner/sandbox plumbing is excluded by name
        rr = dict(i.get_role(RoleName=r["RoleName"])["Role"])
        rr["RolePolicyList"] = [{"PolicyName": n, "PolicyDocument": i.get_role_policy(RoleName=r["RoleName"], PolicyName=n)["PolicyDocument"]}
                                for n in i.list_role_policies(RoleName=r["RoleName"])["PolicyNames"]]
        rr["AttachedManagedPolicies"] = i.list_attached_role_policies(RoleName=r["RoleName"])["AttachedPolicies"]
        row("AWS::IAM::Role", rr["RoleId"], "global", rr)
    for b in s_.list_buckets()["Buckets"]:
        n = b["Name"]; supp = {}
        for key, fn, pick in (("BucketVersioning", s_.get_bucket_versioning, lambda r: {"Status": r.get("Status")}),
                              ("PublicAccessBlockConfiguration", s_.get_public_access_block, lambda r: r["PublicAccessBlockConfiguration"]),
                              ("BucketPolicy", s_.get_bucket_policy, lambda r: json.loads(r["Policy"])),
                              ("Tags", s_.get_bucket_tagging, lambda r: r["TagSet"])):
            try: supp[key] = {"status": "ok", "value": pick(fn(Bucket=n))}
            except s_.exceptions.ClientError as ex:
                code = ex.response["Error"]["Code"]
                supp[key] = {"status": "absent" if code.startswith("NoSuch") else "error", "error": code}
        row("AWS::S3::Bucket", n, REGION, {"Name": n, "CreationDate": b["CreationDate"].isoformat()}, supp)
    return json.loads(json.dumps(inv, default=str))

inv_a = scan(session_for(A, "cloudmap-readonly"))
log("scanned A:", len(inv_a), "resources,", len(calls), "calls, all allowlisted")
try:
    session_for(A, "cloudmap-readonly").events  # a write attempt through the guarded session must fail before signing
    gs = session_for(A, "cloudmap-readonly"); gs.events.register("before-call.*.*", guard)
    gs.client("ec2", config=CFG, verify=CA).create_vpc(CidrBlock="10.9.0.0/16"); log("GUARD FAILED")
except Blocked as ex:
    log("guard ok:", ex)

# ------------------------------------------------------------------ 3. mapping + predicted ledger + rewrite + safety transforms
def slug(x): x = re.sub(r"[^a-z0-9]+", "_", x.lower()).strip("_")[:40] or "r"; return x if x[0].isalpha() else "r_" + x
def name(u, hint, part=""): return f"{slug(hint)}{'_' + slug(part) if part else ''}_{hashlib.sha256((u + '#' + part).encode()).hexdigest()[:6]}"
ALIAS = f"sbx_{BB}"
ledger, blocks, index, addr_of = [], [], {}, {}
def gap(r, ptr, cls, fill, sev, reason, tier): ledger.append(dict(uid=r["uid"], pointer=ptr, gap_class=cls, fill=fill, severity=sev, expressibility=tier, status="predicted", reason=reason))
def rw(v):        # rewrite map, applied to values (never to rendered text)
    if isinstance(v, str):
        v = v.replace(f"arn:aws:iam::{A}:", f"arn:aws:iam::{BB}:")
        return BUCKETS.get(v, v) if v in BUCKETS else re.sub(r"arn:aws:s3:::([a-z0-9.-]+)", lambda m: "arn:aws:s3:::" + BUCKETS.get(m.group(1), m.group(1)), v)
    if isinstance(v, list): return [rw(x) for x in v]
    if isinstance(v, dict): return {k: rw(x) for k, x in v.items()}
    return v
BUCKETS = {r["id"]: f"{r['id']}-{RUN}" for r in inv_a if r["type"] == "AWS::S3::Bucket"}
def add(r, t, nm, body, publish=None, part=""):
    addr = f"{t}.{nm}"; addr_of[(r["uid"], part)] = addr
    blocks.append(Block("resource", (t, nm), [Attr("provider", Raw(f"aws.{ALIAS}"))] + body, lead_comments=(f"src:{hashlib.sha256(r['uid'].encode()).hexdigest()[:10]}" + (f" #{part}" if part else ""),)))
    for attr, lit in (publish or {}).items(): index[lit] = (addr, attr)
    return addr
def tagmap(lst): return {t["Key"]: t["Value"] for t in sorted(lst or [], key=lambda t: t["Key"])}
for r in sorted(inv_a, key=lambda r: r["uid"]):
    c, su = r["configuration"], r["supplementary"]
    if r["type"] == "AWS::EC2::VPC":
        if c.get("IsDefault"):
            gap(r, "/", "default_adoption", "terraform", "cosmetic", "default VPC: adopted in the target with aws_default_vpc, not created", "expressible"); continue
        body = [Attr("cidr_block", c["CidrBlock"]), Attr("instance_tenancy", c["InstanceTenancy"])]
        for k, a_ in (("EnableDnsSupport", "enable_dns_support"), ("EnableDnsHostnames", "enable_dns_hostnames")):
            if su.get(k, {}).get("status") == "ok": body.append(Attr(a_, su[k]["value"]))
            else: gap(r, f"/supplementary/{k}", "capture_gap", "manual", "functional", "attribute unreadable at scan time", "partial")
        if c.get("Tags"): body.append(Attr("tags", tagmap(c["Tags"])))
        add(r, "aws_vpc", name(r["uid"], tagmap(c.get("Tags")).get("Name", r["id"])), body, {c["VpcId"]: None} and {"id": c["VpcId"]})
    elif r["type"] == "AWS::EC2::Subnet":
        if c.get("DefaultForAz"): continue
        body = [Attr("vpc_id", c["VpcId"]), Attr("cidr_block", c["CidrBlock"]), Attr("availability_zone_id", c["AvailabilityZoneId"]),
                Attr("map_public_ip_on_launch", c.get("MapPublicIpOnLaunch", False))]
        if c.get("Tags"): body.append(Attr("tags", tagmap(c["Tags"])))
        add(r, "aws_subnet", name(r["uid"], tagmap(c.get("Tags")).get("Name", r["id"])), body, {"id": c["SubnetId"]})
    elif r["type"] == "AWS::EC2::SecurityGroup":
        if c["GroupName"] == "default":
            gap(r, "/", "default_adoption", "terraform", "security", "default SG: adopted with aws_default_security_group (inline rules) in the target", "expressible"); continue
        sga = add(r, "aws_security_group", name(r["uid"], c["GroupName"]), [Attr("name", c["GroupName"]), Attr("description", c["Description"]), Attr("vpc_id", c["VpcId"])], {"id": c["GroupId"]})
        for rule in c["SecurityGroupRules"]:
            part = f"{'eg' if rule['IsEgress'] else 'in'}_{rule.get('IpProtocol')}_{rule.get('FromPort')}_{rule.get('CidrIpv4') or rule.get('ReferencedGroupInfo', {}).get('GroupId')}"
            if not rule["IsEgress"] and rule.get("CidrIpv4") == "0.0.0.0/0":
                gap(r, f"/configuration/SecurityGroupRules/{part}", "intentional_deviation", "not_reproduced", "security", "safety transform: public ingress is not rebuilt in the sandbox", "partial")
                continue
            t = "aws_vpc_security_group_egress_rule" if rule["IsEgress"] else "aws_vpc_security_group_ingress_rule"
            body = [Attr("security_group_id", Ref(sga, "id")), Attr("ip_protocol", rule["IpProtocol"])]
            if rule["IpProtocol"] != "-1": body += [Attr("from_port", rule["FromPort"]), Attr("to_port", rule["ToPort"])]
            if rule.get("CidrIpv4"): body.append(Attr("cidr_ipv4", rule["CidrIpv4"]))
            if rule.get("Description"): body.append(Attr("description", rule["Description"]))
            add(r, t, name(r["uid"], c["GroupName"], part), body, part=part)
    elif r["type"] == "AWS::IAM::Role":
        doc = c["AssumeRolePolicyDocument"]
        if isinstance(doc, str): doc = json.loads(doc)
        kept = []
        for st in doc["Statement"]:
            pr = json.dumps(st.get("Principal", {}))
            foreign = [x for x in re.findall(r"\b(\d{12})\b", pr) if x not in (A,)]
            if foreign:
                gap(r, "/configuration/AssumeRolePolicyDocument/Statement/" + hashlib.sha256(json.dumps(st, sort_keys=True).encode()).hexdigest()[:8],
                    "intentional_deviation", "not_reproduced", "security", f"safety transform: trust of outside account {foreign[0]} is neutralised", "partial")
            else: kept.append(st)
        body = [Attr("name", c["RoleName"]), Attr("path", c["Path"]), Attr("description", c.get("Description", "")), Attr("max_session_duration", c["MaxSessionDuration"]),
                Attr("assume_role_policy", JsonEncode(rw({"Version": doc["Version"], "Statement": kept})))]
        if c.get("Tags"): body.append(Attr("tags", tagmap(c["Tags"])))
        ra = add(r, "aws_iam_role", name(r["uid"], c["RoleName"]), body, {"arn": rw(c["Arn"]), "name": c["RoleName"]})
        for p in c["RolePolicyList"]:
            d = p["PolicyDocument"]; d = json.loads(d) if isinstance(d, str) else d
            add(r, "aws_iam_role_policy", name(r["uid"], c["RoleName"], p["PolicyName"]), [Attr("role", Ref(ra, "name")), Attr("name", p["PolicyName"]), Attr("policy", JsonEncode(rw(d)))], part="inline:" + p["PolicyName"])
        for p in c["AttachedManagedPolicies"]:
            add(r, "aws_iam_role_policy_attachment", name(r["uid"], c["RoleName"], p["PolicyName"]), [Attr("role", Ref(ra, "name")), Attr("policy_arn", p["PolicyArn"])], part="attach:" + p["PolicyName"])
    elif r["type"] == "AWS::S3::Bucket":
        nb = BUCKETS[r["id"]]
        gap(r, "/configuration/Name", "global_name", "rewrite", "cosmetic", f"bucket names are global: renamed to {nb} (on AWS: account-regional namespace)", "partial")
        body = [Attr("bucket", nb), Attr("force_destroy", True)]
        if su.get("Tags", {}).get("status") == "ok": body.append(Attr("tags", tagmap(su["Tags"]["value"])))
        ba = add(r, "aws_s3_bucket", name(r["uid"], r["id"]), body, {"id": nb, "arn": f"arn:aws:s3:::{nb}"})
        if su.get("BucketVersioning", {}).get("status") == "ok" and su["BucketVersioning"]["value"].get("Status"):
            add(r, "aws_s3_bucket_versioning", name(r["uid"], r["id"], "versioning"), [Attr("bucket", Ref(ba, "id")), Block("versioning_configuration", (), [Attr("status", su["BucketVersioning"]["value"]["Status"])])], part="versioning")
        if su.get("PublicAccessBlockConfiguration", {}).get("status") == "ok":
            v = su["PublicAccessBlockConfiguration"]["value"]
            add(r, "aws_s3_bucket_public_access_block", name(r["uid"], r["id"], "pab"), [Attr("bucket", Ref(ba, "id"))] + [Attr(k2, v[k1]) for k1, k2 in
                (("BlockPublicAcls", "block_public_acls"), ("BlockPublicPolicy", "block_public_policy"), ("IgnorePublicAcls", "ignore_public_acls"), ("RestrictPublicBuckets", "restrict_public_buckets"))], part="pab")
        if su.get("BucketPolicy", {}).get("status") == "ok":
            add(r, "aws_s3_bucket_policy", name(r["uid"], r["id"], "policy"), [Attr("bucket", Ref(ba, "id")), Attr("policy", JsonEncode(rw(su["BucketPolicy"]["value"])))], part="policy")

# literal -> reference (exact match; inside policies ARN-prefix match)
def resolve(v, in_policy=False):
    if isinstance(v, str):
        if v in index: return Ref(*index[v])
        if in_policy:
            for lit, (addr, attr) in sorted(index.items()):
                if lit.startswith("arn:") and v.startswith(lit + "/"): return Tmpl((Ref(addr, attr), v[len(lit):]))
        return v
    if isinstance(v, list): return [resolve(x, in_policy) for x in v]
    if isinstance(v, dict): return {k: resolve(x, in_policy) for k, x in v.items()}
    if isinstance(v, JsonEncode): return JsonEncode(resolve(v.value, True))
    return v
for b in blocks:
    own = f"{b.labels[0]}.{b.labels[1]}"
    for it in b.body:
        if isinstance(it, Attr) and (it.name in ("vpc_id", "bucket", "role") or isinstance(it.value, JsonEncode)) and not isinstance(it.value, Ref):
            nv = resolve(it.value)
            # never let a block reference itself (its own published identity): that is a cycle
            if isinstance(nv, Ref) and nv.address == own: continue
            it.value = nv

# ------------------------------------------------------------------ 4. render the repro root module
if W.exists(): shutil.rmtree(W)
W.mkdir(parents=True)
hdr = (f"Generated by `cloudmap repro plan` run {RUN} - sandbox only", f"sandbox {BB}; every resource names its provider alias; source handles resolve in the run journal")
prov = Block("provider", ("aws",), [Attr("alias", ALIAS), Attr("region", REGION), Attr("allowed_account_ids", [BB]),
       Attr("access_key", "testing"), Attr("secret_key", "testing"), Attr("skip_credentials_validation", True), Attr("skip_metadata_api_check", True),
       Attr("max_retries", 8),
       Block("assume_role", (), [Attr("role_arn", f"arn:aws:iam::{BB}:role/cloudmap-repro-writer"), Attr("session_name", f"cloudmap-repro-{RUN}"), Attr("source_identity", f"cloudmap-repro-{RUN}")]),
       Block("default_tags", (), [Attr("tags", {"cloudmap:run-id": RUN, "cloudmap:repro": "true"})]),
       ])
(W / "versions.tf").write_text(render_file([Block("terraform", (), [Attr("required_version", ">= 1.12.0"), Block("required_providers", (), [Attr("aws", {"source": "hashicorp/aws", "version": "6.73.0"})])])], hdr))
(W / "providers.tf").write_text(render_file([prov], hdr))
(W / "main.tf").write_text(render_file(sorted(blocks, key=lambda b: b.labels), hdr))
rendered = "".join(p.read_text() for p in sorted(W.glob("*.tf")))
leaks = sorted(set(re.findall(rf"\b{A}\b", rendered)))
log("rendered", len(blocks), "resources; source-account leaks in HCL:", leaks or "none")
assert not leaks

def tf(*args, check=True):
    env = {"PATH": "/usr/bin:/bin", "HOME": str(B / "home"), "TF_CLI_CONFIG_FILE": str(B / "tf.rc"), "TF_IN_AUTOMATION": "1", "TF_INPUT": "0",
           "CHECKPOINT_DISABLE": "1", "AWS_CONFIG_FILE": "/dev/null", "AWS_SHARED_CREDENTIALS_FILE": "/dev/null", "AWS_EC2_METADATA_DISABLED": "true",
           "HTTPS_PROXY": PROXY, "HTTP_PROXY": PROXY, "NO_PROXY": "", "SSL_CERT_FILE": CA}
    p = subprocess.run([TF, *args, "-no-color"], cwd=W, capture_output=True, text=True, env=env)
    if check and p.returncode not in (0, 2):
        log(p.stdout[-3000:], p.stderr[-3000:]); raise SystemExit(f"terraform {args[0]} failed")
    return p

# ------------------------------------------------------------------ 5. preflight: writes nothing
pre = {}
sbx = session_for(BB, "cloudmap-repro-writer")
pre["caller_account"] = sbx.client("sts", config=CFG, verify=CA).get_caller_identity()["Account"]
pre["marker"] = sbx.client("ssm", config=CFG, verify=CA).get_parameter(Name="/cloudmap/sandbox")["Parameter"]["Value"]
src_accounts = {r["account"] for r in inv_a} | set(re.findall(r"\b\d{12}\b", json.dumps(inv_a)))
pre["allowlisted"] = BB in {"222222222222"}
pre["target_not_in_source"] = BB not in src_accounts
pre["typed_confirmation"] = (BB == "222222222222")      # stands in for the operator typing the account ID
ok = pre["caller_account"] == BB and pre["marker"] == "true" and pre["allowlisted"] and pre["target_not_in_source"] and pre["typed_confirmation"]
log("preflight:", pre, "->", "PASS" if ok else "FAIL"); assert ok
tf("init", "-backend=false", "-input=false")
tf("fmt", "-check")
v = json.loads(tf("validate", "-json").stdout); assert v["valid"], v
tf("plan", "-input=false", "-parallelism=1", "-out=plan.bin")
plan = json.loads(tf("show", "-json", "plan.bin").stdout)
acts = {tuple(rc["change"]["actions"]) for rc in plan["resource_changes"]}
keys = {res["provider_config_key"] for res in plan["configuration"]["root_module"]["resources"]}
pcfg = plan["configuration"]["provider_config"]
log("plan actions:", acts, "provider keys:", keys, "configs:", sorted(pcfg))
assert acts == {("create",)} and keys == {f"aws.{ALIAS}"}
plan_hash = hashlib.sha256((W / "plan.bin").read_bytes()).hexdigest()

# ------------------------------------------------------------------ 6. apply the saved plan (no re-plan)
t0 = time.time(); p = tf("apply", "-input=false", "-parallelism=1", "plan.bin"); log("apply rc", p.returncode, f"{time.time() - t0:.1f}s", p.stdout.strip().splitlines()[-1])

# ------------------------------------------------------------------ 7. rescan the sandbox with the same collectors
calls.clear()
inv_b = scan(session_for(BB, "cloudmap-readonly"))
log("scanned B:", len(inv_b), "resources")

# ------------------------------------------------------------------ 8. ID map from state, normalise, diff
state = json.loads(tf("show", "-json").stdout)
st = {r["address"]: r["values"] for r in state["values"]["root_module"]["resources"]}
idmap = {}
for (u, part), addr in addr_of.items():
    vals = st.get(addr, {})
    idmap[(u, part)] = vals.get("id")
src_to_tgt = {}
for r in inv_a:
    tgt = idmap.get((r["uid"], ""))
    if tgt: src_to_tgt[r["id"]] = tgt
# bucket renames are applied by rw(); adding them here too would rewrite twice
VOLATILE = {"OwnerId", "CreateDate", "CreationDate", "RoleId", "Arn", "State", "DhcpOptionsId", "CidrBlockAssociationSet", "Ipv6CidrBlockAssociationSet",
            "SecurityGroupRuleId", "GroupOwnerId", "SecurityGroupRuleArn", "AvailableIpAddressCount", "SubnetArn", "RoleLastUsed", "VpcId", "GroupId", "SubnetId",
            "AvailabilityZone", "Tags", "IsDefault", "DefaultForAz", "AssignIpv6AddressOnCreation", "MapCustomerOwnedIpOnLaunch", "EnableDns64",
            "Ipv6Native", "PrivateDnsNameOptionsOnLaunch", "EnableLniAtDeviceIndex", "NetworkBorderGroup", "BlockPublicAccessStates"}
ARN = re.compile(r"arn:(aws[\w-]*):([a-z0-9-]*):([a-z0-9-]*):(\d{12})?:")
ACCT_MAP = {A: BB}
def arn_rw(x):      # ARN-aware rewrite: account field only, any service
    return ARN.sub(lambda m: f"arn:{m.group(1)}:{m.group(2)}:{m.group(3)}:{ACCT_MAP.get(m.group(4) or '', m.group(4) or '')}:", x)
def semkey(k, e):
    """Semantic key for set-like lists: a changed element diffs field by field, a removed one diffs once."""
    if k in ("SecurityGroupRules",):
        return "|".join(str(e.get(f)) for f in ("IsEgress", "IpProtocol", "FromPort", "ToPort", "CidrIpv4", "CidrIpv6", "PrefixListId", "ReferencedGroupInfo"))
    if k in ("IpPermissions", "IpPermissionsEgress"):
        return "|".join(str(e.get(f)) for f in ("IpProtocol", "FromPort", "ToPort"))
    if k == "Statement":
        return e.get("Sid") or hashlib.sha256(json.dumps(e, sort_keys=True).encode()).hexdigest()[:10]
    if k in ("IpRanges",): return e.get("CidrIp")
    return hashlib.sha256(json.dumps(e, sort_keys=True, default=str).encode()).hexdigest()[:10]
TOKEN = re.compile(r"[A-Za-z0-9._-]+")
def norm(o, k=None, side="src"):
    """Asymmetric on purpose: only the source is rewritten (once, token-exact); the target is only canonicalised."""
    if isinstance(o, dict): return {kk: norm(v, kk, side) for kk, v in sorted(o.items()) if kk not in VOLATILE and not kk.startswith("cloudmap")}
    if isinstance(o, list):
        if o and all(isinstance(x, dict) for x in o):
            items = [norm(x, None, side) for x in o]          # normalise first, then key
            return {semkey(k, x): x for x in items}
        return sorted((norm(v, None, side) for v in o), key=lambda y: json.dumps(y, sort_keys=True))
    if isinstance(o, str) and side == "src":
        o = arn_rw(rw(o))
        return TOKEN.sub(lambda m: src_to_tgt.get(m.group(0), m.group(0)), o)
    return o
EMULATOR_BLIND = {("AWS::S3::Bucket", "/tags/")}    # moto 5.2.5 does not round-trip S3 Control bucket tags (provider >= 6.23 uses them)
def tags_of(r):
    t = r["configuration"].get("Tags") or (r["supplementary"].get("Tags", {}).get("value") if r["supplementary"].get("Tags", {}).get("status") == "ok" else None) or []
    return {x["Key"]: x["Value"] for x in t if not x["Key"].startswith("cloudmap:")}
def leaves(o, p=""):
    if isinstance(o, dict) and o:
        for k, v in o.items(): yield from leaves(v, f"{p}/{k}")
    elif isinstance(o, list) and o:
        for i, v in enumerate(o): yield from leaves(v, f"{p}/{i}")
    else: yield p, o
tgt_by_id = {r["id"]: r for r in inv_b}
SECURITY = ("AssumeRolePolicyDocument", "PolicyDocument", "BucketPolicy", "PublicAccessBlock", "SecurityGroupRules", "IpPermissions", "AttachedManagedPolicies")
stats = dict(fields=0, match=0, w=0.0, wmatch=0.0); diffs = []; covered = 0; reproducible = 0
for r in sorted(inv_a, key=lambda r: r["uid"]):
    if r["type"] in ("AWS::EC2::VPC", "AWS::EC2::SecurityGroup", "AWS::EC2::Subnet") and (r["configuration"].get("IsDefault") or r["configuration"].get("GroupName") == "default" or r["configuration"].get("DefaultForAz")):
        # default objects: compare against the target account's own default objects is out of scope for this prototype
        continue
    reproducible += 1
    tid = src_to_tgt.get(r["id"]) or (r["id"] if r["type"] == "AWS::IAM::Role" else None)
    t = tgt_by_id.get(tid) if r["type"] != "AWS::IAM::Role" else next((x for x in inv_b if x["type"] == r["type"] and x["configuration"]["RoleName"] == r["configuration"]["RoleName"]), None)
    if not t: diffs.append((r["uid"], "/", "missing in sandbox", None)); continue
    covered += 1
    sa, ta = dict(leaves(norm({"c": r["configuration"], "s": r["supplementary"]}, side="src"))), dict(leaves(norm({"c": t["configuration"], "s": t["supplementary"]}, side="tgt")))
    sa.update({f"/tags/{k}": v for k, v in tags_of(r).items()}); ta.update({f"/tags/{k}": v for k, v in tags_of(t).items()})
    for pth in sorted(set(sa) | set(ta)):
        w = 5.0 if any(x in pth for x in SECURITY) else 1.0
        stats["fields"] += 1; stats["w"] += w
        if any(r["type"] == t_ and pth.startswith(p_) for t_, p_ in EMULATOR_BLIND):
            stats["fields"] -= 1; stats["w"] -= w; stats.setdefault("unverifiable", 0); stats["unverifiable"] += 1; continue
        if sa.get(pth) == ta.get(pth): stats["match"] += 1; stats["wmatch"] += w
        else: diffs.append((r["uid"], pth, sa.get(pth, "<absent>"), ta.get(pth, "<absent>")))
# reconcile diffs with ledger entries
def explained(d):
    u, pth = d[0], d[1]
    for e in ledger:
        if e["uid"] != u: continue
        if e["gap_class"] == "intentional_deviation" and ("SecurityGroupRules" in pth or "AssumeRolePolicyDocument" in pth or "IpPermissions" in pth): return e
        if e["gap_class"] == "global_name" and (pth.endswith("/Name") or "Bucket" in pth): return e
    return None
def rewrite_confirmed(e):
    # a rewrite entry is confirmed when the target holds exactly rewrite(source): the normalised diff is then empty
    return e["gap_class"] == "global_name" and not any(d[0] == e["uid"] and d[1].endswith("/Name") for d in diffs)
def _unused():
    return None
unexplained = [d for d in diffs if not explained(d)]
for e in ledger:
    hit = any(explained(d) is e for d in diffs)
    e["status"] = "confirmed" if (hit or rewrite_confirmed(e)) else ("unverifiable" if e["gap_class"] in ("default_adoption",) else "refuted")
log(f"resource coverage {covered}/{reproducible}; field fidelity {stats['match']}/{stats['fields']} = {stats['match']/max(1,stats['fields']):.3f}; "
    f"security-weighted {stats['wmatch']/max(1,stats['w']):.3f}; unverifiable (emulator-blind) {stats.get('unverifiable',0)}")
log("ledger:", [(e['gap_class'], e['status']) for e in ledger])
for d in diffs: log("  DIFF", "explained" if explained(d) else "UNEXPLAINED", d[0].split('|')[0], d[1], "|", str(d[2])[:70], "->", str(d[3])[:70])

# ------------------------------------------------------------------ 9. idempotency: a second plan must be empty
p2 = tf("plan", "-input=false", "-parallelism=1", "-detailed-exitcode", check=False)
log("second plan exit code:", p2.returncode, "(0 = no changes)")
if p2.returncode == 2:
    for line in p2.stdout.splitlines():
        if line.strip().startswith(("~", "+", "-", "#")) and "will be" in line or line.strip().startswith(("~ ", "- ", "+ ")): log("   ", line.rstrip()[:150])

# ------------------------------------------------------------------ 10. destroy + Tagging API sweep for the run ID
p3 = tf("destroy", "-auto-approve", "-input=false", "-parallelism=1"); log("destroy:", p3.stdout.strip().splitlines()[-1])
tag = sbx.client("resourcegroupstaggingapi", config=CFG, verify=CA)
left = tag.get_resources(TagFilters=[{"Key": "cloudmap:run-id", "Values": [RUN]}])["ResourceTagMappingList"]
inv_c = scan(session_for(BB, "cloudmap-readonly"))
left_scan = [r["uid"] for r in inv_c if r["type"] in ("AWS::IAM::Role", "AWS::S3::Bucket") or (r["type"] == "AWS::EC2::VPC" and not r["configuration"].get("IsDefault"))]
log("tagging sweep leftovers:", [x["ResourceARN"] for x in left], "| final rescan non-default leftovers:", left_scan)
json.dump({"run": RUN, "preflight": pre, "plan_sha256": plan_hash, "ledger": ledger, "unexplained": [list(map(str, d)) for d in unexplained],
           "fidelity": {"resource_coverage": [covered, reproducible], "field": [stats["match"], stats["fields"]], "security_weighted": round(stats["wmatch"] / max(1, stats["w"]), 4)},
           "second_plan_exit": p2.returncode}, open(B / "e3_roundtrip/result.json", "w"), indent=1, default=str)
srv.stop()
