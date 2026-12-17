"""Review experiment R2: are moto resource IDs reproducible across processes when mock_random is seeded?"""
import os, sys, json
for k in list(os.environ):
    if k.startswith("AWS_"): del os.environ[k]
here = os.path.dirname(os.path.abspath(__file__))
os.environ.update(AWS_ACCESS_KEY_ID="testing", AWS_SECRET_ACCESS_KEY="testing", AWS_DEFAULT_REGION="us-east-1",
                  AWS_CONFIG_FILE="/dev/null", AWS_SHARED_CREDENTIALS_FILE="/dev/null", AWS_EC2_METADATA_DISABLED="true",
                  MOTO_EC2_LOAD_DEFAULT_AMIS="false", HOME=os.path.join(here, "home"))
import boto3
from moto import mock_aws
from moto.moto_api._internal import mock_random
seed = int(sys.argv[1]) if len(sys.argv) > 1 else None
with mock_aws():
    if seed is not None:
        mock_random.seed(seed)
    org = boto3.client("organizations", region_name="us-east-1")
    o = org.create_organization(FeatureSet="ALL")["Organization"]["Id"]
    acct = org.create_account(Email="a@example.com", AccountName="a")["CreateAccountStatus"]["AccountId"]
    ec2 = boto3.client("ec2", region_name="us-east-1")
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    sg = ec2.create_security_group(GroupName="g", Description="d", VpcId=vpc)["GroupId"]
print(json.dumps({"seed": seed, "org": o, "acct": acct, "vpc": vpc, "sg": sg}))
