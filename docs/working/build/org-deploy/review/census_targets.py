"""Targeted census: which output members of selected read operations carry botocore's 'sensitive' trait,
and which have secret/PII-looking member names. Local botocore models only; no network, fake creds."""
import os, re, json, sys
assert os.environ.get("AWS_ACCESS_KEY_ID") == "testing"
import botocore.session
s = botocore.session.get_session()
NAME = re.compile(r"(Password|Secret|Token|PreSharedKey|AuthKey|UserData|PrivateKey|Credential|Environment|Variables|"
                  r"DownloadUrl|PreSignedUrl|PresignedUrl|PhoneNumber|Email|CustomerGatewayConfiguration|HeaderValue|ApiKey|"
                  r"^Id$|ClientSecret|ProviderDetails|Input$|HeaderParameters|StageVariables|Configurations|Parameters$|Definition$)")
def walk(shape, path, seen, sens, named):
    if shape is None: return
    key = (shape.name, shape.type_name)
    if key in seen and shape.type_name in ("structure", "list", "map"): return
    seen = seen | {key}
    t = shape.type_name
    if t == "structure":
        for k, m in shape.members.items():
            p = path + "." + k
            if m.serialization.get("sensitive") or getattr(m, "metadata", {}).get("sensitive"):
                sens.append(p)
            if NAME.search(k): named.append(p)
            walk(m, p, seen, sens, named)
    elif t == "list":
        walk(shape.member, path + "[]", seen, sens, named)
    elif t == "map":
        if shape.value.metadata.get("sensitive"): sens.append(path + "{}")
        walk(shape.value, path + "{}", seen, sens, named)
targets = [("ec2","DescribeVpnConnections"),("directconnect","DescribeVirtualInterfaces"),("cognito-idp","DescribeUserPoolClient"),
           ("cognito-idp","DescribeIdentityProvider"),("cognito-idp","ListUsers"),("appsync","ListApiKeys"),("lambda","ListFunctions"),
           ("lambda","GetFunctionConfiguration"),("ec2","DescribeLaunchTemplateVersions"),("ec2","DescribeSpotFleetRequests"),
           ("ec2","DescribeSpotInstanceRequests"),("autoscaling","DescribeLaunchConfigurations"),("ecs","DescribeTaskDefinition"),
           ("ecs","DescribeTasks"),("codebuild","BatchGetProjects"),("batch","DescribeJobDefinitions"),("apprunner","DescribeService"),
           ("elasticbeanstalk","DescribeConfigurationSettings"),("cloudfront","GetDistributionConfig"),("cloudfront","ListDistributions"),
           ("apigateway","GetStages"),("events","ListTargetsByRule"),("sagemaker","DescribeModel"),("emr","DescribeCluster"),
           ("glue","GetJobs"),("ssm","ListCommands"),("sns","ListEndpointsByPlatformApplication"),("sns","ListSubscriptions"),
           ("identitystore","ListUsers"),("quicksight","DescribeAssetBundleExportJob"),("security-ir","GetCaseAttachmentDownloadUrl"),
           ("sts","AssumeRole"),("cloudformation","DescribeStacks"),("amplify","ListApps"),("dms","DescribeEndpoints"),
           ("account","GetAlternateContact"),("cognito-idp","ListUserImportJobs"),("datapipeline","GetPipelineDefinition")]
out = {}
for svc, op in targets:
    try:
        om = s.get_service_model(svc).operation_model(op)
    except Exception as e:
        out[f"{svc}:{op}"] = {"error": type(e).__name__}; continue
    sens, named = [], []
    walk(om.output_shape, "", frozenset(), sens, named)
    out[f"{svc}:{op}"] = {"sensitive": sens[:8], "named_not_sensitive": [n for n in named if n not in sens][:8]}
print(json.dumps(out, indent=1))
