"""Census of botocore 'sensitive' trait on OUTPUT shapes of read operations (local models only)."""
import botocore.session, sys, re
s = botocore.session.get_session()
loader = s.get_component('data_loader')
services = s.get_available_services()
READ = re.compile(r'^(Describe|Get|List|BatchGet|Lookup|Search|Scan|Query|Select)')
tot_ops = tot_sens_ops = 0
samples = {}
def walk(shape, path, seen, out):
    if shape is None or shape.name in seen and shape.type_name in ('structure','list','map'):
        return
    seen = seen | {shape.name}
    if shape.serialization.get('sensitive') or shape.metadata.get('sensitive'):
        out.append(path); return
    t = shape.type_name
    if t == 'structure':
        for k, m in shape.members.items():
            if m.metadata.get('sensitive'):
                out.append(path + '/' + k); continue
            walk(m, path + '/' + k, seen, out)
    elif t == 'list':
        walk(shape.member, path + '/*', seen, out)
    elif t == 'map':
        if shape.value.metadata.get('sensitive'):
            out.append(path + '/{*}'); return
        walk(shape.value, path + '/{*}', seen, out)
for svc in services:
    try:
        m = s.get_service_model(svc)
    except Exception as e:
        continue
    for op in m.operation_names:
        if not READ.match(op):
            continue
        tot_ops += 1
        om = m.operation_model(op)
        out = []
        walk(om.output_shape, '', frozenset(), out)
        if out:
            tot_sens_ops += 1
            samples[f'{svc}:{op}'] = out[:4]
print('services', len(services), 'read ops', tot_ops, 'read ops with sensitive output paths', tot_sens_ops)
for k in ['lambda:GetFunctionConfiguration','lambda:ListFunctions','ec2:DescribeLaunchTemplateVersions','ecs:DescribeTaskDefinition',
          'cloudformation:DescribeStacks','codebuild:BatchGetProjects','glue:GetConnections','ssm:GetParameters','iam:GetAccountAuthorizationDetails',
          'rds:DescribeDBInstances','ec2:DescribeVpnConnections','sns:ListSubscriptions','organizations:ListAccounts','apigateway:GetStages',
          'secretsmanager:ListSecrets','ec2:DescribeInstanceAttribute','batch:DescribeJobDefinitions','sagemaker:DescribeTrainingJob','amplify:ListApps',
          'appsync:ListDataSources','dms:DescribeEndpoints','emr:DescribeCluster','datasync:DescribeLocationS3','mq:DescribeBroker','iot:ListThings']:
    print(k, '->', samples.get(k, 'NONE'))
