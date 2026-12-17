"""Tier B census: for every botocore service, classify read ops and build the one/two-hop operation graph."""
import botocore.session, re, json, sys
READ = re.compile(r'^(List|Describe|Get|BatchGet|Search|Lookup)')
# data-plane / credential-minting / paid reads that the scanner always refuses (service, op)
DENY = {
 ('s3','GetObject'),('s3','GetObjectTorrent'),('s3','GetObjectAttributes'),('s3','SelectObjectContent'),
 ('dynamodb','GetItem'),('dynamodb','BatchGetItem'),('dynamodb','Query'),('dynamodb','Scan'),
 ('secretsmanager','GetSecretValue'),('secretsmanager','BatchGetSecretValue'),('secretsmanager','GetRandomPassword'),
 ('ssm','GetParameter'),('ssm','GetParameters'),('ssm','GetParametersByPath'),('ssm','GetParameterHistory'),
 ('logs','GetLogEvents'),('logs','GetLogRecord'),('logs','GetQueryResults'),('logs','FilterLogEvents'),
 ('kinesis','GetRecords'),('kinesis','GetShardIterator'),('dynamodbstreams','GetRecords'),('dynamodbstreams','GetShardIterator'),
 ('sqs','ReceiveMessage'),('ecr','GetAuthorizationToken'),('ecr','GetDownloadUrlForLayer'),('ecr-public','GetAuthorizationToken'),
 ('sts','GetSessionToken'),('sts','GetFederationToken'),('sts','GetWebIdentityToken'),('rds','GenerateDbAuthToken'),
 ('codecommit','GetBlob'),('codecommit','GetFile'),('codecommit','GetFolder'),('codecommit','GetDifferences'),
 ('athena','GetQueryResults'),('redshift','GetClusterCredentials'),('redshift','GetClusterCredentialsWithIAM'),
 ('redshift-serverless','GetCredentials'),('codeartifact','GetAuthorizationToken'),('eks','DescribeClusterVersions'),
 ('ce','GetCostAndUsage'),('ce','GetCostForecast'),('ce','GetDimensionValues'),('ce','GetReservationUtilization'),
 ('sso','GetRoleCredentials'),('cognito-identity','GetCredentialsForIdentity'),('cognito-identity','GetOpenIdToken'),
 ('lambda','GetFunction'),  # returns a presigned code download URL; GetFunctionConfiguration is used instead
 ('glacier','GetJobOutput'),('kms','GetParametersForImport'),('iot-data','GetRetainedMessage'),('kinesisvideo','GetDataEndpoint'),
 ('s3control','GetDataAccess'),('lakeformation','GetTemporaryGlueTableCredentials'),('lakeformation','GetTemporaryGluePartitionCredentials'),
 ('appsync','GetIntrospectionSchema'),('cloudformation','GetTemplate'),
}
DATA_HINT = re.compile(r'(Credential|Token|Secret|Password|Presigned|Download|Records$|Content$|Data$|Payload|Output$|Results$|Events$)')
s = botocore.session.get_session()
rows=[]
tot=dict(services=0,read=0,roots=0,detail1=0,detail2=0,unreach=0,deny=0,flag=0,paged=0,sens=0)
def sing(n):
    for a,b in (('ies','y'),('sses','ss'),('ses','s'),('s','')):
        if n.endswith(a) and len(n)>len(a)+1: return n[:-len(a)]+b
    return n
def members(shape, depth=0, acc=None, ctx=None):
    """Names an output can fill: direct member names, singular forms of string lists (QueueUrls -> QueueUrl),
    and container-qualified ids (Buckets[].Name -> Bucket/BucketName; Users[].Arn -> UserArn); any *Arn -> ResourceArn."""
    acc = acc if acc is not None else {}
    if shape is None or depth>5: return acc
    t=shape.type_name
    if t=='structure':
        for n,c in shape.members.items():
            acc.setdefault(n, c.type_name)
            if ctx and n in ('Name','Id','Arn','ARN','Identifier'):
                for k in (ctx, ctx+n, ctx+'Name', ctx+'Id', ctx+'Arn', ctx+'Identifier'): acc.setdefault(k,'alias')
            if n.endswith(('Arn','ARN')):
                for k in ('ResourceArn','ResourceARN','ResourceName','Arn'): acc.setdefault(k,'alias')
            if c.type_name=='list':
                acc.setdefault(sing(n),'alias')
                members(c.member, depth+1, acc, sing(n))
            else:
                members(c, depth+1, acc, None)
    elif t=='list': members(shape.member, depth+1, acc, ctx)
    elif t=='map': members(shape.value, depth+1, acc, ctx)
    return acc
def has_sens(shape, depth=0, seen=None):
    seen = seen if seen is not None else set()
    if shape is None or depth>6 or shape.name in seen: return False
    seen.add(shape.name)
    if shape.serialization.get('sensitive') or getattr(shape,'metadata',{}).get('sensitive'): return True
    if shape.type_name=='structure': return any(has_sens(c,depth+1,seen) for c in shape.members.values())
    if shape.type_name=='list': return has_sens(shape.member,depth+1,seen)
    if shape.type_name=='map': return has_sens(shape.value,depth+1,seen)
    return False
for svc in sorted(s.get_available_services()):
    m=s.get_service_model(svc)
    try: pg=set(s.get_paginator_model(svc)._paginator_config)
    except Exception: pg=set()
    reads=[o for o in m.operation_names if READ.match(o)]
    deny=[o for o in reads if (svc,o) in DENY]
    flagged=[o for o in reads if (svc,o) not in DENY and DATA_HINT.search(o)]
    usable=[o for o in reads if (svc,o) not in DENY]
    roots=[]; need={}
    for o in usable:
        om=m.operation_model(o); req=list(om.input_shape.required_members) if om.input_shape else []
        if not req: roots.append(o)
        else: need[o]=req
    avail={}
    for o in roots: avail.update(members(m.operation_model(o).output_shape))
    d1=[o for o,r in need.items() if all(x in avail for x in r)]
    avail2=dict(avail)
    for o in d1: avail2.update(members(m.operation_model(o).output_shape))
    d2=[o for o,r in need.items() if o not in d1 and all(x in avail2 for x in r)]
    un=[o for o in need if o not in d1 and o not in d2]
    sens=sum(1 for o in usable if has_sens(m.operation_model(o).output_shape))
    cov = (len(roots)+len(d1)+len(d2))/len(usable) if usable else 0
    r=dict(service=svc, name=m.metadata.get('serviceFullName',svc), global_=m.metadata.get('globalEndpoint') is not None,
           read=len(reads), roots=len(roots), detail1=len(d1), detail2=len(d2), unreach=len(un), deny=len(deny), flag=len(flagged),
           paged=len([o for o in usable if o in pg]), sens=sens, auto_pct=round(100*cov), unreach_ops=sorted(un)[:6], deny_ops=sorted(deny))
    rows.append(r)
    tot['services']+=1
    for k in ('read','roots','detail1','detail2','unreach','deny','flag','paged','sens'): tot[k]+=r[k]
json.dump(dict(botocore=botocore.__version__, totals=tot, rows=rows), open(sys.argv[1],'w'), indent=0)
print(botocore.__version__, tot)
