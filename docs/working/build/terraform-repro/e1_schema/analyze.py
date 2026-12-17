"""E1: offline analysis of the pinned provider schemas (hashicorp/aws 6.73.0, awscc 1.110.0).
Input: `terraform providers schema -json` dumps produced earlier in this session from the release binaries."""
import json, sys, collections
SP = sys.argv[1]
aws = json.load(open(SP + '/aws_schema.json'))['provider_schemas']['registry.terraform.io/hashicorp/aws']
both = json.load(open(SP + '/research2/reproduction/tfwork/schema.json'))['provider_schemas']
awscc = both['registry.terraform.io/hashicorp/awscc']
RS = aws['resource_schemas']; IDS = aws['resource_identity_schemas']

def walk(block, pre=''):
    for n, a in block.get('attributes', {}).items():
        yield pre + n, a, 'attr'
        if 'nested_type' in a:
            yield from walk(a['nested_type'], pre + n + '.')
    for n, b in block.get('block_types', {}).items():
        yield pre + n, b, 'block'
        yield from walk(b['block'], pre + n + '.')

wo = []; region_top = 0; sens = 0
for t, s in RS.items():
    if 'region' in s['block'].get('attributes', {}): region_top += 1
    for p, a, k in walk(s['block']):
        if k == 'attr' and a.get('write_only'): wo.append(f'{t}.{p}')
        if k == 'attr' and a.get('sensitive'): sens += 1
print('aws resources', len(RS), 'with identity', len(IDS), 'with top-level region arg', region_top)
print('write_only attributes', len(wo)); print('  ', ' '.join(sorted(wo)))
print('sensitive attributes', sens)
# identity shapes
shapes = collections.Counter(tuple(sorted(k for k, v in s['attributes'].items() if v.get('required_for_import'))) for s in IDS.values())
print('identity required_for_import shapes (top 8):', shapes.most_common(8))
CORE = ['aws_vpc','aws_default_vpc','aws_subnet','aws_default_subnet','aws_route_table','aws_default_route_table','aws_route','aws_route_table_association',
 'aws_main_route_table_association','aws_internet_gateway','aws_nat_gateway','aws_eip','aws_security_group','aws_default_security_group',
 'aws_vpc_security_group_ingress_rule','aws_vpc_security_group_egress_rule','aws_network_acl','aws_default_network_acl','aws_network_acl_rule',
 'aws_instance','aws_ebs_volume','aws_iam_role','aws_iam_role_policy','aws_iam_role_policy_attachment','aws_iam_instance_profile','aws_iam_user',
 'aws_iam_user_policy','aws_iam_user_policy_attachment','aws_iam_group','aws_iam_policy','aws_iam_user_login_profile','aws_iam_access_key',
 'aws_s3_bucket','aws_s3_bucket_policy','aws_s3_bucket_versioning','aws_s3_bucket_server_side_encryption_configuration','aws_s3_bucket_public_access_block',
 'aws_s3_bucket_ownership_controls','aws_s3_bucket_logging','aws_s3_bucket_lifecycle_configuration','aws_s3_account_public_access_block','aws_kms_key','aws_kms_alias',
 'aws_lambda_function','aws_lambda_permission','aws_lambda_function_url','aws_db_instance','aws_db_subnet_group','aws_lb','aws_lb_listener','aws_lb_target_group',
 'aws_cloudtrail','aws_cloudwatch_log_group','aws_flow_log','aws_vpc_endpoint','aws_ec2_transit_gateway','aws_ec2_transit_gateway_vpc_attachment',
 'aws_ec2_transit_gateway_vpc_attachment_accepter','aws_ram_resource_share','aws_ram_principal_association','aws_ram_resource_association','aws_vpc_peering_connection',
 'aws_vpc_peering_connection_accepter','aws_organizations_organizational_unit','aws_organizations_policy','aws_organizations_policy_attachment','aws_organizations_account',
 'aws_ebs_encryption_by_default','aws_ec2_instance_metadata_defaults','aws_vpc_block_public_access_options','aws_iam_account_password_policy','aws_secretsmanager_secret_version',
 'aws_ssm_parameter','aws_sqs_queue','aws_sns_topic','aws_dynamodb_table','aws_route53_zone','aws_route53_record','aws_acm_certificate','aws_cloudfront_distribution','aws_wafv2_web_acl']
print('\n%-52s %-40s %4s %4s %4s %4s %s' % ('type','identity(required)','req','opt','comp','blk','write_only/sensitive'))
noident = []
for t in CORE:
    s = RS.get(t)
    if not s: print(t, 'MISSING'); continue
    a = s['block'].get('attributes', {}); b = s['block'].get('block_types', {})
    req = sum(1 for v in a.values() if v.get('required')); opt = sum(1 for v in a.values() if v.get('optional'))
    comp = sum(1 for v in a.values() if v.get('computed') and not v.get('optional') and not v.get('required'))
    idn = IDS.get(t); ids = ','.join(k for k, v in (idn or {}).get('attributes', {}).items() if v.get('required_for_import')) if idn else '-'
    if not idn: noident.append(t)
    flags = [n for n, v in a.items() if v.get('write_only')] + ['s:' + n for n, v in a.items() if v.get('sensitive')]
    print('%-52s %-40s %4d %4d %4d %4d %s' % (t, ids, req, opt, comp, len(b), ' '.join(flags)))
print('\ncore types without identity schema (import by id string):', noident)
# awscc
ARS = awscc['resource_schemas']; AIDS = awscc.get('resource_identity_schemas', {})
print('\nawscc resources', len(ARS), 'with identity', len(AIDS))
for t in ['awscc_ec2_network_acl_entry','awscc_cloudfront_distribution','awscc_wafv2_web_acl','awscc_sqs_queue_policy','awscc_ec2_vpc','awscc_s3_bucket','awscc_iam_role']:
    print(' ', t, 'present' if t in ARS else 'ABSENT', json.dumps(AIDS.get(t, {}).get('attributes')) if t in AIDS else '')
