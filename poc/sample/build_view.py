#!/usr/bin/env python3
"""Builds POC/sample/view.json (cmap-view/1) from the facts in the approved designs.
Source of truth: design/stack3d/stack3d.html data block, LAYERS_BRIEF, ICONS_BRIEF, draft/epr.json, matrix/_tools/layers.js."""
import json, os, sys

SP = '/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad'
OUT = SP + '/poc/sample/view.json'
EPR = json.load(open(SP + '/draft/epr.json'))

ROOT = 'r-a1b2'
ACC = {  # short -> 12-digit id
    'mgmt': '111100000000', 'log': '222200000001', 'audit': '222200000002', 'net': '222200000003',
    'shared': '222200000004', 'prod': '222200000005', 'dev': '222200000006', 'sbx': '222200000007'}
RG = 'us-east-1'


def facts(pairs):
    return {k: v for k, v in pairs if v != ''}


# ------------------------------------------------------------------ scan
ENABLED = ['us-east-1', 'us-east-2', 'us-west-1', 'us-west-2', 'ap-south-1', 'ap-northeast-1', 'ap-northeast-2',
           'ap-northeast-3', 'ap-southeast-1', 'ap-southeast-2', 'ca-central-1', 'eu-central-1', 'eu-west-1',
           'eu-west-2', 'eu-west-3', 'eu-north-1', 'sa-east-1']
READ = ['us-east-1', 'eu-west-1']
scan = {
    'org_id': 'o-a1b2c3d4e5', 'scan_id': 'scan-20261119-0812', 'scanned_at': '2026-11-19T08:12:00Z',
    'inventory_sha256': '3c9f1e0a7b5d4c2e8f6a1b3d5e7f9a0c2b4d6e8f0a1c3e5b7d9f1a3c5e7b9d0f',
    'partition': 'aws', 'regions_read': READ, 'regions_unknown': [r for r in ENABLED if r not in READ],
    'accounts_scanned': 8, 'accounts_total': 8,
    'recon': {'tier': '0a', 'non_aws_requests': 0, 'datasets': [
        {'name': 'ip-ranges.json', 'date': '2026-11-12'}, {'name': 'cloudmap.toml', 'date': '2026-11-18'},
        {'name': 'vendor catalog', 'date': '2026.11'}]},
    'fallback_roles': [{'account_id': ACC['sbx'], 'role': 'OrganizationAccountAccessRole',
                        'session_policy': 'arn:aws:iam::aws:policy/SecurityAudit + arn:aws:iam::aws:policy/job-function/ViewOnlyAccess',
                        'reason': 'cloudmap-reader role not deployed in sandbox-1; read through the admin role, downscoped to read-only by session policies'}],
    'edge_ops': [],
}

# ------------------------------------------------------------------ org
P_FULL = {'name': 'FullAWSAccess', 'kind': 'scp', 'effect': 'allow', 'summary': 'Allow *'}
P_RCPFULL = {'name': 'RCPFullAWSAccess', 'kind': 'rcp', 'effect': 'allow', 'summary': 'Allow * (no customer RCP: no data perimeter)'}
P_RD = {'name': 'region-deny', 'kind': 'scp', 'effect': 'deny', 'summary': 'Deny NotAction [global services, incl. organizations:*] if aws:RequestedRegion not in [us-east-1, eu-west-1]'}
P_DL = {'name': 'deny-leave-org', 'kind': 'scp', 'effect': 'deny', 'summary': 'Deny organizations:LeaveOrganization'}
GUARDS = ['deny-leave-org', 'protect-cloudtrail-and-guardduty']
org = {
    'root': {'id': ROOT, 'policies': [P_FULL, P_RD, P_RCPFULL]},
    'ous': [
        {'id': 'ou-sec', 'name': 'Security', 'parent': ROOT, 'policies': [P_FULL, P_DL, P_RCPFULL], 'missing': GUARDS[1:]},
        {'id': 'ou-infra', 'name': 'Infrastructure', 'parent': ROOT, 'policies': [P_FULL, P_DL, P_RCPFULL], 'missing': GUARDS[1:]},
        {'id': 'ou-work', 'name': 'Workloads', 'parent': ROOT, 'policies': [P_FULL, P_RCPFULL], 'missing': GUARDS},
        {'id': 'ou-sbx', 'name': 'Sandbox', 'parent': ROOT, 'policies': [P_FULL, P_RCPFULL], 'missing': GUARDS},
    ],
    'accounts': [
        {'id': ACC['mgmt'], 'name': 'management', 'ou': ROOT, 'email_fp': 'sha256:1f0a…mgmt', 'is_management': True, 'delegated_admin': [], 'tags': {'role': 'management'}},
        {'id': ACC['log'], 'name': 'log-archive', 'ou': 'ou-sec', 'email_fp': 'sha256:7b21…log', 'is_management': False, 'delegated_admin': [], 'tags': {'role': 'logging'}},
        {'id': ACC['audit'], 'name': 'audit', 'ou': 'ou-sec', 'email_fp': 'sha256:c4e9…aud', 'is_management': False, 'delegated_admin': ['guardduty.amazonaws.com', 'securityhub.amazonaws.com'], 'tags': {'role': 'security'}},
        {'id': ACC['net'], 'name': 'network', 'ou': 'ou-infra', 'email_fp': 'sha256:90d3…net', 'is_management': False, 'delegated_admin': [], 'tags': {'role': 'network-hub'}},
        {'id': ACC['shared'], 'name': 'shared-services', 'ou': 'ou-infra', 'email_fp': 'sha256:5a6b…shr', 'is_management': False, 'delegated_admin': [], 'tags': {'role': 'shared'}},
        {'id': ACC['prod'], 'name': 'prod', 'ou': 'ou-work', 'email_fp': 'sha256:e812…prd', 'is_management': False, 'delegated_admin': [], 'tags': {'env': 'prod'}},
        {'id': ACC['dev'], 'name': 'dev', 'ou': 'ou-work', 'email_fp': 'sha256:33fa…dev', 'is_management': False, 'delegated_admin': [], 'tags': {'env': 'dev'}},
        {'id': ACC['sbx'], 'name': 'sandbox-1', 'ou': 'ou-sbx', 'email_fp': 'sha256:b07c…sbx', 'is_management': False, 'delegated_admin': [], 'tags': {'env': 'sandbox'}},
    ],
}

planes = [{'id': 'identity', 'name': 'Identity', 'order': 1}, {'id': 'network', 'name': 'Network', 'order': 2},
          {'id': 'accounts', 'name': 'Accounts', 'order': 3}, {'id': 'data', 'name': 'Data', 'order': 4}]

# ------------------------------------------------------------------ nodes
nodes = []
POS, RECT = {}, {}
_row = [0]


def N(id, type, icon, name, plane, acct=None, pos=None, rect=None, region=RG, vpc=None, subnet=None, cidr=None,
      short=None, detail=None, f=None, table=None, layers=None):
    _row[0] += 1
    n = {'id': id, 'type': type, 'icon': icon, 'name': name, 'plane': plane}
    if acct: n['account'] = ACC[acct]
    if region: n['region'] = region
    if vpc: n['vpc'] = vpc
    if subnet: n['subnet'] = subnet
    if cidr: n['cidr'] = cidr
    if short: n['short'] = short
    n['layers'] = layers or [plane]
    n['attrs'] = facts(f or [])
    if detail: n['detail'] = detail
    n['evidence'] = {'table': table or ('aws_' + type.replace('-', '_')), 'rowid': _row[0]}
    nodes.append(n)
    if pos: POS[id] = pos
    if rect: RECT[id] = rect
    return n


# ---- identity
N('i-idc', 'identity-center', 'identity-center', 'Identity Center', 'identity', 'mgmt', (60, 104), region=RG, short='Identity Center',
  detail=['Okta SAML · mgmt', 'contractors → AdministratorAccess'], table='aws_sso_instance',
  f=[('account', 'management 111100000000'), ('IdP', 'Okta (SAML)'), ('assignments', 'Okta group contractors → AdministratorAccess in prod, dev, sandbox-1'), ('gate', '? MFA at Okta: not visible to the scanner')])
N('i-grp', 'sso-group', 'users', 'contractors (Identity Center group)', 'identity', 'mgmt', (130, 150), short='contractors',
  detail=['IdC group · synced from Okta'], table='aws_identitystore_group',
  f=[('account', 'management'), ('source', 'Okta SCIM'), ('assigned', 'AdministratorAccess in prod, dev, sandbox-1')])
N('i-dd', 'iam-role', 'iam-role', 'datadog', 'identity', 'mgmt', (66, 232), region=None, short='datadog',
  detail=['IAM role · mgmt', 'SecurityAudit · ExternalId ✓'], table='aws_iam_role',
  f=[('account', 'management'), ('policy', 'SecurityAudit'), ('trust', 'Datadog AWS account, sts:ExternalId set')])
N('i-scan', 'iam-role', 'iam-role', 'cloudmap scanner', 'identity', 'audit', (176, 236), region=None, short='scanner',
  detail=['read-only roles · audit'], table='aws_iam_role',
  f=[('account', 'audit 222200000002'), ('what', 'hub role that assumes read-only roles in every account')])
N('i-snow', 'iam-role', 'iam-role', 'snowflake-int', 'identity', 'shared', (330, 62), region=None, short='snowflake-int',
  detail=['IAM role · shared-services', 'ExternalId set'], table='aws_iam_role',
  f=[('account', 'shared-services 222200000004'), ('trust', 'Snowflake, sts:ExternalId set'), ('reach', 's3:GetObject on datalake')])
N('i-bpol', 'bucket-policy', 'credentials', 'artifacts bucket policy', 'identity', 'shared', (286, 186), short='bucket policy',
  detail=['OrgRead · perimeter Deny', 'unless Vpce 0a1b OR SourceIp 3.120.0.10'], table='aws_s3_bucket_policy',
  f=[('account', 'shared-services'), ('OrgRead', 'Allow * s3:GetObject if aws:PrincipalOrgID = o-a1b2c3d4e5'),
     ('perimeter Deny', 'Deny s3:* unless aws:SourceVpce = vpce-0a1b OR aws:SourceIp = 3.120.0.10 (IfExists forms; AWS service calls exempt)'),
     ('grant', '999988887777: s3:GetObject + s3:PutObject (dormant behind the perimeter, CM-EPR-013)')])
N('i-ci', 'iam-role', 'iam-role', 'ci-deploy', 'identity', 'prod', (618, 120), region=None, short='ci-deploy',
  detail=['IAM role · prod', 'PowerUserAccess + iam:PassRole *', 'trust: aud only, no sub'], table='aws_iam_role',
  f=[('account', 'prod 222200000005'), ('policies', 'PowerUserAccess + iam:PassRole *'), ('trust', 'GitHub OIDC: checks aud only, no sub condition'), ('chain', '→ admin via iam:PassRole (app-role) + ec2:RunInstances')])
N('i-app', 'iam-role', 'iam-role', 'app-role', 'identity', 'prod', (600, 232), region=None, short='app-role',
  detail=['IAM role · prod · instance profile', 's3:GetObject on artifacts/*'], table='aws_iam_role',
  f=[('account', 'prod 222200000005'), ('used by', 'instance profile of app-1, app-2'), ('identity policy', 'Allow s3:GetObject on arn:aws:s3:::artifacts/*'), ('boundary', 'none'), ('session policy', 'none (EC2 instance-profile session)')])
N('i-ssoP', 'permission-set', 'iam-permissions', 'SSO AdministratorAccess · prod', 'identity', 'prod', (562, 272), region=None, short='SSO prod',
  detail=['AdministratorAccess'], table='aws_sso_account_assignment',
  f=[('account', 'prod'), ('permission set', 'AdministratorAccess'), ('assigned to', 'Okta group contractors')])
N('i-msp', 'iam-role', 'iam-role', 'msp-support', 'identity', 'dev', (748, 150), region=None, short='msp-support',
  detail=['IAM role · dev', 'AdministratorAccess', 'trust: no ExternalId'], table='aws_iam_role',
  f=[('account', 'dev 222200000006'), ('policy', 'AdministratorAccess'), ('trust', 'Northwind MSP 555544443333, no sts:ExternalId')])
N('i-ssoD', 'permission-set', 'iam-permissions', 'SSO AdministratorAccess · dev', 'identity', 'dev', (706, 236), region=None, short='SSO dev',
  detail=['AdministratorAccess'], table='aws_sso_account_assignment',
  f=[('account', 'dev'), ('permission set', 'AdministratorAccess'), ('assigned to', 'Okta group contractors')])
N('i-oaar', 'iam-role', 'iam-role', 'OrganizationAccountAccessRole · sandbox-1', 'identity', 'sbx', (852, 112), region=None, short='OrgAccountAccessRole',
  detail=['IAM role · sandbox-1', 'trusts mgmt + dev, no condition'], table='aws_iam_role',
  f=[('account', 'sandbox-1 222200000007'), ('name', 'OrganizationAccountAccessRole'), ('trust', 'management + dev account, no condition'), ('policy', 'AdministratorAccess')])
N('i-ssoS', 'permission-set', 'iam-permissions', 'SSO AdministratorAccess · sandbox-1', 'identity', 'sbx', (852, 272), region=None, short='SSO sbx-1',
  detail=['AdministratorAccess'], table='aws_sso_account_assignment',
  f=[('account', 'sandbox-1'), ('permission set', 'AdministratorAccess'), ('assigned to', 'Okta group contractors')])

# ---- network
TGW_ROUTES = [
    {'dest': '10.1.0.0/16', 'target': 'att-prod', 'type': 'propagated'},
    {'dest': '10.2.0.0/16', 'target': 'att-dev', 'type': 'propagated'},
    {'dest': '10.3.0.0/16', 'target': 'att-shared', 'type': 'propagated'},
    {'dest': '10.0.0.0/22', 'target': 'att-egress', 'type': 'propagated'},
    {'dest': '10.50.0.0/16', 'target': 'att-vpn', 'type': 'propagated'},
    {'dest': '0.0.0.0/0', 'target': 'att-egress', 'type': 'static'},
]
N('n-r53', 'route53-zone', 'route53', 'Route 53 · example.com', 'network', 'shared', (262, 60), region=None, short='Route 53',
  detail=['5 records · PHZ s3.us-east-1 → prod VPC'], table='aws_route53_hosted_zone',
  f=[('account', 'shared-services'), ('public zone', 'example.com, 5 records'),
     ('private zone', 's3.us-east-1.amazonaws.com → vpce-0a1b, associated with prod VPC only'),
     ('records', 'app → ALB web tier (OURS) · status → example.statuspage.io (VENDOR) · legacy → 3.120.55.21 (CLOUD RANGE, dangling) · example.com MX → Google Workspace (VENDOR) · vpn → 198.51.100.7 (NAMED hq-datacenter)')])
N('n-vshared', 'vpc', 'vpc-group', 'shared VPC', 'network', 'shared', (262, 128), rect=(250, 116, 364, 290), cidr='10.3.0.0/16', short='shared VPC',
  detail=['subnets RAM-shared to Workloads', 'rt: 10.0.0.0/8 → tgw'], table='aws_ec2_vpc',
  f=[('account', 'shared-services'), ('CIDR', '10.3.0.0/16'), ('route table', '10.0.0.0/8 → tgw · local 10.3.0.0/16'), ('sharing', 'subnets RAM-shared to Workloads')])
N('n-vinsp', 'vpc', 'vpc-group', 'inspection VPC', 'network', 'net', (396, 42), rect=(384, 30, 452, 120), cidr='10.0.4.0/22', short='inspection VPC',
  detail=['Network Firewall', '✗ bypassed: no route uses it'], table='aws_ec2_vpc',
  f=[('account', 'network 222200000003'), ('contains', 'Network Firewall'), ('status', 'bypassed: no TGW route sends traffic through it (part of CM-TGW-001)')])
N('n-vegr', 'vpc', 'vpc-group', 'egress VPC', 'network', 'net', (472, 42), rect=(460, 30, 528, 120), cidr='10.0.0.0/22', short='egress VPC',
  detail=['rt: 0.0.0.0/0 → igw', 'rt: 10.0.0.0/8 → tgw'], table='aws_ec2_vpc',
  f=[('account', 'network'), ('CIDR', '10.0.0.0/22'), ('route table', '0.0.0.0/0 → igw-egress · 10.0.0.0/8 → tgw'), ('contains', 'NAT gateway + IGW')])
N('n-vprod', 'vpc', 'vpc-group', 'prod VPC', 'network', 'prod', (564, 104), rect=(552, 92, 674, 290), cidr='10.1.0.0/16', short='prod VPC',
  detail=['rt: 0.0.0.0/0 → igw (own)', 'rt: 10.0.0.0/8 → tgw'], table='aws_ec2_vpc',
  f=[('account', 'prod 222200000005'), ('CIDR', '10.1.0.0/16'), ('route table', '0.0.0.0/0 → igw-prod (own) · 10.0.0.0/8 → tgw'), ('DNS', 's3.us-east-1 resolves to vpce-0a1b (private zone associated)')])
N('n-vdev', 'vpc', 'vpc-group', 'dev VPC', 'network', 'dev', (708, 104), rect=(696, 92, 792, 290), cidr='10.2.0.0/16', short='dev VPC',
  detail=['rt: 0.0.0.0/0 → tgw', 'rt: 10.0.0.0/8 → tgw'], table='aws_ec2_vpc',
  f=[('account', 'dev 222200000006'), ('CIDR', '10.2.0.0/16'), ('route table', '0.0.0.0/0 → tgw (egress NAT) · 10.0.0.0/8 → tgw'), ('DNS', 'private zone for S3 not associated')])
# subnets
for sid, vpc, pub, r, name, acct, cidr in [
        ('sn-shared-priv', 'n-vshared', False, (258, 138, 356, 282), 'shared VPC · private subnets', 'shared', '10.3.0.0/20'),
        ('sn-insp-fw', 'n-vinsp', False, (390, 48, 446, 112), 'inspection VPC · firewall subnet', 'net', '10.0.4.0/24'),
        ('sn-egr-pub', 'n-vegr', True, (466, 48, 522, 112), 'egress VPC · public subnet (NAT)', 'net', '10.0.0.0/24'),
        ('sn-prod-pub', 'n-vprod', True, (560, 108, 666, 162), 'prod VPC · public subnet (web tier)', 'prod', '10.1.0.0/24'),
        ('sn-prod-app', 'n-vprod', False, (560, 172, 666, 282), 'prod VPC · app subnet', 'prod', '10.1.10.0/24'),
        ('sn-dev-priv', 'n-vdev', False, (704, 108, 784, 282), 'dev VPC · private subnet', 'dev', '10.2.0.0/20')]:
    N(sid, 'subnet', 'public-subnet' if pub else 'private-subnet', name, 'network', acct, (r[0] + 6, r[1] + 6), rect=r, vpc=vpc, cidr=cidr,
      short=('public' if pub else 'private'), table='aws_ec2_subnet', f=[('VPC', vpc), ('CIDR', cidr), ('public', 'yes' if pub else 'no')])
N('n-fw', 'network-firewall', 'network-firewall', 'Network Firewall (inspection)', 'network', 'net', (418, 76), vpc='n-vinsp', subnet='sn-insp-fw', short='firewall',
  detail=['✗ bypassed: no route uses it'], table='aws_networkfirewall_firewall',
  f=[('account', 'network'), ('status', 'bypassed: no TGW route sends traffic through it (part of CM-TGW-001)')])
N('n-nat', 'nat-gateway', 'nat', 'NAT · EIP 3.120.0.10', 'network', 'net', (494, 82), vpc='n-vegr', subnet='sn-egr-pub', short='NAT',
  detail=['dev internet leaves here'], table='aws_ec2_nat_gateway',
  f=[('account', 'network'), ('EIP', '3.120.0.10 (OURS)'), ('users', 'every spoke whose default route points at the hub (dev); any SourceIp test sees 3.120.0.10, not 10.2.x'),
     ('resolver', 'satisfies the bucket perimeter through its SourceIp branch for every hub-routed spoke (CM-EPR-007)')])
N('n-igw-eg', 'internet-gateway', 'igw', 'IGW · egress VPC', 'network', 'net', (494, 30), vpc='n-vegr', short='egress IGW',
  detail=['central internet door for hub-routed spokes'], table='aws_ec2_internet_gateway',
  f=[('account', 'network'), ('serves', 'egress VPC public subnet (NAT 3.120.0.10)')])
N('n-tgw', 'transit-gateway', 'tgw', 'Transit Gateway', 'network', 'net', (456, 196), short='TGW',
  detail=['5 VPC + 1 VPN associate + propagate', 'one route table: rt-default (flat)'], table='aws_ec2_transit_gateway',
  f=[('account', 'network · RAM-shared to Workloads, Infra'), ('route tables', 'rt-default only'),
     ('associations', 'shared, inspection, egress, prod, dev VPC + VPN'),
     ('meaning', 'every spoke reaches every other spoke and on-prem; nothing routes via inspection')])
rt = N('n-rt', 'tgw-route-table', 'router', 'rt-default · TGW route table', 'network', 'net', (506, 254), short='rt-default',
       detail=['associate + propagate: 5 VPC + 1 VPN'] + [r['dest'] + ' → ' + r['target'] + (' (static)' if r['type'] == 'static' else '') for r in TGW_ROUTES],
       table='aws_ec2_transit_gateway_route_table',
       f=[('account', 'network 222200000003'), ('associations', 'shared, inspection, egress, prod, dev attachments + VPN'), ('propagations', 'all six attachments'),
          ('meaning', 'one flat table: no segmentation; nothing routes via inspection (CM-TGW-001)')])
rt['attrs']['routes'] = TGW_ROUTES
N('n-vpn', 'vpn-connection', 'vpn-connection', 'Site-to-Site VPN', 'network', 'net', (410, 270), short='VPN',
  detail=['→ hq 10.50.0.0/16', 'attached to rt-default', '2 IPsec tunnels (AWS standard)'], table='aws_ec2_vpn_connection',
  f=[('account', 'network'), ('remote', 'hq-datacenter 10.50.0.0/16 · vpn.example.com → 198.51.100.7'), ('attachment', 'att-vpn, associated + propagated in rt-default'), ('tunnels', '2 (IPsec)')])
ATTS = [('n-at-sh', (364, 214), 'n-vshared', 'shared', 'att-shared'), ('n-at-in', (418, 120), 'n-vinsp', 'inspection', 'att-inspection'),
        ('n-at-eg', (494, 120), 'n-vegr', 'egress', 'att-egress'), ('n-at-pr', (552, 214), 'n-vprod', 'prod', 'att-prod'),
        ('n-at-dv', (744, 290), 'n-vdev', 'dev', 'att-dev')]
for aid, pos, vpc, nm, attname in ATTS:
    N(aid, 'tgw-attachment', 'tgw-attachment', attname + ' · ' + nm + ' VPC', 'network', 'net', pos, vpc=vpc, short=attname,
      detail=['associated + propagated in rt-default'], table='aws_ec2_transit_gateway_attachment',
      f=[('account', 'network (TGW owner)'), ('VPC', nm + ' VPC'), ('route table', 'rt-default (associated, propagating)'),
         ('note', 'no route uses it' if nm == 'inspection' else '')])
N('n-legacy', 'ec2-instance', 'ec2-instance', 'legacy-ad · EC2', 'network', 'mgmt', (60, 196), short='legacy-ad',
  detail=['runs in the management account'], table='aws_ec2_instance',
  f=[('account', 'management (SCP-exempt)'), ('why it matters', 'a workload in the management account is out of reach of every SCP')])
N('n-igw', 'internet-gateway', 'igw', 'IGW · prod own', 'network', 'prod', (616, 92), vpc='n-vprod', short='IGW (own)',
  detail=['exposed now: route + rule'], table='aws_ec2_internet_gateway',
  f=[('account', 'prod'), ('what', 'a second door: bypasses central egress and inspection'), ('exposure', 'exposed now: a route and a rule both exist')])
N('n-app', 'ec2-instance', 'ec2-instance', 'app servers · EC2 (app-1, app-2)', 'network', 'prod', (600, 232), vpc='n-vprod', subnet='sn-prod-app', cidr='10.1.10.0/24', short='app servers',
  detail=['app-1, app-2 · 10.1.10.0/24', 'instance profile: app-role'], table='aws_ec2_instance',
  f=[('account', 'prod'), ('instances', 'app-1, app-2 in app subnet 10.1.10.0/24'), ('instance profile', 'app-role'),
     ('DNS', 'S3 resolves to vpce-0a1b (private zone owned by shared-services, associated with prod VPC)')])
N('n-alb', 'load-balancer', 'alb', 'ALB · web tier', 'network', 'prod', (626, 134), vpc='n-vprod', subnet='sn-prod-pub', short='ALB web',
  detail=['443 ← 203.0.113.0/24, 0.0.0.0/0'], table='aws_elbv2_load_balancer',
  f=[('account', 'prod'), ('listeners', '443/tcp'), ('exposure', 'exposed now'), ('DNS', 'app.example.com ALIAS')])
N('n-devapp', 'ec2-instance', 'ec2-instance', 'dev-app · EC2', 'network', 'dev', (744, 178), vpc='n-vdev', subnet='sn-dev-priv', short='dev-app',
  detail=['SG all ← 10.0.0.0/8 (via TGW)', 'SG 22 ← 18.200.0.0/16 · latent'], table='aws_ec2_instance',
  f=[('account', 'dev'), ('SG', 'all from 10.0.0.0/8 (reachable via TGW) · 22/tcp from 18.200.0.0/16'), ('exposure', 'latent: allow rule, no route in (the dev VPC has no IGW)')])
N('n-vpce', 'vpc-endpoint', 'vpc-endpoint', 'vpce-0a1b · S3', 'network', 'shared', (318, 206), vpc='n-vshared', subnet='sn-shared-priv', short='vpce-0a1b',
  detail=['INTERFACE endpoint · private DNS on', 'SG 443 ← 10.1.0.0/16 only'], table='aws_ec2_vpc_endpoint',
  f=[('account', 'shared-services'), ('type', 'INTERFACE endpoint (reachable over the TGW; a gateway endpoint would not be)'), ('private DNS', 'on'),
     ('security group', '443/tcp from 10.1.0.0/16 (prod) only: drops 10.2/16 dev and 10.50/16 VPN'), ('policy', 'Allow * s3:* if aws:ResourceOrgID = o-a1b2c3d4e5')])

# ---- data
N('b-trail', 's3-bucket', 's3-bucket', 'org-trail-logs', 'data', 'log', (176, 86), short='org-trail-logs',
  detail=['S3 · log-archive · Object Lock'], table='aws_s3_bucket',
  f=[('account', 'log-archive'), ('protection', 'Object Lock'), ('source', 'org-trail (organization trail)')])
N('b-art', 's3-bucket', 's3-bucket', 'artifacts · S3', 'data', 'shared', (286, 186), short='artifacts',
  detail=['deploy source · shared-services', 'prod deploys from it'], table='aws_s3_bucket',
  f=[('account', 'shared-services'), ('class', 'deploy source'), ('readers', 'org principals arriving via vpce-0a1b or from 3.120.0.10 (perimeter Deny)'),
     ('outside', '999988887777: Get + PutObject (bucket policy grant)'), ('encryption', 'SSE-S3')])
N('b-lake', 's3-bucket', 's3-bucket', 'datalake · S3', 'data', 'shared', (336, 62), short='datalake',
  detail=['confidential · shared-services'], table='aws_s3_bucket',
  f=[('account', 'shared-services'), ('class', 'confidential'), ('readers', 'snowflake-int (Snowflake)')])
N('b-orders', 'rds-instance', 'rds', 'orders-db · RDS', 'data', 'prod', (562, 272), vpc='n-vprod', subnet='sn-prod-app', short='orders-db',
  detail=['unencrypted · 5432 ← 10.0.0.0/8'], table='aws_rds_db_instance',
  f=[('account', 'prod'), ('encryption', 'none'), ('reach', '5432/tcp from 10.0.0.0/8: every spoke and on-prem via the flat TGW')])

# ---- accounts plane (mirrors org.root / org.ous / org.accounts with the same ids)
OU_R = {ROOT: (4, 10, 116, 302), 'ou-sec': (118, 10, 232, 302), 'ou-infra': (234, 10, 536, 302), 'ou-work': (540, 10, 800, 302), 'ou-sbx': (804, 10, 896, 302)}
N(ROOT, 'org-root', 'organization', 'Root · o-a1b2c3d4e5', 'accounts', 'mgmt', (16, 13), rect=OU_R[ROOT], region=None, short='ROOT',
  detail=['SCP: FullAWSAccess + region-deny', 'RCP: RCPFullAWSAccess'], table='aws_organizations_root',
  f=[('organization', 'o-a1b2c3d4e5'), ('SCPs', 'FullAWSAccess, region-deny (us-east-1, eu-west-1)'), ('RCPs', 'RCPFullAWSAccess only'), ('note', 'management account 111100000000 is SCP-exempt')])
OU_TXT = {'ou-sec': ('Security OU', 'guardrails 1/2', [('baseline', '✓ deny-leave-org · ✗ protect trail + GD'), ('accounts', 'log-archive, audit')]),
          'ou-infra': ('Infrastructure OU', 'guardrails 1/2', [('baseline', '✓ deny-leave-org · ✗ protect trail + GD'), ('accounts', 'shared-services, network'), ('RCP path', 'root → Infrastructure → shared-services: RCPFullAWSAccess only')]),
          'ou-work': ('Workloads OU', 'guardrails 0/2', [('baseline', '✗ deny-leave-org · ✗ protect trail + GD'), ('accounts', 'prod, dev'), ('SCP path', 'root → Workloads → prod: Allow at every level')]),
          'ou-sbx': ('Sandbox OU', 'guardrails 0/2', [('baseline', '✗ deny-leave-org · ✗ protect trail + GD'), ('accounts', 'sandbox-1')])}
for oid, (nm, guard, ff) in OU_TXT.items():
    r = OU_R[oid]
    N(oid, 'ou', 'ou', nm, 'accounts', None, (r[0] + 12, r[1] + 3), rect=r, region=None, short=nm.replace(' OU', '').upper(),
      detail=[guard], table='aws_organizations_ou', f=ff)
ACCT_R = {'mgmt': (10, 24, 110, 296), 'log': (124, 24, 226, 150), 'audit': (124, 168, 226, 296), 'shared': (240, 24, 370, 296),
          'net': (380, 24, 530, 296), 'prod': (546, 24, 680, 296), 'dev': (690, 24, 794, 296), 'sbx': (810, 24, 890, 296)}
ACCT_TXT = {'mgmt': 'management account · SCP-exempt · 2 of 17 regions read', 'log': 'org-trail (organization trail) → org-trail-logs (Object Lock)',
            'audit': 'GuardDuty + Security Hub delegated admin · cloudmap scanner hub (read-only roles)',
            'shared': 'artifacts, datalake, snowflake-int, Route 53 zone example.com, shared VPC 10.3.0.0/16 (subnets RAM-shared to Workloads)',
            'net': 'TGW (RAM-shared to Workloads, Infra), inspection VPC, egress VPC, Site-to-Site VPN',
            'prod': 'prod VPC 10.1.0.0/16 with its own IGW, ALB web tier, orders-db, ci-deploy',
            'dev': 'dev VPC 10.2.0.0/16, dev-app, msp-support',
            'sbx': 'OrganizationAccountAccessRole (trusts mgmt + dev) · no VPC attached to the TGW · read via fallback role'}
for a in org['accounts']:
    k = [s for s, v in ACC.items() if v == a['id']][0]
    r = ACCT_R[k]
    N(a['id'], 'account', 'management-account' if a.get('is_management') else 'account-group', a['name'], 'accounts', k,
      (r[0] + 11, r[3] - 11), rect=r, region=None, short=a['name'], table='aws_organizations_account',
      f=[('account ID', a['id']), ('OU', a['ou']), ('holds', ACCT_TXT[k])])

# ------------------------------------------------------------------ globe
REG = [  # id, party, label, kind, recon, footprint, icon, connector, why, (theta, phi)
    ('p-okta', 'Okta', 'Okta', 'identity', 'VENDOR', 10, 'okta', 'none', 'SAML into Identity Center (1) + AdministratorAccess in 3 accounts (3 × admin 3)', (28, 112)),
    ('p-gh', 'GitHub', 'GitHub Actions', 'identity', 'VENDOR', 4, 'githubactions', 'available', 'OIDC provider (1) + trust to ci-deploy, which escalates to admin (3)', (44, 68)),
    ('p-nw', 'Northwind MSP', 'Northwind MSP · 555544443333', 'identity', 'NAMED', 3, 'generic-app', 'none', 'trust to msp-support with AdministratorAccess (3)', (52, 158)),
    ('p-dd', 'Datadog', 'Datadog', 'identity', 'VENDOR', 1, 'datadog', 'none', 'a read-only trust', (64, 132)),
    ('p-snow', 'Snowflake', 'Snowflake', 'identity', 'VENDOR', 2, 'snowflake', 'later', 'a trust and a datalake read', (64, 96)),
    ('x-any', 'Internet', 'any address · 0.0.0.0/0 inbound', 'network', 'SPECIAL', 3, 'internet', 'none', '0.0.0.0/0 inbound on the prod IGW and ALB (network footprint 3)', (9, 10)),
    ('p-partner', 'partner-office', 'partner-office · 203.0.113.0/24', 'network', 'NAMED', 1, 'globe', 'none', 'SG rule 443', (33, 2)),
    ('x-latent', 'AWS EC2 eu-west-1', '18.200.0.0/16', 'network', 'CLOUD_RANGE', 1, 'globe', 'none', 'latent SG rule', (44, -26)),
    ('x-runners', 'GitHub', 'GitHub-hosted runners', 'network', 'VENDOR', 0, 'githubactions', 'none', 'internet source for GitHub Actions jobs (no inventory relationship)', (58, 40)),
    ('x-eip', 'this organization', 'EIP 3.120.0.10 · egress NAT', 'network', 'OURS', 0, 'eip', 'none', 'where hub-routed egress meets the internet', (27, 192)),
    ('x-pubs3', 'AWS', 'public S3 endpoint · s3.us-east-1', 'network', 'CLOUD_RANGE', 0, 's3-bucket', 'none', 'resolver only: the public S3 service endpoint', (42, 214)),
    ('p-9999', 'unidentified', '999988887777', 'data', 'UNIDENTIFIED', 2, 'account', 'none', 'write grant on artifacts', (40, 246)),
    ('d-mx', 'Google Workspace', 'Google Workspace (example.com MX)', 'recon', 'VENDOR', 1, 'google', 'none', 'MX record', (54, 272)),
    ('d-status', 'Statuspage', 'Statuspage (status.example.com)', 'recon', 'VENDOR', 1, 'statuspage', 'none', 'CNAME record', (62, 296)),
    ('d-legacy', 'AWS EC2 us-east-1', 'legacy.example.com → 3.120.55.21 (dangling)', 'recon', 'CLOUD_RANGE', 1, 'hosted-zone', 'none', 'dangling DNS record', (54, 322)),
]
KIND_LAYER = {'identity': 'identity', 'network': 'network', 'data': 'data', 'recon': 'recon'}
REG_ATTRS = {
    'p-okta': [('type', 'SAML IdP'), ('identifier', 'okta.com'), ('reach', 'admin in prod, dev, sandbox-1 via Identity Center'), ('gate', '? MFA at Okta: not visible to the scanner')],
    'p-gh': [('type', 'OIDC issuer'), ('identifier', 'token.actions.githubusercontent.com'), ('reach', 'admin over prod: OIDC → ci-deploy → iam:PassRole + ec2:RunInstances'), ('gate', '✗ no sub claim: any repository can assume ci-deploy'), ('connector', 'open context: repositories and workflows (mock)')],
    'p-nw': [('type', 'AWS account (vendor)'), ('identifier', '555544443333'), ('recon', 'NAMED · cloudmap.toml'), ('reach', 'admin in dev via msp-support; on to sandbox-1 via the deviating trust'), ('gate', '✗ no ExternalId')],
    'p-dd': [('type', 'SaaS · role trust'), ('reach', 'read-only audit (SecurityAudit)'), ('gate', '✓ ExternalId')],
    'p-snow': [('type', 'SaaS · role trust'), ('reach', 'reads datalake (confidential) via snowflake-int'), ('gate', '✓ ExternalId'), ('connector', 'scan with a connector · later')],
    'x-any': [('what', 'any public address'), ('reaches', "prod web tier through prod's own IGW (CM-TGW-003)")],
    'p-partner': [('type', 'IP range'), ('range', '203.0.113.0/24 (also RFC 5737 documentation space)'), ('reach', 'prod web tier (ALB) on 443/tcp'), ('gate', '✓ 443/tcp only')],
    'x-latent': [('what', 'SG 22/tcp on dev-app admits this range'), ('recon', 'CLOUD RANGE · EC2 eu-west-1 · ip-ranges 2026-11-12'), ('exposure', 'latent: an allow rule exists but no route brings traffic in')],
    'x-runners': [('what', 'where GitHub Actions jobs run when not self-hosted'), ('reach', 'public internet; call S3 from addresses the bucket policy does not list')],
    'x-eip': [('what', 'Elastic IP of the egress NAT gateway'), ('meaning', 'every spoke whose default route points at the hub leaves as this address (CM-EPR-007)')],
    'x-pubs3': [('what', 'the public S3 service endpoint (s3.us-east-1)'), ('resolver', 'no aws:SourceVpce on this path, so only the SourceIp branch can pass: 3.120.0.10 passes; every other public address is denied')],
    'p-9999': [('type', 'AWS account (outside the org)'), ('recon', 'UNIDENTIFIED: not named in cloudmap.toml'), ('reach', 'Get + PutObject on artifacts (deploy source)'), ('gate', '✗ write access')],
    'd-mx': [('record', 'example.com MX → Google Workspace'), ('evidence', 'catalog: Google MX hosts')],
    'd-status': [('record', 'status.example.com CNAME → example.statuspage.io'), ('evidence', 'catalog suffix statuspage.io')],
    'd-legacy': [('record', 'legacy.example.com A → 3.120.55.21'), ('recon', 'CLOUD RANGE · EC2 us-east-1'), ('evidence', 'dangling: no EIP/ENI in 8/8 accounts, 2 regions searched')],
}
GLOBE_POS = {}
regions = []
for rid, party, label, kind, recon, fp, icon, conn, why, ang in REG:
    lay = ['outside', KIND_LAYER[kind]]
    if rid == 'x-pubs3':
        lay.append('resolver')
    regions.append({'id': rid, 'party': party, 'label': label, 'kind': kind, 'recon_class': recon, 'footprint': fp,
                    'icon': icon, 'connector': conn, 'layers': lay, 'footprint_why': why, 'attrs': facts(REG_ATTRS.get(rid, []))})
    GLOBE_POS[rid] = list(ang)
globe = {'id': 'www', 'label': 'Internet (WWW)', 'icon': 'internet', 'layers': ['outside', 'network'],
         'size_rule': 'area ∝ scanned footprint (radius ∝ sqrt); admin ×3, write ×2, read or network ×1', 'regions': regions}

onprem = {'id': 'onprem-hq', 'name': 'hq-datacenter', 'cidrs': ['10.50.0.0/16'], 'icon': 'datacenter-group',
          'vpn': [{'id': 'vpn-hq', 'tunnels': 2, 'to_node': 'n-vpn'}], 'future': True,
          'layers': ['outside', 'network'], 'recon_class': 'NAMED',
          'attrs': {'type': 'on-prem over Site-to-Site VPN', 'range': '10.50.0.0/16 (RFC 1918)', 'recon': 'NAMED · cloudmap.toml 2026-11-02',
                    'reach': 'every VPC through the flat TGW route table', 'gate': '✗ no inspection', 'dns': 'vpn.example.com → 198.51.100.7',
                    'egress': "own internet egress not declared in cloudmap.toml (decision 3: unknown)"}}

# ------------------------------------------------------------------ edges
edges = []


def E(id, kind, a, b, layers, label=None, directed=True, gate=None, routes=None, **extra):
    e = {'id': id, 'kind': kind, 'from': a, 'to': b, 'directed': directed, 'layers': layers}
    if label: e['label'] = label
    if routes: e['routes'] = routes
    if gate: e['gate'] = {'state': gate[0], 'text': gate[1]}
    e.update(extra)
    edges.append(e)


ON, OI, OD, OR = ['outside', 'network'], ['outside', 'identity'], ['outside', 'data'], ['outside', 'recon']
# outside → estate
E('e-okta', 'trust', 'p-okta', 'i-idc', OI, 'SAML', gate=('unknown', 'MFA at Okta'))
E('e-dd', 'trust', 'p-dd', 'i-dd', OI, 'role trust', gate=('pass', 'ExternalId'))
E('e-9999', 'grant', 'p-9999', 'b-art', OD, 'bucket policy Get + Put', gate=('fail', 'write access'))
E('e-snow', 'trust', 'p-snow', 'i-snow', OI, 'role trust', gate=('pass', 'ExternalId'))
E('e-gh', 'trust', 'p-gh', 'i-ci', OI, 'OIDC', gate=('fail', 'no sub claim'))
E('e-nw', 'trust', 'p-nw', 'i-msp', OI, 'role trust', gate=('fail', 'no ExternalId'))
E('e-hq', 'vpn', 'onprem-hq', 'n-vpn', ON, 'Site-to-Site VPN · tunnel 1 (IPsec)', gate=('fail', 'no inspection'), tunnel=1)
E('e-hq2', 'vpn', 'onprem-hq', 'n-vpn', ON + ['detail'], 'Site-to-Site VPN · tunnel 2 (IPsec)', tunnel=2)
E('e-inet', 'internet', 'x-any', 'n-igw', ON, 'internet → prod IGW (0.0.0.0/0 inbound)', gate=('fail', 'own IGW'))
E('e-partner', 'internet', 'p-partner', 'n-alb', ON, '443/tcp', gate=('pass', '443/tcp only'))
E('e-latent', 'latent', 'x-latent', 'n-devapp', ON, '22/tcp allow rule, no route in')
E('igw-out', 'internet', 'n-igw', 'www', ON, 'prod egress through its own IGW')
E('n3', 'nat_egress', 'n-igw-eg', 'x-eip', ON, 'egress IGW → internet as EIP 3.120.0.10')
E('e-status', 'dns', 'n-r53', 'd-status', OR, 'CNAME status → example.statuspage.io', directed=False)
E('e-mx', 'dns', 'n-r53', 'd-mx', OR, 'MX → Google Workspace', directed=False)
E('e-legacy', 'dns', 'n-r53', 'd-legacy', OR, 'A legacy → 3.120.55.21 (dangling)', directed=False)
# identity
E('e-idcgrp', 'hierarchy', 'i-idc', 'i-grp', ['identity'], 'group in Identity Center')
E('e-idcP', 'sso_assignment', 'i-grp', 'i-ssoP', ['identity'], 'contractors → AdministratorAccess · prod')
E('e-idcD', 'sso_assignment', 'i-grp', 'i-ssoD', ['identity'], 'contractors → AdministratorAccess · dev')
E('e-idcS', 'sso_assignment', 'i-grp', 'i-ssoS', ['identity'], 'contractors → AdministratorAccess · sandbox-1')
E('e-pass', 'trust', 'i-ci', 'i-app', ['identity'], 'iam:PassRole')
E('e-msp', 'trust', 'i-msp', 'i-oaar', ['identity'], 'dev trusted, no condition', gate=('fail', 'no condition'))
# data access
E('e-snowlake', 'data_access', 'i-snow', 'b-lake', ['identity', 'data'], 's3:GetObject')
E('e-appart', 'data_access', 'i-app', 'b-art', ['identity', 'data'], 's3:GetObject (decision 3)')
E('e-trail', 'data_access', 'i-scan', 'b-trail', ['identity', 'data'], 'read-only')
E('w-orders', 'data_access', 'n-at-pr', 'b-orders', ['network', 'data'], '5432/tcp ← 10.0.0.0/8 (every spoke and on-prem)')
# network: attachments, wiring
ATT_NAME = {a[0]: a[4] for a in ATTS}
E('a-sh', 'tgw_attachment', 'n-at-sh', 'n-tgw', ['network'], 'attachment · shared VPC')
E('ep-sh', 'endpoint', 'n-at-sh', 'n-vpce', ['network'], 'endpoint path → vpce-0a1b')
E('a-in', 'tgw_attachment', 'n-at-in', 'n-tgw', ['network'], 'attachment · inspection VPC: no route uses it', unused=True)
E('a-eg', 'tgw_attachment', 'n-tgw', 'n-at-eg', ['network'], '0.0.0.0/0 → egress attachment')
E('a-pr', 'tgw_attachment', 'n-at-pr', 'n-tgw', ['network'], 'attachment · prod VPC')
E('a-dv', 'tgw_attachment', 'n-at-dv', 'n-tgw', ['network'], 'attachment · dev VPC (dev 0.0.0.0/0 → tgw)')
E('a-vpn', 'vpn', 'n-vpn', 'n-tgw', ['network'], 'VPN attachment (att-vpn)')
E('w-pr', 'tgw_attachment', 'n-app', 'n-at-pr', ['network'], 'prod 10.0.0.0/8 → tgw')
E('w-dv', 'tgw_attachment', 'n-devapp', 'n-at-dv', ['network'], 'dev 0.0.0.0/0 → tgw')
E('w-pr-igw', 'internet', 'n-app', 'n-igw', ['network'], "prod 0.0.0.0/0 → its own IGW")
E('igw-alb', 'internet', 'n-igw', 'n-alb', ['network'], 'internet → web tier', gate=('fail', 'exposed now'))
E('n1', 'nat_egress', 'n-at-eg', 'n-nat', ['network'], 'egress subnet → NAT')
E('n2', 'nat_egress', 'n-nat', 'n-igw-eg', ['network'], 'NAT → egress IGW')
E('as-tgw', 'route_assoc', 'n-rt', 'n-tgw', ['network'], 'route table of the TGW', directed=False,
  routes=[{'dest': r['dest'], 'target': r['target']} for r in TGW_ROUTES])
for eid, att, nm, dest in [('as-sh', 'n-at-sh', 'shared', '10.3.0.0/16'), ('as-in', 'n-at-in', 'inspection', None),
                           ('as-eg', 'n-at-eg', 'egress', '10.0.0.0/22'), ('as-pr', 'n-at-pr', 'prod', '10.1.0.0/16'),
                           ('as-dv', 'n-at-dv', 'dev', '10.2.0.0/16')]:
    rts = [{'dest': r['dest'], 'target': r['target']} for r in TGW_ROUTES if r['target'] == ATT_NAME[att]]
    E(eid, 'route_assoc', 'n-rt', att, ['network'], 'association · ' + nm, directed=False, routes=rts or None)
E('as-vpn', 'route_assoc', 'n-rt', 'n-vpn', ['network'], 'association · VPN', directed=False,
  routes=[{'dest': '10.50.0.0/16', 'target': 'att-vpn'}])
# resolver-only legs (decision 3)
E('r-art', 'endpoint', 'n-vpce', 'b-art', ['network', 'data', 'resolver'], 'via vpce-0a1b')
E('r-pubart', 'nat_egress', 'x-pubs3', 'b-art', ['outside', 'network', 'data', 'resolver'], 'SourceIp 3.120.0.10 passes')
E('r-eip', 'nat_egress', 'x-eip', 'x-pubs3', ['outside', 'network', 'resolver'], 'as 3.120.0.10 → public S3')
E('r-gh', 'internet', 'x-runners', 'x-pubs3', ['outside', 'network', 'resolver'], 'runner → public S3')
E('r-partner', 'internet', 'p-partner', 'x-pubs3', ['outside', 'network', 'resolver'], 'partner-office → public S3')
E('r-inet', 'internet', 'www', 'x-pubs3', ['outside', 'network', 'resolver'], 'any other public address → public S3')
# pins (same thing on two planes)
PLANE = {n['id']: n['plane'] for n in nodes}
for eid, a, b, lab in [('pin-prod-1', 'i-ssoP', 'n-vprod', 'prod account'), ('pin-prod-2', 'n-vprod', ACC['prod'], 'prod account'),
                       ('pin-prod-3', ACC['prod'], 'b-orders', 'prod account'), ('pin-ci', 'i-app', 'n-app', 'app-role is the instance profile of app-1, app-2'),
                       ('pin-art', 'i-bpol', 'b-art', 'the artifacts bucket and its bucket policy'), ('pin-dev-1', 'i-ssoD', 'n-vdev', 'dev account'),
                       ('pin-dev-2', 'n-vdev', ACC['dev'], 'dev account')]:
    E(eid, 'pin', a, b, sorted({PLANE[a], PLANE[b]}), lab, directed=False)
# org hierarchy
for o in org['ous']:
    E('h-' + o['id'], 'hierarchy', ROOT, o['id'], ['accounts'], 'OU', )
for a in org['accounts']:
    if a['ou'] != ROOT:
        E('h-' + a['id'], 'hierarchy', a['ou'], a['id'], ['accounts'], 'account')
E('h-' + ACC['mgmt'], 'hierarchy', ROOT, ACC['mgmt'], ['accounts'], 'management account')

# ------------------------------------------------------------------ findings
F = [
    ('CM-IAM-004', 'critical', 'i-ci', 'GitHub OIDC trust checks aud only, no sub: any repository assumes ci-deploy, then admin via iam:PassRole'),
    ('CM-TGW-001', 'critical', 'n-tgw', 'One flat TGW route table: every VPC and on-prem reach each other; the inspection VPC is bypassed'),
    ('CM-XACCT-003', 'critical', 'i-msp', 'Northwind MSP assumes msp-support (AdministratorAccess) with no ExternalId'),
    ('CM-XACCT-006', 'high', 'i-idc', 'Identity Center: Okta group contractors get AdministratorAccess in prod, dev and sandbox-1'),
    ('CM-ORG-001', 'high', 'n-legacy', 'A workload (legacy-ad) runs in the management account, where no SCP applies'),
    ('CM-XACCT-001', 'high', 'i-oaar', 'sandbox-1 OrganizationAccountAccessRole trusts the dev account with no condition'),
    ('CM-RECON-003', 'high', 'n-devapp', 'SG admits 22/tcp from cloud range 18.200.0.0/16 (EC2 eu-west-1); latent, no route in'),
    ('CM-RECON-202', 'high', 'n-r53', 'legacy.example.com → 3.120.55.21 is dangling: no EIP/ENI in 8/8 accounts'),
    ('CM-TGW-003', 'high', 'n-igw', 'prod VPC has its own IGW: it bypasses central egress and inspection'),
    ('CM-ORG-003', 'high', 'ou-work', 'Workloads OU lacks the baseline guardrails (deny-leave-org, protect trail + GuardDuty)'),
    ('CM-EXT-001', 'high', 'b-art', 'Unidentified account 999988887777 can write the deploy source (artifacts Get + PutObject)'),
    ('CM-XACCT-007', 'high', 'b-art', 'No RCP perimeter: RCPFullAWSAccess only, so outside principals are not fenced'),
    ('CM-LOG-002', 'medium', ACC['prod'], 'GuardDuty is not enabled in prod us-east-1'),
    ('CM-EPR-007', 'medium', 'n-nat', 'Network condition cannot tell spokes apart: SourceIp 3.120.0.10 is the shared hub NAT, so every hub-routed spoke (dev) passes the artifacts perimeter'),
    ('CM-EPR-013', 'medium', 'i-bpol', 'Conditioned grant with no satisfier: 999988887777 Get + Put is dormant behind the perimeter, one policy edit from live'),
]
REGION_OF_FINDING = {'CM-RECON-003': 'x-latent', 'CM-RECON-202': 'd-legacy', 'CM-EXT-001': 'p-9999', 'CM-EPR-013': 'p-9999', 'CM-XACCT-003': 'p-nw', 'CM-IAM-004': 'p-gh'}
findings = []
for fid, sev, node, title in F:
    f = {'id': fid, 'check': fid.rsplit('-', 1)[0], 'severity': sev, 'title': title, 'node': node, 'detail': title}
    if fid.startswith('CM-EPR'):
        f['decision'] = 'd3'
    if fid in REGION_OF_FINDING:
        f['region'] = REGION_OF_FINDING[fid]
    findings.append(f)

# ------------------------------------------------------------------ paths (exactly 5)
paths = [
    {'id': 'P-GH-ADMIN', 'severity': 'critical', 'title': 'Any GitHub repository → admin over prod',
     'steps': ['p-gh', 'i-ci', 'i-app', 'n-app'], 'edges': ['e-gh', 'e-pass', 'pin-ci'],
     'story': 'GitHub OIDC trust checks aud only, so any repository assumes ci-deploy. ci-deploy can iam:PassRole app-role and ec2:RunInstances: admin over prod (CM-IAM-004).'},
    {'id': 'P-NW-SBX', 'severity': 'critical', 'title': 'Northwind MSP → admin in dev → sandbox-1',
     'steps': ['p-nw', 'i-msp', 'i-oaar'], 'edges': ['e-nw', 'e-msp'],
     'story': 'Northwind MSP assumes msp-support (AdministratorAccess) with no ExternalId, then sandbox-1 OrganizationAccountAccessRole trusts dev with no condition (CM-XACCT-003, CM-XACCT-001).'},
    {'id': 'P-OKTA-ADMIN', 'severity': 'high', 'title': 'Okta contractors → AdministratorAccess in 3 accounts',
     'steps': ['p-okta', 'i-idc', 'i-grp', 'i-ssoP', 'i-ssoD', 'i-ssoS'], 'edges': ['e-okta', 'e-idcgrp', 'e-idcP', 'e-idcD', 'e-idcS'],
     'story': 'Whoever Okta puts in contractors gets AdministratorAccess in prod, dev and sandbox-1 through Identity Center; MFA at Okta is not visible to the scanner (CM-XACCT-006).'},
    {'id': 'P-HQ-ORDERS', 'severity': 'critical', 'title': 'hq-datacenter → orders-db over the flat TGW',
     'steps': ['onprem-hq', 'n-vpn', 'n-tgw', 'n-at-pr', 'b-orders'], 'edges': ['e-hq', 'a-vpn', 'a-pr', 'w-orders'],
     'story': 'On-prem 10.50.0.0/16 enters over the VPN into the single flat route table (10.1.0.0/16 → att-prod) and reaches the unencrypted orders-db on 5432; nothing routes via inspection (CM-TGW-001).'},
    {'id': 'P-9999-ART', 'severity': 'high', 'title': 'Unidentified 999988887777 → writes the deploy source',
     'steps': ['p-9999', 'b-art', 'i-app'], 'edges': ['e-9999', 'e-appart'],
     'story': 'A bucket-policy grant lets 999988887777 Get + PutObject on artifacts, the bucket prod deploys from. The perimeter Deny keeps it dormant today, one policy edit from live (CM-EXT-001, CM-EPR-013).'},
]

# ------------------------------------------------------------------ decisions
EPR_TO_VIEW = {'ex-okta': ['p-okta'], 'mg-idc': ['i-idc'], 'pr-admin': ['i-ssoP'], 'ouwork': ['ou-work'], 'mg-org': [ROOT, ACC['mgmt']],
               'ex-gh': ['p-gh'], 'pr-ci': ['i-ci'], 'ss-art': ['b-art', 'i-bpol']}
decisions = []
for i, s in enumerate(EPR['mock']['scenarios']):
    did = 'd%d' % (i + 1)
    lay = [{'order': j + 1, 'name': L.get('name', ''), 'level': L.get('level', ''), 'statement': L.get('statement', ''),
            'effect': L.get('effect'), 'detail': L.get('detail', '')} for j, L in enumerate(s['layers'])]
    d = {'id': did, 'question': s['question'], 'principal': s['principal'], 'action': s['action'], 'resource': s['resource'],
         'verdict': s['verdict'], 'layers': lay, 'explanation': s['explanation'], 'via': s.get('via', ''),
         'account': s.get('account', ''), 'ou_path': s.get('ou_path', []), 'condition_context': s.get('condition_context', '')}
    inv = []
    for fi in s.get('focus_items', []):
        for x in fi['ids']:
            inv += EPR_TO_VIEW.get(x, [])
    if did == 'd1':
        sets = {'satisfies': [], 'does_not': [], 'unknown': [], 'not_bound': [],
                'involved': ['p-okta', 'i-idc', 'i-grp', 'i-ssoP', 'ou-work', ROOT, ACC['prod']]}
        d['edge_sets'] = {'involved': ['e-okta', 'e-idcgrp', 'e-idcP', 'h-ou-work', 'h-' + ACC['prod']]}
    elif did == 'd2':
        sets = {'satisfies': [], 'does_not': [], 'unknown': [], 'not_bound': [],
                'involved': ['p-gh', 'i-ci', ROOT, 'ou-work', ACC['prod'], ACC['mgmt']]}
        d['edge_sets'] = {'involved': ['e-gh', 'h-ou-work', 'h-' + ACC['prod']]}
    else:
        d['condition'] = 'aws:SourceVpce = vpce-0a1b OR aws:SourceIp = 3.120.0.10'
        sets = {'satisfies': ['n-app', 'i-app', 'n-vprod', 'sn-prod-app', 'n-at-pr', 'n-tgw', 'n-at-sh', 'n-vshared', 'n-vpce', 'i-bpol', 'b-art',
                              'n-vdev', 'n-devapp', 'n-at-dv', 'n-at-eg', 'n-vegr', 'n-nat', 'n-igw-eg', 'x-eip'],
                'does_not': ['p-partner', 'p-gh', 'x-runners', 'x-any', 'www'],
                'unknown': ['onprem-hq', 'n-vpn'],
                'not_bound': ['p-9999'],
                'involved': ['x-pubs3', ROOT, 'ou-work', 'ou-infra', ACC['prod'], ACC['shared']]}
        d['edge_sets'] = {'satisfies': ['e-appart', 'w-pr', 'a-pr', 'a-sh', 'ep-sh', 'r-art', 'w-dv', 'a-dv', 'a-eg', 'n1', 'n2', 'n3', 'r-eip', 'r-pubart'],
                          'does_not': ['r-gh', 'r-partner', 'r-inet'], 'unknown': ['e-hq', 'a-vpn'], 'not_bound': ['e-9999'], 'involved': []}
        d['notes'] = {'n-vprod': 'S3 → vpce-0a1b over the TGW', 'n-vpce': 'SourceVpce = vpce-0a1b ✓', 'i-app': 'principal · app-role', 'n-app': 'app-1, app-2',
                      'n-vdev': 'via NAT 3.120.0.10 ✓', 'n-nat': 'SourceIp 3.120.0.10 · shared by hub spokes', 'x-pubs3': 'passes only SourceIp 3.120.0.10',
                      'p-gh': 'runner IP not listed', 'x-runners': 'runner IP not listed', 'p-partner': 'IP not listed', 'www': 'any other public address: IP not listed',
                      'x-any': 'IP not listed', 'onprem-hq': 'own egress not declared', 'n-vpn': 'hq egress undeclared', 'p-9999': 'not bound · grant dormant',
                      'b-art': 'resource · s3:GetObject /*', 'n-igw-eg': 'leaves as 3.120.0.10'}
        d['satisfied_by'] = s.get('satisfied_by', [])
        d['not_satisfied_by'] = s.get('not_satisfied_by', [])
        d['findings'] = ['CM-EPR-007', 'CM-EPR-013']
    for x in inv:
        if x not in sets['involved'] and not any(x in v for v in sets.values()):
            sets['involved'].append(x)
    d['sets'] = sets
    decisions.append(d)

# ------------------------------------------------------------------ matrix (from design/matrix/_tools/layers.js)
COLS = [('mgmt', 'management', 'account', ACC['mgmt'], ROOT), ('log', 'log-archive', 'account', ACC['log'], 'ou-sec'),
        ('audit', 'audit', 'account', ACC['audit'], 'ou-sec'), ('net', 'network', 'account', ACC['net'], 'ou-infra'),
        ('shared', 'shared-services', 'account', ACC['shared'], 'ou-infra'), ('prod', 'prod', 'account', ACC['prod'], 'ou-work'),
        ('dev', 'dev', 'account', ACC['dev'], 'ou-work'), ('sbx', 'sandbox-1', 'account', ACC['sbx'], 'ou-sbx'),
        ('odb', 'orders-db', 'jewel', 'b-orders', None), ('art', 'artifacts', 'jewel', 'b-art', None),
        ('dl', 'datalake', 'jewel', 'b-lake', None), ('trail', 'org-trail-logs', 'jewel', 'b-trail', None)]
cols = []
for k, label, kind, ref, ou in COLS:
    c = {'id': 'c-' + k, 'label': label, 'kind': kind, 'ref': ref}
    if ou: c['ou'] = ou
    cols.append(c)
A = lambda tag, sev=None, n=1: ('allow', tag, sev, None, n)
Cd = lambda tag, n=1, sev=None: ('conditional', tag, sev, None, n)
Lt = lambda sev=None: ('none', None, sev, 'latent', 0)
TR = lambda lab: ('none', lab, None, 'transit', 0)
HM = lambda sev=None: ('none', None, sev, 'home', 0)
UK = lambda lab: ('none', lab, None, 'unknown', 0)
ROWS = [  # id, label, kind, ref, recon, findings, cells, paths-by-col
    ('m-9999', '999988887777', 'party', 'p-9999', 'UNIDENTIFIED', ['CM-EXT-001', 'CM-XACCT-007'],
     {'shared': A('WRT'), 'prod': A('CODE', 'high'), 'art': A('WRT', 'high')}, {'prod': ['P-9999-ART'], 'art': ['P-9999-ART']}),
    ('m-nw', 'Northwind MSP', 'party', 'p-nw', 'NAMED', ['CM-XACCT-003', 'CM-XACCT-001'],
     {'dev': A('ADM', 'critical'), 'sbx': A('ADM', 'high')}, {'dev': ['P-NW-SBX'], 'sbx': ['P-NW-SBX']}),
    ('m-hq', 'hq-datacenter', 'party', 'onprem-hq', 'NAMED', ['CM-TGW-001'],
     {'net': TR('via TGW'), 'shared': A('NET'), 'prod': A('NET'), 'dev': A('NET'), 'odb': A('NET', 'high'), 'art': UK('egress undeclared')}, {'odb': ['P-HQ-ORDERS'], 'prod': ['P-HQ-ORDERS']}),
    ('m-partner', 'partner-office', 'party', 'p-partner', 'NAMED', [], {'prod': A('NET')}, {}),
    ('m-okta', 'Okta', 'party', 'p-okta', 'VENDOR', ['CM-XACCT-006'],
     {'mgmt': TR('via IdC'), 'prod': A('ADM', 'high'), 'dev': A('ADM', 'high'), 'sbx': A('ADM', 'high'), 'odb': A('ADM'), 'art': Cd('RD', 2)},
     {'prod': ['P-OKTA-ADMIN'], 'dev': ['P-OKTA-ADMIN'], 'sbx': ['P-OKTA-ADMIN']}),
    ('m-gh', 'GitHub Actions', 'party', 'p-gh', 'VENDOR', ['CM-IAM-004'],
     {'prod': A('ADM', 'critical'), 'odb': A('ADM'), 'art': Cd('RD', 2)}, {'prod': ['P-GH-ADMIN'], 'odb': ['P-GH-ADMIN']}),
    ('m-dd', 'Datadog', 'party', 'p-dd', 'VENDOR', [], {'mgmt': A('RD')}, {}),
    ('m-snow', 'Snowflake', 'party', 'p-snow', 'VENDOR', [], {'shared': A('RD'), 'dl': A('RD')}, {}),
    ('m-latent', '18.200.0.0/16', 'party', 'x-latent', 'CLOUD_RANGE', ['CM-RECON-003'], {'dev': Lt('high')}, {}),
    ('m-inet', 'Internet', 'party', 'x-any', 'SPECIAL', ['CM-TGW-003'], {'prod': A('NET', 'high')}, {}),
    ('m-contractors', 'contractors', 'principal', 'i-grp', None, ['CM-XACCT-006'],
     {'prod': A('ADM', 'high'), 'dev': A('ADM', 'high'), 'sbx': A('ADM', 'high'), 'odb': A('ADM'), 'art': Cd('RD', 2)},
     {'prod': ['P-OKTA-ADMIN'], 'dev': ['P-OKTA-ADMIN'], 'sbx': ['P-OKTA-ADMIN']}),
    ('m-ci', 'ci-deploy · prod', 'principal', 'i-ci', None, ['CM-IAM-004'],
     {'prod': A('ADM', 'critical'), 'odb': A('ADM'), 'art': Cd('RD', 2)}, {'prod': ['P-GH-ADMIN']}),
    ('m-prodapp', 'prod app', 'workload', 'n-app', None, ['CM-TGW-001', 'CM-TGW-003'],
     {'net': TR('via TGW'), 'shared': A('NET'), 'prod': HM(), 'dev': A('NET', 'critical'), 'odb': A('NET'), 'art': Cd('RD', 2)}, {}),
    ('m-devapp', 'dev-app · dev', 'workload', 'n-devapp', None, ['CM-TGW-001', 'CM-RECON-003'],
     {'net': TR('via TGW'), 'shared': A('NET'), 'prod': A('NET', 'critical'), 'dev': HM(), 'odb': A('NET', 'critical'), 'art': Cd('via NAT', 1)}, {}),
    ('m-legacy', 'legacy-ad · mgmt', 'workload', 'n-legacy', None, ['CM-ORG-001'], {'mgmt': HM('high')}, {}),
]
D3_LENS = {'m-9999': 'not_bound', 'm-hq': 'unknown', 'm-partner': 'does_not', 'm-okta': 'does_not', 'm-gh': 'does_not',
           'm-latent': 'does_not', 'm-inet': 'does_not', 'm-contractors': 'does_not', 'm-ci': 'does_not', 'm-prodapp': 'satisfies', 'm-devapp': 'satisfies'}
TAGTXT = {'ADM': 'admin', 'RD': 'read', 'WRT': 'write', 'NET': 'network reach', 'CODE': 'code execution (deploy source)'}
rows, cells = [], []
for rid, label, kind, ref, recon, fl, cc, pp in ROWS:
    r = {'id': rid, 'label': label, 'kind': kind, 'ref': ref, 'findings': fl}
    if recon: r['recon_class'] = recon
    if rid in D3_LENS: r['decision_lens'] = {'d3': D3_LENS[rid]}
    rows.append(r)
    for k, *_ in COLS:
        if k in cc:
            v, tag, sev, glyph, n = cc[k]
            c = {'row': rid, 'col': 'c-' + k, 'verdict': v, 'paths': pp.get(k, [])}
            if glyph:
                c['glyph'] = glyph
                if tag: c['note'] = tag
            elif tag:
                c['tag'] = tag
                c['note'] = TAGTXT.get(tag, tag) + (' · %d paths' % n if n > 1 else '')
            if sev: c['severity'] = sev
            if v == 'conditional': c['decision'] = 'd3' if k == 'art' else None
            if c.get('decision') is None: c.pop('decision', None)
            cells.append(c)
matrix = {'rows': rows, 'cols': cols, 'cells': cells}

# ------------------------------------------------------------------ coverage
coverage = [
    {'scope': 'organization', 'status': 'ok', 'reason': 'all accounts read', 'detail': '8 of 8 accounts scanned', 'ref': ROOT},
    {'scope': 'regions · management 111100000000', 'status': 'partial', 'reason': 'regions_read',
     'detail': '2 of 17 enabled regions read in management (us-east-1, eu-west-1); the other 15 are unknown, not assumed empty', 'ref': ACC['mgmt']},
    {'scope': 'regions · all member accounts', 'status': 'partial', 'reason': 'regions_read',
     'detail': 'us-east-1 and eu-west-1 read in every account; 15 enabled regions not read (unknown)'},
    {'scope': 'GuardDuty · prod us-east-1', 'status': 'not_enabled', 'reason': 'guardduty:ListDetectors returned no detector',
     'detail': 'GuardDuty is not enabled in prod (222200000005) us-east-1 (CM-LOG-002)', 'ref': ACC['prod']},
    {'scope': 'sandbox-1 222200000007', 'status': 'partial', 'reason': 'fallback role',
     'detail': 'read through OrganizationAccountAccessRole downscoped with SecurityAudit + ViewOnlyAccess session policies; cloudmap-reader not deployed', 'ref': ACC['sbx']},
    {'scope': 'Okta MFA policy', 'status': 'unknown', 'reason': 'outside AWS',
     'detail': 'MFA enforcement at Okta is not visible to the scanner (Okta connector later)', 'ref': 'p-okta'},
    {'scope': 'hq-datacenter egress', 'status': 'unknown', 'reason': 'not declared in cloudmap.toml',
     'detail': "hq-datacenter's own internet egress is not declared, so decision 3 stays unknown for that path", 'ref': 'onprem-hq'},
    {'scope': 'recon', 'status': 'ok', 'reason': 'offline datasets', 'detail': 'tier 0a · 0 non-AWS requests · ip-ranges 2026-11-12, cloudmap.toml 2026-11-18, catalog 2026.11'},
    {'scope': 'Security Hub · audit', 'status': 'denied', 'reason': 'AccessDenied on securityhub:GetFindings',
     'detail': 'the scanner role lacks securityhub:GetFindings in audit; findings from Security Hub not imported', 'ref': ACC['audit']},
]

layout_hints = {
    'globe_side': 'right', 'onprem_side': 'left',
    'ou_order': [ROOT, 'ou-sec', 'ou-infra', 'ou-work', 'ou-sbx'],
    'plane_order': ['identity', 'network', 'accounts', 'data'],
    'plane_size': [900, 320],
    'pos': {k: list(v) for k, v in POS.items()},
    'rect': {k: list(v) for k, v in RECT.items()},
    'globe_pos': GLOBE_POS,
    'globe_pos_note': 'globe_pos = [degrees from the view axis, degrees around it]; pos/rect in plane units (plane_size); hints only',
}

view = {'schema': 'cmap-view/1', 'scan': scan, 'org': org, 'planes': planes, 'nodes': nodes, 'edges': edges, 'globe': globe,
        'onprem': onprem, 'findings': findings, 'paths': paths, 'decisions': decisions, 'matrix': matrix, 'coverage': coverage,
        'layout_hints': layout_hints}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, 'w') as fh:
    json.dump(view, fh, indent=1, ensure_ascii=False)
    fh.write('\n')
print('wrote', OUT, {k: len(v) for k, v in view.items() if isinstance(v, list)})
