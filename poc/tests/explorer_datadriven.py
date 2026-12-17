#!/usr/bin/env python3
"""Data-driven proof for the Explorer view.

Copies POC/sample/view.json, changes the organization (adds an account with a VPC, an attachment, a bucket and a
new outside party; removes the inspection VPC and its attachment; renames prod; bumps a footprint), rebuilds the
page with the generator, renders it with Playwright, and checks that the Explorer layout followed the data:
new things are drawn, removed things are gone, nothing is hard-coded. Screenshots go to the output directory.

Usage: python3 explorer_datadriven.py [outdir]
"""
import copy, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, 'out_dd')
os.makedirs(OUT, exist_ok=True)

src = json.load(open(os.path.join(POC, 'sample', 'view.json')))
m = copy.deepcopy(src)

# 1. a new account in the Workloads OU, with a VPC, a subnet, an instance, a TGW attachment and a bucket
ACC = '222200000099'
m['org']['accounts'].append({'id': ACC, 'name': 'analytics', 'ou': 'ou-work', 'email_fp': 'x', 'is_management': False,
                             'delegated_admin': [], 'tags': {}})
m['nodes'] += [
    {'id': ACC, 'type': 'account', 'icon': 'account-group', 'name': 'analytics', 'plane': 'accounts', 'account': ACC,
     'layers': ['accounts'], 'attrs': {}},
    {'id': 'dd-vpc', 'type': 'vpc', 'icon': 'vpc-group', 'name': 'analytics VPC', 'short': 'analytics VPC', 'plane': 'network',
     'account': ACC, 'cidr': '10.9.0.0/16', 'layers': ['network'], 'attrs': {}},
    {'id': 'dd-sub', 'type': 'subnet', 'icon': 'private-subnet', 'name': 'private', 'plane': 'network', 'account': ACC,
     'vpc': 'dd-vpc', 'layers': ['network'], 'attrs': {}},
    {'id': 'dd-ec2', 'type': 'ec2-instance', 'icon': 'ec2-instance', 'name': 'spark', 'short': 'spark', 'plane': 'network',
     'account': ACC, 'vpc': 'dd-vpc', 'subnet': 'dd-sub', 'layers': ['network'], 'attrs': {'SG': '7077 <- 10.0.0.0/8'}},
    {'id': 'dd-att', 'type': 'tgw-attachment', 'icon': 'tgw-attachment', 'name': 'att-analytics', 'short': 'att-analytics',
     'plane': 'network', 'account': '222200000003', 'vpc': 'dd-vpc', 'layers': ['network'], 'attrs': {}},
    {'id': 'dd-bkt', 'type': 's3-bucket', 'icon': 's3-bucket', 'name': 'warehouse', 'short': 'warehouse', 'plane': 'data',
     'account': ACC, 'layers': ['data'], 'attrs': {}},
    {'id': 'dd-role', 'type': 'iam-role', 'icon': 'iam-role', 'name': 'acme-etl', 'short': 'acme-etl', 'plane': 'identity',
     'account': ACC, 'layers': ['identity'], 'attrs': {}},
]
m['edges'] += [
    {'id': 'dd-e1', 'kind': 'tgw_attachment', 'from': 'dd-att', 'to': 'n-tgw', 'directed': True, 'layers': ['network'], 'label': 'attachment · analytics'},
    {'id': 'dd-e2', 'kind': 'tgw_attachment', 'from': 'dd-ec2', 'to': 'dd-att', 'directed': True, 'layers': ['network'], 'label': '10.0.0.0/8 → tgw'},
    {'id': 'dd-e3', 'kind': 'trust', 'from': 'dd-acme', 'to': 'dd-role', 'directed': True, 'layers': ['outside', 'identity'], 'label': 'role trust'},
    {'id': 'dd-e4', 'kind': 'data_access', 'from': 'dd-role', 'to': 'dd-bkt', 'directed': True, 'layers': ['identity', 'data'], 'label': 's3:*'},
]
m['globe']['regions'].append({'id': 'dd-acme', 'party': 'Acme ETL', 'label': 'Acme ETL', 'kind': 'identity',
                              'recon_class': 'UNIDENTIFIED', 'footprint': 6, 'icon': 'generic-app', 'connector': 'none',
                              'layers': ['outside', 'identity']})
m['paths'].append({'id': 'P-DD', 'severity': 'critical', 'title': 'Acme ETL → warehouse (write)', 'steps': ['dd-acme', 'dd-role', 'dd-bkt'],
                   'edges': ['dd-e3', 'dd-e4'], 'story': 'An unidentified ETL vendor can write the warehouse.'})

# 2. remove the inspection VPC with everything inside it and every reference to it
gone = {n['id'] for n in m['nodes'] if n['id'] == 'n-vinsp' or n.get('vpc') == 'n-vinsp'}
m['nodes'] = [n for n in m['nodes'] if n['id'] not in gone]
gone_e = {e['id'] for e in m['edges'] if e['from'] in gone or e['to'] in gone}
m['edges'] = [e for e in m['edges'] if e['id'] not in gone_e]
for p in m['paths']:
    p['steps'] = [s for s in p['steps'] if s not in gone]
    p['edges'] = [e for e in p['edges'] if e not in gone_e]
m['findings'] = [f for f in m['findings'] if f['node'] not in gone]
for d in m['decisions']:
    for k, v in d.get('sets', {}).items():
        d['sets'][k] = [x for x in v if x not in gone]
    for k, v in (d.get('edge_sets') or {}).items():
        d['edge_sets'][k] = [x for x in v if x not in gone_e]
    if d.get('notes'):
        d['notes'] = {k: v for k, v in d['notes'].items() if k not in gone}
mx = m['matrix']
for c in mx['cells']:
    c['paths'] = [p for p in c.get('paths', []) if any(q['id'] == p for q in m['paths'])]

# 3. rename prod, and make Okta's footprint bigger
for a in m['org']['accounts']:
    if a['id'] == '222200000005':
        a['name'] = 'production'
for r in m['globe']['regions']:
    if r['id'] == 'p-okta':
        r['footprint'] = 25

dd_json = os.path.join(OUT, 'view-modified.json')
json.dump(m, open(dd_json, 'w'), indent=1)
html = os.path.join(OUT, 'explorer-dd.html')
r = subprocess.run([sys.executable, os.path.join(POC, 'generator', 'cloudmap_map.py'), '--from', dd_json, '--views', 'explorer',
                    '--default', 'explorer', '-o', html], capture_output=True, text=True)
print(r.stdout.strip(), r.stderr.strip())
if r.returncode != 0:
    sys.exit('generator failed')
r = subprocess.run(['node', os.path.join(HERE, 'explorer_dd_check.js'), html, OUT], capture_output=True, text=True)
print(r.stdout.strip())
if r.stderr.strip():
    print(r.stderr.strip())
sys.exit(r.returncode)
