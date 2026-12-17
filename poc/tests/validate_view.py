#!/usr/bin/env python3
"""Validate a cmap-view/1 file: JSON Schema (needs jsonschema, so run with POC/../motoenv/bin/python) plus
referential integrity and the data rules from CONTRACT.md / LAYERS_BRIEF / ICONS_BRIEF.

usage: motoenv/bin/python POC/tests/validate_view.py [view.json]    exit 0 = pass, 1 = errors
"""
import json, os, re, sys

HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
SCHEMA = os.path.join(POC, 'schema', 'cmap-view-1.schema.json')
ICONS = os.path.join(os.path.dirname(POC), 'design', 'icons', 'icons.json')
VIEW = sys.argv[1] if len(sys.argv) > 1 else os.path.join(POC, 'sample', 'view.json')

errors = []


def err(msg):
    errors.append(msg)


v = json.load(open(VIEW, encoding='utf-8'))
schema = json.load(open(SCHEMA, encoding='utf-8'))

# ---------------- 1. JSON Schema
try:
    import jsonschema
    vcls = jsonschema.validators.validator_for(schema)
    for e in sorted(vcls(schema).iter_errors(v), key=lambda e: list(e.absolute_path)):
        err('schema: /%s: %s' % ('/'.join(map(str, e.absolute_path)), e.message))
    from importlib.metadata import version; schema_mode = 'jsonschema %s' % version('jsonschema')
except ImportError:
    schema_mode = 'SKIPPED (jsonschema not installed; run with motoenv/bin/python)'
    err('schema: jsonschema not available')

# ---------------- 2. ids: uniqueness
org = v['org']
node_ids = [n['id'] for n in v['nodes']]
region_ids = [r['id'] for r in v['globe']['regions']]
edge_ids = [e['id'] for e in v['edges']]
org_ids = [org['root']['id']] + [o['id'] for o in org['ous']] + [a['id'] for a in org['accounts']]
other = {
    'edges': edge_ids, 'findings': [f['id'] for f in v['findings']], 'paths': [p['id'] for p in v['paths']],
    'decisions': [d['id'] for d in v['decisions']], 'matrix.rows': [r['id'] for r in v['matrix']['rows']],
    'matrix.cols': [c['id'] for c in v['matrix']['cols']], 'onprem.vpn': [x['id'] for x in v['onprem']['vpn']],
}
glob = node_ids + region_ids + [v['onprem']['id']] + ([v['globe']['id']] if v['globe'].get('id') else [])
for k, ids in other.items():
    glob += ids
seen = {}
for i in glob:
    seen[i] = seen.get(i, 0) + 1
for i, c in seen.items():
    if c > 1:
        err('duplicate id: %s (x%d)' % (i, c))
for i in set(org_ids):
    if org_ids.count(i) > 1:
        err('duplicate org id: %s' % i)
# org entities may be mirrored by an accounts-plane node with the same id (and only by such a node)
NODES = {n['id']: n for n in v['nodes']}
for i in org_ids:
    if i in NODES and NODES[i]['type'] not in ('org-root', 'ou', 'account'):
        err('org id %s reused by non-org node type %s' % (i, NODES[i]['type']))
    if i in seen and i not in NODES:
        err('org id %s collides with a non-node id' % i)

# ---------------- 3. referential integrity
ENT = set(node_ids) | set(region_ids) | {v['onprem']['id']} | set(org_ids)
if v['globe'].get('id'):
    ENT.add(v['globe']['id'])
EDGES = {e['id']: e for e in v['edges']}
PATHS = {p['id'] for p in v['paths']}
FIND = {f['id'] for f in v['findings']}
DEC = {d['id'] for d in v['decisions']}
ACCTS = {a['id'] for a in org['accounts']}
OUS = {o['id'] for o in org['ous']} | {org['root']['id']}

for o in org['ous']:
    if o['parent'] not in OUS: err('ou %s parent %s unresolved' % (o['id'], o['parent']))
for a in org['accounts']:
    if a['ou'] not in OUS: err('account %s ou %s unresolved' % (a['id'], a['ou']))
for n in v['nodes']:
    for k, pool in (('account', ACCTS), ('vpc', NODES), ('subnet', NODES)):
        if k in n and n[k] not in pool:
            err('node %s.%s = %s unresolved' % (n['id'], k, n[k]))
    if 'vpc' in n and n['vpc'] in NODES and NODES[n['vpc']]['type'] != 'vpc':
        err('node %s.vpc is not a vpc' % n['id'])
    if 'subnet' in n and n['subnet'] in NODES and NODES[n['subnet']]['type'] != 'subnet':
        err('node %s.subnet is not a subnet' % n['id'])
for e in v['edges']:
    for k in ('from', 'to'):
        if e[k] not in ENT: err('edge %s.%s = %s unresolved' % (e['id'], k, e[k]))
for x in v['onprem']['vpn']:
    if x.get('to_node') not in NODES: err('onprem vpn %s to_node unresolved' % x.get('id'))
for f in v['findings']:
    if f['node'] not in ENT: err('finding %s node %s unresolved' % (f['id'], f['node']))
    if 'region' in f and f['region'] not in region_ids: err('finding %s region unresolved' % f['id'])
    if 'decision' in f and f['decision'] not in DEC: err('finding %s decision unresolved' % f['id'])
for p in v['paths']:
    for s in p['steps']:
        if s not in ENT: err('path %s step %s unresolved' % (p['id'], s))
    for s in p['edges']:
        if s not in EDGES: err('path %s edge %s unresolved' % (p['id'], s))
    # every path edge connects two of its steps
    st = set(p['steps'])
    for s in p['edges']:
        if s in EDGES and not ({EDGES[s]['from'], EDGES[s]['to']} <= st):
            err('path %s edge %s does not join two of its steps' % (p['id'], s))
for d in v['decisions']:
    for k, ids in d['sets'].items():
        for i in ids:
            if i not in ENT: err('decision %s sets.%s %s unresolved' % (d['id'], k, i))
    for k, ids in d.get('edge_sets', {}).items():
        for i in ids:
            if i not in EDGES: err('decision %s edge_sets.%s %s unresolved' % (d['id'], k, i))
    for i in d.get('notes', {}):
        if i not in ENT and i not in EDGES: err('decision %s note key %s unresolved' % (d['id'], i))
    for i in d.get('findings', []):
        if i not in FIND: err('decision %s finding %s unresolved' % (d['id'], i))
m = v['matrix']
ROWS = {r['id'] for r in m['rows']}
COLS = {c['id'] for c in m['cols']}
for r in m['rows']:
    if r['ref'] not in ENT: err('matrix row %s ref %s unresolved' % (r['id'], r['ref']))
    for i in r.get('findings', []):
        if i not in FIND: err('matrix row %s finding %s unresolved' % (r['id'], i))
    for i in r.get('decision_lens', {}):
        if i not in DEC: err('matrix row %s decision_lens %s unresolved' % (r['id'], i))
for c in m['cols']:
    if c['ref'] not in ENT: err('matrix col %s ref %s unresolved' % (c['id'], c['ref']))
    if c['kind'] == 'account' and c['ref'] not in ACCTS: err('matrix col %s ref is not an account' % c['id'])
    if 'ou' in c and c['ou'] not in OUS: err('matrix col %s ou unresolved' % c['id'])
cellkeys = set()
for c in m['cells']:
    if c['row'] not in ROWS: err('matrix cell row %s unresolved' % c['row'])
    if c['col'] not in COLS: err('matrix cell col %s unresolved' % c['col'])
    if (c['row'], c['col']) in cellkeys: err('matrix duplicate cell %s/%s' % (c['row'], c['col']))
    cellkeys.add((c['row'], c['col']))
    for p in c.get('paths', []):
        if p not in PATHS: err('matrix cell %s/%s path %s unresolved' % (c['row'], c['col'], p))
    if c.get('decision') and c['decision'] not in DEC: err('matrix cell decision unresolved')
for c in v['coverage']:
    if 'ref' in c and c['ref'] not in ENT: err('coverage %s ref %s unresolved' % (c['scope'], c['ref']))
for k in ('pos', 'rect', 'globe_pos'):
    for i in v.get('layout_hints', {}).get(k, {}):
        if i not in ENT: err('layout_hints.%s key %s unresolved' % (k, i))

# ---------------- 4. data rules
icons = set(json.load(open(ICONS, encoding='utf-8')))
for n in v['nodes']:
    if n['icon'] not in icons: err('node %s icon %s not in icons.json' % (n['id'], n['icon']))
for r in v['globe']['regions']:
    if r.get('icon') and r['icon'] not in icons: err('region %s icon %s not in icons.json' % (r['id'], r['icon']))
for x in (v['onprem'].get('icon'), v['globe'].get('icon')):
    if x and x not in icons: err('icon %s not in icons.json' % x)

# layer intersection rule
REGION_LAYER = {'identity': 'identity', 'data': 'data', 'recon': 'recon', 'network': 'network'}
for r in v['globe']['regions']:
    need = {'outside', REGION_LAYER[r['kind']]}
    if not need <= set(r['layers']): err('region %s layers %s must include %s' % (r['id'], r['layers'], sorted(need)))
for n in v['nodes']:
    if n['plane'] not in n['layers']: err('node %s layers must include its plane %s' % (n['id'], n['plane']))
    if 'detail' in n['layers'] or 'resolver' in n['layers']: err('node %s must not hide in the overview (detail/resolver)' % n['id'])
OUTSIDE = set(region_ids) | {v['onprem']['id']} | ({v['globe']['id']} if v['globe'].get('id') else set())
KIND_TOKEN = {'tgw_attachment': 'network', 'internet': 'network', 'vpn': 'network', 'endpoint': 'network', 'nat_egress': 'network',
              'latent': 'network', 'route_assoc': 'network', 'trust': 'identity', 'sso_assignment': 'identity', 'data_access': 'data',
              'grant': 'data', 'dns': 'recon', 'hierarchy': None, 'pin': None}
for e in v['edges']:
    L = set(e['layers'])
    touches_out = e['from'] in OUTSIDE or e['to'] in OUTSIDE
    if touches_out and 'outside' not in L: err('edge %s touches an outside party but lacks the outside token' % e['id'])
    if not touches_out and 'outside' in L: err('edge %s carries outside but touches no outside party' % e['id'])
    t = KIND_TOKEN.get(e['kind'])
    if t and t not in L: err('edge %s (%s) lacks token %s' % (e['id'], e['kind'], t))
    if e['kind'] == 'pin':
        want = {NODES[e['from']]['plane'], NODES[e['to']]['plane']}
        if L != want: err('pin %s layers %s should be %s' % (e['id'], sorted(L), sorted(want)))
# globe body and network regions
if v['globe'].get('layers') and set(v['globe']['layers']) != {'outside', 'network'}:
    err('globe body layers must be outside network')

# TGW routes per VPC, never 10.0.0.0/8
for e in v['edges']:
    for r in e.get('routes', []):
        if r.get('dest') == '10.0.0.0/8': err('edge %s has a 10.0.0.0/8 TGW route' % e['id'])
for n in v['nodes']:
    for r in n.get('attrs', {}).get('routes', []) if isinstance(n.get('attrs', {}).get('routes'), list) else []:
        if r.get('dest') == '10.0.0.0/8': err('node %s has a 10.0.0.0/8 TGW route' % n['id'])
want_routes = {('10.1.0.0/16', 'att-prod'), ('10.2.0.0/16', 'att-dev'), ('10.3.0.0/16', 'att-shared')}
have = {(r['dest'], r['target']) for e in v['edges'] for r in e.get('routes', [])}
if not want_routes <= have: err('TGW per-VPC routes missing: %s' % sorted(want_routes - have))

# coverage facts
cov = json.dumps(v['coverage'])
if not re.search(r'2 of 17', cov): err('coverage must state 2 of 17 regions read in management')
if not any(c['status'] == 'not_enabled' and 'GuardDuty' in c['scope'] and 'prod' in c['scope'] for c in v['coverage']):
    err('coverage must flag GuardDuty not enabled in prod us-east-1')
if len(v['scan']['regions_read']) + len(v['scan'].get('regions_unknown', [])) != 17:
    err('regions_read + regions_unknown should be 17')
fb = v['scan'].get('fallback_roles', [])
if not any(f.get('role') == 'OrganizationAccountAccessRole' and 'SecurityAudit' in f.get('session_policy', '') and 'ViewOnlyAccess' in f.get('session_policy', '') for f in fb):
    err('scan.fallback_roles needs the sandbox-1 OrganizationAccountAccessRole example')

# counts
if len(v['paths']) != 5: err('paths: expected 5, got %d' % len(v['paths']))
if len(v['findings']) < 12: err('findings: expected >= 12, got %d' % len(v['findings']))
if len(v['decisions']) < 3: err('decisions: expected 3 (mock scenarios)')
d3 = [d for d in v['decisions'] if d['id'] == 'd3']
if not d3 or d3[0]['verdict'] != 'CONDITIONAL': err('decision d3 must be CONDITIONAL')
else:
    s = d3[0]['sets']
    for k in ('satisfies', 'does_not', 'unknown', 'not_bound'):
        if not s.get(k): err('decision d3 sets.%s is empty' % k)
fp = {r['id']: r['footprint'] for r in v['globe']['regions']}
for i, f in {'p-okta': 10, 'p-gh': 4, 'p-nw': 3, 'p-snow': 2, 'p-9999': 2, 'p-dd': 1, 'p-partner': 1, 'x-latent': 1,
             'd-legacy': 1, 'd-mx': 1, 'd-status': 1, 'x-any': 3}.items():
    if fp.get(i) != f: err('region %s footprint %s, expected %s' % (i, fp.get(i), f))

# ---------------- report
counts = {k: len(v[k]) for k in ('nodes', 'edges', 'findings', 'paths', 'decisions', 'coverage')}
counts.update({'regions': len(region_ids), 'ous': len(org['ous']), 'accounts': len(org['accounts']),
               'matrix.rows': len(m['rows']), 'matrix.cols': len(m['cols']), 'matrix.cells': len(m['cells'])})
print('view:', VIEW)
print('schema check:', schema_mode)
print('counts:', json.dumps(counts))
if errors:
    print('FAIL: %d error(s)' % len(errors))
    for e in errors:
        print('  -', e)
    sys.exit(1)
print('PASS')
