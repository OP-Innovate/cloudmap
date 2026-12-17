"""Build draft/epr.json from the resolver spec (and optionally the commercial comparison).

Maps every scenario's satisfied_by / not_satisfied_by phrase to org-map element ids, so the page can
outline them. Prints the mapping for review.
Usage: python3 draft/epr_build.py <epr workflow output | spec.json> [<epr-cots workflow output>]
"""
import json, re, sys, os
HERE = os.path.dirname(os.path.abspath(__file__))

def load(p):
    d = json.load(open(p))
    return d.get('result', d)

r = load(sys.argv[1])
spec = r.get('spec', r)
if len(sys.argv) > 2 and os.path.exists(sys.argv[2]):
    c = load(sys.argv[2])
    spec['cots'] = c.get('synthesis', c)

# phrase -> element ids on ORG_MAP (first mention in the phrase comes first)
ALIAS = [
    (r'vpce-0a1b|S3 (interface )?endpoint', ['ss-vpce']),
    (r'3\.120\.0\.10|NAT gateway|\bNAT\b', ['inet-out']),
    (r'egress VPC', ['nw-egress']),
    (r'inspection', ['nw-insp']),
    (r'203\.0\.113|partner', ['ex-partner']),
    (r'GitHub', ['ex-gh']),
    (r'ci-deploy', ['pr-ci']),
    (r'orders-db', ['pr-db']),
    (r'\bprod\b[^,;:]*\b(VPC|subnets?|workloads?|app|instances?|tasks?)\b|10\.1\.0\.0', ['pr-vpc']),
    (r'\bdev\b[^,;:]*\b(VPC|subnets?|workloads?)\b|10\.2\.0\.0', ['dv-vpc']),
    (r'dev-app', ['dv-app']),
    (r'on-?prem|10\.50\.0\.0|hq-datacenter', ['ex-onprem']),
    (r'999988887777', ['ex-unk']),
    (r'555544443333|Northwind|\bMSP\b', ['ex-msp']),
    (r'msp-support', ['dv-msp']),
    (r'Okta', ['ex-okta']),
    (r'contractors', ['mg-idc']),
    (r'Snowflake', ['ex-snow']),
    (r'Datadog', ['ex-dd']),
    (r'own (internet gateway|IGW)|internet gateway|\bIGW\b|public internet|0\.0\.0\.0/0|\binternet\b', ['inet']),
    (r'shared VPC|10\.3\.0\.0|shared-services VPC', ['ss-vpc']),
    (r'\bartifacts\b', ['ss-art']),
    (r'datalake', ['ss-lake']),
    (r'Transit Gateway|\bTGW\b', ['nw-tgw']),
    (r'legacy-ad', ['mg-ec2']),
    (r'sandbox-1', ['a-sand']),
    (r'management account|111100000000', ['a-mgmt']),
    (r'log-archive', ['a-log']),
    (r'\baudit\b account|222200000002', ['a-audit']),
]
SPOKES = {'pr-vpc', 'dv-vpc', 'ss-vpc'}

def ids_for(text):
    hits = []
    for pat, ids in ALIAS:
        m = re.search(pat, text, re.I)
        if m:
            hits.append((m.start(), ids))
    hits.sort(key=lambda h: h[0])
    out = []
    for _, ids in hits:
        for i in ids:
            if i not in out:
                out.append(i)
    return out

def with_transit(ids, satisfied):
    # a spoke reaching the shared endpoint or the central NAT goes through the hub: draw the hops
    if not satisfied:
        return ids
    out = list(ids)
    if 'ss-vpce' in out and SPOKES & set(out):
        for x in ('nw-tgw', 'ss-vpc'):
            if x not in out: out.append(x)
    if 'inet-out' in out and SPOKES & set(out):
        for x in ('nw-tgw', 'nw-egress'):
            if x not in out: out.append(x)
    return out

OVR = json.load(open(os.path.join(HERE, 'epr_overrides.json'))) if os.path.exists(os.path.join(HERE, 'epr_overrides.json')) else {}
for i, s in enumerate(spec['mock']['scenarios']):
    o = OVR.get(str(i), {})
    for a, b in o.get('replace', []):
        for f in ('explanation', 'condition_context'):
            if a in s.get(f, ''): s[f] = s[f].replace(a, b)
    if o.get('focus'): s['focus'] = o['focus']
    s['focus_items'] = o.get('focus_items', [])
    s['unknown_items'] = o.get('unknown_items', [])
    s['sat_items'] = [{'text': t, 'ids': with_transit(ids_for(t), True)} for t in s.get('satisfied_by', [])]
    s['unsat_items'] = [{'text': t, 'ids': ids_for(t)} for t in s.get('not_satisfied_by', [])]
    print(f"\n[{i+1}] {s['verdict']}: {s['question']}")
    for it in s['sat_items']: print('   ✓', it['ids'], '<-', it['text'])
    for it in s['unsat_items']: print('   ✕', it['ids'], '<-', it['text'])
    for it in s['unknown_items']: print('   ?', it['ids'], '<-', it['text'])
    for it in s['focus_items']: print('   •', it['ids'], '<-', it['text'])
    print('   focus:', s.get('focus'))

json.dump(spec, open(os.path.join(HERE, 'epr.json'), 'w'), ensure_ascii=False, indent=1)
print('\nwrote draft/epr.json; cots:', 'yes' if spec.get('cots') else 'no')
