import json, html, re, sys
exec(open('tiera.py').read())
d=json.load(open('tierb_census.json'))
E=html.escape
T=d['totals']; usable=T['read']-T['deny']; auto=T['roots']+T['detail1']+T['detail2']
def calls(s):
    return re.sub(r'([a-z0-9-]+:)?([A-Z][A-Za-z0-9]+(?:\*)?)', lambda m: f'<code>{E(m.group(0))}</code>' if (m.group(1) or re.match(r'(List|Describe|Get|Search|BatchGet|Lookup)',m.group(2))) else E(m.group(0)), s)
out=[]
out.append('<h2 id="coverage">6. Coverage tables</h2>')
out.append('<p>Three tables: what the curated collectors read (Tier A), what the model-driven tier reaches automatically for every service botocore ships (Tier B), and how settings coverage is measured per resource. Every API name in the Tier A table was checked against botocore %s: 227 call names, 0 unknown. The Tier B numbers are computed from the same botocore, not estimated.</p>' % E(d['botocore']))
# summary
cnt={}
for r in TIERA: cnt[r[7]]=cnt.get(r[7],0)+1
out.append('<div class="cards">'
 f'<div class="card"><h4>Tier A · {len(TIERA)} rows</h4><p>{cnt.get("PoC",0)} in the Terraform PoC today, {cnt.get("MVP",0)} more in the MVP, {cnt.get("Later",0)} later groups</p></div>'
 f'<div class="card"><h4>Tier B · {T["services"]} services</h4><p>{auto:,} of {usable:,} usable read operations reachable with no code ({round(100*auto/usable)}%); {T["unreach"]:,} need a data-only override</p></div>'
 f'<div class="card"><h4>Always refused · {T["deny"]}</h4><p>data-plane, credential-minting or paid reads on the deny list; {T["flag"]} more read-named calls flagged for review by name</p></div>'
 f'<div class="card"><h4>Auto-redacted · {T["sens"]:,}</h4><p>read operations whose output contains a field botocore marks <code>sensitive</code></p></div>'
 '</div>')
# Tier A table
out.append('<h3>6.1 Tier A: curated collectors</h3>')
out.append('<p>Status: <b>PoC</b> = in the sample inventory and the Terraform PoC today; <b>MVP</b> = the plan\'s MVP list; <b>Later</b> = the plan\'s later-coverage groups. Scope: <i>org</i> = read once through the management or delegated-admin role; <i>global</i> = once per account; <i>regional</i> = every enabled Region.</p>')
out.append('<input id="fa" class="flt" type="search" placeholder="Filter Tier A (service, call, setting, terraform type)…" aria-label="Filter Tier A table">')
out.append('<div class="tw"><table id="ta"><thead><tr><th>Group</th><th>Resource</th><th>Scope</th><th>Enumerate</th><th>Detail calls</th><th>Settings captured</th><th>Terraform</th><th>Status</th></tr></thead><tbody>')
for g,t,sc,en,det,cfg,tf,st in TIERA:
    out.append(f'<tr><td>{E(g)}</td><td><b>{E(t)}</b></td><td>{E(sc)}</td><td>{calls(en)}</td><td>{calls(det)}</td><td>{E(cfg)}</td><td><small>{E(tf)}</small></td><td><span class="st st-{st.lower()}">{st}</span></td></tr>')
out.append('</tbody></table></div>')
# Tier B
out.append('<h3>6.2 Tier B: every botocore service, automatically</h3>')
out.append('<p>Per service: <b>roots</b> are read calls needing no input (they enumerate); <b>detail</b> calls get their required inputs from a root\'s output, in one or two hops, matched by member name, singular form (<code>QueueUrls</code> → <code>QueueUrl</code>) and container (<code>Buckets[].Name</code> → <code>Bucket</code>); <b>needs override</b> lists calls whose inputs nothing provides, which a few lines of YAML fix. <b>Auto %</b> = (roots + detail) ÷ usable reads. Services with Tier A collectors use Tier B only for whatever the curated collector doesn\'t cover.</p>')
out.append('<input id="fb" class="flt" type="search" placeholder="Filter services (e.g. bedrock, sso, s3)…" aria-label="Filter Tier B table">')
out.append('<div class="tw"><table id="tb"><thead><tr><th>Service</th><th>Read calls</th><th>Roots</th><th>Detail (1 hop / 2 hops)</th><th>Needs override</th><th>Refused</th><th>Paginated</th><th>Sensitive outputs</th><th>Auto %</th></tr></thead><tbody>')
tiera_svcs=set()
for r in TIERA:
    for m in re.finditer(r'([a-z0-9-]+):[A-Z]', r[3]+' '+r[4]): tiera_svcs.add(m.group(1))
for r in sorted(d['rows'], key=lambda r:(-r['read'], r['service'])):
    if r['read']==0: continue
    pct=r['auto_pct']; cls='hi' if pct>=80 else ('mid' if pct>=50 else 'lo')
    ex=', '.join(r['unreach_ops'][:3]) + ('…' if r['unreach']>3 else '')
    a=' <span class="tag">Tier A</span>' if r['service'] in tiera_svcs else ''
    out.append(f'<tr><td><code>{E(r["service"])}</code>{a}<br><small>{E(r["name"])}</small></td><td>{r["read"]}</td><td>{r["roots"]}</td><td>{r["detail1"]} / {r["detail2"]}</td><td>{r["unreach"]}<br><small>{E(ex)}</small></td><td>{r["deny"]}</td><td>{r["paged"]}</td><td>{r["sens"]}</td><td><span class="pct {cls}">{pct}%</span></td></tr>')
out.append(f'</tbody><tfoot><tr><th>All {T["services"]}</th><th>{T["read"]:,}</th><th>{T["roots"]:,}</th><th>{T["detail1"]:,} / {T["detail2"]:,}</th><th>{T["unreach"]:,}</th><th>{T["deny"]}</th><th>{T["paged"]:,}</th><th>{T["sens"]:,}</th><th>{round(100*auto/usable)}%</th></tr></tfoot></table></div>')
out.append('<p class="note warn">Reachable means the scanner can form a valid call, not that the call succeeds in every account: permissions, opt-in Regions and services not enabled still turn into coverage rows. Matching is by name, so a small share of "reachable" calls will need an override after testing against a real estate.</p>')
# Settings coverage
out.append('<h3>6.3 Settings (configuration) coverage, per resource</h3>')
out.append('<div class="tw"><table><tr><th>Measure</th><th>How it is computed</th><th>Where it shows</th></tr>'
 '<tr><td><b>Captured</b></td><td>every field in the raw responses of the enumerate + detail calls, stored verbatim (secrets as markers)</td><td>inventory row; "partial" with missing JSON pointers when a detail call failed</td></tr>'
 '<tr><td><b>Expected</b></td><td>the detail calls a collector declares; for Tier B, every reachable detail call for that resource</td><td>coverage row per resource type, account and Region</td></tr>'
 '<tr><td><b>Reproducible</b></td><td>each captured field classified against the AWS provider schema: exact / approximated / companion resource / read-only / unmapped (the Terraform PoC\'s <code>provider_schema.py</code>)</td><td>fidelity ratio per resource in the Terraform gap ledger</td></tr>'
 '<tr><td><b>Behaviour-changing settings outside resources</b></td><td>account- and Region-wide switches (EBS default encryption, IMDS defaults, S3 account PAB, password policy, block-public-access options) read in every enabled Region</td><td>"Account settings" rows in 6.1; missing ones are a "scanner must collect" ledger entry</td></tr>'
 '</table></div>')
out.append('<script>for(const [i,t] of [["fa","ta"],["fb","tb"]]){const f=document.getElementById(i),tb=document.getElementById(t).tBodies[0];f.addEventListener("input",()=>{const q=f.value.toLowerCase();for(const r of tb.rows)r.style.display=r.textContent.toLowerCase().includes(q)?"":"none"})}</script>')
open('coverage_section.html','w').write('\n'.join(out))
print('rows A',len(TIERA),'rows B',sum(1 for r in d['rows'] if r['read']))
