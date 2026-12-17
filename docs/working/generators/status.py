"""Regenerate the 'Where things stand' section from the live workflow journals."""
import json, os, sys, html, time
PAGE = sys.argv[1]
B = '/home/mrma/.claude/projects/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/subagents/workflows'
E = html.escape
def journal(wf):
    p = os.path.join(B, wf, 'journal.jsonl'); started = {}; done = {}; order = []
    if not os.path.exists(p): return started, done, order
    for line in open(p):
        try: j = json.loads(line)
        except Exception: continue
        if j.get('type') == 'started': started[j['agentId']] = j.get('label'); order.append(j['agentId'])
        if j.get('type') == 'result': done[j['agentId']] = j.get('result')
    return started, done, order
def state(wf, label):
    started, done, order = journal(wf)
    ids = [a for a in order if started[a] == label]
    if not ids: return 'w'
    return 'd' if ids[-1] in done else 'r'
R4 = lambda pre, keys: [f'{pre}:{k}' for k in keys]
FLOWS = [
 dict(title='Research, designs and judges', wf='wf_cf2ab21f-2fb', labels=R4('research',['discovery','visualization','security-model'])+R4('design',['fidelity-first','control-first','insight-first'])+R4('judge',['security-value','engineering-feasibility']),
      meta='3 researchers · 3 competing designs · 2 judges',
      points=['120 findings on discovery, visualisation and the security model, checked against sources.','Engineering judge picked the control-first scanner (7/10); security judge picked the insight-first map and analysis (6.5/10).','Both judges flagged the same gap in every design: no lossless inventory.']),
 dict(title='Tool assessment', wf='wf_cf2ab21f-2fb', labels=R4('assess',['cloudquery','steampipe','terraform-native','aws-native','graph-security'])+R4('verify',['cloudquery','steampipe','aws-native','graph-security'])+['decide:discovery-stack','synthesize:final-plan'],
      meta='5 tool groups tested hands-on against a mock AWS',
      points=["CloudQuery's current AWS plugin needs a vendor login, even for its free SQLite output.","Terraform's own discovery missed console defaults: 1 of 7 subnets, 0 of 2 network ACLs.",'Then the weighted decision and the final plan synthesis.']),
 dict(title='Research round 2', wf='wf_34d53792-ae7', labels=R4('research',['inventory-store','reproduction','clickops-completeness','fixtures-validation'])+R4('verify',['inventory-store','reproduction','clickops-completeness','fixtures-validation'])+['addendum:plan'],
      meta='Inventory · rebuild · completeness · test fixtures',
      points=['Inventory: one sealed SQLite file per scan, about 14 MB for 6,800 resources, opens on SQLite 3.37 and newer.','Rebuild in eight steps with a two-key sandbox check; gap ledger computed in three tiers.','18 console fingerprints and 16 discovery sources mapped; 80 facts verified. Folded into this page.']),
 dict(title='Multi-account', wf='wf_e5921ca2-96a', labels=R4('research',['landing-zone','hub-spoke-network','cross-account-identity','multi-account-visualisation'])+R4('verify',['landing-zone','hub-spoke-network','cross-account-identity','multi-account-visualisation'])+['addendum:multi-account'],
      meta='Landing zones · hub-and-spoke · cross-account identity · views',
      points=['All three finished researchers independently recommend organization discovery as step zero of every scan.','Collect from every account\'s vantage point: Transit Gateway route tables are visible only to the owning account.','Will replace the preliminary multi-account section.']),
 dict(title='Commercial tools comparison', wf='wf_98269895-482', labels=R4('research',['cnapp-cspm','codify-iac','diagramming','asset-graph-reachability'])+R4('verify',['cnapp-cspm','codify-iac','diagramming','asset-graph-reachability'])+['compare:positioning'],
      meta='CNAPP · codify-to-IaC · diagramming · asset graphs',
      points=['Wiz, Orca, Prisma / Cortex Cloud, Defender for Cloud, CrowdStrike and others.','Firefly, ControlMonkey, Cloudcraft, Hava, Lucidscale, JupiterOne, AWS Reachability Analyzer.','Output: a capability matrix, positioning, features to borrow, when buying beats building.']),
 dict(title='Connectors and architecture types', wf='wf_1b89dc89-187', labels=R4('research',['saas-connector-landscape','connector-design-party-view','architecture-taxonomy-detection','architecture-layouts-intent'])+R4('verify',['saas-connector-landscape','connector-design-party-view','architecture-taxonomy-detection','architecture-layouts-intent'])+['addendum:connectors-architectures'],
      meta='Future connectors · architecture detection for v1',
      points=['Which outside parties to scan first and what to read from each (future extension).','Architecture traits and detection: environments per account, isolated networks, mesh, shared VPC.','Declared intent in cloudmap.toml compared with what the scan finds.']),
 dict(title='Recon for IPs and domains', wf='wf_a74bcb70-953', labels=['research:ip-asn-accounts','research:domains-dns-privacy','verify:ip-asn-accounts','verify:domains-dns-privacy','spec:recon'],
      meta='Future extension · tiered by privacy',
      points=['Offline datasets, passive lookups and third-party intelligence, by how much leaves the machine.','Dangling-DNS and takeover signals; licences and terms of use of each source.']),
 dict(title='Final merge', wf='wf_c829f547-1ba', labels=['merge:build','merge:security','merge:delivery','merge:sections','merge:facts','review:consistency','fix:patches'],
      meta='Five mergers, a consistency critic and a fixer',
      points=['Reconciles all research flows with your decisions into one plan.','A critic checks every section against the others and against the mock maps.','Adds the architecture-types section and the final future-extensions content.']),
 dict(title='Effective-policy-resolver', wf='wf_88eb9f94-d76', labels=R4('research',['condition-context-correlation','evaluation-logic','identity-center-cross-account','engine-validation','prior-art-ux'])+R4('verify',['condition-context-correlation','evaluation-logic','identity-center-cross-account','engine-validation','prior-art-ux'])+['spec:effective-policy-resolver'],
      meta='Future feature · 5 researchers, 5 fact-checkers, 1 spec writer',
      points=['SCP and RCP inheritance per OU and account, identity policies, boundaries, session policies, permission sets, resource policies.','Condition keys such as aws:SourceVpce and aws:SourceIp resolved against the map.','Output: a section with an interactive permission stack and map highlights.']),
 dict(title='Map design options', wf='wf_1530ae4f-d08', labels=R4('design',['chart','zones','metro','matrix','explorer','radial'])+R4('judge',['ciso','architect','engineering'])+R4('refine',['chart','zones','metro','matrix','explorer','radial'])+['synthesis'],
      meta='6 competing designs · 3 judges · refinement',
      points=['Nested chart, trust-zone swimlanes, metro map, reachability matrix, graph explorer, radial organization.','Each design shows the policy resolver and offline recon for outside domains and IPs, as SVG mocks.','CISO, security-architect and engineering judges score every design from its renders.']),
 dict(title='Build plan by part', wf='wf_de211fa3-fd6', labels=R4('part',['scan-core','inventory','analysis','map-ui','terraform-repro','org-deploy','epr','recon-min','quality-release'])+R4('review',['scan-core','inventory','analysis','map-ui','terraform-repro','org-deploy','epr','recon-min','quality-release'])+['integrate'],
      meta='9 parts · an adversarial reviewer each · integrator',
      points=['Software design for every part: modules, data model, interfaces, algorithms, tests, estimates.','Includes the policy resolver and the minimum offline recon.','The integrator checks the contracts between parts and orders the build.']),
 dict(title='Resolver vs commercial tools', wf='wf_990a96b6-53b', labels=R4('research',['aws-native','cnapp-ciem','identity-specialists','open-source'])+R4('verify',['aws-native','cnapp-ciem','identity-specialists','open-source'])+['synthesis:epr-cots'],
      meta='AWS-native · CNAPP CIEM · identity specialists · open source',
      points=['Rates every tool on 14 resolver capabilities, from SCP chains to network-condition correlation.','A fact-checker per group tries to refute each claim.','Output: a capability matrix and an honest positioning.']),
]
done_n = run_n = total = 0
cards = []
for f in FLOWS:
    segs = ''.join(state(f['wf'], l) if f['wf'] else 'w' for l in f['labels'])
    d, r = segs.count('d'), segs.count('r'); total += len(segs); done_n += d; run_n += r
    if d == len(segs): st, lab = 'done', 'Done'
    elif r or d: st, lab = 'run', 'Running'
    else: st, lab = 'wait', 'Waiting'
    seg_html = ''.join(f'<i class="{c}"></i>' for c in segs)
    pts = ''.join(f'<li>{E(p)}</li>' for p in f['points'])
    cards.append(f'''      <article class="flow-card">
        <div class="fc-top"><h3>{E(f['title'])}</h3><span class="chip-st st-{st}">{lab}</span></div>
        <div class="segs" aria-label="{d} of {len(segs)} agent tasks done">{seg_html}</div>
        <div class="fc-meta">{E(f['meta'])}</div>
        <ul>{pts}</ul>
      </article>''')
# fact-check totals across all journals
conf = ref = unc = 0
for wf in os.listdir(B):
    _, done, _ = journal(wf)
    for r in done.values():
        if isinstance(r, dict) and isinstance(r.get('checks'), list):
            for c in r['checks']:
                v = c.get('verdict')
                conf += v == 'confirmed'; ref += v == 'refuted'; unc += v == 'unclear'
def born(wf):
    try: return time.strftime('%H:%M', time.localtime(os.path.getctime(os.path.join(B, wf))))
    except Exception: return '?'
now = time.strftime('%H:%M')
log = [("≈17:27","Planning started: scanner → Terraform → interactive security map."),
       ("≈18:36","You clarified that estates are built by hand, with no existing Terraform. Discovery completeness became the top priority."),
       ("≈18:44","You suggested CloudQuery. A hands-on tool assessment was added."),
       ("≈18:50","You noted Terraform can't express every setting. A lossless inventory became the source of truth; Terraform is generated from it for rebuilds."),
       ("≈19:12","A second research round was added for the new requirements."),
       (f"≈{born('wf_e5921ca2-96a')}","You asked about landing zones and hub-and-spoke. Multi-account research was added."),
       (f"≈{born('wf_98269895-482')}","You asked for a comparison with commercial tools, and for this status view."),
       ("later","You liked the GitHub pipe and asked to outline external accounts, IP ranges and SaaS. The organization map gained the outside-parties band."),
       (f"≈{born('wf_1b89dc89-187')}","You asked how to show each SaaS's own controls and how to map other architecture types. Connector and architecture research was added."),
       (f"≈{born('wf_a74bcb70-953')}","You set version 1 to AWS only. A future-extensions section and recon research were added."),
       (f"≈{born('wf_c829f547-1ba')}","You approved the pitch as the slogan. The final merge produced edition 1.0."),
       (f"≈{born('wf_88eb9f94-d76')}","You named a future feature, the effective-policy-resolver, and asked for condition keys correlated with the map."),
       (f"≈{born('wf_1530ae4f-d08')}","You asked for at least four map designs that include the resolver and minimum recon, a build plan for every part, and a commercial comparison for the resolver. Three workflows were started in parallel."),
       ("20 Nov","The resolver section (edition 1.1) and its commercial comparison landed. The map designs recommend the evolved chart, with the matrix and metro strips as companions. The build plan puts v1 at about 650 person-days, far beyond the roadmap's phase windows, and asks you to re-baseline or cut scope (edition 1.2)."),
       ("20 Nov","You chose the 3D stack as the default map, with Explorer and the reachability matrix as additional views, all generated from one view.json. You also answered the ten open questions: recon 0a in v1, fallback roles downscoped, 200 accounts, all network constructs in Phase 4, and no sandbox accounts for now.")]
log_html = '\n'.join(f'<li><span class="lt">{E(t)}</span><span>{E(x)}</span></li>' for t, x in log)
section = f'''<section class="band" id="status">
  <div class="wrap">
    <div class="sec-head">
      <div><div class="eyebrow">Live progress · as of {now}</div><h2>Where things stand</h2></div>
      <p>Research flows run in parallel, and every finding is checked by an independent fact-checker before it changes the plan. Sections marked draft or preliminary are replaced as results land.</p>
    </div>
    <div class="status-sum">
      <span><b>{done_n}</b>of {total} agent tasks done</span>
      <span><b>{run_n}</b>running now</span>
      <span><b>{conf}</b>claims confirmed by fact-checkers</span>
      <span><b>{ref}</b>claims corrected</span>
    </div>
    <div class="flows-grid">
{chr(10).join(cards)}
    </div>
    <div class="sub">How your requirements reshaped the plan</div>
    <ol class="reqlog">
{log_html}
    </ol>
  </div>
</section>

'''
s = open(PAGE).read()
a = s.index('<section class="band" id="status">'); b = s.index('<section class="band" id="preview">')
s = s[:a] + section + s[b:]
s = s.replace('.flows-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px}', '.flows-grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:14px}')
s = s.replace('@media (max-width:1000px){.flows-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}', '@media (max-width:1100px){.flows-grid{grid-template-columns:repeat(2,minmax(0,1fr))}}')
open(PAGE, 'w').write(s)
print(f'status: {done_n}/{total} done, {run_n} running, facts {conf}/{ref}/{unc}')
