"""Add the effective-policy-resolver machinery to the plan page (idempotent).

- createMap gains a 'policy' view: satisfying / not-satisfying element sets with outline styles and glyphs,
  container outlines for accounts, a context renderer hook and a detail hook, and setPolicy().
- ORG_MAP gains the S3 interface endpoint vpce-0a1b and the NAT Elastic IP 3.120.0.10.
- A #epr section container, nav link, CSS and the renderEPR() renderer (data comes from const EPR).
Usage: python3 draft/epr_page.py cloudmap-plan.html
"""
import sys, os
PAGE = sys.argv[1]
HERE = os.path.dirname(os.path.abspath(__file__))
s = open(PAGE).read()

def rep(a, b, count=1):
    global s
    n = s.count(a)
    assert n == count, ('anchor count', n, a[:90])
    s = s.replace(a, b)

if 'setPolicy(Q)' not in s:
    # container rects become addressable so account-level elements can be outlined
    rep("    if(c.cls)mk('rect',{x:c.x,y:c.y,width:c.w,height:c.h,rx:c.rx??8,class:c.cls},gC);",
        "    if(c.cls)c.rectEl=mk('rect',{x:c.x,y:c.y,width:c.w,height:c.h,rx:c.rx??8,class:c.cls},gC);")
    rep("      byId[c.node].el=parent;", "      byId[c.node].el=parent;if(c.rectEl)byId[c.node].rect=c.rectEl;")
    # a glyph slot on every node (✓ / ✕ in the policy view, so colour is never the only cue)
    rep("    if(n.note)T(g,n.x,n.y+n.h/2+20,n.note,'xnote xnote-'+(n.noteTone||'muted'),'middle');",
        "    if(n.note)T(g,n.x,n.y+n.h/2+20,n.note,'xnote xnote-'+(n.noteTone||'muted'),'middle');\n"
        "    n.pg=T(g,n.type==='tgw'?n.x+n.w*0.38:x0+n.w-10,n.type==='tgw'?n.y+n.w*0.38+5:y0+n.h-7,'','pglyph','middle');")
    rep("  const state={view:cfg.views[0].key,sel:cfg.defaultSel,path:0,blast:null};",
        "  const state={view:cfg.views[0].key,sel:cfg.defaultSel,path:0,blast:null,policy:null};")
    rep("    else if(v==='exposure'){",
        "    else if(v==='policy'){const Q=state.policy;if(Q){hot=new Set(Q.edges);show=new Set(Q.edges);lit=new Set([...Q.sat,...Q.unsat]);}}\n    else if(v==='exposure'){")
    rep("    segEl.querySelectorAll('button').forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.view===state.view)));",
        "    const PQ=v==='policy'&&!state.blast?state.policy:null;\n"
        "    NODES.forEach(n=>{const on=!!(PQ&&PQ.sat.includes(n.id)),off=!!(PQ&&!on&&PQ.unsat.includes(n.id));if(n.el){n.el.classList.toggle('psat',on);n.el.classList.toggle('punsat',off);}if(n.pg)n.pg.textContent=on?'✓':off?'✕':'';if(n.rect){n.rect.classList.toggle('psat-c',on);n.rect.classList.toggle('punsat-c',off);}});\n"
        "    segEl.querySelectorAll('button').forEach(btn=>btn.setAttribute('aria-pressed',String(btn.dataset.view===state.view)));")
    rep("    }else{\n      h=cfg.overviewHTML;\n    }",
        "    }else if(v==='policy'&&cfg.policyHTML){\n      h=cfg.policyHTML(state.policy);\n    }else{\n      h=cfg.overviewHTML;\n    }")
    rep("      <div class=\"d-actions\">", "      ${cfg.detailExtra?cfg.detailExtra(n):''}\n      <div class=\"d-actions\">")
    rep("  return {refresh:placeBadges};",
        "  return {refresh:placeBadges,setPolicy(Q){if(Q&&!Q.edges)Q.edges=EDGES.filter(e=>Q.sat.includes(e.from)&&Q.sat.includes(e.to)).map(e=>e.id);state.policy=Q;state.view='policy';state.blast=null;if(Q&&Q.focus)state.sel=Q.focus;apply();}};")

if "id:'ss-vpce'" not in s:
    rep("{id:'inet-out',type:'stub',label:'↗ internet',x:720,y:290,w:92,h:20,acct:'a-net',net:true,attrs:[['route','0.0.0.0/0 from the egress VPC through NAT and its IGW']]},",
        "{id:'inet-out',type:'stub',label:'NAT · 3.120.0.10 ↗',x:722,y:290,w:150,h:20,acct:'a-net',net:true,attrs:[['route','0.0.0.0/0 from the egress VPC through NAT and its IGW'],['NAT gateway','nat-0e1f in the egress VPC'],['Elastic IP','3.120.0.10: spokes that send 0.0.0.0/0 to the hub leave with this address; prod does not']]},")
    rep("    {id:'pr-vpc',type:'vpc',label:'prod',",
        "    {id:'ss-vpce',type:'vpce',tag:'S3 ENDPOINT',label:'vpce-0a1b',x:470,y:862,w:104,acct:'a-shared',net:true,tf:'aws_vpc_endpoint.s3',attrs:[['type','interface endpoint for Amazon S3'],['VPC','shared (10.3.0.0/16)'],['security group','443 from 10.1.0.0/16 (prod) only'],['used by','prod, over the Transit Gateway'],['private DNS','resolves for prod through a shared Route 53 private hosted zone']]},\n"
        "    {id:'pr-vpc',type:'vpc',label:'prod',")
    rep("    {id:'t-ss',from:'ss-vpc',to:'nw-tgw',kind:'tgw',label:'attachment',netview:true},",
        "    {id:'t-ss',from:'ss-vpc',to:'nw-tgw',kind:'tgw',label:'attachment',netview:true},\n"
        "    {id:'v-vpce',from:'ss-vpc',to:'ss-vpce',kind:'net',label:null,netview:true},")
    rep("typeLabel:{internet:'Internet',external:'Outside the organization',", "typeLabel:{vpce:'VPC endpoint',internet:'Internet',external:'Outside the organization',")
    rep("typeTag:{ec2:'EC2',trail:'CLOUDTRAIL',", "typeTag:{vpce:'ENDPOINT',ec2:'EC2',trail:'CLOUDTRAIL',")
    rep("api:{svc:'organizations:DescribeOrganization", "api:{vpce:'ec2:DescribeVpcEndpoints · DescribeSecurityGroupRules',svc:'organizations:DescribeOrganization")
    # network view lists the two new elements
    a = s.index("network:{title:'Six attachments, one flat route table'")
    z = s.index("]},", a)
    s = s[:z] + ",{sel:'ss-vpce',title:'S3 endpoint vpce-0a1b',detail:'interface endpoint in the shared VPC; prod reaches it over the Transit Gateway'},{sel:'inet-out',title:'NAT · 3.120.0.10',detail:'central egress address for spokes that route to the hub; prod bypasses it'}" + s[z:]

if "||v==='policy');" not in s:
    rep("      if(e.lab)e.lab.classList.toggle('hidden',!(shown&&(h||labelsForShown)));",
        "      if(e.lab)e.lab.classList.toggle('hidden',!(shown&&(h||labelsForShown))||v==='policy');")

if 'punk' not in s:
    # policy view: unknown (?) and involved elements, accent edges for the involved path, neutral arrowheads
    rep("    else if(v==='policy'){const Q=state.policy;if(Q){hot=new Set(Q.edges);show=new Set(Q.edges);lit=new Set([...Q.sat,...Q.unsat]);}}",
        "    else if(v==='policy'){const Q=state.policy;if(Q&&(Q.sat.length||Q.unsat.length||Q.unk.length||Q.inv.length)){hot=new Set([...Q.edges,...Q.iedges]);show=new Set(hot);lit=new Set([...Q.sat,...Q.unsat,...Q.unk,...Q.inv]);}}")
    rep("    NODES.forEach(n=>{const on=!!(PQ&&PQ.sat.includes(n.id)),off=!!(PQ&&!on&&PQ.unsat.includes(n.id));if(n.el){n.el.classList.toggle('psat',on);n.el.classList.toggle('punsat',off);}if(n.pg)n.pg.textContent=on?'✓':off?'✕':'';if(n.rect){n.rect.classList.toggle('psat-c',on);n.rect.classList.toggle('punsat-c',off);}});",
        "    NODES.forEach(n=>{const on=!!(PQ&&PQ.sat.includes(n.id)),off=!!(PQ&&!on&&PQ.unsat.includes(n.id)),unk=!!(PQ&&!on&&!off&&PQ.unk.includes(n.id)),inv=!!(PQ&&!on&&!off&&!unk&&PQ.inv.includes(n.id));if(n.el){n.el.classList.toggle('psat',on);n.el.classList.toggle('punsat',off);n.el.classList.toggle('punk',unk);n.el.classList.toggle('pinv',inv);}if(n.pg)n.pg.textContent=on?'✓':off?'✕':unk?'?':'';if(n.rect){n.rect.classList.toggle('psat-c',on);n.rect.classList.toggle('punsat-c',off);n.rect.classList.toggle('punk-c',unk);n.rect.classList.toggle('pinv-c',inv);}});\n"
        "    EDGES.forEach(e=>e.el.classList.toggle('pinv-e',!!(PQ&&PQ.iedges.includes(e.id))));")
    rep("setPolicy(Q){if(Q&&!Q.edges)Q.edges=EDGES.filter(e=>Q.sat.includes(e.from)&&Q.sat.includes(e.to)).map(e=>e.id);state.policy=Q;",
        "setPolicy(Q){if(Q){['sat','unsat','unk','inv'].forEach(k=>{Q[k]=Q[k]||[];});const both=(a,e)=>a.includes(e.from)&&a.includes(e.to);if(!Q.edges)Q.edges=EDGES.filter(e=>both(Q.sat,e)).map(e=>e.id);if(!Q.iedges)Q.iedges=EDGES.filter(e=>!Q.edges.includes(e.id)&&both([...Q.inv,...Q.sat],e)).map(e=>e.id);}state.policy=Q;")
    rep("      const m=h?'hot':KIND_MARK[e.kind];", "      const m=h?(v==='policy'?(KIND_MARK[e.kind]||'muted'):'hot'):KIND_MARK[e.kind];")

if "['network perimeter'," not in s:
    # keep the sample organization consistent with the resolver's decision 3
    rep("attrs:[['policy','grants 999988887777 s3:GetObject and s3:PutObject'],['used by','prod deployments']]},",
        "attrs:[['policy','grants 999988887777 s3:GetObject and s3:PutObject; OrgRead allows the organization'],['network perimeter','Deny s3:* unless aws:SourceVpce = vpce-0a1b or aws:SourceIp = 3.120.0.10'],['used by','prod deployments']]},")
    rep("['private DNS','resolves for prod through a shared Route 53 private hosted zone']]},",
        "['private DNS','resolves for prod through a shared Route 53 private hosted zone'],['endpoint policy','Allow s3:* if aws:ResourceOrgID = o-a1b2c3d4e5']]},")
    rep("detail:'999988887777 matches nothing in the built-in catalog or your cloudmap.toml, yet it can write to the artifacts bucket.'",
        "detail:'999988887777 matches nothing in the built-in catalog or your cloudmap.toml, yet the artifacts bucket grants it read and write. Only the bucket\\'s network perimeter keeps it out today.'")
    rep("story:'An account nobody has identified can read and write the artifacts bucket that prod deploys from: a supply-chain path into production.'",
        "story:'An account nobody has identified holds read and write on the artifacts bucket that prod deploys from. One network condition in the bucket policy is all that stands between it and a supply-chain path into production.'")
    rep("note:'writes artifacts',noteTone:'risk'", "note:'read-write grant',noteTone:'risk'")
    rep("reach:'writes the artifacts bucket prod deploys from'", "reach:'holds read-write on the artifacts bucket prod deploys from'")

if 'const ORG_MAP_JSON' not in s:
    rep("ORG_MAP.onDrill=", "const ORG_MAP_JSON=JSON.stringify(ORG_MAP);\nORG_MAP.onDrill=")

if 'function renderEPR' not in s:
    js = open(os.path.join(HERE, 'epr_render.js')).read()
    rep("renderPlan(PLAN);\nrenderMethod(METHOD);", js + "\nrenderPlan(PLAN);\nrenderMethod(METHOD);\nif(typeof EPR!=='undefined'&&EPR)renderEPR(EPR);")
else:
    # refresh the renderer from the source file
    a = s.index('/* ---------- effective-policy-resolver ---------- */\nconst EFF=')
    z = s.index("\nrenderPlan(PLAN);", a)
    s = s[:a] + open(os.path.join(HERE, 'epr_render.js')).read() + s[z:]

css = open(os.path.join(HERE, 'epr.css')).read()
if '/* ---------- effective-policy-resolver ---------- */\n.epr-top' not in s:
    i = s.index('</style>')
    s = s[:i] + css + s[i:]
else:
    a = s.index('/* ---------- effective-policy-resolver ---------- */\n.epr-top')
    z = s.index('</style>', a)
    nxt = s.find('/* ----------', a + 10)
    z = nxt if 0 < nxt < z else z
    s = s[:a] + css + s[z:]

if 'id="epr"' not in s:
    rep('<section class="band" id="landscape">',
        '<section class="band" id="epr">\n  <div class="wrap">\n    <div class="sec-head">\n      <div><div class="eyebrow">Future feature · after version 1</div><h2>effective-policy-resolver</h2></div>\n      <p id="epr-summary">Resolves who can really do what across SCPs, RCPs, identity and resource policies, boundaries, session policies and Identity Center, and shows on the map where each condition holds.</p>\n    </div>\n    <div id="epr-body"><p class="hint">This section is being written from the resolver research, which is still running.</p></div>\n  </div>\n</section>\n\n<section class="band" id="landscape">')
    rep('<a href="#future">Later</a>', '<a href="#future">Later</a>\n      <a href="#epr">Policy resolver</a>')

open(PAGE, 'w').write(s)
print('epr page machinery in place;', len(s), 'bytes')
