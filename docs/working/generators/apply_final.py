"""Apply the final-merge workflow output to the plan data and the page."""
import json, sys, html, re
E = html.escape
def M(x):
    t = E(str(x))
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    return re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', t)
OUT = sys.argv[1]          # task output file of the final merge
PAGE = 'cloudmap-plan.html'
res = json.load(open(OUT))['result']
parts, review, fixes = res['parts'], res.get('review') or {}, res.get('fixes') or {}

# 1) apply patches
applied, failed = [], []
for p in (fixes.get('patches') or []):
    try:
        val = json.loads(p['value_json'])
        tgt = parts[p['part']]
        if p['part'] == 'security' and p['field'] != 'visualizer' and p['field'] in tgt.get('visualizer', {}):
            tgt['visualizer'][p['field']] = val
        elif p['part'] == 'build' and p['field'] not in tgt:
            for sub in ('scanner', 'interchange'):
                if p['field'] in tgt.get(sub, {}):
                    tgt[sub][p['field']] = val; break
            else:
                tgt[p['field']] = val
        else:
            tgt[p['field']] = val
        applied.append(f"{p['part']}.{p['field']}")
    except Exception as e:
        failed.append(f"{p.get('part')}.{p.get('field')}: {e}")
print('patches applied:', applied)
if failed: print('patches FAILED:', failed)

# 2) update PLAN / METHOD
src = open('draft/build_plan.py').read()
ns = {}
exec(src.split('s = open(PAGE).read()')[0].replace('PAGE = sys.argv[1]', 'PAGE = None'), ns)
PLAN, METHOD = ns['PLAN'], ns['METHOD']
b, sec, dl, fa = parts['build'], parts['security'], parts['delivery'], parts['facts']
PLAN['lanes'] = b['lanes']
for k in ('summary', 'mvp_coverage', 'later_coverage', 'outputs', 'safety_controls', 'permissions', 'cli'):
    PLAN['scanner'][k] = b['scanner'][k]
PLAN['interchange'] = b['interchange']
for k in ('sample_sql', 'sample_sql_file', 'sample_file'):
    PLAN[k] = b[k]
PLAN['visualizer'] = sec['visualizer']
for k in ('principles', 'phases', 'decisions', 'risks', 'testing', 'repo_layout', 'open_questions'):
    PLAN[k] = dl[k]
PLAN['verified_facts'] = fa['verified_facts']
METHOD['summary'] = dl['method_summary']; METHOD['notes'] = dl['method_notes']
def dump(name, obj): return f"{name} = " + json.dumps(obj, ensure_ascii=False, indent=1).replace(': true', ': True').replace(': false', ': False').replace(': null', ': None')
out = src
a = out.index('PLAN = {'); z = out.index('\nMETHOD = {'); out = out[:a] + dump('PLAN', PLAN) + '\n' + out[z:]
a = out.index('METHOD = {'); z = out.index('\ns = open(PAGE).read()'); out = out[:a] + dump('METHOD', METHOD) + '\n' + out[z:]
open('draft/build_plan.py', 'w').write(out)

# 3) page edits
s = open(PAGE).read()
def rep(a_, b_, count=1):
    global s
    assert s.count(a_) == count, ('anchor', a_[:80], s.count(a_)); s = s.replace(a_, b_)

# principles container + renderer
if 'id="principles"' not in s:
    rep('<div class="lanes" id="arch"></div>', '<div class="principles" id="principles"></div>\n    <div class="lanes" id="arch"></div>')
    rep("  // contract: the inventory is the source of truth; map and Terraform are derived",
        "  if(P.principles&&$('principles'))$('principles').innerHTML=`<div class=\"sub\" style=\"margin-top:0\">Design principles</div><div class=\"pr-grid\">${P.principles.map(x=>`<div class=\"pr\"><h4>${md(x.title)}</h4><p>${md(x.detail)}</p></div>`).join('')}</div>`;\n  // contract: the inventory is the source of truth; map and Terraform are derived")
    rep('/* ---------- contract ---------- */', '/* ---------- principles ---------- */\n.principles{margin-bottom:34px}\n.pr-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:0 28px}\n.pr{padding:12px 0;border-top:1px solid var(--rule)}\n.pr h4{margin:0 0 4px;font:600 15px var(--font-body)}\n.pr p{margin:0;font-size:14px;color:var(--muted)}\n/* ---------- contract ---------- */')

sv = {'critical': 'critical', 'high': 'high', 'medium': 'medium', 'low': 'low', 'info': 'info'}
def pill(x):
    k = str(x).split()[0].lower().strip('(,;')
    return f'<span class="sev sev-{sv.get(k, "info")}">{E(k if k in sv else str(x)[:12])}</span>'

# architecture section
A = parts['sections']['architecture']
facets = ''.join(f'<tr><td class="topic">{M(f["facet"])}</td><td class="alt">{M(" · ".join(f["values"]))}</td><td class="why">{M(f["signals"])}</td></tr>' for f in A['facets'])
pats = ''.join(f'<tr><td class="topic">{M(p["name"])}</td><td class="alt">{M(p["recognise_by"])}</td><td class="why">{M(p["layout"])}</td><td class="why">{M(p["risk"])}</td></tr>' for p in A['patterns'])
bridges = ''.join(f'<li>{M(x)}</li>' for x in A['bridges'])
achecks = ''.join(f'<div class="ma-chk">{pill(c["severity"])}<span><b>{M(c["title"])}</b><span class="cid">{E(c["id"])}</span></span></div>' for c in A['checks'])
arch_html = f'''<section class="band" id="architectures">
  <div class="wrap">
    <div class="sec-head">
      <div><div class="eyebrow">Beyond landing zones and hub-and-spoke</div><h2>Architecture types</h2></div>
      <p>{M(A["intro"])}</p>
    </div>
    <div class="sub" style="margin-top:0">Traits cloudmap reads</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Trait</th><th>Possible values</th><th>AWS signals</th></tr></thead><tbody>{facets}</tbody></table></div>
    <div class="sub">Patterns it recognises</div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr><th>Pattern</th><th>Recognised by</th><th>Layout on the map</th><th>Main risk</th></tr></thead><tbody>{pats}</tbody></table></div>
    <div class="cmp-cols">
      <div>
        <div class="sub">Links between environments that are not routes</div>
        <ul class="gap-list">{bridges}</ul>
        <div class="sub">How environments are inferred</div>
        <p class="fp-intro" style="margin:0">{M(A["env_inference"])}</p>
      </div>
      <div>
        <div class="sub">Your intended architecture</div>
        <div class="code"><div class="bar"><span>cloudmap.toml</span><span>declared intent, compared with every scan</span></div><pre>{E(A["intent_example"])}</pre></div>
        <div class="sub">Architecture and environment checks</div>
        <div>{achecks}</div>
      </div>
    </div>
  </div>
</section>

'''
if 'id="architectures"' in s:
    a = s.index('<section class="band" id="architectures">'); z = s.index('</section>', a) + len('</section>\n\n')
    s = s[:a] + arch_html + s[z:]
else:
    rep('<section class="band" id="tools">', arch_html + '<section class="band" id="tools">')
    rep('<a href="#multi-account">Multi-account</a>', '<a href="#multi-account">Multi-account</a>\n      <a href="#architectures">Architectures</a>')
# move architecture section right after multi-account if both exist
ma_end = s.index('</section>', s.index('<section class="band" id="multi-account">')) + len('</section>')
if s.index('<section class="band" id="architectures">') < ma_end:
    pass
else:
    a = s.index('<section class="band" id="architectures">'); z = s.index('</section>', a) + len('</section>\n\n')
    blk = s[a:z]; s = s[:a] + s[z:]
    ma_end = s.index('</section>', s.index('<section class="band" id="multi-account">')) + len('</section>\n\n')
    s = s[:ma_end] + blk + s[ma_end:]

# future section
F = parts['sections']['future']; C = F['connectors']; R = F['recon']
road = ''.join(f'<tr><td class="topic">{M(r["party"])}</td><td class="side">{M(r["phase"])}</td><td class="why">{M(r["why"])}</td><td class="alt">{M("; ".join(r["controls"][:3]))}</td></tr>' for r in C['roadmap'])
check = ''.join(f'<li>{M(x)}</li>' for x in C['unscanned_checklist'])
crules = ''.join(f'<li>{M(x)}</li>' for x in C['rules'])
tiers = ''.join(f'<tr><td class="id">{E(t["tier"])}</td><td><b>{M(t["name"])}</b><br><span class="alt">{M(t["does"])}</span></td><td class="{"ok-cell" if str(t["leaves"]).lower().startswith("no") else ""}">{M(t["leaves"])}</td><td>{M(t["default"])}</td></tr>' for t in R['tiers'])
trig = ''.join(f'<li>{M(x)}</li>' for x in R['triggers'])
rf = ''.join(f'<div class="ma-chk">{pill(f_["severity"])}<span><b>{M(f_["title"])}</b><span class="cid">{E(f_["id"])} · tier {M(f_["tier"])}</span></span></div>' for f_ in R['findings'])
guard = ''.join(f'<li>{M(x)}</li>' for x in R['guardrails'])
v1 = ''.join(f'<li>{M(x)}</li>' for x in R['v1_scope'])
strip_a = s.index('<div class="party-strip"'); strip_z = s.index('</div>\n        <p class="fx-note">', strip_a) + len('</div>')
strip = s[strip_a:strip_z]
future_html = f'''<section class="band" id="future">
  <div class="wrap">
    <div class="sec-head">
      <div><div class="eyebrow">After version 1</div><h2>Future extensions</h2></div>
      <p>{M(F["intro"])}</p>
    </div>
    <div class="fx-grid stack">
      <article class="fx">
        <div class="kind">Extension A</div>
        <h3>Connectors: scan the party behind the pipe</h3>
        <p>{M(C["intro"])}</p>
        {strip}
        <p class="fx-note">{M(C["party_view"])}</p>
        <div class="tbl-wrap"><table class="tbl tiers"><thead><tr><th>Party</th><th>When</th><th>Why</th><th>Controls shown</th></tr></thead><tbody>{road}</tbody></table></div>
        <div class="fx-cols">
          <div><span class="k">Questions for an unscanned party</span><ul>{check}</ul></div>
          <div><span class="k">Rules</span><ul>{crules}</ul></div>
        </div>
      </article>
      <article class="fx">
        <div class="kind">Extension B</div>
        <h3>Recon: learn about parties with no API</h3>
        <p>{M(R["intro"])}</p>
        <div class="tbl-wrap"><table class="tbl tiers"><thead><tr><th>Tier</th><th>What it does</th><th>Leaves the machine</th><th>Default</th></tr></thead><tbody>{tiers}</tbody></table></div>
        <div class="fx-cols">
          <div><span class="k">Starts from</span><ul>{trig}</ul></div>
          <div><span class="k">In version 1 (no network)</span><ul>{v1}</ul></div>
        </div>
        <span class="k">Example findings</span>
        <div class="fx-find">{rf}</div>
        <p class="fx-note"><b>Account IDs.</b> {M(R["account_ids_note"])}</p>
        <div><span class="k">Guardrails</span><ul>{guard}</ul></div>
      </article>
    </div>
  </div>
</section>

'''
a = s.index('<section class="band" id="future">'); z = s.index('</section>', a) + len('</section>\n\n')
s = s[:a] + future_html + s[z:]

if '.fx-grid.stack' not in s:
    rep('.fx-cols{display:grid;', '.fx-grid.stack{grid-template-columns:minmax(0,1fr);gap:22px}\n.fx-grid.stack .fx{padding:24px 28px}\n.fx-grid.stack .fx-cols{gap:28px}\n.fx-find{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:0 26px}\n.fx-cols{display:grid;')
# final edition markers
s = re.sub(r'<div class="draftband">.*?</div></div>\n', '', s, count=1, flags=re.S)
s = re.sub(r'<dt>Status</dt><dd><span class="status">[^<]*</span></dd>', '<dt>Status</dt><dd><span class="status">Final plan · awaiting your approval</span></dd>', s, count=1)
s = re.sub(r'<dt>Edition</dt><dd>[^<]*</dd>', '<dt>Edition</dt><dd>1.0 · 19 Nov 2026</dd>', s, count=1)
open(PAGE, 'w').write(s)
print('page updated; review issues:', len(review.get('issues', [])), '| verdict:', (review.get('verdict') or '')[:200])
print('fix summary:', (fixes.get('summary') or '')[:600])
