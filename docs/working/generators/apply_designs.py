"""Render the map-design workflow output as the #designs section of the plan page (idempotent).

Usage: python3 draft/apply_designs.py <designs workflow output> [page]
Inlines each design's two SVG mocks with ids prefixed and <style> rules scoped to the mock, so no mock
can restyle the rest of the page.
"""
import json, sys, html, re, os
E = html.escape
def M(x):
    t = E(str(x if x is not None else ''))
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    return re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', t)
def TX(t):
    out = []
    for par in re.split(r'\n\s*\n', str(t or '')):
        if not par.strip(): continue
        buf, items, lt = [], [], 'ul'
        def fp():
            if buf: out.append(f'<p>{M(" ".join(buf))}</p>'); buf.clear()
        def fl():
            if items: out.append(f'<{lt}>' + ''.join(f'<li>{M(i)}</li>' for i in items) + f'</{lt}>'); items.clear()
        for line in par.split('\n'):
            m = re.match(r'^\s*(?:([-•])|(\d+)[.)])\s+(.*)$', line)
            if m:
                t2 = 'ul' if m.group(1) else 'ol'
                if items and t2 != lt: fl()
                fp(); lt = t2; items.append(m.group(3))
            elif line.strip():
                fl(); buf.append(line.strip())
        fp(); fl()
    return ''.join(out)
def UL(items, cls=''):
    items = [i for i in (items or []) if i]
    return f'<ul{(" class=" + chr(34) + cls + chr(34)) if cls else ""}>' + ''.join(f'<li>{M(i)}</li>' for i in items) + '</ul>' if items else ''

OUT = sys.argv[1]
PAGE = sys.argv[2] if len(sys.argv) > 2 else 'cloudmap-plan.html'
res = json.load(open(OUT))['result']
designs = [d for d in (res.get('designs') or []) if d]
SPD = os.path.dirname(os.path.dirname(os.path.abspath(__file__))) + '/design'
if os.path.exists(SPD + '/stack3d/stack3d.html') and os.path.exists(SPD + '/stack3d/spec.json'):
    _s3 = json.load(open(SPD + '/stack3d/spec.json')); _s3['key'] = 'stack3d'; _s3['frag'] = SPD + '/stack3d/stack3d.html'; _s3.setdefault('files', {})
    designs.append(_s3)
LAYERS = ['accounts', 'network', 'identity', 'outside', 'data', 'findings', 'recon', 'resolver', 'detail']
LNAME = {'accounts': 'Accounts', 'network': 'Network', 'identity': 'Identity', 'outside': 'Outside parties', 'data': 'Data', 'findings': 'Findings', 'recon': 'Recon', 'resolver': 'Resolver', 'detail': 'Detail'}
PRESETS = [('all', 'Overview', 'accounts network identity outside data findings recon'), ('network', 'Network', 'network outside findings detail'), ('identity', 'Identity', 'identity outside findings detail'), ('accounts', 'Accounts and guardrails', 'accounts findings'), ('outside', 'Outside parties', 'outside recon network identity data'), ('data', 'Data', 'data identity outside findings'), ('resolver', 'Resolver', 'accounts network identity outside data resolver')]
judgments = [j for j in (res.get('judgments') or []) if j]
syn = res.get('synthesis') or {}
RESCORE_WHY = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rescore_why.md')).read() if os.path.exists(os.path.join(os.path.dirname(os.path.abspath(__file__)), 'rescore_why.md')) else ''

def scope_css(css, scope, rootcls=()):
    css = re.sub(r'/\*.*?\*/', '', css, flags=re.S)
    out, pos = '', 0
    while True:
        j = css.find('{', pos)
        if j < 0: break
        sel = css[pos:j].strip()
        k, d = j + 1, 1
        while k < len(css) and d:
            if css[k] == '{': d += 1
            elif css[k] == '}': d -= 1
            k += 1
        body = css[j + 1:k - 1]
        if sel.startswith('@media') or sel.startswith('@supports'):
            out += f'{sel}{{{scope_css(body, scope, rootcls)}}}'
        elif sel.startswith('@'):
            if not sel.startswith('@import'): out += f'{sel}{{{body}}}'
        else:
            parts = []
            for p in [x.strip() for x in sel.split(',') if x.strip()]:
                if p.startswith(':root'):
                    m = re.match(r'(:root\S*)\s*(.*)$', p)
                    head, rest = m.group(1), m.group(2)
                    for rc in rootcls:
                        if rest == '.' + rc or rest.startswith('.' + rc + ' ') or rest.startswith('.' + rc + ':'):
                            rest = rest[len(rc) + 1:].lstrip(); break
                    parts.append(f'{head} {scope} {rest}'.rstrip())
                    continue
                hit = next((rc for rc in rootcls if p == '.' + rc or p.startswith('.' + rc + ' ') or p.startswith('.' + rc + ':') or p.startswith('.' + rc + '.')), None)
                if hit: parts.append(scope + p[len(hit) + 1:])
                elif p == 'svg' or re.match(r'svg[\s.:>#\[]', p): parts.append(scope + p[3:])
                else: parts.append(f'{scope} {p}')
            out += ', '.join(parts) + '{' + body + '}'
        pos = k
    return out

def svg_inline(path, uid, label):
    if not path or not os.path.exists(path):
        return '<div class="dz-missing">This mock was not produced.</div>'
    t = open(path, encoding='utf-8', errors='replace').read()
    t = re.sub(r'<\?xml[^>]*\?>', '', t); t = re.sub(r'<!DOCTYPE[^>]*>', '', t, flags=re.I)
    t = re.sub(r'<script\b.*?</script>', '', t, flags=re.S | re.I)
    t = re.sub(r'<foreignObject\b.*?</foreignObject>', '', t, flags=re.S | re.I)
    t = re.sub(r'\son[a-z]+\s*=\s*"[^"]*"', '', t, flags=re.I)
    t = re.sub(r'(xlink:)?href\s*=\s*"(?!#)[^"]*"', '', t)
    for i in sorted(set(re.findall(r'\sid="([^"]+)"', t)), key=len, reverse=True):
        t = t.replace(f'id="{i}"', f'id="{uid}-{i}"').replace(f'url(#{i})', f'url(#{uid}-{i})').replace(f'href="#{i}"', f'href="#{uid}-{i}"')
    rm = re.search(r'<svg\b[^>]*\sclass="([^"]*)"', t)
    rootcls = tuple((rm.group(1).split() if rm else []))
    t = re.sub(r'<style\b[^>]*>(.*?)</style>', lambda m: '<style>' + scope_css(m.group(1), f'svg#{uid}', rootcls) + '</style>', t, flags=re.S)
    def root(m):
        attrs = re.sub(r'\s(width|height|id|class|role|aria-label)="[^"]*"', '', m.group(1))
        return f'<svg{attrs} id="{uid}" class="dz-svg {" ".join(rootcls)}" role="img" aria-label="{E(label)}">'
    t = re.sub(r'<svg\b([^>]*)>', root, t, count=1)
    return t[t.find('<svg'):].strip()

LENSES = ('ciso', 'architect', 'engineering', 'redteam', 'blueteam')
WEIGHT = {'ciso': 1.5, 'architect': 1.25, 'engineering': 1.0, 'redteam': 1.0, 'blueteam': 1.0}
RESC = [json.load(open(f'{SPD}/rescore_{l}.json')) for l in LENSES if os.path.exists(f'{SPD}/rescore_{l}.json')]
MAXT = 100 if RESC and 'usability' in RESC[0]['scores'][0] else 80
if len(RESC) >= 3:
    judgments = [{'lens': r['lens'], 'scores': r['scores']} for r in RESC]
    keys = [d['key'] for d in designs]
    sc = []
    for k in keys:
        t = [next((x['total'] for x in r['scores'] if x['key'] == k), None) for r in RESC]
        if None in t: continue
        one = next((x.get('verdict', '') for x in RESC[1]['scores'] if x['key'] == k), '')
        sc.append({'key': k, 'by': {r['lens']: v for r, v in zip(RESC, t)}, 'average': round(sum(WEIGHT.get(r['lens'], 1) * v for r, v in zip(RESC, t)) / sum(WEIGHT.get(r['lens'], 1) for r in RESC), 1), 'one_line': one})
    syn['scorecard'] = sc
    syn['recommendation'] = {'primary': 'stack3d', 'companions': ['explorer', 'matrix'], 'why': RESCORE_WHY}
# judges' scores per design
J = {}
for j in judgments:
    for sc in j.get('scores') or []:
        J.setdefault(sc.get('key'), []).append((j.get('lens', '?'), sc))
card = {r.get('key'): r for r in (syn.get('scorecard') or [])}
rec = syn.get('recommendation') or {}
names = {d['key']: d.get('name', d['key']) for d in designs}

tabs, panels = [], []
for n, d in enumerate(designs):
    k = d['key']; sel = (k == rec.get('primary')) if rec.get('primary') in names else n == 0
    badge = '<span class="dz-badge">recommended</span>' if k == rec.get('primary') else ('<span class="dz-badge alt">companion</span>' if k in (rec.get('companions') or []) else '')
    avg = card.get(k, {}).get('average')
    tabs.append(f'<button type="button" role="tab" class="dz-tab" id="dz-tab-{E(k)}" data-k="{E(k)}" aria-selected="{str(sel).lower()}" aria-controls="dz-panel-{E(k)}"><span class="dz-tn">{M(d.get("name"))}</span>{badge}{f"<span class=dz-avg>{avg:.0f}/{MAXT if RESC else 80}</span>" if isinstance(avg, (int, float)) else ""}</button>')
    lay = SPD + f'/{k}/layers.svg'
    home = svg_inline((d.get('files') or {}).get('home'), f'dz-{k}-home', f'{d.get("name")}: first screen (mock)') if not d.get('frag') else ''
    epr = svg_inline((d.get('files') or {}).get('epr'), f'dz-{k}-epr', f'{d.get("name")}: resolver and recon view (mock)') if not d.get('frag') else ''
    if d.get('frag'):
        fig = f'<figure class="dz-fig dz-frag">{open(d["frag"]).read()}</figure>'
        toggle = '<span class="dz-badge alt">interactive 3D · drag to rotate</span>'
    elif os.path.exists(lay):
        off0 = ' '.join(l for l in LAYERS if l not in PRESETS[0][2].split())
        pres = ''.join(f'<button type="button" data-p="{pk}" data-on="{pon}" aria-pressed="{str(i == 0).lower()}">{E(pl)}</button>' for i, (pk, pl, pon) in enumerate(PRESETS))
        chips = ''.join(f'<button type="button" class="chip dz-chip" data-l="{l}" aria-pressed="{str(l not in off0.split()).lower()}">{E(LNAME[l])}</button>' for l in LAYERS)
        layered = svg_inline(lay, f'dz-{k}-layers', f'{d.get("name")}: layered map (mock)')
        fig = f'''<div class="dz-layerbar"><div class="seg dz-presets" role="group" aria-label="Layer presets">{pres}</div><div class="dz-chips" role="group" aria-label="Layers"><span class="k">Layers</span>{chips}</div></div>
      <figure class="dz-fig" data-off="{off0}">{layered}<figcaption>Static mock, sample data. Switch layers on and off; positions stay fixed so you keep your bearings.</figcaption></figure>
      <details class="more"><summary>Earlier single-view mocks</summary><figure class="dz-fig"><div class="dz-m">{home}</div></figure><figure class="dz-fig"><div class="dz-m">{epr}</div></figure></details>'''
        toggle = ''
    else:
        fig = f'<figure class="dz-fig"><div class="dz-m" data-v="home">{home}</div><div class="dz-m" data-v="epr" hidden>{epr}</div><figcaption>Static mock, sample data. Rendered in your current theme.</figcaption></figure>'
        toggle = '<div class="seg dz-toggle" role="group" aria-label="Mock shown"><button type="button" data-v="home" aria-pressed="true">First screen</button><button type="button" data-v="epr" aria-pressed="false">Resolver and recon</button></div>'
    E_ = d.get('epr') or {}
    short = lambda l: 'CISO' if 'ciso' in l.lower() else ('Architect' if 'architect' in l.lower() else ('Engineering' if 'engineer' in l.lower() else ('Red team' if 'red' in l.lower() else ('Blue team' if 'blue' in l.lower() else l[:14]))))
    judges = ''.join(f'<div class="dz-j"><span class="k">{E(short(l))}</span><b>{E(str(sc.get("total", "?")))}/{MAXT if RESC else 80}</b><p>{M(sc.get("verdict", ""))}</p></div>' for l, sc in J.get(k, []))
    views = ''.join(f'<li><b>{M(v.get("name"))}</b>: {M(v.get("shows"))}</li>' for v in d.get('views') or [])
    enc = ''.join(f'<tr><td class="topic">{M(x.get("element"))}</td><td class="why">{M(x.get("mark"))}</td></tr>' for x in d.get('encoding') or [])
    panels.append(f'''<div class="dz-panel" id="dz-panel-{E(k)}" role="tabpanel" aria-labelledby="dz-tab-{E(k)}"{'' if sel else ' hidden'}>
      <div class="dz-head"><div><div class="eyebrow">Option {n + 1} of {len(designs)}</div><h3>{M(d.get("name"))}</h3><p class="dz-tag">{M(d.get("tagline", ""))}</p></div>
        {toggle}</div>
      {fig}
      <div class="dz-cols">
        <div><div class="sub" style="margin-top:0">Concept</div><p>{M(d.get("concept"))}</p><p><b>Audience.</b> {M(d.get("primary_audience"))}</p>
          <div class="sub">Multi-account, hub and pipes</div><p><b>Accounts and OUs.</b> {M(d.get("multi_account"))}</p><p><b>Hub-and-spoke.</b> {M(d.get("hub_and_spoke"))}</p><p><b>Outside parties.</b> {M(d.get("external_pipes"))}</p>
          <div class="sub">Policy resolver</div><p><b>Permission stack.</b> {M(E_.get("permission_stack"))}</p><p><b>Condition lens.</b> {M(E_.get("condition_lens"))}</p><p><b>From a workload.</b> {M(E_.get("reverse_lookup"))}</p><p><b>OU inheritance.</b> {M(E_.get("ou_inheritance"))}</p>{f"<p><b>What-if.</b> {M(E_.get('what_if'))}</p>" if E_.get('what_if') else ''}
          <div class="sub">Recon for outside domains and IPs</div><p>{M(d.get("recon"))}</p></div>
        <div><div class="sub" style="margin-top:0">Judges</div><div class="dz-js">{judges or '<p class="hint">No scores.</p>'}</div>
          <div class="sub">Strengths</div>{UL(d.get("strengths"), "gap-list")}<div class="sub">Weaknesses</div>{UL(d.get("weaknesses"), "gap-list")}
          <div class="sub">Scale, access, phone</div><p><b>Scale.</b> {M(d.get("scale"))}</p><p><b>Accessibility.</b> {M(d.get("accessibility"))}</p><p><b>Phone.</b> {M(d.get("phone"))}</p><p><b>Tech.</b> {M(d.get("tech"))}</p>
          <details class="more"><summary>Layout rules, encoding, views and interactions</summary>{UL(d.get("layout_rules"))}<div class="tbl-wrap"><table class="tbl tiers"><thead><tr><th>Element</th><th>Mark</th></tr></thead><tbody>{enc}</tbody></table></div><ul>{views}</ul>{UL(d.get("interactions"))}</details>
          {f'<details class="more"><summary>What changed after the judges</summary>{UL(d.get("changes"))}</details>' if d.get('changes') else ''}</div>
      </div>
    </div>''')

LCOLS = [r['lens'] for r in RESC] if RESC else ['ciso', 'architect', 'engineering']
LNAMES = {'ciso': 'CISO ×1.5', 'architect': 'Architect ×1.25', 'engineering': 'Engineering', 'redteam': 'Red team', 'blueteam': 'Blue team'}
score_rows = ''.join('<tr><td class="topic">' + M(r.get('name') or names.get(r.get('key'), r.get('key'))) + '</td>' + ''.join(f'<td class="side">{E(str((r.get("by") or r).get(l, "")))}</td>' for l in LCOLS) + f'<td class="side"><b>{E(str(r.get("average", "")))}</b></td><td class="why">{M(r.get("one_line", ""))}</td></tr>' for r in sorted(syn.get('scorecard') or [], key=lambda r: -(r.get('average') or 0)))
qs = ''.join(f'<div class="q"><h4>{M(q.get("question"))}</h4><ul>' + ''.join(f'<li class="{"rec" if i == q.get("rec_index") else ""}">{M(o)}</li>' for i, o in enumerate(q.get('options') or [])) + f'</ul><p class="why">{M(q.get("recommendation"))}</p></div>' for q in syn.get('open_questions') or [])
comp = ' and '.join('<b>' + M(names.get(c, c)) + '</b>' for c in (rec.get('companions') or []))

import base64
def _thumb(k):
    f = f'{SPD}/thumbs/{k}.jpg'
    return 'data:image/jpeg;base64,' + base64.b64encode(open(f, 'rb').read()).decode() if os.path.exists(f) else ''
_cardavg = {r.get('key'): r.get('average') for r in (syn.get('scorecard') or [])}
gallery = '<div class="dz-gallery" role="list" aria-label="All seven designs">' + ''.join(
    f'<button type="button" role="listitem" class="dz-card" data-k="{E(d["key"])}"><img src="{_thumb(d["key"])}" alt="" loading="lazy"><span class="dz-cn">{n + 1}. {M(d.get("name"))}</span>'
    f'<span class="dz-cs">{("<b>" + str(_cardavg[d["key"]]) + "</b>/" + str(MAXT if RESC else 80)) if _cardavg.get(d["key"]) is not None else ""}'
    f'{" · <span class=dz-badge>recommended</span>" if d["key"] == rec.get("primary") else (" · <span class=\"dz-badge alt\">companion</span>" if d["key"] in (rec.get("companions") or []) else "")}</span></button>'
    for n, d in enumerate(designs)) + '</div>'
section = f'''<section class="band" id="designs">
  <div class="wrap">
    <div class="sec-head">
      <div><div class="eyebrow">How to show the map · {len(designs)} options</div><h2>Map design options</h2></div>
      <p>Seven ways to draw the map: six layered 2D designs and an interactive 3D stack. Each shows the same invented organization, the internet as one globe, the policy resolver and offline recon, using official AWS icons. Five judges (a CISO, a security architect, an engineer, a red-team researcher and a blue-team researcher) used each design and scored it. Ease of use counts double.</p>
    </div>
    <div class="dz-rec"><span class="k">Recommendation</span><p>Main map: <b>{M(names.get(rec.get("primary"), rec.get("primary", "")))}</b>.{(" Companion views: " + comp + ".") if comp else ""}</p>{TX(rec.get("why", ""))}</div>
    <details class="epr-more"><summary>The design lead's summary<span class="n">what changed in refinement, build risks</span></summary><div class="dz-sum">{TX(syn.get("summary", ""))}</div></details>
    <div class="sub">Scorecard</div>
    <div class="tbl-wrap"><table class="tbl tiers"><thead><tr><th>Design</th>{''.join(f'<th>{LNAMES.get(l, l)}</th>' for l in LCOLS)}<th>Weighted average</th><th>In one line</th></tr></thead><tbody>{score_rows}</tbody></table></div>
    <p class="dz-note">{'Five judges (a CISO, a security architect, an engineer, a red-team researcher and a blue-team researcher) scored nine criteria from 0 to 10. Ease of use and interactivity counts double, so each judge\'s total is out of 100. The average is weighted: CISO ×1.5, architect ×1.25, the others ×1. The other criteria are clarity, multi-account, outside parties, resolver, recon, scale, feasibility and accessibility. Every judge drove the 3D stack interactively.' if MAXT == 100 else 'Each judge scored eight criteria from 0 to 10 (out of 80): clarity, multi-account, outside parties, resolver, recon, scale, feasibility and accessibility.'} Scores are for the current versions (layers, official icons, the WWW globe), re-judged together with the 3D stack.</p>
    <div class="sub">All seven designs · click one to open it</div>
    {gallery}
    <div class="dz-tabs" role="tablist" aria-label="Map designs">{''.join(tabs)}</div>
    {''.join(panels)}
    <div class="sub">Rules every view shares</div>
    {UL(syn.get("design_rules"), "gap-list dz-rules")}
    <div class="cmp-cols">
      <div><div class="sub">Where the policy resolver lives</div><p>{M(syn.get("epr_placement", ""))}</p></div>
      <div><div class="sub">Where recon lives</div><p>{M(syn.get("recon_placement", ""))}</p></div>
    </div>
    <div class="sub">What this means for the build</div>
    {UL(syn.get("build_implications"), "gap-list")}
    {f'<div class="sub">Your call</div><div class="questions">{qs}</div>' if qs else ''}
  </div>
  <script>
  (function(){{
    const root=document.getElementById('designs');
    root.querySelector('.dz-tabs').addEventListener('click',ev=>{{const b=ev.target.closest('.dz-tab');if(!b)return;root.querySelectorAll('.dz-tab').forEach(t=>t.setAttribute('aria-selected',String(t===b)));root.querySelectorAll('.dz-panel').forEach(p=>p.hidden=p.id!=='dz-panel-'+b.dataset.k);}});
    root.querySelector('.dz-gallery')&&root.querySelector('.dz-gallery').addEventListener('click',ev=>{{const c=ev.target.closest('.dz-card');if(!c)return;const t=document.getElementById('dz-tab-'+c.dataset.k);if(t){{t.click();t.scrollIntoView({{behavior:'smooth',block:'start'}});}}}});
    const LAY=['accounts','network','identity','outside','data','findings','recon','resolver','detail'];
    const setOn=(p,on)=>{{const f=p.querySelector('.dz-fig[data-off]');if(!f)return;f.dataset.off=LAY.filter(l=>!on.includes(l)).join(' ');p.querySelectorAll('.dz-chip').forEach(c=>c.setAttribute('aria-pressed',String(on.includes(c.dataset.l))));}};
    root.querySelectorAll('.dz-presets').forEach(g=>g.addEventListener('click',ev=>{{const b=ev.target.closest('button[data-p]');if(!b)return;g.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));setOn(g.closest('.dz-panel'),b.dataset.on.split(' '));}}));
    root.querySelectorAll('.dz-chips').forEach(g=>g.addEventListener('click',ev=>{{const c=ev.target.closest('.dz-chip');if(!c)return;const p=g.closest('.dz-panel');const on=[...p.querySelectorAll('.dz-chip')].filter(x=>(x===c)!==(x.getAttribute('aria-pressed')==='true')).map(x=>x.dataset.l);p.querySelectorAll('.dz-presets button').forEach(x=>x.setAttribute('aria-pressed','false'));setOn(p,on);}}));
    root.querySelectorAll('.dz-toggle').forEach(g=>g.addEventListener('click',ev=>{{const b=ev.target.closest('button[data-v]');if(!b)return;const p=g.closest('.dz-panel');g.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));p.querySelectorAll('.dz-m').forEach(m=>m.hidden=m.dataset.v!==b.dataset.v);}}));
  }})();
  </script>
</section>

'''

CSS = '''/* ---------- map design options ---------- */
.dz-gallery{display:grid;grid-template-columns:repeat(auto-fill,minmax(220px,1fr));gap:12px;margin-bottom:18px}
.dz-card{display:flex;flex-direction:column;gap:6px;text-align:left;font:inherit;color:var(--ink);background:var(--surface);border:1px solid var(--rule);border-radius:10px;padding:8px;cursor:pointer}
.dz-card:hover,.dz-card:focus-visible{border-color:var(--accent)}
.dz-card img{width:100%;aspect-ratio:8/5;object-fit:cover;object-position:top;border-radius:6px;border:1px solid var(--rule);background:#F2F5F3}
.dz-cn{font:600 14px/1.3 var(--font-body)}
.dz-cs{font:500 12.5px var(--font-mono);color:var(--muted)}
.dz-fig[data-off~="accounts"] [data-layer~="accounts"]{display:none}
.dz-fig[data-off~="network"] [data-layer~="network"]{display:none}
.dz-fig[data-off~="identity"] [data-layer~="identity"]{display:none}
.dz-fig[data-off~="outside"] [data-layer~="outside"]{display:none}
.dz-fig[data-off~="data"] [data-layer~="data"]{display:none}
.dz-fig[data-off~="findings"] [data-layer~="findings"]{display:none}
.dz-fig[data-off~="recon"] [data-layer~="recon"]{display:none}
.dz-fig[data-off~="resolver"] [data-layer~="resolver"]{display:none}
.dz-fig[data-off~="detail"] [data-layer~="detail"]{display:none}
.dz-layerbar{display:flex;flex-direction:column;gap:8px;margin-bottom:10px}
.dz-presets{flex-wrap:wrap}
.dz-chips{display:flex;flex-wrap:wrap;gap:6px;align-items:center}
.dz-chips .k{margin-right:4px}
.dz-chip[aria-pressed="false"]{opacity:.55;text-decoration:line-through}
.dz-frag{padding:0}
.dz-sum{max-width:120ch;font-size:14.5px;margin-top:10px}
.dz-rec ul{margin:.3em 0 .4em}
.dz-rec{background:var(--surface);border:1px solid var(--rule);border-left:3px solid var(--overprint);border-radius:10px;padding:16px 20px;font-size:15px}
.dz-rec p{margin:.4em 0 0}
.dz-note{font-size:13px;color:var(--muted);margin-top:8px}
.dz-tabs{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px}
.dz-tab{display:flex;align-items:center;gap:8px;font:500 14px var(--font-body);color:var(--ink);background:var(--surface);border:1px solid var(--rule);border-radius:999px;padding:7px 14px;cursor:pointer}
.dz-tab:hover{border-color:var(--accent)}
.dz-tab[aria-selected="true"]{background:var(--ink);color:var(--paper);border-color:var(--ink)}
.dz-badge{font:700 9.5px var(--font-display);font-stretch:125%;letter-spacing:.12em;text-transform:uppercase;color:var(--overprint)}
.dz-badge.alt{color:var(--accent)}
.dz-tab[aria-selected="true"] .dz-badge{color:inherit;opacity:.85}
.dz-avg{font:500 12px var(--font-mono);opacity:.75}
.dz-panel{background:var(--surface);border:1px solid var(--rule);border-radius:12px;padding:20px 22px}
.dz-head{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:flex-end;gap:12px 24px;margin-bottom:14px}
.dz-head h3{margin:2px 0 4px;font:700 24px/1.15 var(--font-display);font-stretch:112%}
.dz-tag{margin:0;color:var(--muted)}
.dz-fig{margin:0 0 18px;border:1px solid var(--rule);border-radius:10px;overflow:hidden;background:var(--paper)}
.dz-fig .dz-svg{display:block;width:100%;height:auto}
.dz-fig figcaption{font-size:12.5px;color:var(--muted);padding:8px 12px;border-top:1px solid var(--rule)}
.dz-missing{padding:40px;text-align:center;color:var(--muted)}
.dz-cols{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:32px}
.dz-cols p{font-size:14.5px}
.dz-js{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px}
.dz-j{border:1px solid var(--rule);border-radius:8px;padding:10px 12px}
.dz-j b{display:block;font:700 20px var(--font-display);font-stretch:112%}
.dz-j p{margin:4px 0 0;font-size:13px;color:var(--muted)}
#designs .gap-list,#designs .dz-cols,#designs .dz-rec,#designs .q,#designs .sec-head p{overflow-wrap:anywhere}
@media (max-width:900px){.dz-cols{grid-template-columns:minmax(0,1fr)}.dz-js{grid-template-columns:minmax(0,1fr)}}
'''

s = open(PAGE).read()
if 'id="designs"' in s:
    a = s.index('<section class="band" id="designs">'); z = s.index('</section>', a) + len('</section>\n\n')
    s = s[:a] + section + s[z:]
else:
    a = s.index('<section class="band" id="roadmap">')
    s = s[:a] + section + s[a:]
    s = s.replace('<a href="#roadmap">Roadmap</a>', '<a href="#designs">Map designs</a>\n      <a href="#roadmap">Roadmap</a>', 1)
if '/* ---------- map design options ---------- */' in s:
    a = s.index('/* ---------- map design options ---------- */'); z = s.index('</style>', a)
    nxt = s.find('/* ----------', a + 10)
    z = nxt if 0 < nxt < z else z
    s = s[:a] + CSS + s[z:]
else:
    i = s.index('</style>'); s = s[:i] + CSS + s[i:]
open(PAGE, 'w').write(s)
print('designs section:', len(designs), 'designs,', len(judgments), 'judgments, recommendation:', rec.get('primary'), rec.get('companions'))
