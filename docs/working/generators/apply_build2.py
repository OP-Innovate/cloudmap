"""Render the build-plan workflow output as the #build section of the plan page (idempotent).

Usage: python3 draft/apply_build2.py <build workflow output> [page]
Charts are single-hue (identity is carried by text, never colour) with a <title> per mark and a text list beside them.
"""
import json, sys, html, re
E = html.escape
def M(x):
    t = E(str(x if x is not None else ''))
    t = re.sub(r'`([^`]+)`', r'<code>\1</code>', t)
    return re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', t)
def TX(t):
    """Paragraphs, '- ' bullets and '1. ' numbered lines."""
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
    if not items: return ''
    return (f'<ul class="{cls}">' if cls else '<ul>') + ''.join(f'<li>{TX(i)[3:-4] if TX(i).startswith("<p>") and TX(i).count("<p>") == 1 and TX(i).endswith("</p>") else TX(i)}</li>' for i in items) + '</ul>'
def T(head, rows, cls=None):
    if not rows: return ''
    cls = cls or ('tbl tiers' if len(head) <= 3 else 'tbl')
    return f'<div class="tbl-wrap"><table class="{cls}"><thead><tr>' + ''.join(f'<th>{E(h)}</th>' for h in head) + '</tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div>'

OUT = sys.argv[1]
PAGE = sys.argv[2] if len(sys.argv) > 2 else 'cloudmap-plan.html'
PLANJSON = 'build/plan_v1.json'
_raw = open(OUT).read().replace('/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/', 'docs/working/')
res = json.loads(_raw)['result']
parts = {p.get('part'): p for p in (res.get('parts') or []) if p}
I = res.get('integration') or {}
ip = I.get('parts') or []
plan_phases = [p['name'] for p in json.load(open(PLANJSON))['phases']]

# ---------- numbers from the integrator ----------
chain = [(m.group(1), float(m.group(2)), float(m.group(3))) for m in re.finditer(r'^\s*\d+\.\s+(.+?):\s+d([\d.]+)[–-]([\d.]+)\s*$', I.get('critical_path', ''), re.M)]
mx = re.search(r'Phase exits fall on days (.+?)\.\s*$', I.get('critical_path', ''), re.M)
exits = [float(x) for x in re.findall(r'\d+(?:\.\d+)?', mx.group(1))] if mx else []
mp = re.search(r'By phase:\s*(.+)', I.get('total_estimate', ''))
by_phase = [(k, float(v)) for k, v in re.findall(r'(P\d)\s+(\d+(?:\.\d+)?)', mp.group(1))] if mp else []
mb = re.search(r'By part:\s*\n((?:\s*-\s*.+\n?)+)', I.get('total_estimate', ''))
by_part = [(k.strip(), float(v)) for k, v in re.findall(r'-\s*([^:\n]+):\s*(\d+(?:\.\d+)?)', mb.group(1))] if mb else []
v1_total = sum(v for _, v in by_part)
mt = re.search(r'giving about ([\d,]+) pd', I.get('total_estimate', ''))
with_cont = mt.group(1) if mt else None
cp_days = chain[-1][2] if chain else None

PREFIX = [('M', 'inventory'), ('SC', 'scan-core'), ('CO', 'collectors'), ('MU', 'map-ui'), ('A', 'analysis'), ('QR', 'quality-release'), ('TF', 'terraform-repro'), ('RP', 'terraform-repro'), ('OD', 'org-deploy'), ('R', 'recon-min'), ('IN', 'integration')]
def owner(code):
    for p, k in PREFIX:
        if re.match(p + r'\d|' + p + '-', code): return k
    return 'other'

# ---------- chart 1: critical path swimlanes ----------
def chart_cp():
    if not chain: return ''
    rows = []
    for n, a, b in chain:
        k = owner(n.split()[0])
        if k not in rows: rows.append(k)
    L, X0, X1, TOP, RH = 8, 168, 1150, 40, 50
    DMAX = max(150, (cp_days or 146) + 4)
    sx = lambda d: X0 + (X1 - X0) * d / DMAX
    H = TOP + RH * len(rows) + 64
    o = [f'<svg class="bp-chart" viewBox="0 0 1160 {H}" role="img" aria-labelledby="bp-cp-t"><title id="bp-cp-t">Critical path to 1.0: {len(chain)} milestones over {cp_days:g} working days</title>',
         '<defs><pattern id="bp-hatch" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)"><line x1="0" y1="0" x2="0" y2="6" class="bp-hl"/></pattern></defs>']
    for d in range(0, int(DMAX) + 1, 20):
        o.append(f'<line class="bp-grid" x1="{sx(d):.1f}" y1="{TOP - 6}" x2="{sx(d):.1f}" y2="{TOP + RH * len(rows) + 30}"/><text class="bp-ax" x="{sx(d):.1f}" y="{H - 8}" text-anchor="middle">{d}</text>')
    o.append(f'<text class="bp-ax" x="{X1}" y="{H - 24}" text-anchor="end">working days</text>')
    labs = ['P0', 'P1', 'P2', 'P3', 'P4', 'P5', 'P6', '1.0']
    for i, d in enumerate(exits[:8]):
        o.append(f'<line class="bp-exit" x1="{sx(d):.1f}" y1="{TOP - 10}" x2="{sx(d):.1f}" y2="{TOP + RH * len(rows)}"><title>{E(labs[i] if i < 7 else "1.0")} exit on day {d:g}</title></line><text class="bp-exl" x="{sx(d):.1f}" y="{TOP - 16}" text-anchor="middle">{labs[i]}</text>')
    for r, k in enumerate(rows):
        y = TOP + RH * r
        o.append(f'<text class="bp-rl" x="{L}" y="{y + 30}">{E(k)}</text>')
        if r: o.append(f'<line class="bp-rowl" x1="{L}" y1="{y}" x2="{X1}" y2="{y}"/>')
    last_out = {}
    for n, a, b in chain:
        code = n.split()[0]; k = owner(code); r = rows.index(k); y = TOP + RH * r
        x, w = sx(a), max(2.0, sx(b) - sx(a))
        o.append(f'<rect class="bp-bar" x="{x:.1f}" y="{y + 17}" width="{w:.1f}" height="18" rx="3"><title>{E(n)}: day {a:g} to {b:g} ({b - a:g} days)</title></rect>')
        tw = len(code) * 6.7 + 8
        if w >= tw:
            o.append(f'<text class="bp-bl" x="{x + 5:.1f}" y="{y + 30}">{E(code)}</text>')
        else:
            pos = 'below' if last_out.get(k) == 'above' else 'above'
            last_out[k] = pos
            o.append(f'<text class="bp-ol" x="{x:.1f}" y="{y + (13 if pos == "above" else 47)}">{E(code)}</text>')
    # the roadmap's own windows for Phases 0-4, for comparison
    yb = TOP + RH * len(rows) + 8
    o.append(f'<rect x="{sx(0):.1f}" y="{yb}" width="{sx(58) - sx(0):.1f}" height="14" rx="3" class="bp-old" fill="url(#bp-hatch)"><title>The roadmap windows for Phases 0 to 4 add up to at most about 58 working days</title></rect>')
    o.append(f'<text class="bp-oldl" x="{sx(58) + 8:.1f}" y="{yb + 11}">Roadmap windows for Phases 0–4: at most about 58 days. On the critical path, Phase 4 ends on day {exits[4]:g}.</text>' if len(exits) > 4 else '')
    o.append(f'<text class="bp-rl" x="{L}" y="{yb + 11}">old roadmap</text>')
    o.append('</svg>')
    return ''.join(o)

# ---------- chart 2 and 3: horizontal bars ----------
def hbars(items, title, unit='pd', label_w=210, note=None):
    if not items: return ''
    vmax = max(v for _, v, *_ in items)
    X0, X1, RH = label_w, 1080, 34
    H = RH * len(items) + 16
    o = [f'<svg class="bp-chart" viewBox="0 0 1160 {H}" role="img" aria-label="{E(title)}">']
    for i, it in enumerate(items):
        name, v = it[0], it[1]; sub = it[2] if len(it) > 2 else ''
        y = 8 + RH * i
        w = (X1 - X0) * v / vmax
        o.append(f'<text class="bp-rl" x="8" y="{y + 15}">{E(name)}</text>')
        if sub: o.append(f'<text class="bp-sub" x="8" y="{y + 27}">{E(sub)}</text>')
        o.append(f'<rect class="bp-bar" x="{X0}" y="{y + 4}" width="{max(w, 2):.1f}" height="16" rx="3"><title>{E(name)}: {v:g} {unit}</title></rect>')
        o.append(f'<text class="bp-val" x="{X0 + w + 8:.1f}" y="{y + 17}">{v:g}</text>')
    o.append('</svg>')
    return ''.join(o)

part_items = [(k, v) for k, v in sorted(by_part, key=lambda x: -x[1])]
win = {}
for n in plan_phases:
    m = re.match(r'Phase (\d+):\s*(.+?)(?:\s*\(([^)]*)\))?$', n)
    if m: win['P' + m.group(1)] = (m.group(2), m.group(3) or '')
phase_items = [(f'{k} · {win.get(k, ("", ""))[0][:30]}', v, f'roadmap window: {win[k][1]}' if win.get(k, ("", ""))[1] else 'roadmap window: none given') for k, v in by_phase]

# ---------- part rows ----------
cards = []
for meta in ip:
    k = meta.get('key'); p = parts.get(k)
    est = meta.get('estimate_days')
    deps = ''.join(f'<span class="bp-chip">{E(d)}</span>' for d in (meta.get('depends_on') or []))
    head = f'<summary><span class="bp-ti">{M(p.get("title") if p else meta.get("title"))}</span><span class="bp-one">{M(meta.get("one_line") or (p or {}).get("purpose", ""))}{f"<span class=bp-deps>needs {deps}</span>" if deps else ""}</span><span class="bp-meta">{f"<b>{est:g}</b> pd" if isinstance(est, (int, float)) else ""}{"<br>after v1" if k == "epr" else ""}</span></summary>'
    if not p:
        cards.append(f'<details class="bp-part" id="bp-{E(k)}">{head}<div class="bp-body"><p><b>Added by the lead engineer.</b> {M(meta.get("title", ""))}</p><p><b>Provides:</b> {M("; ".join(meta.get("provides") or []))}</p><p class="bp-out">No separate design yet. See the contracts and the build order below.</p></div></details>')
        continue
    mods = [f'<tr><td class="id">{E(m.get("path", ""))}</td><td class="why">{TX(m.get("responsibility"))}</td><td class="alt">{"<br>".join(f"<code>{E(a)}</code>" for a in (m.get("key_api") or []))}</td></tr>' for m in p.get('modules') or []]
    data = [f'<tr><td class="topic">{M(d.get("name"))}</td><td class="alt"><code class="bp-fields">{E(d.get("fields", ""))}</code></td><td class="why">{TX(d.get("notes", ""))}</td></tr>' for d in p.get('data_model') or []]
    ifs = [f'<tr><td class="topic">{M(i.get("name"))}</td><td class="alt"><code class="bp-fields">{E(i.get("signature", ""))}</code></td><td class="why">{TX(i.get("contract"))}</td></tr>' for i in p.get('interfaces') or []]
    alg = [f'<tr><td class="topic">{M(a.get("name"))}</td><td class="why">{TX(a.get("approach"))}</td><td class="alt">{M(a.get("complexity", ""))}</td></tr>' for a in p.get('algorithms') or []]
    perf = [f'<tr><td class="topic">{M(x.get("target"))}</td><td class="why">{TX(x.get("how"))}</td></tr>' for x in p.get('performance') or []]
    ms = [f'<tr><td class="topic">{M(m.get("name"))}</td><td class="alt">{M(m.get("phase"))}</td><td class="why">{UL(m.get("deliverables"))}</td><td class="side">{E(str(m.get("estimate_days", "")))}</td><td class="alt">{M(", ".join(m.get("depends_on") or []))}</td></tr>' for m in p.get('milestones') or []]
    risks = [f'<tr><td class="why">{TX(r.get("risk"))}</td><td class="why">{TX(r.get("mitigation"))}</td></tr>' for r in p.get('risks') or []]
    qs = ''.join(f'<div class="q"><h4>{M(q.get("question"))}</h4><ul>' + ''.join(f'<li class="{"rec" if i == q.get("rec_index") else ""}">{M(o)}</li>' for i, o in enumerate(q.get('options') or [])) + f'</ul><p class="why">{M(q.get("recommendation"))}</p></div>' for q in p.get('open_questions') or [])
    facts = ''.join(f'<li>{M(f.get("fact"))}<br><a href="{E(f.get("source", ""))}" target="_blank" rel="noopener">{E(re.sub(r"^https?://", "", str(f.get("source", ""))))}</a></li>' for f in p.get('verified_facts') or [])
    cards.append(f'''<details class="bp-part" id="bp-{E(k)}">{head}
      <div class="bp-body">
        <div class="cmp-cols"><div><div class="sub" style="margin-top:0">Design</div>{TX(p.get("design_overview"))}</div><div><div class="sub" style="margin-top:0">In scope</div>{UL(p.get("scope_in"))}<div class="sub">Not in scope</div>{UL(p.get("scope_out"))}</div></div>
        <div class="sub">Modules</div>{T(["Module", "Responsibility", "Key API"], mods)}
        {f'<div class="sub">Data model</div>{T(["Name", "Fields", "Notes"], data)}' if data else ''}
        <div class="sub">Interfaces</div>{T(["Interface", "Signature", "Contract"], ifs)}
        {f'<div class="sub">Algorithms</div>{T(["Algorithm", "Approach", "Complexity"], alg)}' if alg else ''}
        {f'<div class="sub">UI design</div>{UL(p.get("ui_design"), "gap-list")}' if p.get('ui_design') else ''}
        <div class="cmp-cols"><div><div class="sub">Security controls</div>{UL(p.get("security_controls"))}</div><div><div class="sub">Testing</div>{UL(p.get("testing"))}</div></div>
        {f'<div class="sub">Performance targets</div>{T(["Target", "How"], perf)}' if perf else ''}
        <div class="sub">Milestones</div>{T(["Milestone", "Phase", "Deliverables", "Days", "After"], ms)}
        {f'<div class="sub">Risks</div>{T(["Risk", "Mitigation"], risks)}' if risks else ''}
        {f'<div class="sub">Open questions</div><div class="questions">{qs}</div>' if qs else ''}
        {f'<details class="more"><summary>Reviewer changes ({len(p.get("review_notes") or [])})</summary>{UL(p.get("review_notes"))}</details>' if p.get('review_notes') else ''}
        {f'<details class="more"><summary>Verified facts ({len(p.get("verified_facts") or [])})</summary><ul class="facts">{facts}</ul></details>' if facts else ''}
      </div>
    </details>''')

contracts = [f'<tr><td class="topic">{M(c.get("between"))}</td><td class="why">{TX(c.get("contract"))}</td></tr>' for c in I.get('contracts') or []]
seq = ''.join(f'<li class="phase"><div class="pn">{n:02d}</div><div><h3>{M(x.get("phase"))}</h3></div><div class="deliv">{UL(x.get("work"))}</div></li>' for n, x in enumerate(I.get('sequence') or []))
conf = [f'<tr><td class="why">{TX(c.get("issue"))}</td><td class="why">{TX(c.get("resolution"))}</td></tr>' for c in I.get('conflicts') or []]
chain_list = ''.join(f'<li><b>{E(n.split()[0])}</b> {E(" ".join(n.split()[1:]))} <span class="bp-d">day {a:g}–{b:g}</span></li>' for n, a, b in chain)
facts_total = sum(len(p.get('verified_facts') or []) for p in parts.values())

callout = f'''<div class="bp-warn" role="note"><span class="k">Read this first</span>
      <p><b>The roadmap's phase windows are far too short.</b> The reviewed designs add up to <b>{v1_total:g} person-days</b> for version 1{f" (about {with_cont} with 15% contingency)" if with_cont else ""}, while the roadmap's windows for Phases 0–4 add up to about 40–60 working days. The shortest calendar the dependencies allow is <b>{cp_days:g} working days, about 7 months, with five or more engineers</b>. Four engineers need about 166 days, three about 217, and one person about 2.9 years.</p>
      <p>The integrator's options: re-baseline the phases to the critical-path exits below, or cut scope. Candidate cuts: move the Phase 6 repro to 1.1 (−35.5 pd), container, messaging and WAF collectors to 1.1 (−12), Terraform readback to 1.1 (−8) and hub rings and the scorecard to 1.1 (−6). This is your call; see the question at the end of this section.</p></div>'''

section = f'''<section class="band" id="build">
  <div class="wrap">
    <div class="sec-head">
      <div><div class="eyebrow">How each part gets built · {len(parts)} designed parts + {len(ip) - len(parts)} added</div><h2>Build plan by part</h2></div>
      <p>Each part was designed by one agent and then corrected by an adversarial reviewer. A lead engineer then cross-checked every pair of parts, fixed {len(I.get("conflicts") or [])} conflicts and ordered the work. The lead also added two parts the designs left unowned: the per-service collectors and the contract integration.</p>
    </div>
    {callout}
    <div class="bp-sum"><span><b>{v1_total:g}</b>person-days for v1{f", about {with_cont} with contingency" if with_cont else ""}</span><span><b>{cp_days:g}</b>working days on the critical path, with five or more engineers</span><span><b>{len(I.get("contracts") or [])}</b>contracts between parts, frozen on day 1</span><span><b>{facts_total}</b>facts checked against AWS documentation by the part designers</span></div>
    <div class="sub">The critical path to 1.0</div>
    <div class="bp-cw">{chart_cp()}</div>
    <details class="more"><summary>The {len(chain)} milestones on the path, as a list</summary><ol class="bp-chain">{chain_list}</ol></details>
    <div class="sub">Person-days by phase, against the roadmap's windows</div>
    <div class="bp-cw">{hbars(phase_items, "Person-days of work by phase", label_w=330)}</div>
    <div class="sub">Person-days by part (v1)</div>
    <div class="bp-cw">{hbars(part_items, "Person-days of v1 work by part", label_w=190)}</div>
    <p class="bp-out">The resolver comes after v1: about 120 more person-days, plus about 18 of contingency.</p>
    <div class="sub">The integrator's summary</div>
    <div class="bp-ov">{TX(I.get("overview", ""))}</div>
    <div class="sub">Parts</div>
    <div class="bp-parts">{''.join(cards)}</div>
    <div class="sub">Contracts between parts</div>
    {T(["Between", "Contract"], contracts)}
    <div class="sub">Build order by phase</div>
    <ol class="phases">{seq}</ol>
    <details class="epr-more"><summary>Conflicts found and resolved<span class="n">{len(conf)} conflicts, each an ADR on day 1</span></summary>{T(["Issue", "Resolution"], conf)}</details>
    <div class="sub">First two weeks</div>
    {UL(I.get("first_two_weeks"), "steps bp-weeks")}
    <div class="sub">Your call</div>
    <div class="questions"><div class="q"><h4>How should the plan absorb the {v1_total:g} person-day estimate?</h4><ul><li class="rec">Cut to a deliberately small first release you can build alone, and keep this design as the road to 1.0</li><li>Re-baseline the phases to the critical-path exits (about 7 months with five or more engineers)</li><li>Keep the full scope and staff three to five engineers</li></ul><p class="why">If you are building cloudmap alone, the full design is about three years of work. A small first release, such as one account, the MVP collectors, the inventory and the map, gives you a working tool far sooner. The parts and contracts above stay valid, so nothing is thrown away. If you choose this, the next step is a scoped plan for that first release.</p></div></div>
  </div>
</section>

'''

CSS = '''/* ---------- build plan by part ---------- */
.bp-warn{background:color-mix(in srgb,var(--high) 7%,var(--surface));border:1px solid var(--rule);border-left:3px solid var(--high);border-radius:10px;padding:16px 20px;font-size:15px;margin-bottom:16px}
.bp-warn p{margin:.45em 0 0}
.bp-sum{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:6px}
.bp-sum>span{background:var(--surface);border:1px solid var(--rule);border-radius:10px;padding:12px 14px;font-size:13.5px;color:var(--muted)}
.bp-sum b{display:block;font:700 28px/1.1 var(--font-display);font-stretch:112%;color:var(--ink)}
.bp-cw{overflow-x:auto;border:1px solid var(--rule);border-radius:10px;background:var(--surface);padding:10px 8px}
.bp-chart{display:block;width:100%;min-width:720px;height:auto}
.bp-two .bp-chart{min-width:520px}
.bp-chart .bp-grid{stroke:var(--rule);stroke-width:1}
.bp-chart .bp-rowl{stroke:var(--rule);stroke-width:1;stroke-dasharray:2 3}
.bp-chart .bp-ax{font:500 11px var(--font-mono);fill:var(--muted)}
.bp-chart .bp-rl{font:600 12.5px var(--font-body);fill:var(--ink)}
.bp-chart .bp-sub{font:500 11px var(--font-body);fill:var(--muted)}
.bp-chart .bp-bar{fill:var(--accent)}
.bp-chart .bp-bar:hover{fill:var(--ink)}
.bp-chart .bp-bl{font:600 11px var(--font-mono);fill:var(--surface);pointer-events:none}
.bp-chart .bp-ol{font:600 11px var(--font-mono);fill:var(--ink)}
.bp-chart .bp-val{font:600 12px var(--font-mono);fill:var(--ink)}
.bp-chart .bp-exit{stroke:var(--overprint);stroke-width:1.2;stroke-dasharray:4 3}
.bp-chart .bp-exl{font:700 11px var(--font-display);font-stretch:125%;fill:var(--overprint)}
.bp-chart .bp-old{stroke:var(--muted);stroke-width:1}
.bp-chart .bp-hl{stroke:var(--muted);stroke-width:1.4}
.bp-chart .bp-oldl{font:500 12px var(--font-body);fill:var(--ink)}
.bp-chain{font-size:14px;margin-top:8px}
.bp-chain .bp-d{font:500 12px var(--font-mono);color:var(--muted)}
.bp-ov{max-width:120ch;font-size:14.5px}
.bp-parts{border-top:1px solid var(--rule)}
.bp-part{border-bottom:1px solid var(--rule)}
.bp-part>summary{position:relative;display:grid;grid-template-columns:minmax(0,.85fr) minmax(0,1.7fr) 84px;gap:16px;align-items:baseline;padding:14px 4px 14px 22px;cursor:pointer;list-style:none}
.bp-part>summary::-webkit-details-marker{display:none}
.bp-part>summary::before{content:"+";font:600 16px var(--font-mono);color:var(--accent);position:absolute;left:2px;top:14px}
.bp-part[open]>summary::before{content:"−"}
.bp-ti{font:700 16px/1.3 var(--font-display);font-stretch:108%}
.bp-one{font-size:14px;color:var(--muted)}
.bp-deps{display:block;margin-top:4px;font:500 11.5px var(--font-mono);color:var(--muted)}
.bp-chip{display:inline-block;background:var(--accent-soft);border-radius:4px;padding:0 6px;margin:2px 0 0 4px}
.bp-meta{font:500 12.5px var(--font-mono);color:var(--muted);white-space:nowrap;text-align:right}
.bp-meta b{color:var(--ink)}
.bp-body{padding:4px 4px 26px 22px}
.bp-body p,.bp-body li{font-size:14.5px}
.bp-out{font-size:13.5px!important;color:var(--muted)}
.bp-fields{white-space:pre-wrap;font-size:12px}
.bp-weeks li{margin:.5em 0}
#build .bp-ov,#build .bp-body,#build .bp-part,#build .bp-weeks,#build .phase{overflow-wrap:anywhere}
#build .tbl td.id{white-space:normal;overflow-wrap:anywhere;min-width:170px;max-width:240px}
#build .tbl td.alt code{white-space:normal}
@media (max-width:900px){.bp-sum{grid-template-columns:repeat(2,minmax(0,1fr))}.bp-part>summary{grid-template-columns:minmax(0,1fr)}.bp-meta{text-align:left}}
'''

ROADMAP_NOTE = '<div class="bp-warn" id="roadmap-rebaseline" role="note"><span class="k">Estimate update</span><p>The phase windows below came from the first plan. The build plan by part puts version 1 at about 650 person-days, with a critical path of about 146 working days for five or more engineers. <a href="#build">See the build plan</a> for the re-baselining options and possible scope cuts.</p></div>'

s = open(PAGE).read()
if 'id="build"' in s:
    a = s.index('<section class="band" id="build">'); z = s.index('</section>', a) + len('</section>\n\n')
    s = s[:a] + section + s[z:]
else:
    a = s.index('<section class="band" id="future">')
    s = s[:a] + section + s[a:]
    s = s.replace('<a href="#future">Later</a>', '<a href="#build">Build plan</a>\n      <a href="#future">Later</a>', 1)
if 'id="roadmap-rebaseline"' not in s:
    a = s.index('<ol class="phases" id="phases"></ol>')
    s = s[:a] + ROADMAP_NOTE + '\n    ' + s[a:]
if '/* ---------- build plan by part ---------- */' in s:
    a = s.index('/* ---------- build plan by part ---------- */'); z = s.index('</style>', a)
    nxt = s.find('/* ----------', a + 10); z = nxt if 0 < nxt < z else z
    s = s[:a] + CSS + s[z:]
else:
    i = s.index('</style>'); s = s[:i] + CSS + s[i:]
open(PAGE, 'w').write(s)
print(f'build section: {len(parts)} designed parts, {len(ip)} rows; v1 {v1_total:g} pd; critical path {cp_days} d; chain {len(chain)}; exits {exits}; phases {by_phase}')
