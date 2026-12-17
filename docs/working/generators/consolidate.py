"""Merge the map-design options into the preview section: one switcher (Prototype + seven designs), no duplicates.

Run after apply_designs.py. Idempotent: it rebuilds the merged block from the freshly generated #designs section.
Usage: python3 draft/consolidate.py cloudmap-plan.html
"""
import sys, re, os, base64
PAGE = sys.argv[1]
s = open(PAGE).read()
HERE = os.path.dirname(os.path.abspath(__file__))

# 1) drop the earlier preview switcher (pv_switch.py), if present
s = re.sub(r'<div class="pv-designs" id="pv-designs".*?</div>\n    <div id="pv-host" hidden></div>\n    ', '', s, flags=re.S)
s = re.sub(r'/\* ---------- preview design switcher ---------- \*/.*?(?=/\* ----------|</style>)', '', s, flags=re.S)
s = re.sub(r'\n/\* preview design switcher: moves.*?\}\)\(\);\n', '\n', s, flags=re.S)

if '<section class="band" id="designs">' not in s:
    print('nothing to merge (no #designs section)'); open(PAGE, 'w').write(s); sys.exit()

# 2) take the designs section apart
a = s.index('<section class="band" id="designs">'); z = s.index('</section>', a) + len('</section>\n\n')
sec = s[a:z]; s = s[:a] + s[z:]
script = re.search(r'  <script>.*?</script>\n', sec, re.S).group(0).replace("document.getElementById('designs')", "document.getElementById('preview')")
body = sec[sec.index('<div class="dz-rec">'):sec.rindex('  </div>\n  <script>')]
i_all = body.index('<div class="sub">All seven designs')
i_rules = body.index('<div class="sub">Rules every view shares</div>')
A = body[:i_all]            # recommendation, lead summary, scorecard
B = body[i_all:i_rules]     # gallery, tabs, panels
C = body[i_rules:]          # shared rules, placement, build implications, questions
B = B.replace('<div class="sub">All seven designs · click one to open it</div>', '<div class="sub" style="margin-top:6px">Map designs · the prototype and seven options · click one to open it</div>')

# 3) wrap the existing preview maps as the "Prototype" panel
pa = s.index('<section class="band" id="preview">'); pz = s.index('</section>', pa)
pv = s[pa:pz]
SAVE = os.path.join(HERE, 'preview_proto.html')
if '<!-- merged map designs -->' in pv:   # re-run: put the saved prototype markup back first
    m0 = pv.index('\n    <!-- merged map designs -->'); m1 = pv.index('</script>\n', pv.index('<!-- /merged map designs -->')) + len('</script>\n')
    pv = pv[:m0] + open(SAVE).read() + pv[m1:]
p0 = pv.index('    <div class="scope-bar">')
p1 = pv.rindex('  </div>\n')          # closes .wrap
proto = pv[p0:p1]
if not os.path.exists(SAVE): open(SAVE, 'w').write(proto)
proto_panel = ('<div class="dz-panel dz-proto" id="dz-panel-proto" role="tabpanel" aria-labelledby="dz-tab-proto">\n'
               '      <div class="dz-head"><div><div class="eyebrow">The original prototype</div><h3>Prototype: organization and account maps</h3>'
               '<p class="dz-tag">The first interactive mock: organization and prod account maps with views, blast radius, attack paths and drill-down.</p></div></div>\n'
               + proto + '    </div>\n')
# every design panel starts hidden and unselected; the prototype is the default
B = re.sub(r'(<div class="dz-panel" id="dz-panel-[a-z0-9]+" role="tabpanel" aria-labelledby="dz-tab-[a-z0-9]+")(?: hidden)?>', r'\1 hidden>', B)
B = B.replace('aria-selected="true"', 'aria-selected="false"')
B = B.replace('<div class="dz-tabs" role="tablist" aria-label="Map designs">',
              '<div class="dz-tabs" role="tablist" aria-label="Map designs"><button type="button" role="tab" class="dz-tab" id="dz-tab-proto" data-k="proto" aria-selected="true" aria-controls="dz-panel-proto"><span class="dz-tn">Prototype</span></button>')
thumb = os.path.join(os.path.dirname(HERE), 'design', 'thumbs', 'proto.jpg')
src = 'data:image/jpeg;base64,' + base64.b64encode(open(thumb, 'rb').read()).decode() if os.path.exists(thumb) else ''
B = B.replace('<div class="dz-gallery" role="list" aria-label="All seven designs">',
              f'<div class="dz-gallery" role="list" aria-label="Map designs"><button type="button" role="listitem" class="dz-card" data-k="proto"><img src="{src}" alt="" loading="lazy"><span class="dz-cn">0. Prototype</span><span class="dz-cs">the first interactive mock</span></button>')
i_tabs_end = B.index('</div>', B.index('<div class="dz-tabs"')) + len('</div>')
B = B[:i_tabs_end] + '\n    ' + proto_panel + B[i_tabs_end:]

# ---- the user's decision: stack3d default, explorer + matrix additional, the rest archived ----
CHOSEN = ['stack3d', 'explorer', 'matrix']
ARCH = ['proto', 'chart', 'zones', 'metro', 'radial']
ORDER = CHOSEN + ARCH
LABEL = {'stack3d': '3D stack · default', 'explorer': 'Explorer · additional view', 'matrix': 'Reachability matrix · additional view'}
def reorder_buttons(block, pat):
    items = {m.group(1): m.group(0) for m in re.finditer(pat, block, re.S)}
    return items
# gallery
g0 = B.index('<div class="dz-gallery"'); g1 = B.index('</div>', g0) + len('</div>')
cards = reorder_buttons(B[g0:g1], r'<button type="button" role="listitem" class="dz-card" data-k="([a-z0-9]+)">.*?</button>')
def card(k):
    c = cards.get(k, '')
    c = re.sub(r'<span class="dz-cn">\d+\. ', '<span class="dz-cn">', c)
    c = re.sub(r' · <span class=(?:dz-badge|"dz-badge alt")>[^<]*</span>', '', c)
    if k in LABEL: c = c.replace('</span><span class="dz-cs">', f'</span><span class="dz-cs"><span class="dz-badge{"" if k == "stack3d" else " alt"}">{LABEL[k].split(" · ")[1]}</span> · ', 1)
    return c
gal = ('<div class="dz-gallery" role="list" aria-label="Chosen map views">' + ''.join(card(k) for k in CHOSEN) + '</div>'
       '<details class="dz-arch"><summary>Archived design options <span class="n">kept in case you change your mind · ' + str(len(ARCH)) + ' designs</span></summary>'
       '<div class="dz-gallery" role="list" aria-label="Archived designs">' + ''.join(card(k) for k in ARCH) + '</div></details>')
B = B[:g0] + gal + B[g1:]
B = B.replace('<div class="sub" style="margin-top:6px">Map designs · the prototype and seven options · click one to open it</div>',
              '<div class="sub" style="margin-top:6px">The map · 3D stack by default, with Explorer and the reachability matrix</div>')
# tabs
t0 = B.index('<div class="dz-tabs"'); t1 = B.index('</div>', t0) + len('</div>')
tabs = reorder_buttons(B[t0:t1], r'<button type="button" role="tab" class="dz-tab" id="dz-tab-([a-z0-9]+)".*?</button>')
def tab(k, sel):
    t = tabs.get(k, '')
    t = re.sub(r'<span class=(?:"dz-badge"|dz-badge|"dz-badge alt")>[^<]*</span>', '', t)
    t = t.replace('aria-selected="true"', 'aria-selected="false"')
    if sel: t = t.replace('aria-selected="false"', 'aria-selected="true"')
    if k in LABEL: t = re.sub(r'<span class="dz-tn">[^<]*</span>', f'<span class="dz-tn">{LABEL[k]}</span>', t)
    if k in ARCH: t = t.replace('class="dz-tab"', 'class="dz-tab dz-tab-arch"')
    return t
newtabs = ('<div class="dz-tabs" role="tablist" aria-label="Map views">' + ''.join(tab(k, k == 'stack3d') for k in CHOSEN)
           + '<span class="dz-tabsep">archived:</span>' + ''.join(tab(k, False) for k in ARCH) + '</div>')
B = B[:t0] + newtabs + B[t1:]
# panels: stack3d visible, everything else hidden, in the new order
ps = [m.start() for m in re.finditer(r'<div class="dz-panel[^"]*" id="dz-panel-', B)]
head, tail = B[:ps[0]], ''
panels = {}
for i, st in enumerate(ps):
    en = ps[i + 1] if i + 1 < len(ps) else len(B)
    blk = B[st:en]; k = re.match(r'<div class="dz-panel[^"]*" id="dz-panel-([a-z0-9]+)"', blk).group(1)
    if i + 1 == len(ps):   # last panel: keep anything after its closing as tail
        depth, j = 0, 0
        for m in re.finditer(r'<div\b|</div>', blk):
            depth += 1 if m.group(0).startswith('<div') else -1
            if depth == 0: j = m.end(); break
        blk, tail = blk[:j], blk[j:]
    blk = re.sub(r'(<div class="dz-panel[^"]*" id="dz-panel-[a-z0-9]+" role="tabpanel" aria-labelledby="dz-tab-[a-z0-9]+")(?: hidden)?>', r'\1 hidden>', blk, count=1)
    if k == 'stack3d': blk = blk.replace(' hidden>', '>', 1)
    panels[k] = blk.rstrip() + '\n    '
B = head + ''.join(panels[k] for k in ORDER if k in panels) + tail
MG = open(os.path.join(HERE, 'mapgen.html')).read()
script = script.replace("root.querySelectorAll('.dz-panel').forEach(p=>p.hidden=p.id!=='dz-panel-'+b.dataset.k);",
                        "root.querySelectorAll('.dz-panel').forEach(p=>p.hidden=p.id!=='dz-panel-'+b.dataset.k);if(b.dataset.k==='proto'&&typeof MAPS!=='undefined'){try{MAPS.org&&MAPS.org.refresh();MAPS.acct&&MAPS.acct.refresh();}catch(e){}}window.dispatchEvent(new Event('resize'));")
merged = '\n    <!-- merged map designs -->\n    ' + B + '\n' + MG + '\n    <div class="sub">How the designs were judged</div>\n    ' + A + '\n    ' + C + '\n    <!-- /merged map designs -->\n' + script
pv = pv[:p0] + merged + pv[p1:]
s = s[:pa] + pv + s[pz:]

# styles that were scoped to the old section now apply to the preview
s = s.replace('#designs .', '#preview .')
# 4) navigation: one entry
s = s.replace('<a href="#designs">Map designs</a>\n      ', '')
s = s.replace('<a href="#preview">Preview</a>', '<a href="#preview">Map designs</a>', 1)
s = s.replace('href="#designs"', 'href="#preview"')

CSS2 = """/* ---------- chosen map views ---------- */
.dz-arch{margin:4px 0 16px;border-top:1px solid var(--rule)}
.dz-arch>summary{cursor:pointer;padding:10px 0;font:600 13px var(--font-body);color:var(--muted);list-style:none}
.dz-arch>summary::before{content:"+ ";color:var(--accent)}
.dz-arch[open]>summary::before{content:"− "}
.dz-arch>summary .n{font-weight:400}
.dz-arch .dz-card{opacity:.85}
.dz-tabsep{align-self:center;font:600 11px var(--font-display);font-stretch:125%;letter-spacing:.12em;text-transform:uppercase;color:var(--muted);margin:0 4px 0 10px}
.dz-tab-arch{opacity:.75;font-size:13px}
.mg-decision{border-left-color:var(--accent);margin-top:18px}
.mg-flow{display:grid;grid-template-columns:repeat(9,auto);align-items:stretch;gap:6px;margin-bottom:8px}
.mg-step{background:var(--surface);border:1px solid var(--rule);border-radius:10px;padding:10px 12px;display:flex;flex-direction:column;gap:3px;font-size:13px;color:var(--muted);min-width:0}
.mg-step b{color:var(--ink);font-size:14.5px}
.mg-file{border:2px solid var(--accent)}
.mg-arrow{align-self:center;font:700 18px var(--font-mono);color:var(--accent)}
@media (max-width:1000px){.mg-flow{grid-template-columns:minmax(0,1fr)}.mg-arrow{transform:rotate(90deg);justify-self:center}}
"""
if '/* ---------- chosen map views ---------- */' in s:
    x = s.index('/* ---------- chosen map views ---------- */'); y = s.index('</style>', x); nx = s.find('/* ----------', x + 10); y = nx if 0 < nx < y else y
    s = s[:x] + CSS2 + s[y:]
else:
    i = s.index('</style>'); s = s[:i] + CSS2 + s[i:]
open(PAGE, 'w').write(s)
print('merged: 3D stack default; explorer + matrix additional; others archived')
