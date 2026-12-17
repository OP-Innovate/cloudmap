#!/usr/bin/env python3
"""Builds POC/tests/matrix_harness.html: the matrix view on a tiny CM stub (no shell), with the sample
view.json inlined and an optional synthetic scale-up (?scale=300 accounts, &rows=N)."""
import json, os, re
HERE = os.path.dirname(os.path.abspath(__file__))
POC = os.path.dirname(HERE)
DESIGN = os.path.join(os.path.dirname(POC), 'design')
model = json.load(open(os.path.join(POC, 'sample', 'view.json')))
sprite = open(os.path.join(DESIGN, 'icons', 'icons-sprite.svg')).read()
import sys
sys.path.insert(0, os.path.join(POC, 'generator'))
from cloudmap_map import theme_symbol  # same icon theming as the real page
symbols = ''.join(theme_symbol(m.group(1), m.group(0)) for m in re.finditer(r'<symbol id="ic-([^"]+)"[\s\S]*?</symbol>', sprite))
tokens = open(os.path.join(DESIGN, 'tokens.css')).read()
css = open(os.path.join(POC, 'views', 'matrix', 'view.css')).read()
js = open(os.path.join(POC, 'views', 'matrix', 'view.js')).read()
STUB = r"""
(function(){
  var model = JSON.parse(document.getElementById('cmap-view').textContent);
  var qs = new URLSearchParams(location.search);
  var scale = +qs.get('scale') || 0, extraRows = +qs.get('rows') || 0;
  if (scale) model = synth(model, scale, extraRows);
  function synth(m, nAcct, nRows) {
    m = JSON.parse(JSON.stringify(m));
    var ous = m.org.ous.slice(), per = Math.ceil(nAcct / ous.length);
    var cols = m.matrix.cols.filter(function (c) { return c.kind === 'account'; });
    var jewels = m.matrix.cols.filter(function (c) { return c.kind === 'jewel'; });
    var newCols = cols.slice(), n = 0, rnd = 7;
    function r() { rnd = (rnd * 16807) % 2147483647; return rnd / 2147483647; }
    ous.forEach(function (o) {
      for (var i = 0; i < per && newCols.length < nAcct; i++) {
        var id = String(333300000000 + (n++)), name = o.name.toLowerCase() + '-' + i;
        m.org.accounts.push({ id: id, name: name, ou: o.id });
        newCols.push({ id: 'c-s' + n, label: name, kind: 'account', ref: id, ou: o.id });
      }
    });
    newCols.sort(function (a, b) { var oo = m.layout_hints.ou_order; return oo.indexOf(a.ou) - oo.indexOf(b.ou); });
    m.matrix.cols = newCols.concat(jewels);
    var rows = m.matrix.rows.slice();
    for (var k = 0; k < nRows; k++) rows.push({ id: 'm-s' + k, label: 'synthetic-role-' + k, kind: k % 2 ? 'principal' : 'workload', ref: 'syn-' + k });
    m.matrix.rows = rows;
    var V = ['allow', 'conditional', 'deny'];
    rows.forEach(function (row) { newCols.forEach(function (c) {
      if (c.id.indexOf('c-s') === 0 && r() < 0.18) {
        var p = r() < 0.04 ? [m.paths[Math.floor(r() * m.paths.length)].id] : [];
        m.matrix.cells.push({ row: row.id, col: c.id, verdict: V[Math.floor(r() * 3)], paths: p });
      }
    }); });
    return m;
  }
  var L = {};
  var CM = window.CM = {
    model: model,
    bus: { on: function (t, f) { (L[t] = L[t] || []).push(f); return function () { L[t].splice(L[t].indexOf(f), 1); }; },
           emit: function (t, d) { (window.__events = window.__events || []).push([t, d]); (L[t] || []).slice().forEach(function (f) { f(d, t); }); } },
    icon: function (k, s) { s = s || 16; return '<svg width="' + s + '" height="' + s + '" aria-hidden="true"><use href="#ic-' + k + '"/></svg>'; },
    layers: { on: new Set(['accounts','network','identity','outside','data','findings','recon']) },
    setLayers: function (a) { CM.bus.emit('layers', { on: a }); },
    panel: { show: function (o) { var p = document.getElementById('panel'); p.innerHTML = '<h3>' + o.title + '</h3>' + o.html; },
             clear: function () { document.getElementById('panel').innerHTML = ''; } },
    views: { register: function (name, def) { window.__def = def; } },
    showView: function (n) { window.__shown = n; }
  };
})();
"""
html = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'">
<title>Matrix harness</title><style>%s
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--font-body)}
main{display:grid;grid-template-columns:minmax(0,1fr) 300px;gap:12px;padding:12px}
@media (max-width:800px){main{grid-template-columns:minmax(0,1fr)}}
#panel{border:1px solid var(--rule);background:var(--surface);padding:8px;font-size:13px}
%s</style></head><body>
<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>%s</defs></svg>
<main><section id="v" class="cm-view"></section><aside id="panel"></aside></main>
<script type="application/json" id="cmap-view">%s</script>
<script>%s</script>
<script>%s</script>
<script>window.__t0 = performance.now(); window.__def.mount(document.getElementById('v'), CM.model, CM.bus); window.__mountMs = performance.now() - window.__t0;</script>
</body></html>""" % (tokens, css, symbols, json.dumps(model, separators=(',', ':')).replace('</', '<\\/'), STUB, js)
open(os.path.join(HERE, 'matrix_harness.html'), 'w').write(html)
print('wrote', os.path.join(HERE, 'matrix_harness.html'))
