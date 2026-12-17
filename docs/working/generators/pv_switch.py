"""Add a design switcher to the top preview: shows any of the seven designs in place (idempotent)."""
import sys
PAGE = sys.argv[1]; s = open(PAGE).read()
if 'id="pv-designs"' not in s:
    bar = '''<div class="pv-designs" id="pv-designs" role="group" aria-label="Map design">
      <span class="k">Map design</span>
      <button type="button" data-pv="proto" aria-pressed="true">Prototype</button>
      <button type="button" data-pv="chart" aria-pressed="false">Chart</button>
      <button type="button" data-pv="zones" aria-pressed="false">Zones</button>
      <button type="button" data-pv="metro" aria-pressed="false">Metro</button>
      <button type="button" data-pv="matrix" aria-pressed="false">Matrix</button>
      <button type="button" data-pv="explorer" aria-pressed="false">Explorer</button>
      <button type="button" data-pv="radial" aria-pressed="false">Radial</button>
      <button type="button" data-pv="stack3d" aria-pressed="false">3D stack ★</button>
      <a href="#designs" class="pv-more">compare all seven ↓</a>
    </div>
    <div id="pv-host" hidden></div>
    <div class="scope-bar">'''
    assert s.count('    <div class="scope-bar">') == 1
    s = s.replace('    <div class="scope-bar">', '    ' + bar, 1)
    css = '''/* ---------- preview design switcher ---------- */
.pv-designs{display:flex;flex-wrap:wrap;align-items:center;gap:6px;margin:0 0 14px}
.pv-designs .k{margin-right:6px}
.pv-designs button{font:500 13.5px var(--font-body);color:var(--ink);background:var(--surface);border:1px solid var(--rule);border-radius:999px;padding:6px 13px;cursor:pointer}
.pv-designs button:hover{border-color:var(--accent)}
.pv-designs button[aria-pressed="true"]{background:var(--ink);color:var(--paper);border-color:var(--ink)}
.pv-more{margin-left:auto;font-size:13.5px}
#pv-host{margin-top:4px}
.pv-hide{display:none!important}
'''
    i = s.index('</style>'); s = s[:i] + css + s[i:]
    js = '''
/* preview design switcher: moves the chosen design's viewer into the preview, and back */
(function(){
  const bar=document.getElementById('pv-designs'),host=document.getElementById('pv-host');if(!bar||!host)return;
  const proto=[...document.querySelectorAll('#preview .scope-bar, #preview .ciso, #frame-org, #frame-acct')];
  let moved=null;
  const restore=()=>{if(!moved)return;moved.nodes.forEach(n=>moved.home.insertBefore(n,moved.anchor));moved.anchor.remove();moved=null;};
  bar.addEventListener('click',ev=>{
    const b=ev.target.closest('button[data-pv]');if(!b)return;const k=b.dataset.pv;
    bar.querySelectorAll('button').forEach(x=>x.setAttribute('aria-pressed',String(x===b)));
    restore();
    if(k==='proto'){host.hidden=true;proto.forEach(e=>e.classList.remove('pv-hide'));return;}
    const panel=document.getElementById('dz-panel-'+k);if(!panel)return;
    const nodes=[...panel.querySelectorAll(':scope > .dz-layerbar, :scope > .dz-fig')].slice(0,2);
    if(!nodes.length)return;
    const anchor=document.createComment('pv-anchor');nodes[0].parentNode.insertBefore(anchor,nodes[0]);
    moved={nodes,home:nodes[0].parentNode,anchor};
    nodes.forEach(n=>host.appendChild(n));
    proto.forEach(e=>e.classList.add('pv-hide'));host.hidden=false;
    window.dispatchEvent(new Event('resize'));
  });
  document.querySelectorAll('.dz-tab,.dz-card').forEach(t=>t.addEventListener('click',()=>{if(moved){const p=bar.querySelector('[data-pv="proto"]');p&&p.click();}},true));
})();
'''
    i = s.rindex('</script>'); s = s[:i] + js + s[i:]
open(PAGE, 'w').write(s); print('preview switcher in place')
