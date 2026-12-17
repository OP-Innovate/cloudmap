"""Vendor-stack CSP gate page: layout-base, cose-base, cytoscape, cytoscape-fcose, cytoscape-dagre inlined as
separate classic scripts (hash per normalized body) under hash CSP + Trusted Types; runs fcose and dagre."""
import base64, hashlib, sys, re
from pathlib import Path
V = Path(sys.argv[1]); OUT = Path(sys.argv[2])
files = ["layout-base-2.0.1/x/package/layout-base.js", "cose-base-2.2.0/x/package/cose-base.js",
         "cytoscape-3.34.4/x/package/dist/cytoscape.min.js", "cytoscape-fcose-2.2.0/x/package/cytoscape-fcose.js",
         "cytoscape-dagre-4.0.1/x/package/dist/cytoscape-dagre.min.js"]
def norm(b: bytes) -> bytes:
    b = b.replace(b"\r\n", b"\n").replace(b"\r", b"\n")
    assert b"\x00" not in b
    for pat in (rb"<!--", rb"</script", rb"<script"):
        assert not re.search(pat, b, re.I), pat
    return b
def h(b): return "'sha256-" + base64.b64encode(hashlib.sha256(b).digest()).decode() + "'"
libs = [norm((V / f).read_bytes()) for f in files]
probe = b"window.__r={v:[]};document.addEventListener('securitypolicyviolation',e=>window.__r.v.push(e.effectiveDirective+'|'+(e.sample||'').slice(0,40)));"
app = b"""(function(){'use strict';
 cytoscape.use(cytoscapeFcose);
 const els=[];for(let i=0;i<120;i++)els.push({data:{id:'n'+i}});
 for(let i=1;i<120;i++)els.push({data:{id:'e'+i,source:'n'+Math.floor((i-1)/2),target:'n'+i}});
 const out={};
 const a=cytoscape({container:document.getElementById('a'),elements:els,style:[{selector:'edge',style:{'line-style':'dashed','target-arrow-shape':'tee','curve-style':'bezier'}}]});
 const l1=a.layout({name:'fcose',randomize:true,animate:false,quality:'default'});
 l1.one('layoutstop',()=>{out.fcose=a.nodes().length;
   const b=cytoscape({container:document.getElementById('b'),elements:els});
   const l2=b.layout({name:'dagre',rankDir:'LR',animate:false});
   l2.one('layoutstop',()=>{out.dagre=b.nodes().length;out.p=b.$id('n5').position();window.__w=out;setTimeout(()=>{window.__done=1},200)});
   l2.run();});
 l1.run();
})();"""
css = b"#a,#b{width:500px;height:300px}"
cys = b".__________cytoscape_container{position:relative}"
scripts = [probe] + libs + [app]
csp = ("default-src 'none'; script-src " + " ".join(h(s) for s in scripts) + "; style-src " + h(css) + " " + h(cys) +
       "; img-src data: blob:; worker-src blob:; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types cm-worker")
html = (b"<!doctype html><html lang=en><head><meta charset=utf-8><meta http-equiv=\"Content-Security-Policy\" content=\"" + csp.encode() +
        b"\"><style>" + css + b"</style><style id=\"__________cytoscape_stylesheet\">" + cys + b"</style><script>" + probe +
        b"</script></head><body><div id=a></div><div id=b></div>" + b"".join(b"<script>" + s + b"</script>" for s in libs + [app]) + b"</body></html>")
(OUT / "t_vendor.html").write_bytes(html)
print(len(html), [len(x) for x in libs])
