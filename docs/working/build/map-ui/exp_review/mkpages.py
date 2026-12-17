"""Build review test pages (binary-exact) for CSP hash/newline, worker CSP inheritance,
'<!--<script>' inlining hazard and Trusted Types + Cytoscape. Local only."""
import base64, hashlib, sys
from pathlib import Path
OUT = Path(sys.argv[1]); CY = Path(sys.argv[2])
def h(b: bytes) -> str: return "'sha256-" + base64.b64encode(hashlib.sha256(b).digest()).decode() + "'"
PROBE = b"""window.__r={v:[],log:[]};document.addEventListener('securitypolicyviolation',e=>window.__r.v.push(e.effectiveDirective+'|'+(e.blockedURI||'')+'|'+(e.sample||'').slice(0,40)));"""
def page(name, csp_extra_scripts, body_parts, csp_tail="", styles=()):
    scripts = [PROBE] + csp_extra_scripts
    csp = ("default-src 'none'; script-src " + " ".join(h(s) for s in scripts if s is not None) +
           "; style-src " + (" ".join(h(s) for s in styles) if styles else "'none'") +
           "; img-src data: blob:; worker-src blob:; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'" + csp_tail)
    html = (b"<!doctype html><html lang=en><head><meta charset=utf-8>"
            b"<meta http-equiv=\"Content-Security-Policy\" content=\"" + csp.encode() + b"\">"
            + b"".join(b"<style>" + s + b"</style>" for s in styles)
            + b"<script>" + PROBE + b"</script></head><body>" + b"".join(body_parts) + b"</body></html>")
    (OUT / name).write_bytes(html)

# 1. newline normalization: same logical script, CSP hash over raw CRLF bytes vs over LF-normalized bytes
a = b"window.__a=1;\r\nwindow.__a2=2;\r\n"
b = b"window.__b=1;\r\nwindow.__b2=2;\r\n"
page("t_crlf.html", [a, b.replace(b"\r\n", b"\n")],
     [b"<script>" + a + b"</script>", b"<script>" + b + b"</script>",
      b"<script>" + b"window.__done=1;" + b"</script>"])
# fix: hash list must include the done script
done = b"window.__done=1;"
page("t_crlf.html", [a, b.replace(b"\r\n", b"\n"), done],
     [b"<script>" + a + b"</script>", b"<script>" + b + b"</script>", b"<script>" + done + b"</script>"])

# 2. blob worker created from a text/plain island: does it inherit connect-src/script-src from a <meta> CSP?
wsrc = b"""'use strict';
const out={};
(async()=>{
 try{await fetch('https://example.invalid/w');out.fetch='allowed'}catch(e){out.fetch='blocked:'+e.name}
 try{const x=new XMLHttpRequest();x.open('GET','https://example.invalid/x',false);x.send();out.xhr='allowed'}catch(e){out.xhr='blocked:'+e.name}
 try{eval('1');out.eval='allowed'}catch(e){out.eval='blocked:'+e.name}
 try{importScripts('data:text/javascript,self.__imp=1');out.importScripts='allowed'}catch(e){out.importScripts='blocked:'+e.name}
 try{const ws=new WebSocket('wss://example.invalid/s');out.websocket='constructed'}catch(e){out.websocket='blocked:'+e.name}
 out.secure=self.isSecureContext; out.subtle=!!(self.crypto&&crypto.subtle); out.ds=typeof DecompressionStream;
 postMessage(out);
})();"""
app2 = b"""const u=URL.createObjectURL(new Blob([document.getElementById('w').textContent],{type:'text/javascript'}));
const w=new Worker(u);w.onmessage=e=>{window.__w=e.data;window.__done=1};w.onerror=e=>{window.__w={error:String(e.message)};window.__done=1};"""
page("t_worker.html", [app2], [b"<script type=text/plain id=w>" + wsrc + b"</script>", b"<script>" + app2 + b"</script>"])

# 3. '<!--<script>' inside an inlined script body (a vendored-library string literal, say)
c1 = b"""var s='<!--<script>';window.__c=1;"""
d1 = b"""window.__d=1;"""
done3 = b"window.__done=1;"
page("t_comment.html", [c1, d1, done3],
     [b"<script>" + c1 + b"</script>", b"<script>" + d1 + b"</script>", b"<p id=after>after</p>", b"<script>" + done3 + b"</script>"])

# 4. Trusted Types enforced + Cytoscape 3.34.4 + blob worker through a TT policy
cy = CY.read_bytes().replace(b"\r\n", b"\n")
cy_style = b".__________cytoscape_container{position:relative}"
css = b"#cy{width:600px;height:400px}"
app4 = b"""(function(){
 const pol = trustedTypes.createPolicy('cm-worker',{createScriptURL:u=>{if(!u.startsWith('blob:'))throw new TypeError('blob only');return u}});
 const els=[];for(let i=0;i<60;i++){els.push({data:{id:'n'+i,label:'<img src=x onerror=alert(1)> n'+i}});}
 for(let i=1;i<60;i++){els.push({data:{id:'e'+i,source:'n'+(i-1),target:'n'+i}});}
 const cy=cytoscape({container:document.getElementById('cy'),elements:els,layout:{name:'grid'},
   style:[{selector:'node',style:{label:'data(label)'}},{selector:'edge',style:{'line-style':'dashed','target-arrow-shape':'triangle','curve-style':'bezier'}}]});
 const out={nodes:cy.nodes().length};
 try{document.getElementById('x').innerHTML='<b>x</b>';out.innerHTML='allowed'}catch(e){out.innerHTML='blocked:'+e.name}
 try{const u=URL.createObjectURL(new Blob(['postMessage(1)'],{type:'text/javascript'}));new Worker(u);out.worker_plain_string='allowed'}catch(e){out.worker_plain_string='blocked:'+e.name}
 const u2=URL.createObjectURL(new Blob(['postMessage(2)'],{type:'text/javascript'}));
 const w=new Worker(pol.createScriptURL(u2));
 w.onmessage=e=>{out.worker_tt=e.data;cy.png({output:'blob'});out.png='ok';window.__w=out;setTimeout(()=>{window.__done=1},300)};
})();"""
page("t_tt.html", [cy, app4], [b"<div id=cy></div><div id=x></div>", b"<script>" + cy + b"</script>", b"<script>" + app4 + b"</script>"],
     csp_tail="; require-trusted-types-for 'script'; trusted-types cm-worker", styles=(css, ))
# the pre-created Cytoscape stylesheet has to be hashed too: rebuild t_tt with it
html = (OUT / "t_tt.html").read_bytes()
html = html.replace(b"</style><script>", b"</style><style id=\"__________cytoscape_stylesheet\">" + cy_style + b"</style><script>", 1)
html = html.replace(b"; style-src " + h(css).encode(), b"; style-src " + h(css).encode() + b" " + h(cy_style).encode())
(OUT / "t_tt.html").write_bytes(html)
print("ok")
