import base64, hashlib, sys
from pathlib import Path
OUT = Path(sys.argv[1])
def h(b): return "'sha256-" + base64.b64encode(hashlib.sha256(b).digest()).decode() + "'"
probe = b"window.__r={v:[]};document.addEventListener('securitypolicyviolation',e=>window.__r.v.push(e.effectiveDirective+'|'+(e.blockedURI||'')));"
app = b"""(async function(){
 const out={};
 const mk=(fill)=>'<svg xmlns="http://www.w3.org/2000/svg" width="1920" height="1080"><rect width="1920" height="1080" fill="'+fill+'"/><text x="40" y="80" font-size="48" fill="#0b0b0b">CONFIDENTIAL \xc2\xb7 acme \xe2\x80\x94 scan 0193a2f4</text></svg>';
 async function render(svg){
  const img=new Image(); img.decoding='sync';
  await new Promise((res,rej)=>{img.onload=res;img.onerror=()=>rej(new Error('img error'));img.src='data:image/svg+xml;charset=utf-8,'+encodeURIComponent(svg);});
  const c=document.createElement('canvas');c.width=1920;c.height=1080;const g=c.getContext('2d');g.drawImage(img,0,0);
  const px=g.getImageData(5,5,1,1).data; // throws SecurityError if tainted
  const blob=await new Promise(r=>c.toBlob(r,'image/png'));
  return {px:Array.from(px).slice(0,3),bytes:blob?blob.size:0};
 }
 try{out.literal=await render(mk('#fcfcfb'))}catch(e){out.literal='error:'+e.name+':'+e.message}
 try{out.cssvar=await render(mk('var(--surface)'))}catch(e){out.cssvar='error:'+e.name}
 window.__w=out;window.__done=1;
})();"""
csp = ("default-src 'none'; script-src " + h(probe) + " " + h(app) + "; style-src 'none'; img-src data: blob:; worker-src blob:; connect-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")
html = (b"<!doctype html><html lang=en><head><meta charset=utf-8><meta http-equiv=\"Content-Security-Policy\" content=\"" + csp.encode() + b"\"><script>" + probe + b"</script></head><body><script>" + app + b"</script></body></html>")
(OUT / "t_export.html").write_bytes(html)
