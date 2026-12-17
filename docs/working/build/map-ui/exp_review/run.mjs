// Minimal CDP driver over Playwright's cached headless_shell (Chromium 131), network blackholed. Local only.
import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { resolve } from 'node:path';
const BIN = '/home/mrma/.cache/ms-playwright/chromium_headless_shell-1148/chrome-linux/headless_shell';
const pages = process.argv.slice(2).map(p => resolve(p));
const udd = resolve('udd'); mkdirSync(udd, { recursive: true });
const proc = spawn(BIN, ['--headless', '--remote-debugging-port=0', `--user-data-dir=${udd}`, '--no-first-run',
  '--disable-background-networking', '--disable-component-update', '--disable-sync', '--disable-gpu',
  '--proxy-server=http://127.0.0.1:9', '--host-resolver-rules=MAP * ~NOTFOUND', 'about:blank'],
  { stdio: ['ignore', 'ignore', 'pipe'], env: { HOME: udd, PATH: '/usr/bin:/bin' } });
const wsUrl = await new Promise((res, rej) => { let b = ''; proc.stderr.on('data', d => { b += d; const m = b.match(/DevTools listening on (ws:\/\/\S+)/); if (m) res(m[1]); }); setTimeout(() => rej(new Error(b)), 15000); });
const ws = new WebSocket(wsUrl); await new Promise(r => ws.addEventListener('open', r));
let id = 0; const pending = new Map(); let events = [];
ws.addEventListener('message', ev => { const m = JSON.parse(ev.data); if (m.id && pending.has(m.id)) { pending.get(m.id)(m); pending.delete(m.id); } else if (m.method) events.push(m); });
const send = (method, params = {}, sessionId) => new Promise(r => { const i = ++id; pending.set(i, r); ws.send(JSON.stringify({ id: i, method, params, sessionId })); });
const results = {};
for (const p of pages) {
  events = [];
  const { result: { targetId } } = await send('Target.createTarget', { url: 'about:blank' });
  const { result: { sessionId } } = await send('Target.attachToTarget', { targetId, flatten: true });
  const S = (m, a) => send(m, a, sessionId);
  await S('Network.enable'); await S('Runtime.enable'); await S('Log.enable'); await S('Page.enable');
  await S('Target.setAutoAttach', { autoAttach: true, waitForDebuggerOnStart: false, flatten: true });
  await S('Page.navigate', { url: 'file://' + p });
  let val = null;
  for (let i = 0; i < 100; i++) {
    await new Promise(r => setTimeout(r, 100));
    const r = await S('Runtime.evaluate', { expression: 'window.__done ? JSON.stringify({r:window.__r, w:window.__w, a:window.__a, a2:window.__a2, b:window.__b, b2:window.__b2, c:window.__c, d:window.__d, after: !!document.getElementById("after"), scripts: document.scripts.length}) : null', returnByValue: true });
    if (r.result && r.result.result && r.result.result.value) { val = JSON.parse(r.result.result.value); break; }
  }
  if (!val) { const r = await S('Runtime.evaluate', { expression: 'JSON.stringify({r:window.__r, scripts: document.scripts.length, body: document.body ? document.body.innerText.slice(0,200) : null})', returnByValue: true }); val = { timeout: true, state: r.result.result.value }; }
  val.net = events.filter(e => e.method === 'Network.requestWillBeSent').map(e => e.params.request.url.slice(0, 60));
  val.logs = events.filter(e => e.method === 'Log.entryAdded').map(e => e.params.entry.level + ': ' + e.params.entry.text.slice(0, 150));
  val.exceptions = events.filter(e => e.method === 'Runtime.exceptionThrown').map(e => ((e.params.exceptionDetails.exception || {}).description || e.params.exceptionDetails.text).slice(0, 150));
  results[p.split('/').pop()] = val;
  await send('Target.closeTarget', { targetId });
}
console.log(JSON.stringify(results, null, 1));
ws.close(); proc.kill('SIGKILL');
