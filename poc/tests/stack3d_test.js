// Playwright checks for the stack3d view. Usage: node stack3d_test.js [html] [outdir]
const path = require('path');
const POC = path.resolve(__dirname, '..');
const { chromium } = require(path.join(POC, '..', 'shot', 'node_modules', 'playwright'));
const HTML = process.argv[2] || path.join(POC, 'out', 'cloudmap-map.html');
const OUT = process.argv[3] || require('fs').mkdtempSync(path.join(require('os').tmpdir(), 'cmap-s3d-'));
const results = []; let fails = 0;
function check(name, ok, info) { results.push((ok ? 'PASS ' : 'FAIL ') + name + (info ? ' :: ' + info : '')); if (!ok) fails++; }
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(scheme) {
  const browser = await chromium.launch();
  const page = await browser.newPage({ viewport: { width: 1440, height: 920 }, colorScheme: scheme });
  const errors = [];
  page.on('console', (m) => { if (m.type() === 'error' || m.type() === 'warning') errors.push(m.type() + ': ' + m.text()); });
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  await page.goto('file://' + HTML);
  await page.waitForSelector('.s3d-svg .s3d-scene g');
  await sleep(900);
  // targets picked from the embedded model by type or role, never by sample id
  const T = await page.evaluate(() => {
    const M = JSON.parse(document.getElementById('cmap-view').textContent);
    const byType = (t) => M.nodes.filter((n) => n.type === t);
    const regs = M.globe.regions;
    const reg = (regs.filter((r) => r.kind === 'identity')[0] || regs[0] || {}).id;
    const accts = M.org.accounts.filter((a) => !a.is_management);
    const paths = M.paths.slice().sort((a, b) => b.steps.length - a.steps.length);
    return { tgw: (byType('transit-gateway')[0] || {}).id, region: reg, account: (accts[0] || M.org.accounts[0]).id,
      path: paths[0] && paths[0].id, igw: (byType('internet-gateway')[0] || {}).id,
      igws: byType('internet-gateway').map((n) => n.id), nats: byType('nat-gateway').map((n) => n.id),
      vpns: byType('vpn-connection').map((n) => n.id),
      dec: (() => { const n = (d) => ['satisfies', 'does_not', 'unknown', 'not_bound'].reduce((k, x) => k + (d.sets[x] || []).length, 0);
        const d = M.decisions.slice().sort((a, b) => n(b) - n(a))[0]; return d ? { id: d.id, lensN: n(d), satE: ((d.edge_sets || {}).satisfies || []).length } : null; })(),
      bucket: (M.nodes.filter((n) => n.plane === 'data').map((n) => [n.id, M.edges.filter((e) => e.from === n.id || e.to === n.id).length, n.type === 's3-bucket']).sort((a, b) => (b[2] - a[2]) || (b[1] - a[1]))[0] || [])[0], onprem: !!(M.onprem && M.onprem.vpn && M.onprem.vpn.length) };
  });
  const tag = scheme;
  await page.screenshot({ path: path.join(OUT, 'overview-' + tag + '.png') });
  if (scheme === 'dark') {
    await page.click('[data-preset="network"]'); await sleep(1100);
    await page.screenshot({ path: path.join(OUT, 'network-' + tag + '.png') });
    check('[dark] no console errors', errors.length === 0, errors.join(' | '));
    await browser.close(); return;
  }
  // frame times while dragging (pan) and rotating
  await page.evaluate(() => { const r = document.querySelector('.s3d').__s3d.root; r.setAttribute('data-s3d-debug', 'pan'); });
  const box = await page.locator('.s3d-stage').boundingBox();
  const cx = box.x + box.width * 0.45, cy = box.y + box.height * 0.6;
  await page.evaluate(() => { window.__gaps = []; let last = 0; window.__rafOn = true; (function f(t) { if (last) window.__gaps.push(t - last); last = t; if (window.__rafOn) requestAnimationFrame(f); })(performance.now()); });
  await page.mouse.move(cx, cy); await page.mouse.down();
  for (let i = 0; i < 120; i++) { await page.mouse.move(cx + Math.sin(i / 12) * 160, cy + Math.cos(i / 15) * 60); }
  await page.mouse.up();
  await sleep(300);
  const pan = await page.evaluate(() => JSON.parse(document.querySelector('.s3d').__s3d.root.getAttribute('data-s3d-perf') || 'null'));
  // rotate drag (right button)
  await page.evaluate(() => document.querySelector('.s3d').__s3d.root.setAttribute('data-s3d-debug', 'rot'));
  await page.mouse.move(cx, cy); await page.mouse.down({ button: 'right' });
  for (let i = 0; i < 120; i++) { await page.mouse.move(cx + i * 2.5, cy + Math.sin(i / 10) * 30); }
  await page.mouse.up({ button: 'right' });
  await sleep(300);
  const rot = await page.evaluate(() => JSON.parse(document.querySelector('.s3d').__s3d.root.getAttribute('data-s3d-perf') || 'null'));
  const gaps = await page.evaluate(() => { window.__rafOn = false; const g = window.__gaps.slice().sort((a, b) => a - b); return { n: g.length, avg: g.reduce((a, b) => a + b, 0) / g.length, p95: g[Math.floor(g.length * 0.95)], max: g[g.length - 1] }; });
  check('pan drag frame stats', pan && pan.avgUpdateMs < 16, JSON.stringify(pan));
  check('rotate drag frame stats', rot && rot.avgUpdateMs < 16, JSON.stringify(rot));
  check('rAF intervals during drags', gaps.p95 < 34, JSON.stringify(gaps));
  await page.evaluate(() => document.querySelector('.s3d').__s3d.root.removeAttribute('data-s3d-debug'));
  await page.click('[data-cam="reset"]'); await sleep(700);

  // select round-trip: click a stack node -> bus/shell state + panel
  const tgw = page.locator('.s3d-node[data-id="' + T.tgw + '"]');
  const tb = await tgw.boundingBox();
  await page.mouse.click(tb.x + tb.width / 2, tb.y + tb.height / 2); await sleep(400);
  const st1 = await page.evaluate(() => ({ sel: CM.state.select, local: document.querySelector('.s3d').__s3d.state.sel, title: document.getElementById('cm-panel-title').textContent }));
  check('click emits select', st1.sel && st1.sel.kind === 'node' && st1.sel.id === T.tgw && st1.local === T.tgw, JSON.stringify(st1));
  // incoming select from elsewhere (e.g. explorer)
  await page.evaluate((id) => CM.bus.emit('select', { kind: 'region', id }), T.region); await sleep(300);
  const st2 = await page.evaluate(() => ({ local: document.querySelector('.s3d').__s3d.state.sel, plate: !!document.querySelector('.s3d-reg .s3d-plate-sel') }));
  check('handle select (region)', st2.local === T.region && st2.plate, JSON.stringify(st2));
  await page.evaluate((id) => CM.bus.emit('select', { kind: 'account', id }), T.account); await sleep(300);
  check('handle select (account)', await page.evaluate((id) => document.querySelector('.s3d').__s3d.state.sel === id, T.account));
  const pth = T.path;
  await page.evaluate((id) => CM.bus.emit('select', { kind: 'path', id }), pth); await sleep(300);
  check('handle select (path)', await page.evaluate(() => !!document.querySelector('.s3d').__s3d.state.selPath), pth);
  // focus: camera flies to the item
  await page.evaluate((id) => CM.bus.emit('focus', { kind: 'node', id }), T.igw); await sleep(900);
  const fo = await page.evaluate((id) => { const a = document.querySelector('.s3d').__s3d; const h = a.head(id); const vb = a.root.querySelector('.s3d-svg').viewBox.baseVal; return { zoom: a.state.zoom, h, w: vb.width, hgt: vb.height }; }, T.igw);
  check('focus flies to node', fo.zoom > 2 && Math.abs(fo.h[0] - fo.w / 2) < fo.w * 0.15 && Math.abs(fo.h[1] - fo.hgt / 2) < fo.hgt * 0.2, JSON.stringify(fo));
  await page.screenshot({ path: path.join(OUT, 'focus-igw-' + tag + '.png') });
  // the shell's "show on stack" round-trip from another tab
  await page.evaluate((id) => CM.bus.emit('select', { kind: 'node', id }), T.bucket); await sleep(200);
  const tabs = await page.locator('[role="tab"]').count();
  if (tabs > 1) {
    await page.locator('[role="tab"]').nth(1).click(); await sleep(300);
    const btn = page.locator('#cm-stack-btn');
    if (await btn.isVisible()) { await btn.click(); await sleep(900); const z = await page.evaluate(() => ({ z: document.querySelector('.s3d').__s3d.state.zoom, sel: document.querySelector('.s3d').__s3d.state.sel, shown: document.querySelector('.s3d').__s3d.root.offsetWidth > 0 })); check('show-on-stack focus round-trip', z.shown && z.z > 1.5 && z.sel === T.bucket, JSON.stringify(z)); }
    else check('show-on-stack button visible', false);
  }
  await page.keyboard.press('Escape');
  await page.click('[data-cam="reset"]'); await sleep(700);

  // expand Accounts: OU tree from model.org
  await page.evaluate(() => CM.bus.emit('select', { kind: null, id: null }));
  await page.locator('.s3d-ptbtn[data-expand="accounts"]').click({ force: true }); await sleep(1000);
  const tree = await page.evaluate(() => ({ n: document.querySelectorAll('.s3d-tnode').length, br: document.querySelectorAll('.s3d-k-tree').length, ous: CM.model.org.ous.length, ac: CM.model.org.accounts.length }));
  check('expand Accounts builds the OU tree', tree.n === 1 + tree.ous + tree.ac && tree.br === tree.n - 1, JSON.stringify(tree));
  await page.locator('.s3d-tnode[data-id="' + T.account + '"] rect').nth(1).hover({ force: true }); await sleep(500);
  check('tree hover shows the effective stack in the panel', /Effective policy stack/i.test(await page.locator('#cm-panel-body').textContent()));
  await page.screenshot({ path: path.join(OUT, 'expanded-accounts-' + tag + '.png') });
  await page.click('[data-back]'); await sleep(700);

  // Network preset: globe, IGW/NAT and VPN, no identity regions
  await page.click('[data-preset="network"]'); await sleep(1200);
  const net = await page.evaluate((T) => {
    const ids = (sel) => Array.from(document.querySelectorAll(sel)).map((e) => e.getAttribute('data-id'));
    const regs = ids('.s3d-reg .s3d-node');
    const kinds = {}; CM.model.globe.regions.forEach((r) => { kinds[r.id] = r.kind; });
    const toks = ids('.s3d-toks .s3d-node');
    const g = document.querySelector('.s3d-globe');
    const vis = (id) => { const e = document.querySelector('.s3d-toks .s3d-node[data-id="' + id + '"]'); return !!e && getComputedStyle(e.closest('.s3d-toks')).visibility !== 'hidden'; };
    return { regs, identityRegs: regs.filter((r) => kinds[r] === 'identity'), globe: !!g && g.style.display !== 'none', igw: T.igws.every(vis), nat: T.nats.every(vis), vpn: T.vpns.every(vis), igwN: T.igws.length, onprem: !!document.querySelector('.s3d-op .s3d-node'), vpnCables: document.querySelectorAll('.s3d-conn .s3d-k-vpn').length, inetCables: document.querySelectorAll('.s3d-conn .s3d-k-inet').length, identityPlane: document.querySelector('.s3d').__s3d.state.pres.identity };
  }, T);
  check('network preset: globe shown', net.globe, JSON.stringify(net));
  check('network preset: IGW, NAT and VPN shown', net.igw && net.nat && net.vpn && (T.vpns.length === 0 || net.vpnCables > 0) && (net.igwN === 0 || net.inetCables > 0), JSON.stringify(net));
  check('network preset: on-prem shown', net.onprem || !T.onprem);
  check('network preset: no identity regions', net.identityRegs.length === 0 && net.identityPlane === 0, 'regions: ' + net.regs.join(','));
  await page.screenshot({ path: path.join(OUT, 'network-' + tag + '.png') });
  // resolver preset lens
  await page.click('[data-preset="resolver"]'); await sleep(600);
  if (T.dec) { await page.evaluate((id) => CM.bus.emit('decision', { id }), T.dec.id); await sleep(700); }
  const res = await page.evaluate(() => ({ chip: !document.querySelector('.s3d-verdict-chip').hidden, text: document.querySelector('.s3d-verdict-chip').textContent, dots: document.querySelectorAll('.s3d-lg-sat,.s3d-lg-not,.s3d-lg-unk,.s3d-lg-nb').length, flow: document.querySelectorAll('.s3d-flow').length }));
  // the decision with the most lens marks: dots when it has lens sets, flow lines when it has satisfying edges
  check('resolver lens marks', !T.dec || (res.chip && (T.dec.lensN > 0) === (res.dots > 0) && (T.dec.satE > 0) === (res.flow > 0)), JSON.stringify({ res, dec: T.dec }));
  await page.screenshot({ path: path.join(OUT, 'resolver-' + tag + '.png') });
  // hover an edge lights its paths
  await page.click('[data-preset="overview"]'); await sleep(1100);
  // arrange persisted
  await page.evaluate(() => { try { localStorage.clear(); } catch (e) {} });
  await page.click('[data-arrange]');
  const grip = page.locator('[data-grip="globe"]'); const gb = await grip.boundingBox();
  const gx = gb.x + gb.width / 2, gy = gb.y + gb.height / 2;
  const topEl = await page.evaluate(([x, y]) => { const e = document.elementFromPoint(x, y); return e ? e.outerHTML.slice(0, 80) : null; }, [gx, gy]);
  await page.mouse.move(gx, gy); await page.mouse.down(); await page.mouse.move(gx - 300, gy + 120, { steps: 12 }); await page.mouse.up(); await sleep(900);
  const saved = await page.evaluate(() => Object.keys(localStorage).filter((k) => k.indexOf('cmap-s3d-layout') === 0).map((k) => localStorage.getItem(k)));
  check('arrange persists to localStorage', saved.length === 1 && /"g":\[-?[1-9]/.test(saved[0]), (saved[0] || '') + ' top=' + topEl + ' box=' + JSON.stringify(gb));
  await page.click('[data-resetlay]'); await page.click('[data-arrange]'); await sleep(500);
  // view refit when the tab is shown after a hidden load
  check('no console errors (light)', errors.length === 0, errors.join(' | '));
  // narrow width: no horizontal scroll
  await page.setViewportSize({ width: 400, height: 800 }); await sleep(600);
  const hs = await page.evaluate(() => document.documentElement.scrollWidth <= 400);
  check('no horizontal page scroll at 400px', hs);
  await page.screenshot({ path: path.join(OUT, 'phone-' + tag + '.png') });
  await browser.close();
}
(async () => {
  await run('light');
  await run('dark');
  console.log(results.join('\n'));
  console.log(fails ? fails + ' FAILED' : 'ALL PASS');
  process.exit(fails ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(2); });
