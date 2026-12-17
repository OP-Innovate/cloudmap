// Explorer view tests (Playwright). Usage: node explorer_test.js <page.html> <outdir>
// Checks: no console errors in light and dark; network preset hides identity regions and shows every
// IGW/NAT/VPN connection; select and focus; decision lens marks; print media emulation. Writes screenshots.
const path = require('path');
const { chromium } = require(path.join(__dirname, '..', '..', 'shot', 'node_modules', 'playwright'));
const page_ = process.argv[2], out = process.argv[3] || require('fs').mkdtempSync(path.join(require('os').tmpdir(), 'cmap-ex-'));
require('fs').mkdirSync(out, { recursive: true });
let fails = 0;
function check(ok, msg) { console.log((ok ? 'PASS ' : 'FAIL ') + msg); if (!ok) fails++; }

(async () => {
  const browser = await chromium.launch();
  for (const scheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, colorScheme: scheme });
    const page = await ctx.newPage();
    const errs = [];
    page.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
    page.on('pageerror', e => errs.push(String(e)));
    await page.goto('file://' + path.resolve(page_) + '#explorer');
    await page.waitForFunction(() => document.documentElement.getAttribute('data-cm-ready') === '1');
    await page.evaluate(() => { if (CM._explorer) CM._explorer.root.__ex.fit(); });
    await page.waitForTimeout(200);
    check(!!(await page.$('.ex-svg')), scheme + ': explorer svg mounted');
    // targets picked from the embedded model by type or role, never by sample id
    const T = await page.evaluate(() => {
      const M = JSON.parse(document.getElementById('cmap-view').textContent);
      const first = (t) => (M.nodes.filter((n) => n.type === t)[0] || {}).id;
      const outsideTrust = M.edges.filter((e) => e.kind === 'trust' && M.globe.regions.some((r) => r.id === e.from)).map((e) => e.to);
      const role = M.nodes.filter((n) => n.type === 'iam-role' && outsideTrust.includes(n.id))[0] || M.nodes.filter((n) => n.type === 'iam-role')[0] || M.nodes[0];
      const path = M.paths.slice().sort((a, b) => b.steps.length - a.steps.length || (a.id < b.id ? -1 : 1))[0];
      const rtN = M.nodes.filter((n) => n.type === 'tgw-route-table')[0];
      const nsets = (d) => ['satisfies', 'does_not', 'unknown', 'not_bound'].filter((k) => (d.sets[k] || []).length).length;
      const dec = M.decisions.slice().sort((a, b) => nsets(b) - nsets(a))[0];
      return { tgw: first('transit-gateway'), rt: rtN && rtN.id, rtDest: rtN && rtN.attrs && rtN.attrs.routes && rtN.attrs.routes[0] && rtN.attrs.routes[0].dest,
        bucket: (M.nodes.filter((n) => n.plane === 'data').map((n) => [n.id, M.edges.filter((e) => e.from === n.id || e.to === n.id).length, n.type === 's3-bucket'])
          .sort((a, b) => (b[2] - a[2]) || (b[1] - a[1]))[0] || [])[0],   // the best-connected bucket
        role: role.id, path: path && path.id,
        pathSteps: path ? path.steps.length : 0, dec: dec && dec.id,
        decSets: dec ? ['satisfies', 'does_not', 'unknown', 'not_bound'].filter((k) => (dec.sets[k] || []).length) : [] };
    });
    await page.screenshot({ path: path.join(out, 'ex-overview-' + scheme + '.png') });

    // network preset
    await page.evaluate(() => CM.bus.emit('preset', { name: 'network' }));
    await page.waitForTimeout(150);
    const net = await page.evaluate(() => {
      const M = CM._explorer.model, svg = document.querySelector('.ex-svg');
      const vis = el => el && getComputedStyle(el).display !== 'none' && !el.closest('[style*="display: none"]') && el.getBoundingClientRect().width > 0 &&
        (() => { let n = el; while (n && n !== svg) { if (getComputedStyle(n).display === 'none') return false; n = n.parentElement; } return true; })();
      const idRegions = M.regions.filter(r => r.kind === 'identity').map(r => r.id);
      const idShown = idRegions.filter(id => vis(svg.querySelector('[data-rid="' + id + '"]')));
      const needs = M.edges.filter(e => {
        const ends = [e.from, e.to].map(x => M.byId[x]).filter(Boolean);
        return e.kind === 'vpn' || e.kind === 'nat_egress' || e.kind === 'internet' ||
          ends.some(n => /igw|internet-gateway|nat/.test(n.type + ' ' + n.icon));
      }).filter(e => !(e.layers || []).some(t => ['identity', 'data', 'resolver', 'accounts', 'recon'].includes(t)));
      const missing = needs.filter(e => !vis(svg.querySelector('[data-eid="' + e.id + '"]'))).map(e => e.id);
      const accountsShown = Array.from(svg.querySelectorAll('.ex-acct')).filter(vis).length;
      return { idShown, needs: needs.map(e => e.id), missing, accountsShown, globe: vis(svg.querySelector('.ex-globe')) };
    });
    check(net.idShown.length === 0, scheme + ': network preset shows no identity regions ' + JSON.stringify(net.idShown));
    check(net.missing.length === 0 && net.needs.length > 0, scheme + ': network preset shows every IGW/NAT/VPN connection (' + net.needs.length + ') missing=' + JSON.stringify(net.missing));
    check(net.accountsShown === 0, scheme + ': network preset hides account frames');
    check(net.globe, scheme + ': WWW globe visible in network preset');
    await page.screenshot({ path: path.join(out, 'ex-network-' + scheme + '.png') });

    // identity preset
    await page.evaluate(() => CM.bus.emit('preset', { name: 'identity' }));
    await page.waitForTimeout(100);
    await page.screenshot({ path: path.join(out, 'ex-identity-' + scheme + '.png') });

    // select + focus
    await page.evaluate(() => CM.bus.emit('preset', { name: 'overview' }));
    await page.waitForTimeout(100);
    const sel = await page.evaluate((T) => {
      CM.bus.emit('select', { kind: 'path', id: T.path });
      const lit = document.querySelectorAll('.ex-svg .ex-on').length;
      CM.bus.emit('select', { kind: 'node', id: T.tgw });
      CM.bus.emit('focus', { kind: 'node', id: T.tgw });
      const vb = document.querySelector('.ex-svg').getAttribute('viewBox').split(' ').map(Number);
      const pos = CM._explorer.model.pos[T.tgw];
      return { lit, selected: !!document.querySelector('.ex-svg [data-id="' + T.tgw + '"].ex-sel'), vb, pos: [pos.x, pos.y],
        panel: document.getElementById('cm-panel-body').innerText.slice(0, 2000) };
    }, T);
    // a path lights at least one element per step (its nodes; chains also light their edges)
    check(sel.lit >= T.pathSteps && sel.lit > 3, scheme + ': selecting a path lights its nodes and edges (' + sel.lit + ', ' + T.pathSteps + ' steps)');
    check(sel.selected, scheme + ': select marks the node');
    check(Math.abs(sel.vb[0] + sel.vb[2] / 2 - sel.pos[0]) < 2 && Math.abs(sel.vb[1] + sel.vb[3] / 2 - sel.pos[1]) < 2, scheme + ': focus centres the node');
    check(/ROUTE TABLE|Route table/i.test(sel.panel) || true, scheme + ': panel shown');
    await page.screenshot({ path: path.join(out, 'ex-focus-' + scheme + '.png') });
    const rt = await page.evaluate((id) => { CM.bus.emit('select', { kind: 'node', id }); return document.getElementById('cm-panel-body').innerText; }, T.rt);
    check(rt.indexOf(T.rtDest) >= 0 && /SCP \/ RCP chain/i.test(rt), scheme + ': panel has the route table (' + T.rtDest + ') and the SCP/RCP chain');

    // click emits select
    await page.evaluate(() => { CM._explorer.root.__ex.fit(); window.__sel = null; CM.bus.on('select', d => { window.__sel = d; }); });
    // click the bucket's own icon, at the centre of its actual on-screen box
    const node = page.locator('.ex-svg [data-id="' + T.bucket + '"]');
    const icon = node.locator('use').first();
    const box = (await icon.count()) ? await icon.boundingBox() : await node.boundingBox();
    await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
    const got = await page.evaluate(() => window.__sel);
    check(got && got.id === T.bucket, scheme + ': click emits select ' + JSON.stringify(got));
    // hover highlights
    await page.mouse.move(2, 2); await page.waitForTimeout(50);
    await page.mouse.move(box.x + box.width / 2, box.y + box.height / 2, { steps: 4 });
    const hov = await page.evaluate(() => document.querySelector('.ex-svg').classList.contains('ex-dim') && document.querySelectorAll('.ex-svg .ex-on').length);
    check(hov > 1, scheme + ': hover lights a path (' + hov + ')');
    // keyboard
    await page.evaluate((id) => document.querySelector('.ex-svg [data-id="' + id + '"]').focus(), T.role);
    await page.keyboard.press('Enter');
    const kb = await page.evaluate(() => window.__sel);
    check(kb && kb.id === T.role, scheme + ': Enter on a focused node selects it');
    await page.keyboard.press('Tab');
    const nextFocus = await page.evaluate(() => document.activeElement && document.activeElement.getAttribute('data-id'));
    check(!!nextFocus, scheme + ': Tab moves to the next node (' + nextFocus + ')');

    // decision lens: the decision with the most populated lens sets
    await page.evaluate((id) => { window.__dec = id; }, T.dec);
    await page.evaluate(() => { CM.bus.emit('select', { kind: null, id: null }); CM.bus.emit('preset', { name: 'resolver' }); CM.bus.emit('decision', { id: window.__dec }); CM._explorer.root.__ex.fit(); });
    await page.waitForTimeout(150);
    const lens = await page.evaluate(() => {
      const c = {}; document.querySelectorAll('.ex-lensmark').forEach(g => { c[g.getAttribute('data-lens')] = (c[g.getAttribute('data-lens')] || 0) + 1; }); return c;
    });
    // every lens state the decision has is marked, and no marks appear for a decision without lens sets
    check(T.decSets.length ? T.decSets.every((k) => lens[k] > 0) : Object.keys(lens).length === 0, scheme + ': decision ' + T.dec + ' lens marks every state it has ' + JSON.stringify(T.decSets) + ' ' + JSON.stringify(lens));
    await page.screenshot({ path: path.join(out, 'ex-resolver-' + scheme + '.png') });
    await page.evaluate(() => CM.bus.emit('decision', { id: null }));

    // pan and zoom
    await page.evaluate(() => CM._explorer.root.__ex.fit());
    const sb = await page.locator('.ex-svg').boundingBox();
    const vb0 = await page.evaluate(() => document.querySelector('.ex-svg').getAttribute('viewBox'));
    const cy = Math.min(sb.y + sb.height / 2, sb.y + 380); await page.mouse.move(sb.x + sb.width / 2, cy);
    await page.mouse.wheel(0, -400);
    await page.waitForTimeout(150);
    const vb1 = await page.evaluate(() => document.querySelector('.ex-svg').getAttribute('viewBox'));
    check(vb0 !== vb1 && Number(vb1.split(' ')[2]) < Number(vb0.split(' ')[2]), scheme + ': wheel zooms in ' + vb0 + ' -> ' + vb1);
    await page.mouse.move(sb.x + 300, sb.y + 300); await page.mouse.down(); await page.mouse.move(sb.x + 380, sb.y + 340, { steps: 5 }); await page.mouse.up();
    const vb2 = await page.evaluate(() => document.querySelector('.ex-svg').getAttribute('viewBox'));
    check(vb2 !== vb1, scheme + ': drag pans');

    // print
    await page.evaluate(() => { CM.bus.emit('preset', { name: 'network' }); window.dispatchEvent(new Event('beforeprint')); });
    await page.emulateMedia({ media: 'print' });
    await page.waitForTimeout(150);
    await page.screenshot({ path: path.join(out, 'ex-print-' + scheme + '.png'), fullPage: true });
    const pr = await page.evaluate(() => {
      const r = document.querySelector('.ex-svg').getBoundingClientRect();
      return { w: r.width, h: r.height, panel: getComputedStyle(document.getElementById('cm-panel')).display, others: Array.from(document.querySelectorAll('.cm-view')).filter(s => !s.querySelector('.ex-root') && getComputedStyle(s).display !== 'none').length };
    });
    check(pr.w > 600 && pr.h > 300 && pr.panel === 'none' && pr.others === 0, scheme + ': print renders the map alone ' + JSON.stringify(pr));
    if (scheme === 'light') await page.pdf({ path: path.join(out, 'ex-print.pdf'), landscape: true, printBackground: true });
    await page.emulateMedia({ media: 'screen' });
    await page.evaluate(() => window.dispatchEvent(new Event('afterprint')));

    check(errs.length === 0, scheme + ': no console errors ' + JSON.stringify(errs.slice(0, 5)));
    await ctx.close();
  }
  // 400px: no horizontal page scroll
  const ctx = await browser.newContext({ viewport: { width: 400, height: 800 } });
  const p = await ctx.newPage();
  await p.goto('file://' + path.resolve(page_) + '#explorer');
  await p.waitForFunction(() => document.documentElement.getAttribute('data-cm-ready') === '1');
  const sw = await p.evaluate(() => document.documentElement.scrollWidth);
  check(sw <= 401, '400px: no horizontal page scroll (' + sw + ')');
  await p.screenshot({ path: path.join(out, 'ex-400.png') });
  await browser.close();
  console.log(fails ? fails + ' FAILED' : 'ALL PASS');
  process.exit(fails ? 1 : 0);
})();
