// Shell tests for the cloudmap map PoC (generator agent).
// Usage: node POC/tests/shell_test.js [--real]
//   Builds with the throwaway stub views (tests/stubs) and tests the shell. With --real (or when all three
//   real views exist in POC/views), it also builds POC/out/cloudmap-map.html and smoke-tests it.
'use strict';
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { spawnSync } = require('child_process');
const POC = path.resolve(__dirname, '..');
const { chromium } = require(path.join(POC, '..', 'shot', 'node_modules', 'playwright'));

const GEN = path.join(POC, 'generator', 'cloudmap_map.py');
const OUT = path.join(__dirname, 'out');
const STUBS = path.join(__dirname, 'stubs');
const FIXTURE = path.join(__dirname, 'fixtures', 'tiny.view.json');
const SAMPLE = path.join(POC, 'sample', 'view.json');
fs.mkdirSync(OUT, { recursive: true });

let pass = 0, fail = 0;
function ok(cond, name, extra) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (extra ? ' :: ' + extra : '')); }
}
function gen(args) {
  const r = spawnSync('python3', [GEN].concat(args), { encoding: 'utf8' });
  return r;
}
function build(src, out, views, viewsDir) {
  const args = ['--from', src, '--views', views, '-o', out];
  if (viewsDir) args.push('--views-dir', viewsDir);
  const r = gen(args);
  if (r.status !== 0) throw new Error('build failed: ' + r.stderr + r.stdout);
  return out;
}
const sha = (p) => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const url = (p) => 'file://' + p;

async function openPage(browser, file, opts) {
  opts = opts || {};
  const ctx = await browser.newContext({ viewport: opts.viewport || { width: 1360, height: 900 }, colorScheme: opts.scheme || 'light' });
  const page = await ctx.newPage();
  const errors = [];
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
  page.on('pageerror', (e) => errors.push('pageerror: ' + e.message));
  page.on('request', (r) => { if (!r.url().startsWith('file:') && !r.url().startsWith('data:')) errors.push('network request: ' + r.url()); });
  await page.goto(url(file) + (opts.hash || ''));
  await page.waitForSelector('html[data-cm-ready="1"]', { timeout: 15000 });
  return { ctx, page, errors };
}

// The page must never grow with its content: views and the panel scroll inside.
async function checkNoGrow(page, label, wide) {
  const r = await page.evaluate(() => {
    const vh = window.innerHeight, de = document.documentElement;
    const secs = Array.from(document.querySelectorAll('.cm-view')).map((s) => s.getBoundingClientRect().height);
    const pb = document.getElementById('cm-panel-body');
    return { vh, sh: de.scrollHeight, maxSec: Math.max.apply(null, secs), panelH: document.getElementById('cm-panel').getBoundingClientRect().height,
      pbScroll: pb.scrollHeight > pb.clientHeight };
  });
  if (wide) ok(r.sh <= r.vh + 1 && r.maxSec < r.vh && r.panelH <= r.vh, label + ': page stays one viewport tall', JSON.stringify(r));
  else ok(r.maxSec <= Math.max(420, r.vh * 0.7) + 1 && r.panelH <= r.vh * 0.6 + 1, label + ': view and panel heights capped', JSON.stringify(r));
  ok(r.pbScroll, label + ': long panel scrolls inside itself', JSON.stringify(r));
}
const spy = (page, view) => page.evaluate((v) => (window.__spy && window.__spy[v]) || [], view);
const activeTab = (page) => page.evaluate(() => CM.views.active());

(async () => {
  // ---------------------------------------------------------------- CLI
  const stubHtml = build(FIXTURE, path.join(OUT, 'stub.html'), 'stack3d,explorer,matrix', STUBS);
  const stubHtml2 = build(FIXTURE, path.join(OUT, 'stub-again.html'), 'stack3d,explorer,matrix', STUBS);
  ok(sha(stubHtml) === sha(stubHtml2), 'determinism: two builds give the same sha256', sha(stubHtml) + ' vs ' + sha(stubHtml2));
  const html = fs.readFileSync(stubHtml, 'utf8');
  ok(!/(?:src|href)\s*=\s*["']?(?:https?:)?\/\//i.test(html), 'output has no external URLs');
  ok(html.includes("default-src 'none'"), 'output carries the CSP meta');
  ok(!/<symbol id="ic-okta"/.test(html) && /<symbol id="ic-iam-role"/.test(html), 'sprite filtered to used symbols');
  {
    const sym = (k) => (html.match(new RegExp('<symbol id="ic-' + k + '"[\\s\\S]*?</symbol>')) || [''])[0];
    ok(/currentColor/.test(sym('internet')) && !/#232F3D/i.test(sym('internet')) && !/#242F3E/i.test(sym('users')), 'dark general icons rewritten to currentColor');
    ok(/#DD344C/.test(sym('iam-role')) && /#8C4FFF/.test(sym('vpc-group')), 'AWS category colours kept');
  }
  ok(gen(['--from', path.join(__dirname, 'fixtures', 'bad-refs.view.json'), '--check']).status === 2, 'bad references exit 2');
  ok(gen(['--from', path.join(__dirname, 'fixtures', 'bad-schema.view.json'), '--check']).status === 2, 'schema errors exit 2');
  ok(gen(['--from', FIXTURE, '--check']).status === 0, '--check on a valid file exits 0');
  ok(/stack3d/.test(gen(['--list-views', '--views-dir', STUBS]).stdout), '--list-views lists stubs');
  ok(gen(['--from', FIXTURE, '--views', 'nope', '-o', path.join(OUT, 'x.html'), '--views-dir', STUBS]).status === 2, 'unknown view exits 2');

  const browser = await chromium.launch();
  try {
    // ---------------------------------------------------------------- console, light and dark
    for (const scheme of ['light', 'dark']) {
      const { ctx, page, errors } = await openPage(browser, stubHtml, { scheme });
      await page.waitForTimeout(150);
      ok(errors.length === 0, 'no console errors (' + scheme + ')', errors.join(' | '));
      const bg = await page.evaluate(() => getComputedStyle(document.body).backgroundColor);
      ok(scheme === 'light' ? bg === 'rgb(242, 245, 243)' : bg === 'rgb(10, 17, 22)', 'page background follows ' + scheme + ' tokens', bg);
      await ctx.close();
    }

    // ---------------------------------------------------------------- tabs and keyboard
    {
      const { ctx, page, errors } = await openPage(browser, stubHtml);
      const tabs = await page.$$eval('[role="tab"]', (els) => els.map((e) => e.textContent));
      ok(tabs[0] === '3D stack' && tabs.length === 3, 'stack tab first', tabs.join(','));
      ok(await activeTab(page) === 'stack3d', 'stack is the default tab');
      ok(await page.$eval('#cm-tab-stack3d', (e) => e.getAttribute('aria-selected')) === 'true', 'stack tab aria-selected');
      await page.click('#cm-tab-matrix');
      ok(await activeTab(page) === 'matrix', 'click switches to matrix');
      ok(await page.$eval('#cm-view-matrix', (e) => !e.hidden) && await page.$eval('#cm-view-stack3d', (e) => e.hidden), 'only the active tabpanel is shown');
      const views = (await spy(page, 'explorer')).filter((e) => e.type === 'view').map((e) => e.detail.name);
      ok(views[views.length - 1] === 'matrix', 'view event reaches views', views.join(','));
      ok((await spy(page, 'matrix')).some((e) => e.type === 'resize'), 'resize() called on the shown view');
      await page.focus('#cm-tab-matrix');
      await page.keyboard.press('ArrowRight');
      ok(await activeTab(page) === 'stack3d', 'ArrowRight wraps to the first tab');
      await page.keyboard.press('End');
      ok(await activeTab(page) === 'matrix' && await page.evaluate(() => document.activeElement.id) === 'cm-tab-matrix', 'End moves focus and selection');
      await page.keyboard.press('Home');
      await page.keyboard.press('ArrowRight');
      ok(await activeTab(page) === 'explorer', 'Home then ArrowRight selects explorer');
      ok(await page.$$eval('[role="tab"][tabindex="0"]', (e) => e.length) === 1, 'roving tabindex: one tab stop');
      // Tab from the tablist into the toolbar, Esc clears a selection.
      await page.evaluate(() => CM.bus.emit('select', { kind: 'node', id: 'n-role' }));
      await page.keyboard.press('Escape');
      ok(await page.evaluate(() => CM.state.select && CM.state.select.id) === null, 'Esc clears the selection');
      ok(errors.length === 0, 'no console errors during tab tests', errors.join(' | '));
      await ctx.close();
    }

    // ---------------------------------------------------------------- linked selection via bus spy
    {
      const { ctx, page, errors } = await openPage(browser, stubHtml, { hash: '#explorer' });
      ok(await activeTab(page) === 'explorer', 'hash picks the initial tab');
      await page.evaluate(() => { location.hash = '#matrix'; });
      await page.waitForFunction(() => CM.views.active() === 'matrix', null, { timeout: 3000 }).catch(() => {});
      ok(await activeTab(page) === 'matrix', 'hashchange switches tabs without a reload');
      const histLen = await page.evaluate(() => history.length);
      await page.click('#cm-tab-stack3d');
      await page.click('#cm-tab-explorer');
      const h = await page.evaluate(() => ({ hash: location.hash, len: history.length }));
      ok(h.hash === '#explorer' && h.len === histLen, 'tab switch updates the hash with replaceState (no new history entries)', JSON.stringify(h) + ' before ' + histLen);
      await page.click('#cm-view-explorer .stub-it[data-id="n-bucket"]');
      for (const v of ['stack3d', 'explorer', 'matrix']) {
        const sel = (await spy(page, v)).filter((e) => e.type === 'select');
        ok(sel.length === 1 && sel[0].detail.id === 'n-bucket' && sel[0].detail.kind === 'node', 'select from explorer reaches ' + v + ' exactly once', JSON.stringify(sel));
      }
      ok(await page.$eval('#cm-view-stack3d .stub-it[data-id="n-bucket"]', (e) => e.getAttribute('aria-current')) === 'true', 'hidden stack view highlighted the item');
      ok(await page.textContent('#cm-panel-title') === 'artifacts', 'panel shows the selected node');
      // Clicking a linked chip in the panel emits select.
      await page.click('#cm-panel-body .cm-link[data-kind="finding"], #cm-panel-body .cm-link[data-kind="edge"]');
      const last = (await spy(page, 'matrix')).filter((e) => e.type === 'select').pop();
      ok(last && (last.detail.kind === 'edge' || last.detail.kind === 'finding'), 'panel chip emits select', JSON.stringify(last));
      // Details renderer covers every kind.
      const kinds = await page.evaluate(() => {
        const out = {};
        [['node', 'n-role'], ['edge', 'e-vpn'], ['region', 'rg-github'], ['path', 'p-1'], ['finding', 'f-1'], ['cell', CM.cellId('r-gh', 'c-art')],
         ['account', '222222222222'], ['ou', 'ou-prod'], ['ou', 'r-root'], ['onprem', 'onprem-hq'], ['decision', 'd-1']].forEach(([k, id]) => {
          const d = CM.details(k, id); out[k + ':' + id] = !!(d && d.html && d.html.length > 20);
        });
        return out;
      });
      ok(Object.values(kinds).every(Boolean), 'details renderer for all kinds', JSON.stringify(kinds));
      // Index sanity
      const ix = await page.evaluate(() => ({ e: CM.index.edgesByNode.get('n-role').length, f: CM.index.findingsByNode.get('n-role').length, p: CM.index.pathsByNode.get('rg-github').length, ent: CM.index.entitiesById.get('onprem-hq').kind }));
      ok(ix.e === 2 && ix.f === 1 && ix.p === 1 && ix.ent === 'onprem', 'CM.index maps', JSON.stringify(ix));
      ok(errors.length === 0, 'no console errors during selection', errors.join(' | '));
      await ctx.close();
    }

    // ---------------------------------------------------------------- show on stack
    {
      const { ctx, page } = await openPage(browser, stubHtml, { hash: '#matrix' });
      await page.click('#cm-view-matrix .stub-it[data-kind="cell"]');
      ok(await page.isVisible('#cm-stack-btn'), 'show-on-stack button visible after a select');
      await page.click('#cm-stack-btn');
      ok(await activeTab(page) === 'stack3d', 'show on stack switches to the stack tab');
      const f = (await spy(page, 'stack3d')).filter((e) => e.type === 'focus');
      ok(f.length === 1 && f[0].detail.kind === 'cell', 'show on stack emits focus', JSON.stringify(f));
      const ev = await spy(page, 'stack3d');
      const iv = ev.findIndex((e) => e.type === 'view' && e.detail.name === 'stack3d' && e.detail.user);
      const ifo = ev.findIndex((e) => e.type === 'focus');
      ok(iv >= 0 && iv < ifo, 'the view event comes before focus');
      await ctx.close();
    }

    // ---------------------------------------------------------------- toolbar: presets, layers, decision, search
    {
      const { ctx, page, errors } = await openPage(browser, stubHtml);
      ok(await page.$eval('[data-preset="overview"]', (e) => e.getAttribute('aria-pressed')) === 'true', 'overview preset active at load');
      await page.click('[data-preset="network"]');
      const lay = (await spy(page, 'matrix')).filter((e) => e.type === 'layers').pop();
      ok(lay && lay.detail.on.join(',') === 'network,outside,findings,detail', 'network preset maps to its layers', JSON.stringify(lay));
      await page.click('[data-layer="detail"]');
      ok(await page.evaluate(() => !CM.layers.on.has('detail')) && await page.$eval('[data-preset="network"]', (e) => e.getAttribute('aria-pressed')) === 'false', 'layer chip toggles and preset un-highlights');
      ok(await page.evaluate(() => CM.visible(['network']) && !CM.visible(['network', 'detail'])), 'CM.visible applies the intersection rule');
      await page.click('[data-preset="resolver"]');
      const dec = (await spy(page, 'explorer')).filter((e) => e.type === 'decision').pop();
      ok(dec && dec.detail.id === 'd-1', 'resolver preset picks the default decision', JSON.stringify(dec));
      await page.selectOption('#cm-decision', '');
      ok(((await spy(page, 'explorer')).filter((e) => e.type === 'decision').pop() || {}).detail.id === null, 'decision picker none emits {id:null}');
      await page.fill('#cm-q', 'artif');
      await page.waitForSelector('#cm-results:not([hidden]) li');
      await page.keyboard.press('Enter');
      const s = (await spy(page, 'stack3d')).filter((e) => e.type === 'select' || e.type === 'focus').slice(-2);
      ok(s.length === 2 && s[0].type === 'select' && s[1].type === 'focus' && s[0].detail.id === 'n-bucket', 'search Enter emits select then focus', JSON.stringify(s));
      for (const [q, kind] of [['GitHub Actions', 'region'], ['f-2', 'finding'], ['GitHub → artifacts', 'path']]) {
        const r = await page.evaluate((q) => CM.search(q).map((x) => x.kind + ':' + x.id), q);
        ok(r.length && r[0].startsWith(kind + ':'), 'search finds a ' + kind + ' by ' + (q.startsWith('f-') ? 'id' : 'name'), r.join(','));
      }
      ok((await page.textContent('#cm-stamps')).includes('0 non-AWS requests'), 'recon stamp shown');
      const banners = await page.textContent('#cm-banners');
      ok(/Fallback role/.test(banners) && /Edge operations/.test(banners), 'fallback and edge-op banners shown');
      ok(errors.length === 0, 'no console errors during toolbar tests', errors.join(' | '));
      await ctx.close();
    }

    // ---------------------------------------------------------------- a tall panel never grows the page
    for (const [scheme, vp] of [['light', { width: 1360, height: 900 }], ['dark', { width: 1360, height: 900 }], ['light', { width: 400, height: 800 }]]) {
      const { ctx, page } = await openPage(browser, stubHtml, { scheme, viewport: vp });
      await page.evaluate(() => CM.panel.show({ title: 'long', html: '<p>x</p>'.repeat(400) }));
      await checkNoGrow(page, 'stub tall panel (' + scheme + ', ' + vp.width + ')', vp.width > 820);
      await ctx.close();
    }

    // ---------------------------------------------------------------- 400 px
    for (const scheme of ['light', 'dark']) {
      const { ctx, page, errors } = await openPage(browser, stubHtml, { viewport: { width: 400, height: 800 }, scheme });
      await page.evaluate(() => CM.bus.emit('select', { kind: 'node', id: 'n-role' }));
      const w = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
      ok(w.sw <= w.cw, 'no horizontal scroll at 400 px (' + scheme + ')', JSON.stringify(w));
      ok(errors.length === 0, 'no console errors at 400 px (' + scheme + ')', errors.join(' | '));
      await page.screenshot({ path: path.join(OUT, 'stub-400-' + scheme + '.png'), fullPage: true });
      await ctx.close();
    }

    // ---------------------------------------------------------------- a broken view does not take the page down
    {
      const broken = build(FIXTURE, path.join(OUT, 'broken.html'), 'stack3d,broken_load,explorer,broken_mount,matrix', STUBS);
      const { ctx, page, errors } = await openPage(browser, broken);
      ok(errors.length === 0, 'broken views cause no uncaught errors', errors.join(' | '));
      ok(await page.$eval('#cm-view-broken_mount', (e) => /stub mount failure/.test(e.textContent)), 'mount error shown in its tab');
      ok(await page.$eval('#cm-view-broken_load', (e) => /undefinedFunctionAtLoad/.test(e.textContent)), 'load error shown in its tab');
      ok(await page.$eval('#cm-tab-broken_mount', (e) => e.classList.contains('err')), 'broken tab is marked');
      await page.click('#cm-tab-broken_mount');
      await page.click('#cm-tab-explorer');
      await page.click('#cm-view-explorer .stub-it[data-id="n-vpc"]');
      const sel = (await spy(page, 'matrix')).filter((e) => e.type === 'select');
      ok(sel.length === 1 && sel[0].detail.id === 'n-vpc', 'other views still linked after a view failed');
      await ctx.close();
    }

    // ---------------------------------------------------------------- stubs with the real sample data
    if (fs.existsSync(SAMPLE)) {
      const f = build(SAMPLE, path.join(OUT, 'stub-sample.html'), 'stack3d,explorer,matrix', STUBS);
      const { ctx, page, errors } = await openPage(browser, f);
      const all = await page.evaluate(() => {
        const bad = [];
        const m = CM.model;
        m.nodes.forEach((n) => { if (!CM.details('node', n.id)) bad.push(n.id); });
        m.edges.forEach((e) => { if (!CM.details('edge', e.id)) bad.push(e.id); });
        m.globe.regions.forEach((r) => { if (!CM.details('region', r.id)) bad.push(r.id); });
        m.matrix.cells.forEach((c) => { if (!CM.details('cell', CM.cellId(c.row, c.col))) bad.push(c.row + '|' + c.col); });
        m.decisions.forEach((d) => { if (!CM.details('decision', d.id)) bad.push(d.id); });
        if (m.globe.id && !CM.resolve(m.globe.id)) bad.push(m.globe.id);
        return bad;
      });
      ok(all.length === 0, 'sample: details render for every node, edge, region, cell and decision', all.join(','));
      ok(errors.length === 0, 'sample: no console errors with stubs', errors.join(' | '));
      await ctx.close();
    }

    // ---------------------------------------------------------------- the real views, when present
    const real = ['stack3d', 'explorer', 'matrix'].filter((v) => fs.existsSync(path.join(POC, 'views', v, 'view.js')));
    if (fs.existsSync(SAMPLE) && (real.length === 3 || process.argv.includes('--real'))) {
      const out = path.join(POC, 'out', 'cloudmap-map.html');
      const again = path.join(OUT, 'real-again.html');
      // Views may still be edited by other agents while this runs: retry once if a file changed mid-build.
      for (let i = 0; i < 2; i++) { build(SAMPLE, out, real.join(',')); build(SAMPLE, again, real.join(',')); if (sha(out) === sha(again)) break; }
      ok(sha(out) === sha(again), 'real: determinism (sha256 ' + sha(out).slice(0, 16) + ')');
      for (const scheme of ['light', 'dark']) {
        const { ctx, page, errors } = await openPage(browser, out, { scheme });
        await page.waitForTimeout(600);
        const failed = await page.$$eval('.cm-view-err', (e) => e.map((x) => x.closest('section').id + ': ' + x.textContent.slice(0, 200)));
        ok(failed.length === 0, 'real (' + scheme + '): every view mounted', failed.join(' | '));
        for (const v of real) { await page.click('#cm-tab-' + v); await page.waitForTimeout(250); }
        await page.fill('#cm-q', 'artifacts');
        await page.waitForSelector('#cm-results:not([hidden]) li');
        await page.keyboard.press('Enter');
        await page.waitForTimeout(200);
        ok(errors.length === 0, 'real (' + scheme + '): no console errors', errors.join(' | '));
        await page.click('[data-preset="resolver"]');
        const did = await page.evaluate(() => (CM.index.decisionsById.has('d3') ? 'd3' : CM.model.decisions[0].id));
        await page.selectOption('#cm-decision', did);
        await page.waitForTimeout(300);
        await checkNoGrow(page, 'real resolver ' + did + ' (' + scheme + ')', true);
        const longest = await page.evaluate(() => { let best = null, n = 0; CM.model.nodes.forEach((x) => { const l = CM.details('node', x.id).html.length; if (l > n) { n = l; best = x.id; } }); return best; });
        await page.evaluate((id) => CM.bus.emit('select', { kind: 'node', id }), longest);
        await page.waitForTimeout(300);
        await checkNoGrow(page, 'real long node ' + longest + ' (' + scheme + ')', true);
        await page.screenshot({ path: path.join(OUT, 'real-' + scheme + '.png') });
        await ctx.close();
      }
      const { ctx, page, errors } = await openPage(browser, out, { viewport: { width: 400, height: 800 } });
      const w = await page.evaluate(() => ({ sw: document.documentElement.scrollWidth, cw: document.documentElement.clientWidth }));
      ok(w.sw <= w.cw, 'real: no horizontal scroll at 400 px', JSON.stringify(w));
      await page.evaluate(() => CM.bus.emit('decision', { id: CM.index.decisionsById.has('d3') ? 'd3' : CM.model.decisions[0].id }));
      await page.waitForTimeout(300);
      await checkNoGrow(page, 'real resolver at 400 px', false);
      ok(errors.length === 0, 'real: no console errors at 400 px', errors.join(' | '));
      await ctx.close();
    } else {
      console.log('SKIP real views (found: ' + (real.join(',') || 'none') + ')');
    }
  } finally {
    await browser.close();
  }
  console.log('\n' + pass + ' passed, ' + fail + ' failed');
  process.exit(fail ? 1 : 0);
})().catch((e) => { console.error(e); process.exit(1); });
