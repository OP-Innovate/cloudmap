// Matrix view tests (plain Node + Playwright library, no test runner).
// usage: node POC/tests/matrix.spec.js [generated.html] [shots_dir]   (default POC/out/cloudmap-map.html; shots to a temp dir)
// Targets come from the model embedded in the page (#cmap-view): no hard-coded ids, row order or counts.
const path = require('path');
const fs = require('fs');
const POC = path.resolve(__dirname, '..');
const { chromium } = require(path.join(POC, '..', 'shot', 'node_modules', 'playwright'));
const GEN = path.resolve(process.argv[2] || path.join(POC, 'out', 'cloudmap-map.html'));
const HARNESS = path.join(POC, 'tests', 'matrix_harness.html');
const SHOTS = process.argv[3] || fs.mkdtempSync(path.join(require('os').tmpdir(), 'cmap-mx-'));
fs.mkdirSync(SHOTS, { recursive: true });

let failed = 0;
const results = [];
function check(name, ok, info) { results.push([ok ? 'PASS' : 'FAIL', name, info || '']); if (!ok) failed++; }

async function open(browser, url, opts = {}) {
  const page = await browser.newPage({ viewport: { width: opts.width || 1400, height: opts.height || 1000 }, colorScheme: opts.scheme || 'light', acceptDownloads: true });
  const errs = [];
  page.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
  page.on('pageerror', e => errs.push(String(e)));
  await page.goto(url);
  if (url.indexOf('matrix_harness') < 0) {
    await page.waitForSelector('html[data-cm-ready="1"]');
    await page.click('#cm-tab-matrix');
  }
  await page.waitForSelector('.cmx-grid td');
  await page.waitForTimeout(150);
  return { page, errs };
}
const genUrl = 'file://' + GEN;
// ---- targets from the embedded model
const M = (() => { const h = fs.readFileSync(GEN, 'utf8'); const m = h.match(/<script type="application\/json" id="cmap-view">([\s\S]*?)<\/script>/); return JSON.parse(m[1].replace(/<\\\//g, '</')); })();
const SEVW = { critical: 4, high: 3, medium: 2, low: 1 };
const T = (() => {
  const X = M.matrix, rows = X.rows, cols = X.cols, cells = X.cells;
  const pathCells = (pid) => cells.filter((c) => (c.paths || []).includes(pid));
  const withPaths = cells.filter((c) => c.verdict !== 'none' && (c.paths || []).length);
  const shared = (c) => cells.filter((d) => (d.paths || []).some((p) => c.paths.includes(p))).length;
  const cell = withPaths.slice().sort((a, b) => (shared(b) >= 2) - (shared(a) >= 2))[0];
  const rowOf = (id) => rows.find((r) => r.id === id);
  const pths = M.paths.slice().sort((a, b) => pathCells(b.id).length - pathCells(a.id).length || (a.id < b.id ? -1 : 1));
  const P = pths[0];
  const parties = rows.filter((r) => r.kind === 'party');
  const regionIds = new Set(M.globe.regions.map((g) => g.id));
  const lastRegionRow = rows.filter((r) => regionIds.has(r.ref)).slice(-1)[0];
  const lensCount = (d) => { const o = { satisfies: 0, does_not: 0, unknown: 0, not_bound: 0 }; rows.forEach((r) => { const k = (r.decision_lens || {})[d.id]; if (k in o) o[k]++; }); return o; };
  const decs = M.decisions.map((d) => ({ id: d.id, n: lensCount(d) })).sort((a, b) => Object.values(b.n).filter(Boolean).length - Object.values(a.n).filter(Boolean).length);
  const rowSev = (r) => { let s = 0; (r.findings || []).forEach((fid) => { const f = M.findings.find((x) => x.id === fid); if (f) s = Math.max(s, SEVW[f.severity] || 0); });
    cells.filter((c) => c.row === r.id).forEach((c) => { s = Math.max(s, SEVW[c.severity] || 0); (c.paths || []).forEach((pid) => { const p = M.paths.find((x) => x.id === pid); if (p) s = Math.max(s, SEVW[p.severity] || 0); }); }); return s; };
  const maxSev = Math.max(0, ...parties.map(rowSev));
  const vendorRows = rows.filter((r) => r.recon_class === 'VENDOR').map((r) => r.id);
  return { cell, cellRow: cell && rowOf(cell.row), cellShared: cell ? shared(cell) : 0, path: P, pathRows: P ? [...new Set(pathCells(P.id).map((c) => c.row))] : [],
    topParty: parties[0] || rows[0], acctCol: cols.filter((c) => c.kind === 'account').slice(-1)[0], jewelCol: cols.filter((c) => c.kind === 'jewel').slice(-1)[0] || cols.slice(-1)[0],
    lastRegionRow, dec: decs[0], worstParties: parties.filter((r) => rowSev(r) === maxSev).map((r) => r.id),
    principals: rows.filter((r) => r.kind === 'principal').map((r) => r.id), vendorRows,
    nonVendorParty: (parties.find((r) => r.recon_class !== 'VENDOR') || {}).id, transit: cells.some((c) => c.glyph === 'transit'), nrows: rows.length };
})();
const cellSel = async (page, rowId, colId) => { const c = await page.getAttribute('.cmx-ch[data-col="' + colId + '"]', 'data-c'); return '.cmx-grid tr[data-row="' + rowId + '"] td[data-c="' + c + '"]'; };

(async () => {
  const browser = await chromium.launch();

  // 1. no console errors, light and dark, in the generated page and the harness
  for (const scheme of ['light', 'dark']) {
    const { page, errs } = await open(browser, genUrl, { scheme });
    await page.screenshot({ path: path.join(SHOTS, `matrix-${scheme}.png`), fullPage: false });
    check(`no console errors (${scheme}, generated)`, errs.length === 0, errs.join(' | '));
    await page.close();
    const h = await open(browser, 'file://' + HARNESS, { scheme });
    check(`no console errors (${scheme}, harness)`, h.errs.length === 0, h.errs.join(' | '));
    await h.page.close();
  }

  // 2. keyboard: arrows, Enter selects, Esc clears
  {
    const { page } = await open(browser, genUrl);
    await page.focus('.cmx-grid [tabindex="0"]');
    const pos = () => page.evaluate(() => { const a = document.activeElement; return [a.getAttribute('data-r'), a.getAttribute('data-c'), a.tagName]; });
    const p0 = await pos();
    await page.keyboard.press('ArrowRight'); await page.keyboard.press('ArrowRight'); await page.keyboard.press('ArrowDown');
    const p1 = await pos();
    check('arrow keys move focus between cells', p0.join() === '0,0,TD' && p1.join() === '1,2,TD', `${p0} -> ${p1}`);
    await page.keyboard.press('ArrowLeft'); await page.keyboard.press('ArrowLeft'); await page.keyboard.press('ArrowLeft');
    const p2 = await pos();
    check('ArrowLeft past the first column reaches the row header', p2.join() === '1,-1,TH', String(p2));
    // a cell that carries attack paths, focused by keyboard
    await page.focus(await cellSel(page, T.cell.row, T.cell.col));
    await page.keyboard.press('Enter');
    const st = await page.evaluate(() => ({ sel: CM.state.select, title: document.getElementById('cm-panel-title').textContent, stackBtns: document.querySelectorAll('#cm-panel-body [data-cmx-stack]').length }));
    check('Enter selects the cell (bus + panel)', st.sel && st.sel.kind === 'cell' && st.sel.id === T.cell.row + '|' + T.cell.col && /→/.test(st.title), JSON.stringify(st));
    check('panel lists the cell paths with "show on stack"', st.stackBtns >= 1, 'buttons=' + st.stackBtns);
    const hl = await page.$$eval('.cmx-cell.cmx-hl', a => a.length);
    check('selected cell highlights its paths', hl >= Math.min(2, T.cellShared), 'highlighted=' + hl + ' expected>=' + Math.min(2, T.cellShared));
    await page.screenshot({ path: path.join(SHOTS, 'matrix-selected.png') });
    await page.keyboard.press('Escape');
    const cl = await page.evaluate(() => ({ sel: CM.state.select, hl: document.querySelectorAll('.cmx-cell.cmx-hl').length }));
    check('Esc clears the selection', (!cl.sel || cl.sel.id == null) && cl.hl === 0, JSON.stringify(cl));
    // Enter on an OU header collapses it
    await page.focus('.cmx-grid td[tabindex="0"]');
    // walk up the header rows by keyboard until an OU group header has focus (header depth depends on the org)
    let onGh = false;
    for (let i = 0; i < 8 && !onGh; i++) { await page.keyboard.press('ArrowUp'); onGh = await page.evaluate(() => document.activeElement.classList.contains('cmx-gh') && document.activeElement.classList.contains('cmx-gh-ou')); }
    if (!onGh) { for (let i = 0; i < 8 && !onGh; i++) { await page.keyboard.press('ArrowRight'); onGh = await page.evaluate(() => document.activeElement.classList.contains('cmx-gh-ou')); } }
    const before = await page.$$eval('.cmx-hr2 th', a => a.length);
    await page.keyboard.press('Enter');
    const after = await page.$$eval('.cmx-hr2 th', a => a.length);
    check('Enter on an OU header collapses the group', onGh && after < before, `onGroupHeader=${onGh} cols ${before} -> ${after}`);
    await page.close();
  }

  // 3. select / focus round-trips with the bus
  {
    const { page } = await open(browser, genUrl);
    await page.click(await cellSel(page, T.cell.row, T.cell.col));
    const s1 = await page.evaluate(() => CM.state.select);
    check('click emits select {kind:cell}', s1 && s1.kind === 'cell' && s1.id === T.cell.row + '|' + T.cell.col && T.cell.paths.every((p) => s1.paths.indexOf(p) >= 0), JSON.stringify(s1));
    await page.evaluate((id) => CM.bus.emit('select', { kind: 'path', id }), T.path.id);
    const hl = await page.$$eval('.cmx-cell.cmx-hl', a => a.map(td => td.closest('tr').dataset.row));
    check('incoming select {path} highlights its cells', hl.length >= 1 && hl.every(x => T.pathRows.includes(x)), hl.join(' ') + ' allowed ' + T.pathRows.join(','));
    await page.evaluate((r) => CM.bus.emit('select', { kind: r.kind === 'party' ? 'region' : 'node', id: r.ref }), T.topParty);
    const rh = await page.$$eval('.cmx-rh.cmx-hl', a => a.map(th => th.closest('tr').dataset.row));
    check('incoming select {node/region} highlights its row', rh.join() === T.topParty.id, rh.join());
    await page.evaluate((id) => CM.bus.emit('select', { kind: 'account', id }), T.acctCol.ref);
    const ch = await page.$$eval('.cmx-ch.cmx-hl', a => a.map(th => th.dataset.col));
    check('incoming select {account} highlights its column', ch.join() === T.acctCol.id, ch.join());
    // focus scrolls the grid: narrow viewport so the column is off-screen first
    await page.setViewportSize({ width: 700, height: 800 });
    await page.evaluate(() => { document.querySelector('.cmx-scroll').scrollLeft = 0; document.querySelector('.cmx-scroll').scrollTop = 0; });
    await page.evaluate((id) => CM.bus.emit('focus', { kind: 'node', id }), T.jewelCol.ref);
    await page.waitForTimeout(100);
    const f1 = await page.evaluate((col) => { const sc = document.querySelector('.cmx-scroll'), th = document.querySelector('.cmx-ch[data-col="' + col + '"]'); const a = sc.getBoundingClientRect(), b = th.getBoundingClientRect(); return { left: sc.scrollLeft, visible: b.left >= a.left && b.right <= a.right + 1 }; }, T.jewelCol.id);
    check('focus {node: crown jewel} scrolls its column into view', f1.left > 0 && f1.visible, JSON.stringify(f1));
    await page.evaluate((id) => CM.bus.emit('focus', { kind: 'region', id }), T.lastRegionRow.ref);
    await page.waitForTimeout(100);
    const f2 = await page.evaluate((row) => { const sc = document.querySelector('.cmx-scroll'), th = document.querySelector('tr[data-row="' + row + '"] .cmx-rh'); const a = sc.getBoundingClientRect(), b = th.getBoundingClientRect(); return { top: sc.scrollTop, visible: b.top >= a.top && b.bottom <= a.bottom + 1 }; }, T.lastRegionRow.id);
    check('focus {region} scrolls its row into view', f2.visible, JSON.stringify(f2));
    await page.setViewportSize({ width: 1400, height: 1000 });
    // decision lens marks
    await page.evaluate((id) => CM.bus.emit('decision', { id }), T.dec.id);
    const lens = await page.evaluate(() => { const o = {}; document.querySelectorAll('.cmx-rh .cmx-lensm').forEach(e => { const k = [...e.classList].find(c => c.startsWith('cmx-lens-')); o[k] = (o[k] || 0) + 1; }); return o; });
    const want = T.dec.n, got = (k) => lens['cmx-lens-' + k] || 0;
    check('decision ' + T.dec.id + ' shows per-row lens marks matching the model (satisfies, does not, unknown, not bound)',
      got('ok') === want.satisfies && got('no') === want.does_not && got('unk') === want.unknown && got('nb') === want.not_bound, JSON.stringify({ lens, want }));
    await page.screenshot({ path: path.join(SHOTS, 'matrix-decision.png') });
    // layers / preset dims out-of-lens cells
    await page.evaluate(() => CM.bus.emit('preset', { name: 'identity' }));
    const dim = await page.evaluate(() => ({ dim: document.querySelectorAll('.cmx-cell.cmx-dim').length, lens: document.querySelector('.cmx-lens').textContent, sev: document.querySelectorAll('.cmx-recon').length }));
    check('preset identity: lens label, network-only paths dimmed, recon chips hidden', dim.dim > 0 && /identity/.test(dim.lens) && dim.sev === 0, JSON.stringify(dim));
    await page.evaluate(() => CM.bus.emit('preset', { name: 'overview' }));
    // show on stack round-trip from the panel
    await page.click(await cellSel(page, T.cell.row, T.cell.col));
    const evs = await page.evaluate(() => { window.__ev = []; CM.bus.on('focus', d => window.__ev.push(d)); document.querySelector('#cm-panel-body [data-cmx-stack]').click(); return window.__ev; });
    check('"show on stack" emits focus {path}', evs.length === 1 && evs[0].kind === 'path', JSON.stringify(evs));
    const act = await page.evaluate(() => CM.views.active());
    check('"show on stack" switches to the stack tab', act === 'stack3d', act);
    await page.close();
  }

  // 3b. mounted while hidden (default tab is the stack): sticky offsets are measured on tab switch; #matrix opens it first
  {
    const { page } = await open(browser, genUrl);
    const h1 = await page.evaluate(() => getComputedStyle(document.querySelector('.cmx-grid')).getPropertyValue('--cmx-h1'));
    check('hidden at load: sticky header offset measured after the tab switch', parseFloat(h1) > 20, h1);
    await page.goto(genUrl + '#matrix'); await page.waitForSelector('html[data-cm-ready="1"]');
    const act = await page.evaluate(() => CM.views.active());
    check('#matrix opens the matrix tab first', act === 'matrix', act);
    await page.close();
  }

  // 4. CSV export of the visible grid
  {
    const { page } = await open(browser, genUrl);
    let [dl] = await Promise.all([page.waitForEvent('download'), page.click('.cmx-csv')]);
    let csv = fs.readFileSync(await dl.path(), 'utf8').replace(/^\ufeff/, '');
    let lines = csv.trim().split(/\r\n/);
    const nvis = await page.$$eval('tr.cmx-row', a => a.length);
    check('CSV: header + one line per visible row', lines.length === nvis + 1 && nvis === T.nrows && /^row,kind,recon,/.test(lines[0]), `${lines.length} lines for ${nvis} rows; ${lines[0].slice(0, 80)}`);
    const qcsv = (v) => /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v;
    const want = T.cell.verdict + (T.cell.tag ? ' ' + T.cell.tag : '') + ' (' + T.cell.paths.length + ')';
    const vocab = /^(allow|conditional|deny|none|latent|transit|home|unknown|not read)( [^()]+?)?( \(\d+\))?( (critical|high|medium|low))?$/;
    const vals = lines.slice(1).map((l) => l.split(',').slice(3)).flat().filter((v) => v && !v.startsWith('"'));
    check('CSV: verdicts, tags, path counts and severities', lines.some((l) => l.startsWith(qcsv(T.cellRow.label) + ',') && l.indexOf(want) >= 0) && vals.every((v) => vocab.test(v)) && (!T.transit || /transit/.test(csv)),
      'want "' + want + '" in row ' + T.cellRow.label + '; bad=' + vals.filter((v) => !vocab.test(v)).slice(0, 3).join(' | '));
    check('CSV filename is from the scan id, data: URL (no blob, no network)', dl.suggestedFilename() === 'cloudmap-matrix-' + M.scan.scan_id + '.csv' && /^data:text\/csv/.test(await page.getAttribute('.cmx-csv', 'href')), dl.suggestedFilename());
    const query = T.topParty.label.split(/[^A-Za-z0-9]+/).filter((w) => w.length > 2)[0] || T.topParty.label;
    await page.fill('.cmx-search input', query.toLowerCase());
    [dl] = await Promise.all([page.waitForEvent('download'), page.click('.cmx-csv')]);
    csv = fs.readFileSync(await dl.path(), 'utf8').replace(/^\ufeff/, ''); lines = csv.trim().split(/\r\n/);
    const nshown = await page.$$eval('tr.cmx-row', a => a.length);
    check('CSV follows the search filter', lines.length === nshown + 1 && nshown < T.nrows && lines.some((l) => l.startsWith(qcsv(T.topParty.label) + ',')), query + ': ' + lines.join(' / ').slice(0, 120));
    await page.context().grantPermissions(['clipboard-read', 'clipboard-write']);
    await page.click('.cmx-copy');
    await page.waitForTimeout(100);
    const clip = await page.evaluate(() => navigator.clipboard.readText());
    check('copy CSV fallback puts the grid on the clipboard', /^row,kind,recon/.test(clip) && clip.indexOf(T.topParty.label.split(' · ')[0]) >= 0, clip.slice(0, 60));
    await page.fill('.cmx-search input', '');
    // filters and sort
    const hasV = T.vendorRows.length > 0 && !!(await page.$('.cmx-chip[data-val="VENDOR"]'));
    await page.click('.cmx-chip[data-val="principal"]');
    if (hasV) await page.click('.cmx-chip[data-val="VENDOR"]');
    const rows = await page.$$eval('tr.cmx-row', a => a.map(t => t.dataset.row));
    check('kind + recon filters', T.principals.every((r) => !rows.includes(r)) && (!hasV || T.vendorRows.every((r) => !rows.includes(r))) && (!T.nonVendorParty || rows.includes(T.nonVendorParty)), rows.join());
    await page.click('.cmx-chip[data-val="principal"]'); if (hasV) await page.click('.cmx-chip[data-val="VENDOR"]');
    await page.selectOption('.cmx-sort select', 'severity');
    const top = await page.$$eval('tbody.cmx-sec-party tr.cmx-row', a => a[0].dataset.row);
    check('sort by severity puts the worst party first', T.worstParties.includes(top), top + ' in ' + T.worstParties.join(','));
    await page.close();
  }

  // 5. 400 px: no horizontal page scroll, the grid scrolls inside its own container
  {
    const { page } = await open(browser, genUrl, { width: 400, height: 860 });
    const m = await page.evaluate(() => { const sc = document.querySelector('.cmx-scroll'); return { doc: document.documentElement.scrollWidth, vw: innerWidth, inner: sc.scrollWidth, box: sc.clientWidth }; });
    check('400px: no horizontal page scroll; grid scrolls inside', m.doc <= m.vw && m.inner > m.box, JSON.stringify(m));
    await page.screenshot({ path: path.join(SHOTS, 'matrix-400.png'), fullPage: true });
    await page.close();
  }

  // 6. synthetic 300-account scale test (harness)
  {
    const t0 = Date.now();
    const { page, errs } = await open(browser, 'file://' + HARNESS + '?scale=300&rows=40');
    const load = Date.now() - t0;
    const m = await page.evaluate(() => ({ mount: window.__mountMs, cols: CM.model.matrix.cols.length, rows: CM.model.matrix.rows.length, cells: CM.model.matrix.cells.length, shown: document.querySelectorAll('.cmx-hr2 th').length, tds: document.querySelectorAll('.cmx-grid td').length }));
    check('scale: 300 accounts mount fast with OUs collapsed', m.mount < 1000 && m.shown < 30, JSON.stringify(m) + ' load ' + load + 'ms');
    await page.screenshot({ path: path.join(SHOTS, 'matrix-300-collapsed.png') });
    const ex = await page.evaluate(() => { const t = performance.now(); document.querySelector('.cmx-expand-all').click(); return { ms: performance.now() - t, cols: document.querySelectorAll('.cmx-hr2 th').length, tds: document.querySelectorAll('.cmx-grid td').length }; });
    check('scale: expand all 300 accounts re-renders in < 1.5 s', ex.ms < 1500 && ex.cols >= 300, JSON.stringify(ex));
    await page.focus('.cmx-grid [tabindex="0"]');
    const t1 = Date.now(); for (let i = 0; i < 40; i++) await page.keyboard.press('ArrowRight');
    const kb = Date.now() - t1;
    const sc = await page.evaluate(() => ({ left: document.querySelector('.cmx-scroll').scrollLeft, c: document.activeElement.dataset.c, doc: document.documentElement.scrollWidth, vw: innerWidth }));
    check('scale: 40 arrow moves stay responsive and scroll the grid', kb < 3000 && sc.left > 0 && sc.c === '40' && sc.doc <= sc.vw, `${kb}ms ${JSON.stringify(sc)}`);
    const sel = await page.evaluate(() => { const t = performance.now(); CM.bus.emit('select', { kind: 'path', id: 'P-HQ-ORDERS' }); return performance.now() - t; });
    check('scale: incoming select re-render < 1 s', sel < 1000, sel.toFixed(0) + 'ms');
    const st = await page.evaluate(() => { const s = document.querySelector('.cmx-scroll'); s.scrollTop = 400; s.scrollLeft = 3000; const th = document.querySelector('.cmx-hr2 th'), rh = document.querySelector('tr.cmx-row .cmx-rh'); return { headTop: th.getBoundingClientRect().top - s.getBoundingClientRect().top, rowLeft: rh.getBoundingClientRect().left - s.getBoundingClientRect().left }; });
    check('scale: sticky column and row headers stay put while scrolling', st.headTop < 140 && Math.abs(st.rowLeft) < 2, JSON.stringify(st));
    await page.screenshot({ path: path.join(SHOTS, 'matrix-300-expanded.png') });
    check('scale: no console errors', errs.length === 0, errs.join(' | '));
    results.push(['INFO', 'scale timings', JSON.stringify({ loadMs: load, mountMs: Math.round(m.mount), expandMs: Math.round(ex.ms), arrows40Ms: kb, selectMs: Math.round(sel) })]);
    await page.close();
  }

  await browser.close();
  for (const r of results) console.log(r[0].padEnd(5), r[1], r[2] ? '· ' + r[2] : '');
  console.log(failed ? `${failed} FAILED` : 'all passed');
  process.exit(failed ? 1 : 0);
})().catch(e => { console.error(e); process.exit(2); });
