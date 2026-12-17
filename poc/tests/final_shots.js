const path = require('path'); const { chromium } = require(path.join(__dirname, '..', '..', 'shot', 'node_modules', 'playwright'));
(async () => {
  const page_ = 'file://' + path.resolve(__dirname, '../out/cloudmap-map.html'); const b = await chromium.launch(); const errs = [];
  for (const [scheme, tabs] of [['dark', ['stack3d', 'explorer', 'matrix']], ['light', ['stack3d']]]) {
    const p = await (await b.newContext({ viewport: { width: 1440, height: 920 }, colorScheme: scheme })).newPage();
    p.on('pageerror', e => errs.push(e.message)); p.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
    await p.goto(page_, { waitUntil: 'load' }); await p.waitForTimeout(800); for (const t of tabs) { await p.click('[role=tab]:has-text("' + ({stack3d:'3D stack',explorer:'Explorer',matrix:'Reachability'})[t] + '")'); await p.waitForTimeout(1200); await p.screenshot({ path: path.join(__dirname, 'final', `${scheme}-${t}.png`) }); }
  }
  console.log('errors', errs); await b.close();
})();
