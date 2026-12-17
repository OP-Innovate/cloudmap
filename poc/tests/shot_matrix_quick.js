const { chromium } = require(process.env.PW);
(async () => {
  const b = await chromium.launch();
  const url = process.argv[2], out = process.argv[3], scheme = process.argv[4] || 'light', w = +(process.argv[5] || 1400);
  const p = await b.newPage({ viewport: { width: w, height: 1000 }, colorScheme: scheme });
  const errs = []; p.on('console', m => { if (m.type() === 'error' || m.type() === 'warning') errs.push(m.text()); }); p.on('pageerror', e => errs.push(String(e)));
  await p.goto(url); await p.waitForTimeout(400);
  await p.screenshot({ path: out, fullPage: true });
  console.log(JSON.stringify(errs));
  await b.close();
})();
