// Checker for explorer_datadriven.py: renders the modified page and asserts the layout followed the data.
const path = require('path');
const { chromium } = require(path.join(__dirname, '..', '..', 'shot', 'node_modules', 'playwright'));
const [html, out] = process.argv.slice(2);
let fails = 0;
const check = (ok, msg) => { console.log((ok ? 'PASS ' : 'FAIL ') + msg); if (!ok) fails++; };
(async () => {
  const b = await chromium.launch();
  const page = await b.newPage({ viewport: { width: 1700, height: 1900 } });
  const errs = [];
  page.on('pageerror', e => errs.push(String(e))); page.on('console', m => { if (m.type() === 'error') errs.push(m.text()); });
  await page.goto('file://' + path.resolve(html) + '#explorer');
  await page.waitForFunction(() => document.documentElement.getAttribute('data-cm-ready') === '1');
  const r = await page.evaluate(() => {
    const M = CM._explorer.model, svg = document.querySelector('.ex-svg');
    const q = s => svg.querySelector(s);
    const acct = M.acctBoxes.find(a => a.id === '222200000099');
    const vpc = M.boxes.find(v => v.id === 'dd-vpc');
    return {
      acct: !!q('[data-acct="222200000099"]'), acctText: acct ? q('[data-acct="222200000099"] text').textContent : '',
      ec2InVpc: vpc && M.pos['dd-ec2'] && M.pos['dd-ec2'].x > vpc.x0 && M.pos['dd-ec2'].x < vpc.x1 && M.pos['dd-ec2'].y > vpc.y0 && M.pos['dd-ec2'].y < vpc.y1,
      ecInAcct: acct && vpc && vpc.y0 > acct.y0 && vpc.y1 < acct.y1,
      att: !!q('[data-eid="dd-e1"]'), attOnVpcRow: vpc && M.pos['dd-att'] && M.pos['dd-att'].y > vpc.y0 && M.pos['dd-att'].y < vpc.y1,
      region: !!q('[data-rid="dd-acme"]'), trust: !!q('[data-eid="dd-e3"]'),
      oktaR: M.pos['p-okta'].rad, ddR: M.pos['dd-acme'].rad,
      inspGone: !q('[data-id="n-vinsp"]') && !q('[data-id="n-fw"]') && !M.pos['n-vinsp'],
      renamed: Array.from(svg.querySelectorAll('.ex-acct text')).some(t => /PRODUCTION/.test(t.textContent)),
      pathRow: !!q('[data-pid="P-DD"]'),
      order: (() => { const ids = M.acctBoxes.map(a => a.id); return [ids.indexOf('222200000005'), ids.indexOf('222200000006'), ids.indexOf('222200000099'), ids.indexOf('222200000007')]; })(),
      size: [M.W, M.H]
    };
  });
  check(r.acct && /ANALYTICS/.test(r.acctText), 'new account drawn as a group box');
  check(r.ecInAcct && r.ec2InVpc, 'new VPC sits inside its account, the instance inside the VPC');
  check(r.att && r.attOnVpcRow, 'new TGW attachment joins the trunk on the VPC row');
  check(r.region && r.trust, 'new outside party is a globe region with its trust pipe');
  check(Math.abs(r.oktaR / r.ddR - Math.sqrt(25 / 6)) < 0.01, 'region radius follows sqrt(footprint) ' + r.oktaR.toFixed(1) + ' / ' + r.ddR.toFixed(1));
  check(r.inspGone, 'removed inspection VPC and firewall are gone');
  check(r.renamed, 'renamed account label follows the data');
  check(r.pathRow, 'new attack path is ranked in the list');
  check(r.order[0] < r.order[2] && r.order[1] < r.order[2] && r.order[2] < r.order[3], 'rows follow OU order, then account order ' + JSON.stringify(r.order));
  check(errs.length === 0, 'no console errors ' + JSON.stringify(errs));
  const wh = r.size;
  await page.evaluate(([w, h]) => { const e = document.querySelector('.ex-root'); Object.assign(e.style, { position: 'fixed', left: 0, top: 0, width: w + 'px', height: h + 'px', zIndex: 99 }); CM._explorer.root.__ex.fit(); }, wh);
  await page.waitForTimeout(150);
  await page.locator('.ex-root').screenshot({ path: path.join(out, 'explorer-dd.png') });
  await b.close();
  console.log(fails ? fails + ' FAILED' : 'ALL PASS');
  process.exit(fails ? 1 : 0);
})();
