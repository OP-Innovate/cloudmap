// Usage: node render.js <mock.svg> <outprefix> [width]
// Wraps an SVG mock in the cloudmap plan page's colour tokens and fonts, renders it in light and dark,
// and reports overlapping text, text outside the SVG and text smaller than 10.5 px (user units).
const path = require('path'); const fs = require('fs');
const { chromium } = require('/tmp/claude-1000/-mnt-c-Users-miace-Desktop-personalProjects-cloudmap/366df38c-3f7a-42e1-bfb8-df6a21bac69c/scratchpad/shot/node_modules/playwright');
(async () => {
  const [svgFile, outPrefix, widthArg] = process.argv.slice(2);
  if (!svgFile || !outPrefix) { console.error('usage: node render.js <mock.svg> <outprefix> [width]'); process.exit(2); }
  const svg = fs.readFileSync(svgFile, 'utf8');
  const tokens = fs.readFileSync(path.join(__dirname, 'tokens.css'), 'utf8');
  const width = +(widthArg || 1200);
  const html = `<!doctype html><html><head><meta charset="utf-8"><link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Archivo:wdth,wght@62..125,400..800&family=IBM+Plex+Mono:wght@400;500;600&family=IBM+Plex+Sans:ital,wght@0,400;0,500;0,600;1,400&display=swap"><style>${tokens}
body{margin:0;background:var(--paper);color:var(--ink);font-family:var(--font-body)}.frame{width:${width}px}.frame>svg{display:block;width:100%;height:auto}</style></head><body><div class="frame">${svg}</div></body></html>`;
  const tmp = path.resolve(outPrefix + '_wrap.html'); fs.writeFileSync(tmp, html);
  const browser = await chromium.launch();
  for (const scheme of ['light', 'dark']) {
    const ctx = await browser.newContext({ viewport: { width, height: 900 }, colorScheme: scheme });
    const page = await ctx.newPage(); const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text()); });
    await page.goto('file://' + tmp, { waitUntil: 'load' });
    await page.evaluate(() => document.fonts && document.fonts.ready); await page.waitForTimeout(300);
    const el = await page.$('.frame > svg');
    if (!el) { console.log('NO <svg> ROOT FOUND: the file must start with an <svg> element'); process.exit(2); }
    await el.screenshot({ path: `${outPrefix}-${scheme}.png` });
    if (scheme === 'light') {
      const rep = await page.evaluate(() => {
        const svg = document.querySelector('.frame > svg'); const vb = svg.viewBox.baseVal; const R = svg.getBoundingClientRect();
        const vis = t => { const cs = getComputedStyle(t); return t.textContent.trim() && cs.display !== 'none' && cs.visibility !== 'hidden' && +cs.opacity !== 0; };
        const texts = [...svg.querySelectorAll('text')].filter(vis);
        const boxes = texts.map(t => { const b = t.getBoundingClientRect(); return { s: t.textContent.trim().slice(0, 40), x: b.left - R.left, y: b.top - R.top, w: b.width, h: b.height }; });
        const over = [];
        for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
          const a = boxes[i], b = boxes[j];
          const ix = Math.min(a.x + a.w, b.x + b.w) - Math.max(a.x, b.x), iy = Math.min(a.y + a.h, b.y + b.h) - Math.max(a.y, b.y);
          if (ix > 2 && iy > 2 && ix * iy > 0.12 * Math.min(a.w * a.h, b.w * b.h)) over.push(`"${a.s}" <-> "${b.s}"`);
        }
        const out = boxes.filter(b => b.x < -1 || b.y < -1 || b.x + b.w > R.width + 1 || b.y + b.h > R.height + 1).map(b => `"${b.s}"`);
        const scale = vb && vb.width ? R.width / vb.width : 1;
        const small = texts.filter(t => parseFloat(getComputedStyle(t).fontSize) * scale < 10.5).slice(0, 12).map(t => `"${t.textContent.trim().slice(0, 30)}" ${parseFloat(getComputedStyle(t).fontSize).toFixed(1)}px`);
        return { viewBox: vb ? `${vb.width}x${vb.height}` : 'none', textElements: boxes.length, overlapCount: over.length, overlaps: over.slice(0, 40), outOfBounds: out.slice(0, 20), smallText: small };
      });
      console.log(JSON.stringify(rep, null, 1));
    }
    if (errors.length) console.log(scheme, 'page errors:', errors.join(' | '));
    await ctx.close();
  }
  await browser.close();
  console.log('wrote', `${outPrefix}-light.png`, 'and', `${outPrefix}-dark.png`);
})().catch(e => { console.error(e); process.exit(1); });
