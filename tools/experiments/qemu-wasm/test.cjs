const puppeteer = require('puppeteer');
(async () => {
  const browser = await puppeteer.launch({ executablePath: '/home/etc/.cache/puppeteer/chrome/linux-158.0.8127.88/chrome-linux64/chrome', headless: true, args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'] });
  const page = await browser.newPage();
  page.on('console', (m) => { const t = m.text(); if (!/MODULE_TYPELESS|Reparsing|trace-warnings/.test(t)) console.log('CONSOLE:', t.slice(0, 300)); });
  page.on('pageerror', (e) => console.log('PAGEERROR:', String(e).slice(0, 300)));
  page.on('requestfailed', (r) => console.log('REQFAIL:', r.url().slice(-40), r.failure() && r.failure().errorText));
  await page.goto('http://127.0.0.1:8099/index.html', { waitUntil: 'domcontentloaded', timeout: 60000 });
  const t0 = Date.now();
  let text = '';
  for (let i = 0; i < 36; i++) {
    await new Promise((r) => setTimeout(r, 15000));
    text = await page.evaluate(() => document.getElementById('out').textContent);
    const st = await page.evaluate(() => window.__status);
    console.log(`[${Math.round((Date.now() - t0) / 1000)}s] len=${text.length} status=${st}`);
    if (/Boot complete|console-admin|PANIC|INIT ERROR/.test(text)) break;
  }
  console.log('--- tail ---\n' + text.slice(-2500));
  await page.screenshot({ path: 'shot.png' });
  await browser.close();
})();
