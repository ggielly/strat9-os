const puppeteer = require('puppeteer');
(async () => {
  const b = await puppeteer.launch({ executablePath: process.env.CH, headless: true, args: ['--no-sandbox','--disable-dev-shm-usage'] });
  const p = await b.newPage();
  p.on('pageerror', e => { const s=String(e); if(!/ErrorEvent/.test(s)) console.log('PAGEERROR', s.slice(0,160)); });
  await p.goto('http://127.0.0.1:8099/t2.html?cfg=seabios', { waitUntil:'domcontentloaded' });
  for (let i=0;i<5;i++){ await new Promise(r=>setTimeout(r,8000));
    const t = await p.evaluate(()=>document.getElementById('out').textContent);
    console.log(`[${i*8}s] len=${t.length} :: ${JSON.stringify(t.slice(-200))}`);
  }
  await b.close();
})();
