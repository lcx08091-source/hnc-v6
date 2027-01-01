'use strict';
// HTTP 设置页冷启动，不预先打开应用或分析页。所有业务请求使用离线合成回执。
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  const scripts = [], posts = [];
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  try {
    const {page,origin,errors} = await panel(browser,'settings',async (url,req) => {
      if (url.pathname === '/api/vector_sync') return {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
      if (url.pathname === '/js/stats.js') {
        scripts.push(url.searchParams.get('retry'));
        if (scripts.length === 1) return {status:503,body:''};
        await gate;
      }
      if (url.pathname === '/api/dpi_rules' && req.method() === 'POST') {
        posts.push(req.postDataJSON());
        return {json:{ok:true}};
      }
    });
    page.on('pageerror', err => console.error(err.message));
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && !booting && S.sc);
    await page.evaluate(() => { S.open['scard-maint'] = true; renderSettings(false); });
    const choose = async host => {
      const file = JSON.stringify({rules:[{id:'book',app:'阅读',suffixes:[host]}]},null,2)+'\n';
      const picker = page.waitForEvent('filechooser');
      await page.locator('#p-settings [data-set-vault="domains-import"]').tap();
      await (await picker).setFiles({name:'domains.json',mimeType:'application/json',buffer:Buffer.from(file)});
      return file;
    };
    const note = text => page.waitForFunction(w => document.querySelector('#toast-t')?.textContent.includes(w),text,{timeout:4000});
    assert.deepEqual(scripts,[]);
    await choose('notes.example.test');
    await note('重试');
    assert.equal(await page.locator('#cf-ok').count(),0);
    const retry = page.waitForRequest(req => new URL(req.url()).pathname === '/js/stats.js');
    await choose('older.example.test');
    await retry;
    await choose('cloudfront.net');
    release();
    await note('共用');
    assert.equal(await page.locator('#cf-ok').count(),0);
    const original = await choose('notes.example.test');
    await page.locator('#cf-ok').waitFor();
    assert.deepEqual(posts,[]);
    await page.locator('#cf-ok').tap();
    await note('已保存');
    assert.deepEqual(posts,[{rules:original,merge:false}]);
    await page.locator('#tabs [data-tab="stats"]').tap();
    await page.locator('#p-stats.on #aseg-body').waitFor();
    assert.deepEqual(scripts,[null,'1']);
    assert.deepEqual(errors,[]);
    console.log('通过 HTTP 设置页按需加载、首次资源失败重试、共享域名拒绝、确认后仅提交一次原始内容');
  } finally { release(); await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
