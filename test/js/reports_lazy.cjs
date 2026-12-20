// node test/js/reports_lazy.cjs [webroot]
// 浏览器加载真实脚本。所有静态资源和业务回执均在路由拦截中提供，无网络监听和 Root 桥。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser, scenario) {
  const attempts = {'/js/apps.js':[], '/js/stats.js':[]};
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const retry = scenario === 'retry';
  const link = scenario === 'link';
  const saved = retry ? 'stats' : link ? 'settings' : 'devices';
  const {page,errors,calls,origin} = await panel(browser,saved,async url => {
    const p = url.pathname;
    if (!attempts[p]) return;
    const n = attempts[p].push(url.search);
    if (retry && p === '/js/apps.js' && n === 1) return {status:503};
    if (!retry && p === '/js/stats.js') await gate;
  });
  const tap = selector => page.locator(selector).tap();
  const tab = name => tap('#tabs [data-tab="'+name+'"]');
  const openWhileBlocked = async open => {
    await Promise.all([
      page.waitForRequest(r => new URL(r.url()).pathname === '/js/stats.js'),
      open()
    ]);
    await page.locator('#p-apps.on [data-reports-placeholder]').waitFor();
    assert.equal(await app.count(),0);
  };
  const app = page.locator('#p-apps.on #apps-sub');
  const stats = page.locator('#p-stats.on #aseg-body');
  const again = page.locator('[data-reports-retry]:visible');
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => window.__hnc6?.S.booted);
    if (retry) {
      // 从保存的分析页启动，一份脚本失败后只重试失败的资源。
      await again.waitFor();
      // 等待重试时主轮询仍要能发现后端断线。
      await page.waitForFunction(() => tickN > 0 && !pollBusy);
      assert.equal(await stats.count(),0);
      assert.equal(calls.includes('/api/stats'),false);
      await again.tap();
      await stats.waitFor();
      await page.waitForFunction(() => window.__hnc6.S.stats?.today != null);
      assert.equal(calls.filter(p => p === '/api/phone_usage').length,1);
      assert.match(attempts['/js/apps.js'][1],/^\?v=[a-f0-9]{64}&retry=[1-9]\d*$/);
      await tab('apps');
      await app.waitFor();
    } else {
      // 跨过预绘和护航预热定时器，防止预绘引发隐藏页下载。
      await page.waitForTimeout(1480);
      assert.deepEqual(attempts,{'/js/apps.js':[], '/js/stats.js':[]});
      if (link) {
        await tap('#p-settings [data-key="scard-dpi"]');
        await openWhileBlocked(() => tap('#p-settings [data-act="go-rules-hub"]'));
        release();
        await app.waitFor();
        await page.locator('#p-apps [data-seg="apps-sub"] [data-v="rules"].on').waitFor();
      } else {
        await openWhileBlocked(() => tab('apps'));
        await tab('stats');
        await page.locator('#p-stats.on [data-reports-placeholder]').waitFor();
        await tab('settings');
        await page.locator('#set-q').fill('主题');
        release();
        await page.waitForFunction(() => typeof renderStats === 'function' && typeof renderApps === 'function');
        await page.waitForTimeout(200);
        assert.deepEqual(await page.evaluate(() => [window.__hnc6.S.page,document.activeElement.id,
          document.querySelector('#set-q').value]),['settings','set-q','主题']);
        assert.equal(calls.includes('/api/phone_usage'),false);
        assert.equal(calls.includes('/api/stats'),false);
        await page.locator('#set-q').blur();
        await tab('apps');
        await app.waitFor();
      }
      await tab('stats');
      await stats.waitFor();
      await page.waitForFunction(() => window.__hnc6.S.stats?.today != null);
    }
    assert.equal(attempts['/js/apps.js'].length,retry ? 2 : 1);
    assert.equal(attempts['/js/stats.js'].length,1);
    assert.equal(await again.count(),0);
    assert.deepEqual(errors,[]);
    console.log('PASS',scenario, saved, '→', await page.evaluate(() => window.__hnc6.S.page));
  } catch (error) {
    console.error(scenario,{errors,attempts,route:await page.evaluate(() => window.__hnc6?.S.page)});
    throw error;
  } finally {
    release();
    await page.context().close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    for (const scenario of ['switch','retry','link']) await check(browser,scenario);
  } finally { await browser.close(); }
})().catch(error => {console.error(error); process.exitCode = 1;});
