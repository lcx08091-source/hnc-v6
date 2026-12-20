// node test/js/reports_lifecycle.cjs [webroot]
// 真实 HTTP 入口和视图脚本，拦截全部地址。手动控制脚本、启动和旧接口的返回次序。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function scenario(browser, name, saved, delayed, run) {
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const {page,errors,origin} = await panel(browser,saved,async url => {
    if (url.pathname === delayed) await gate;
    if (url.pathname === '/api/vector_sync') return {json:{live:{hotspot_active:false,online:0,total:0,rx_bps:0,tx_bps:0}}};
  });
  try {
    await page.addInitScript(() => {
      // 在实际发送位置记录可见性，避免把切后台前已发送的请求算作后台唤醒。
      const send = window.fetch;
      window.reads = [];
      window.fetch = function (url) {
        reads.push([new URL(url,location).pathname,document.hidden]);
        return send.apply(this,arguments);
      };
      window.setHidden = value => {
        if (value) Object.defineProperty(document,'hidden',{value:true,configurable:true});
        else delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
      };
    });
    await Promise.all([
      page.waitForRequest(req => new URL(req.url()).pathname === delayed),
      page.goto(origin+'/',{waitUntil:'domcontentloaded'})
    ]);
    if (delayed !== '/api/vector_sync') await page.waitForFunction(() => S.booted && !booting);
    await run(page,release);
    const hidden = await page.evaluate(() => reads.filter(([,hidden]) => hidden));
    assert.deepEqual(hidden,[],name);
    assert.deepEqual(errors,[],name);
    console.log('PASS',name);
  } finally {
    release();
    await page.context().close();
  }
}

async function delayedScript(browser,saved,script,path) {
  await scenario(browser,saved+' 的脚本在后台到达，返回后读取一次',saved,'/js/'+script+'.js',async (page,release) => {
    await page.evaluate(() => setHidden(true));
    release();
    await page.waitForFunction(tab => tab === 'vector' ? vectorReady :
      tab === 'settings' ? !!window.HNCSettingsPanel : reportsReady,saved);
    await page.evaluate(() => setHidden(false));
    await page.waitForFunction(key => reads.some(([p]) => p === key),path);
    assert.deepEqual(await page.evaluate(key => reads.filter(([p]) => p === key),path),[[path,false]]);
  });
}

async function slowStudio(browser,hide) {
  const next = hide ? '切到后台' : '切到设备页';
  await scenario(browser,next+'后不再追加应用兼容查询','apps','/api/self/studio',async (page,release) => {
    await page.waitForFunction(() => !!studioRead);
    await page.evaluate(hidden => {
      // 周期刷新与首次进入重叠，应该共享整组请求，包括发现列表。
      window.previous = loadApps();
      if (hidden) setHidden(true);
      else go('devices');
    },hide);
    release();
    await page.evaluate(() => window.previous);
    assert.deepEqual(await page.evaluate(() => reads.filter(([p]) =>
      ['/api/self','/api/self/ifaces','/api/discover'].includes(p))),[['/api/discover',false]]);
    if (hide) {
      await page.evaluate(() => setHidden(false));
      await page.waitForFunction(() => reads.some(([p]) => p === '/api/self/ifaces'));
    }
  });
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    await scenario(browser,'启动中转后台，回前台重走初始化','devices','/api/vector_sync',async (page,release) => {
      await page.evaluate(() => setHidden(true));
      release();
      await page.waitForFunction(() => !booting);
      await page.evaluate(() => setHidden(false));
      await page.waitForFunction(() => S.booted && S.connected && S.devLoaded);
      assert.equal(await page.evaluate(() => reads.filter(([p]) => p === '/api/usage_month').length),1);
    });
    await delayedScript(browser,'apps','stats','/api/self/studio');
    await delayedScript(browser,'settings','settings_panel','/api/metrics');
    await delayedScript(browser,'vector','vector_v6','/api/v6/thermo');
    await scenario(browser,'预热中的护航入口可以打开，返回设备页后换成实际状态','devices','/js/vector_v6.js',async (page,release) => {
      await page.locator('#v6-dev-strip-mount [data-act="open-vector"]').tap();
      await page.locator('#p-vector.on [data-vector-placeholder]').waitFor();
      release();
      await page.waitForFunction(() => vectorReady && !document.querySelector('[data-vector-placeholder]'));
      await page.locator('#tabs [data-tab="devices"]').tap();
      await page.locator('#p-devices.on #v6-dev-strip-mount .v6-dev-banner-l[data-v6-act]').waitFor();
      assert.equal(await page.locator('#v6-dev-strip-mount [data-act="open-vector"]').count(),0);
    });
    await slowStudio(browser,true);
    await slowStudio(browser,false);
  } finally { await browser.close(); }
})().catch(error => {console.error(error); process.exitCode = 1;});
