// node test/js/vector_reconnect.cjs [webroot]
// 移动浏览器加载真实脚本，所有回包在本地拦截。按实际发起时刻核对后台请求和跨会话响应。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

const sync = '/api/vector_sync', firewall = '/api/local_apps/firewall';
const traffic = '/api/local_apps/traffic', power = '/api/local_apps/power', privacy = '/api/local_apps/privacy_audit';
const leaks = '/api/leakguard/events', express = '/api/v6/express';
const paths = [firewall, traffic, power, privacy, leaks, express];
const live = {hotspot_active:false, rx_bps:0, tx_bps:0};
const summary = {active:true,config_available:true,uid_rule_count:1,blocked_domain_count:1,updated_at:2,sync_dirty:false};

function fixture(path, name) {
  const base = {ok:true,available:true};
  const app = {uid:10123,app_name:name,package:'example.'+name};
  if (path === firewall) return {...base,config_available:true,updated_at:name === 'new' ? 2 : 1,
    uid_rules:[{uid:app.uid,app_name:name,pkg:app.package,mode:'block_all'}],blocked_domains:[name+'.example']};
  if (path === traffic || path === power) return {...base,apps:[app]};
  if (path === privacy) return {...base,findings:[app]};
  if (path === leaks) return {...base,events:[],capacity:name === 'new' ? 71 : 34};
  if (path === express) return {...base,enabled:name === 'new',auto_detect:true,forced_macs:[]};
}
function trace() {
  const send = window.fetch;
  window.sent = [];
  window.fetch = function (url) {
    sent.push([new URL(url,location).pathname,document.hidden]);
    return send.apply(this,arguments);
  };
  window.setHidden = hidden => {
    if (hidden) Object.defineProperty(document,'hidden',{value:true,configurable:true});
    else delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  };
}
async function ready(page, origin) {
  await page.addInitScript(trace);
  await page.goto(origin+'/');
  await page.waitForFunction(() => S.booted && S.connected && vectorReady && !booting && !pollBusy &&
    !enterT && !v6LeakRead && !v6CockpitRead);
}

async function background(browser) {
  let release, pending = false, changed = false;
  const gate = new Promise(resolve => { release = resolve; });
  const {page,origin,errors} = await panel(browser,'vector',async url => {
    if (url.pathname === sync) {
      if (pending) await gate;
      return {json:changed ? {live,self_firewall:summary} : {live}};
    }
    if (url.pathname === firewall) return {json:fixture(firewall,'new')};
  });
  try {
    await ready(page,origin);
    pending = changed = true;
    await Promise.all([
      page.waitForRequest(req => new URL(req.url()).pathname === sync),
      page.evaluate(() => { setHidden(true); setHidden(false); })
    ]);
    await page.evaluate(() => setHidden(true));
    release();
    await page.waitForFunction(() => !pollBusy);
    assert.deepEqual(await page.evaluate(() => sent.filter(([,hidden]) => hidden)),[]);
    pending = false;
    await page.evaluate(() => setHidden(false));
    await page.waitForFunction(() => !!V6.host.fwLoadedAt && !pollBusy);
    assert.deepEqual(await page.evaluate(key => sent.filter(([p]) => p === key),firewall),[[firewall,false]]);
    assert.deepEqual(errors,[]);
    console.log('PASS 汇总在后台到达时不追加本机规则查询，回前台同一摘要只重读一次');
  } finally { release(); await page.context().close(); }
}

async function reconnect(browser, denied) {
  let phase = 'start', release, failSync, releaseDetails;
  const old = new Promise(resolve => { release = resolve; });
  const offline = new Promise(resolve => { failSync = resolve; });
  const details = new Promise(resolve => { releaseDetails = resolve; });
  const reads = [];
  const {page,origin,errors} = await panel(browser,'vector',async url => {
    const p = url.pathname, name = phase;
    if (p === sync) {
      if (name === 'cut') return {status:403,json:{error:'连接中断'}};
      if (name !== 'old') return {json:{live}};
      await offline;
      return {status:403,json:{error:'连接中断'}};
    }
    if (p === '/api/v6/scalpel/flows' && url.searchParams.has('uid')) {
      if (name === 'cut' || name === 'new') {
        await details;
        return {json:{ok:true,readable:false}};
      }
      return {json:{ok:true,scope:'host',readable:true,host_uid_readable:true,flows:[]}};
    }
    if (!paths.includes(p)) return;
    reads.push([name,p]);
    if (name === 'old') {
      await old;
      if (p === traffic) return {status:503,json:{error:'上次读取失败'}};
    }
    if (denied && name === 'new' && p === firewall) return {status:403,json:{error:'当前授权已变化'}};
    return {json:fixture(p,name)};
  });
  try {
    await ready(page,origin);
    await page.locator('[data-seg="v6-tab"] [data-v="host"]').tap();
    await page.locator('[data-seg="v6-host-mode"] [data-v="firewall"]').tap();
    const card = page.locator('#v6-host-fw-card');
    await page.waitForFunction(() => V6.host.fwLoadedAt && !V6.host.fwLoading && !v6CockpitRead && !v6LeakRead && !pollBusy);
    assert.match(await card.innerText(),/start\.example/);
    phase = 'old';
    await page.locator('[data-v6-act="host-refresh-all"]').tap();
    await page.evaluate(() => { setHidden(true); setHidden(false); });
    await page.waitForFunction(() => pollBusy && v6LeakRead && v6CockpitRead && V6.host.fwRead);
    await page.evaluate(() => {
      const h = V6.host;
      window.previous = Promise.all([v6LeakRead,v6CockpitRead,h.fwRead,h.trafficRead,h.powerRead,h.privacyRead].map(s => s.promise));
    });
    failSync();
    await page.waitForFunction(() => !S.connected && !booting && !pollBusy);
    const offlineText = await card.innerText();
    phase = 'new';
    // 隔离重连本身的读取。正常的后续轮询在每三轮还会刷新一次护航。
    await page.evaluate(async () => {
      setHidden(true); setHidden(false);
      await booting;
      clearTimeout(pollT);
    });
    await page.waitForFunction(() => S.booted && S.connected && !booting && !enterT);
    release();
    await page.evaluate(() => window.previous);
    await page.waitForFunction(() => !v6LeakRead && !v6CockpitRead && !V6.host.fwLoading && !V6.host.trafficLoading &&
      !V6.host.powerLoading && !V6.host.privacyLoading);
    const result = await page.evaluate(() => ({
      traffic:V6.host.traffic.apps[0].app_name,power:V6.host.power.apps[0].app_name,
      privacy:V6.host.privacy.findings[0].app_name,capacity:V6.lg.capacity,enabled:V6.express.enabled
    }));
    const text = await card.innerText();
    assert.doesNotMatch(await page.locator('#toast-t').innerText(),/未刷新|上次读取失败/);
    console.log('恢复后各接口读取次数',paths.map(p => [p,reads.filter(([name,q]) => name === 'new' && q === p).length]));
    for (const p of paths) assert.equal(reads.filter(([name,q]) => name === 'new' && q === p).length,1,p);
    assert.deepEqual(result,{traffic:'new',power:'new',privacy:'new',capacity:71,enabled:true});
    assert.doesNotMatch(offlineText,/start\.example|恢复放行|清空全部/);
    assert.doesNotMatch(text,/old\.example|start\.example/);
    if (denied) {
      assert.match(text,/没有权限/);
      assert.doesNotMatch(text,/恢复放行|清空全部/);
      phase = 'retry';
      await card.locator('[data-v6-act="host-fw-refresh"]').tap();
      await page.waitForFunction(() => !V6.host.fwLoading && !!V6.host.fwLoadedAt);
      assert.match(await card.innerText(),/retry\.example/);
    } else {
      assert.match(text,/new\.example/);
      const open = () => card.locator('[data-v6-act="host-app-open"]').tap();
      await open();
      await page.locator('#sheet.show #v6-host-sheet-flows').waitFor();
      phase = 'cut';
      await page.evaluate(() => { setHidden(true); setHidden(false); });
      await page.waitForFunction(() => !S.connected && !pollBusy);
      assert.equal(await page.locator('#sheet.show #v6-host-fw-picker').count(),0);
      assert.equal(await page.evaluate(() => V6.host.appSheet.timer),0);
      phase = 'back';
      await page.evaluate(() => { setHidden(true); setHidden(false); });
      await page.waitForFunction(() => S.booted && S.connected && V6.host.fwLoadedAt && !V6.host.fwLoading);
      await open();
      await page.waitForFunction(() => !V6.host.appSheet.loading);
      releaseDetails();
      await page.waitForFunction(() => document.querySelector('#v6-host-sheet-cnt')?.textContent === '0 条连接');
      assert.match(await page.locator('#sheet.show h3').innerText(),/back/);
      console.log('PASS 断线撤下本机应用操作面板，重开同一应用保持当前连接信息');
    }
    assert.deepEqual(errors,[]);
    console.log('PASS 旧会话回执不复用或覆盖'+(denied ? '当前拒绝，手动重读后恢复' : '本次连接的护航、安检与本机数据'));
  } finally { failSync(); release(); releaseDetails(); await page.context().close(); }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    await background(browser);
    await reconnect(browser,false);
    await reconnect(browser,true);
  } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode=1; });
