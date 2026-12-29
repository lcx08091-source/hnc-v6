// node test/js/host_poll650.cjs [webroot]
// 离线加载实际页面。接管 2.5 秒定时器，按指定顺序触发回调并核对真实请求。
'use strict';
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const panel = require('./reports_http.cjs');

const traffic = '/api/local_apps/traffic', flows = '/api/v6/scalpel/flows';
function trackTimers() {
  const start = window.setInterval, stop = window.clearInterval;
  let seq = 0;
  window.timers = new Map();
  window.setInterval = function (fn, ms) {
    if (ms !== 2500) return start.apply(this, arguments);
    timers.set(--seq, fn);
    return seq;
  };
  window.clearInterval = function (id) {
    if (!timers.delete(id)) stop(id);
  };
  window.setHidden = hidden => {
    if (hidden) Object.defineProperty(document, 'hidden', {value:true, configurable:true});
    else delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  };
}

async function exercise(browser) {
  const reads = [], scopes = [];
  let cut = false;
  const {page,origin,errors} = await panel(browser, 'vector', async url => {
    const p = url.pathname;
    if (p === '/api/vector_sync') {
      if (cut) return {status:403,json:{error:'连接已断开'}};
      return {json:{live:{hotspot_active:false, rx_bps:0, tx_bps:0}}};
    }
    if (p === traffic || p === flows) reads.push(p);
    if (p === flows) {
      const scope = url.searchParams.get('scope');
      scopes.push([scope,url.searchParams.get('uid')]);
      return {json:{ok:true,scope,readable:true,host_uid_readable:true,flows:[]}};
    }
    if (p === traffic || p === '/api/local_apps/power') return {json:{ok:true,available:true,apps:[]}};
    if (p === '/api/local_apps/privacy_audit') return {json:{ok:true,available:true,findings:[]}};
    if (p === '/api/local_apps/firewall') return {json:{ok:true,config_available:true,uid_rules:[],blocked_domains:[]}};
  });
  // 护航总览也读取连接列表。先等主轮询结束，再在同一任务中停下它，单独触发受测定时器。
  const idle = () => page.waitForFunction(() => {
    if (V6.host.trafficLoading || V6.host.appSheet.loading || enterT || pollBusy || v6CockpitRead) return false;
    clearTimeout(pollT);
    return true;
  });
  const check = async (list,detail = false) => {
    const active = await page.evaluate(() => {
      const h = V6.host;
      const running = id => id === 0 ? false : timers.has(id) || '无效句柄';
      return {list:running(h.pollTimer), detail:running(h.appSheet.timer), count:timers.size};
    });
    assert.deepEqual(active,{list,detail,count:Number(list)+Number(detail)},'列表、详情定时器的句柄和实例数');
  };
  const mode = async value => {
    await page.locator('[data-seg="v6-host-mode"] [data-v="'+value+'"]').tap();
    await idle();
  };
  const tick = async expected => {
    await idle();
    const before = reads.length;
    await page.evaluate(() => {
      v6OnPollTick(1);
      // 一次读取完成之前的后续定时回调应合并。
      for (let i = 0; i < 4; ++i) timers.forEach(run => run());
    });
    await idle();
    assert.deepEqual(reads.slice(before),expected);
  };
  await page.addInitScript(trackTimers);
  await page.setViewportSize({width:320,height:680});
  await page.goto(origin+'/');
  await page.waitForFunction(() => S.booted && S.connected && vectorReady && !booting);
  await check(false);
  await page.locator('[data-seg="v6-tab"] [data-v="host"]').tap();
  await idle();
  await check(true);
  await tick([traffic]);
  await page.evaluate(() => { window.staleTick = timers.get(V6.host.pollTimer); });
  await mode('power');
  await check(false);
  await tick([]);
  const before = reads.length;
  await page.locator('[data-v6-act="host-refresh-all"]').tap();
  await idle();
  assert.deepEqual(reads.slice(before),[traffic],'静态页手动刷新仍读取流量');
  await mode('firewall');
  await check(false);
  await page.evaluate(() => v6OpenHostAppSheet(10123,'example.app','测试应用',false));
  await idle();
  await check(false,true);
  await tick([flows]);
  await page.evaluate(() => setHidden(true));
  await check(false);
  await page.evaluate(() => setHidden(false));
  await idle();
  await check(false,true);
  await page.evaluate(() => closeSheet(0));
  await check(false);
  await mode('traffic');
  await check(true);
  const resuming = reads.length;
  await page.evaluate(() => { staleTick(); v6OnPollTick(1); v6SyncHostPollTimer(); });
  await idle();
  assert.equal(reads.length,resuming,'被清理的旧回调不能抢用新定时器');
  await tick([traffic]);
  await page.evaluate(() => setHidden(true));
  await check(false);
  await tick([]);
  const hiddenReads = reads.length;
  await page.evaluate(() => openV6Subtab('host','live'));
  await idle();
  assert.equal(reads.length,hiddenReads,'隐藏期间收到子页跳转要等前台再读');
  await check(false);
  await page.evaluate(() => { setHidden(false); setHidden(false); });
  await idle();
  await check(true);
  await page.evaluate(() => go('devices'));
  await check(false);
  await page.evaluate(() => go('vector'));
  await idle();
  await check(true);
  await page.evaluate(() => openV6Subtab('escort'));
  await check(false);
  await page.evaluate(() => openV6Subtab('host','live'));
  await idle();
  await check(true);

  cut = true;
  await page.evaluate(() => schedulePoll(0));
  await page.waitForFunction(() => !S.connected && !booting && !pollBusy);
  await check(false);
  cut = false;
  await page.evaluate(async () => { setHidden(true); setHidden(false); await booting; });
  await page.waitForFunction(() => S.connected && S.booted);
  await idle();
  await check(true);
  await tick([traffic]);
  await mode('power');
  await page.evaluate(() => { setHidden(true); setHidden(false); });
  await idle();
  await check(false);
  await tick([]);
  assert.ok(scopes.some(([scope]) => scope === 'all'));
  assert.ok(scopes.some(([scope]) => scope === 'host'));
  for (const [scope,uid] of scopes) {
    assert.ok(scope === 'all' || scope === 'host');
    assert.equal(uid,scope === 'all' ? null : '10123');
  }
  assert.deepEqual(errors,[]);
  console.log('PASS 本机流量按需停表，跨页、前后台、重连单份恢复，静态页详情与手动刷新独立');
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await exercise(browser); } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
