// node test/js/signal_refresh.cjs [webroot]
// 仅挂起信号采样，手动递送指定请求。断线和重连仍经过实际的启动与 HTTP 读取链路。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser) {
  let offline = false;
  const {page,origin,errors} = await panel(browser,'devices',async url => {
    if (url.pathname === '/api/vector_sync') return offline ? {status:403,json:{error:'连接已中断'}} :
      {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
  });
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && !booting && !pollBusy);
    await page.evaluate(() => {
      const get = api.get;
      const t = Math.floor(Date.now()/1000);
      window.sample = n => ({available:true,mode:'cellular',rsrp_dbm:-90+n,updated_at:t+n});
      window.received = () => S.signal && S.signal.updated_at - t;
      window.samples = [];
      api.get = function (url,params) {
        if (url !== '/api/signal') return get.apply(this,arguments);
        if (params.refresh !== 1 || document.hidden || !S.connected || !isSignalSheetOpen()) throw Error('意外的自动采样');
        return new Promise((resolve,reject) => samples.push({resolve,reject}));
      };
      window.hiddenPage = hidden => {
        if (hidden) Object.defineProperty(document,'hidden',{value:true,configurable:true});
        else delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
      };
      applyLive({...S.live,signal:sample(0)});
    });
    const open = () => page.locator('#sig-pill').tap();
    const refresh = () => page.locator('#sig-refresh-btn').tap();
    const close = async () => {
      await page.locator('#sheet.show [data-close]').tap();
      await page.locator('#sheet.show, #sheet.closing').waitFor({state:'detached'});
      assert(await page.evaluate(() => !_sigPollT && !_sigPollBusy));
    };
    const deliver = (id,n) => page.evaluate(([i,k]) => { samples[i].resolve(sample(k)); },[id,n]);
    await open();
    await refresh();
    assert.equal(await page.evaluate(() => samples.length),2);
    await deliver(1,2);
    await page.locator('#toast-t').filter({hasText:'已收到新信号采样'}).waitFor();
    await deliver(0,1);
    assert.equal(await page.evaluate(() => received()),2,'迟到的自动采样不能覆盖手动刷新');
    assert.equal(await page.evaluate(() => {
      applyLive({...S.live,signal:sample(1)});
      return received();
    }),2,'汇总快照也不能使信号时间倒退');
    console.log('通过 · 慢自动采样、手动刷新和旧汇总快照');

    await page.evaluate(() => {
      tickSignalSheetPoll();
      hiddenPage(true);
      tickSignalSheetPoll();
    });
    assert(await page.evaluate(() => !_sigPollT && !_sigPollBusy && samples.length === 3));
    await page.evaluate(() => hiddenPage(false));
    await deliver(2,7);
    assert.deepEqual(await page.evaluate(() => {
      tickSignalSheetPoll();
      return [samples.length,!!_sigPollBusy,received()];
    }),[4,true,2],'旧请求不得释放恢复前台后的读取锁');
    await deliver(3,3);
    assert.equal(await page.evaluate(() => received()),3);
    await refresh();
    await close();
    await open();
    await page.evaluate(() => { samples[4].reject(Error('上一张面板的错误')); });
    assert.doesNotMatch(await page.locator('#toast-t').textContent(),/上一张面板/);
    await deliver(5,4);
    assert.equal(await page.evaluate(() => received()),4);
    console.log('通过 · 前后台恢复、关闭后重开、迟到错误不打断新面板');

    await page.evaluate(() => { tickSignalSheetPoll(); clearTimeout(pollT); });
    offline = true;
    await page.evaluate(() => boot(true));
    assert(await page.evaluate(() => !S.connected && !_sigPollT && !_sigPollBusy && !S.signal));
    offline = false;
    await page.evaluate(() => boot(false));
    assert(await page.evaluate(() => S.connected && !!_sigPollT && !!_sigPollBusy && samples.length === 8));
    await deliver(6,10);
    assert(await page.evaluate(() => !S.signal && !!_sigPollBusy));
    await deliver(7,1);
    assert.equal(await page.evaluate(() => received()),1,'新的服务会话可以从较早的时间戳重新采样');
    await page.evaluate(() => {
      tickSignalSheetPoll();
      samples[8].resolve({...sample(2),available:false,reason_cn:'当前无上游信号'});
    });
    await page.locator('#sheet.show .sg-wait').filter({hasText:'当前无上游信号'}).waitFor();
    await close();
    assert.deepEqual(errors,[]);
    console.log('通过 · 403 断开、恢复轮询、新会话及有效的无信号回执');
  } finally { await page.context().close(); }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await check(browser); } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode = 1;});
