// node test/js/reports_reconnect.cjs [webroot]
// 重连前后两套可区分的回执。旧回执最后释放，界面仍应显示本次连接的结果。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser) {
  let release, arrived, phase = 'old';
  const gate = new Promise(resolve => { release = resolve; });
  const outstanding = new Promise(resolve => { arrived = resolve; });
  const oldRequests = [];
  const {page,origin,errors} = await panel(browser,'stats',async url => {
    const p = url.pathname;
    if (p === '/api/vector_sync') return phase === 'offline' ? {status:403,json:{error:'连接已中断'}} :
      {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
    if (!['/api/phone_usage','/api/stats','/api/app_usage','/api/discover','/api/alerts'].includes(p)) return;
    const old = phase === 'old';
    if (old) {
      oldRequests.push(p);
      if (oldRequests.length === 6) arrived();
      await gate;
    }
    if (p === '/api/phone_usage') return {json:{period:'cycle',config:{billing_day:old?7:23,warn_percent:80},
      totals:Object.fromEntries(['cellular','wifi','hotspot','local'].map(k=>[k,{total:0}]))}};
    if (p === '/api/stats') {
      assert.equal(url.searchParams.get('range'),'today');
      assert.equal(url.searchParams.get('include'),'week');
      const range = name => ({range:name,data_status:'ok',buckets:[{label:'09',rx:old?300:888,tx:20}]});
      return {json:{...range('today'),included:{week:range('week')}}};
    }
    if (p === '/api/app_usage') return {json:{total_down:old?400:999,by_app:[]}};
    if (p === '/api/discover') return {json:{ok:true,groups:[{id:old?'old':'fresh'}]}};
    if (p === '/api/alerts') return {json:{unread:old?4:2,alerts:[]}};
  });
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && !booting && puRead && statsReads.today && statsReads.week);
    await page.evaluate(() => {
      clearTimeout(pollT);
      window.previous = Promise.all([statsReads.today.promise,statsReads.week.promise,puRead.promise,
        loadAppUsage(1,true),loadDisc(),loadAlerts()]);
    });
    // 等待拦截器收到全部旧请求。浏览器的 request 事件可能先于路由回调。
    let timer;
    try {
      await Promise.race([outstanding,new Promise((_,fail) => {
        timer = setTimeout(() => fail(Error('未收到预期的初始请求 '+oldRequests)),7000);
      })]);
    } finally { clearTimeout(timer); }
    assert.deepEqual(oldRequests.sort(),['/api/alerts','/api/alerts','/api/app_usage','/api/discover',
      '/api/phone_usage','/api/stats']);
    phase = 'offline';
    await page.evaluate(() => boot(true));
    assert.equal(await page.evaluate(() => S.connected),false);
    phase = 'fresh';
    await page.evaluate(async () => {
      await boot(false);
      window.currentUsage = loadAppUsage(1);
      await Promise.all([loadDisc(),loadAlerts()]);
    });
    release();
    await page.evaluate(() => Promise.all([window.previous,window.currentUsage]));
    await page.waitForFunction(() => !puRead && !statsReads.today && !statsReads.week &&
      !usageWindowReads['/api/app_usage/1']);
    const result = await page.evaluate(() => ({
      day:S.puCfg.billing_day, visible:document.querySelector('#pu-bd').value,
      today:S.stats.today[0].rx,week:S.stats.week[0].rx,app:S.appUsage[1].d.total_down,
      group:S.disc.groups[0].id,bell:document.querySelector('#bell-n').textContent
    }));
    console.log('重连后释放旧响应',result);
    assert.deepEqual(result,{day:23,visible:'23',today:888,week:888,app:999,group:'fresh',bell:'2'});
    assert.deepEqual(errors,[]);
  } finally {
    release();
    await page.context().close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await check(browser); } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode=1;});
