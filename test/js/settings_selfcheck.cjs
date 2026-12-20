// node test/js/settings_selfcheck.cjs [webroot]
// 只拦截报告数据，真实打开设置页的自检弹层并使用自检按钮。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

function report(title,n) {
  return {available:true,running:false,generated_at:1700000000+n,duration_ms:50,
    sections:[{id:'system',title,items:[{id:'model',label:'机型',status:'ok',value:'示例'}]}],
    summary:{ok:1,warn:0,fail:0,info:0}};
}

async function check(browser) {
  let offline = false, delayGet = false, delayPost = false, releaseGet, releasePost;
  const gate = new Promise(resolve => { releaseGet = resolve; });
  const post = new Promise(resolve => { releasePost = resolve; });
  let current = report('初始报告',1), next = report('本次报告',2), writes = 0;
  const {page,origin,errors} = await panel(browser,'settings',async (url,req) => {
    if (url.pathname === '/api/vector_sync') return offline ? {status:403,json:{error:'连接已中断'}} :
      {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
    if (url.pathname === '/api/selfcheck') {
      const json = current;
      if (delayGet) await gate;
      return {json};
    }
    if (url.pathname === '/api/action') {
      if (req.postDataJSON().action !== 'selfcheck_run') errors.push('意外写入');
      ++writes;
      if (delayPost) await post;
      // 后端写回的是报告本身，available 和 running 只出现在缓存读取中。
      const {available,running,...detail} = next;
      return {json:{ok:true,detail:JSON.stringify(detail)}};
    }
  });
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && !booting && !!S.sc);
    const button = page.locator('#sheet.show [data-act="sc-run"]');
    const summary = () => page.locator('#toast-t').textContent();
    const idle = () => page.locator('#sheet.show [data-act="sc-run"]:enabled').waitFor();
    const run = async () => {
      const sent = page.waitForRequest(req => new URL(req.url()).pathname === '/api/action');
      await button.tap();
      await sent;
    };
    delayGet = true;
    await page.evaluate(() => {
      const get = api.get;
      api.get = function (path) {
        const task = get.apply(this,arguments);
        if (path === '/api/selfcheck') window.lastGet = task;
        return task;
      };
      HNCSettingsPanel.scSheet();
    });
    await run();
    await idle();
    assert.match(await summary(),/自检完成.*正常 1/);
    assert.match(await page.locator('#sc-body').textContent(),/本次报告/);
    delayGet = false;
    releaseGet();
    await page.evaluate(() => lastGet);
    const title = await page.evaluate(() => S.sc.sections[0].title);
    next = {};
    await run();
    await idle();
    const malformed = await summary();
    console.log('迟到的旧报告返回后',title,'缺失报告时',malformed);
    assert.equal(title,'本次报告');
    assert.match(malformed,/报告.*不完整/);
    next = report('摘要错误',3);
    next.summary.fail = 2;
    await run();
    await idle();
    assert.match(await summary(),/报告.*不完整/);
    assert.match(await page.locator('#sc-body').textContent(),/本次报告/);
    delayPost = true;
    next = report('上次连接的报告',4);
    await run();
    offline = true;
    await page.evaluate(() => { clearTimeout(pollT); return boot(true); });
    assert.equal(await page.evaluate(() => S.connected),false);
    current = report('重连后的报告',5);
    offline = false;
    await page.evaluate(() => boot(false));
    await page.waitForFunction(() => S.sc?.generated_at === 1700000005);
    await idle();
    releasePost();
    await page.waitForFunction(() => !api.queuedActions);
    assert.match(await page.locator('#sc-body').textContent(),/重连后的报告/);
    assert.equal(await page.evaluate(() => S.sc.sections[0].title),'重连后的报告');
    current = {...report('损坏的缓存',6),sections:[null]};
    await page.evaluate(() => HNCSettingsPanel.loadSelfcheck());
    assert.match(await page.locator('#sc-body').textContent(),/报告.*不完整/);
    delayPost = false;
    next = report('真实异常',7);
    next.sections[0].items[0].status = 'fail';
    next.summary = {ok:0,warn:0,fail:1,info:0};
    await run();
    await idle();
    assert.match(await summary(),/自检完成.*失败 1/);
    assert.match(await page.locator('#sc-body').textContent(),/真实异常/);
    assert.equal(writes,5);
    assert.deepEqual(errors,[]);
    console.log('通过 · 自检完成、落后读取、报告缺失、摘要不符和服务切换后旧结果');
  } finally {
    releaseGet(); releasePost();
    await page.context().close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await check(browser); } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode=1;});
