// node test/js/reports_billing.cjs [webroot]
// 移动端真实编辑、切换与保存，逐次控制写入和套餐回读的先后顺序。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function billing(browser) {
  const config = {billing_day:5,warn_percent:80,plan_sim1_gb:10,plan_sim2_gb:20,
    anchor_sim1_gb:0.125,anchor_sim2_gb:null,use_netstats:'auto'};
  let mode, pause, resume;
  const writes = [];
  const {page,origin,errors,calls} = await panel(browser,'stats',async (url,req) => {
    if (url.pathname === '/api/phone_usage') {
      if (mode === 'unreadable') return {status:503,json:{error:'流量读取失败'}};
      if (mode === 'verifying') await pause;
      return {json:{period:url.searchParams.get('period'),config:{...config},by_sim:[{slot:1},{slot:2}],
        totals:Object.fromEntries(['cellular','wifi','hotspot','local'].map(k => [k,{total:0}]))}};
    }
    if (url.pathname !== '/api/action') return;
    const {action,params} = req.postDataJSON();
    if (action !== 'phone_usage_set') errors.push(action);
    writes.push(params);
    if (mode === 'rejected') return {status:503,json:{error:'写入失败'}};
    if (mode === 'pending') await pause;
    if (mode !== 'unchanged') for (const [key,value] of Object.entries(params)) {
      config[key] = key === 'use_netstats' ? value : value === '-1' ? null : Number(value);
    }
    return {json:{ok:true}};
  });
  const locate = selector => page.locator(selector);
  const send = async (next,selector) => {
    mode = next;
    if (next === 'pending' || next === 'verifying') pause = new Promise(done => { resume = done; });
    const sent = page.waitForRequest(req => new URL(req.url()).pathname === '/api/action');
    await locate(selector).tap();
    await sent;
  };
  const feedback = async pattern => {
    await page.waitForFunction(() => !api.writeInFlight && !puRead && !document.querySelector('#p-stats [aria-busy="true"]'));
    const text = await locate('#toast-t').textContent();
    console.log(writes[writes.length - 1],text);
    assert.match(text,pattern);
  };
  const source = '[data-seg="pu-ns"]', off = source + ' button[data-v="off"]';
  const selected = () => locate(source + ' button.on').getAttribute('data-v');
  const save = '[data-act="pu-save"]', inline = '[data-act="pu-inline-save"]';
  try {
    await page.goto(origin+'/');
    await locate('#pu-bd').waitFor({state:'attached'});
    await locate('[data-key="puset"]').tap();
    await send('rejected',off);
    await feedback(/写入失败/);
    assert.equal(await selected(),'auto');
    await send('unchanged',off);
    await feedback(/不一致/);
    assert.equal(await selected(),'auto');
    const verifying = page.waitForRequest(req => new URL(req.url()).pathname === '/api/phone_usage');
    await send('verifying',off);
    await verifying;
    assert.equal(await selected(),'auto','回读之前不点亮新来源');
    assert.equal(await locate(source).getAttribute('aria-busy'),'true');
    await locate('#pu-warn').fill('75');
    await locate(save).tap();
    resume();
    await feedback(/流量数据来源.*仅 HNC/);
    assert.equal(await selected(),'off');
    assert.equal(await locate('#pu-warn').inputValue(),'75','切换来源不影响未提交字段');
    await locate('#pu-warn').fill('80');
    assert.deepEqual(writes,[{use_netstats:'off'},{use_netstats:'off'},{use_netstats:'off'}]);

    await locate('#pu-bd').fill('11');
    await send('unchanged',save);
    await feedback(/不一致/);
    assert.equal(await locate('#pu-bd').inputValue(),'11');
    await send('pending',save);
    await locate('#pu-bd').fill('17');
    resume();
    await feedback(/已保存套餐设置.*后续修改待保存/);
    assert.equal(await locate('#pu-bd').inputValue(),'17');
    assert.equal(await locate('#pu-bd').evaluate(el => el.defaultValue),'11');
    await send('unreadable',save);
    await feedback(/未能核对|读回未确认/);
    mode = 'retry';
    await locate('#pu-set [data-act="pu-reload"]').tap();
    await locate('#pu-bd').waitFor();
    assert.equal(await locate('#pu-bd').inputValue(),'17');

    await locate('[data-key="fd-sims"]').tap();
    await locate('[data-act="pu-sim-edit"][data-slot="1"]').tap();
    await locate('#pu-in-plan-1').fill('0.0037');
    await send('pending',inline);
    await locate('#pu-in-plan-1').fill('30.25');
    resume();
    await feedback(/已保存卡1.*后续修改待保存/);
    assert.equal(await locate('#pu-in-plan-1').inputValue(),'30.25');
    assert.equal(await locate('#pu-in-plan-1').evaluate(el => el.defaultValue),'0.0037');
    await locate('#pu-in-anc-1').fill('');
    await send('pending',inline);
    await locate('[data-act="pu-sim-edit"][data-slot="2"]').tap();
    await locate('#pu-in-plan-2').fill('31');
    resume();
    await feedback(/已保存卡1/);
    assert.equal(await locate('#pu-in-plan-2').inputValue(),'31');
    await send('accepted',inline);
    await feedback(/已保存卡2/);
    assert.equal(await locate('.pu-sim-editor').count(),0);
    assert.deepEqual(writes.slice(3),[{billing_day:'11'},{billing_day:'11'},{billing_day:'17'},
      {plan_sim1_gb:'0.0037'},{plan_sim1_gb:'30.25',anchor_sim1_gb:'-1'},{plan_sim2_gb:'31'}]);
    // 提交后转到后台，分别挂起写入和回读。可见性恢复时应重新核对或重画最新结果。
    const count = () => calls.filter(p => p === '/api/phone_usage').length;
    const hide = hidden => page.evaluate(value => {
      if (value) Object.defineProperty(document,'hidden',{value:true,configurable:true});
      else delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    },hidden);
    for (const [pending,v] of [['pending','prefer'],['verifying','auto']]) {
      const before = count();
      const read = pending === 'verifying' && page.waitForRequest(req => new URL(req.url()).pathname === '/api/phone_usage');
      await send(pending,source + ' button[data-v="' + v + '"]');
      if (read) await read;
      await hide(true);
      resume();
      await feedback(read ? /流量数据来源/ : /未能核对/);
      assert.equal(count(),before + (read ? 1 : 0));
      await hide(false);
      await page.waitForFunction(value => document.querySelector('[data-seg="pu-ns"] button.on')?.dataset.v === value,v);
      assert.equal(count(),before + 1);
    }
    assert.deepEqual(errors,[]);
  } finally {
    if (resume) resume();
    await page.context().close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await billing(browser); } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode=1;});
