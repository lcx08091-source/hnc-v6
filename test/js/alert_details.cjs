// node test/js/alert_details.cjs [webroot]。离线运行真实面板和写入队列，手动推进自动已读计时器。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser) {
  const {page,origin,errors} = await panel(browser,'devices',async url => {
    if (url.pathname === '/api/alerts') return {json:{ok:true,alerts:[],unread:0}};
  });
  await page.setViewportSize({width:320,height:640});
  await page.goto(origin+'/');
  await page.waitForFunction(() => {
    if (!S.booted || booting || !tickN || pollBusy) return false;
    clearTimeout(pollT);
    stopSlowPolls();
    return true;
  });
  const result = await page.evaluate(async () => {
    const timers = [], posted = [], out = {};
    const schedule = window.setTimeout.bind(window), original = window.req;
    window.setTimeout = function(fn,ms,...args) {
      if (ms === 800) { timers.push(fn); return 0; }
      return schedule(fn,ms,...args);
    };
    const drain = () => new Promise(done => schedule(done,0));
    const mac = '02:00:00:00:00:01';
    let ts = 1700000000;
    const row = (id,kind='watchdog_stall',extra={uid:id}) => ({
      id,kind,extra,mac:kind==='device_quota'||kind.startsWith('app_time') ? mac : '',
      ts:++ts,detail:'记录 '+id,seen:false
    });
    const snapshot = (...rows) => ({ok:true,alerts:rows,unread:rows.filter(a => !a.seen).length});
    const empty = snapshot(), bad = {...empty,error_hint:'读取失败'};
    const text = () => $('#al-body').innerText;
    const headers = () => $$('#al-body [data-alid]').map(el => el.dataset.alid);
    let reply, release, releaseAll, allWrites=0;
    window.req = function(method,url,body,...args) {
      if (method === 'GET' && url === '/api/alerts') return Promise.resolve(reply);
      if (method === 'POST' && url === '/api/action') {
        if (body.action === 'alert_dismiss_all') {
          reply=snapshot(...reply.alerts.map(a=>({...a,seen:true})));
          if (++allWrites===1) return new Promise(done=>{releaseAll=()=>done({ok:true});});
          return Promise.resolve({ok:true});
        }
        if (body.action === 'alert_clear') return Promise.resolve({ok:false,status:'partial',error:'清空未完成'});
        if (body.action !== 'alert_mark_seen') throw Error('非预期写入 '+body.action);
        posted.push(...body.params.ids.split(','));
        return Promise.resolve({ok:true});
      }
      return original(method,url,body,...args);
    };
    const open = async initial => {
      timers.length = posted.length = 0;
      reply = initial;
      await loadAlerts();
      reply = new Promise(done => { release = done; });
      openAlerts();
    };
    const finish = async data => { reply = data; release(data); await drain(); };
    const fire = async () => {
      for (const fn of timers.splice(0)) fn();
      await api._q;
      await drain();
      return posted.splice(0);
    };
    const before = row('before'), during = row('during'), after = row('after');
    await open(snapshot(before));
    await finish(snapshot(during,before));
    reply = snapshot(after,during,before);
    await loadAlerts();
    out.window = await fire();
    await open(empty);
    await finish(snapshot(before));
    out.noInitial = await fire();
    await open(snapshot(before));
    await finish(empty);
    reply = snapshot(before);
    await loadAlerts();
    out.absentAtFirstRead = await fire();
    await open(snapshot(before));
    await finish(snapshot(before));
    S.dpiSession = (S.dpiSession||0)+1;
    out.changed = await fire();
    openAlerts();
    await drain();
    out.priorSession = await fire();

    const quotas = snapshot(
      row('卡1','phone_quota',{slot:1,cycle_start:100}),
      row('卡2','phone_quota',{slot:2,cycle_start:100}),
      row('卡1次月','phone_quota',{slot:1,cycle_start:200}),
      row('应用甲','app_time_warn',{app_id:'a'}),
      row('应用乙','app_time_warn',{app_id:'b'}),
      row('日限额','device_quota',{period:'daily',period_key:'20260920'}),
      row('同日月限额','device_quota',{period:'monthly',period_key:'20260920'}),
      row('次日限额','device_quota',{period:'daily',period_key:'20260921'})
    );
    await open(quotas);
    await finish(quotas);
    out.details = quotas.alerts.filter(a => text().includes(a.detail)).map(a => a.id);
    out.quotaMarks = await fire();

    const grouped = snapshot(row('hidden','watchdog_stall',{uid:42}),row('head','watchdog_stall',{uid:42}));
    await open(grouped);
    await finish(grouped);
    out.collapsed = headers();
    out.groupMarks = await fire();
    const toggle = () => $('#al-body [data-al-group]');
    const checkButton = button => {
      const box = button.getBoundingClientRect();
      if (box.left < 0 || box.right > innerWidth || box.height < 44 || button.scrollWidth > button.clientWidth + 1) {
        throw Error('窄屏按钮不可用 '+button.textContent);
      }
    };
    if (toggle()) {
      checkButton(toggle());
      toggle().click();
      await loadAlerts();
      out.expanded = headers();
      $('[data-alid="hidden"] [data-al="seen"]').click();
      out.manual = await fire();
      toggle().click();
      out.again = headers();
      await open(grouped);
      toggle().click();
      await finish(grouped);
      out.earlyExpansion = await fire();
      const headSeen = snapshot(grouped.alerts[0],{...grouped.alerts[1],seen:true});
      await open(headSeen);
      await finish(headSeen);
      out.hiddenOnly = {label:toggle().textContent, action:!!$('[data-alid="head"] [data-al="seen"]'), marked:await fire()};
    }

    await open(empty);
    out.loading = text();
    await finish(bad);
    out.cold = text();
    checkButton($('#al-retry'));
    reply = snapshot(before);
    if ($('#al-retry')) $('#al-retry').click();
    await drain();
    out.retry = text();
    out.retryMarks = await fire();
    await open(snapshot(before));
    await finish(bad);
    out.cached = text();
    reply = snapshot(after);
    if ($('#al-retry')) $('#al-retry').click();
    await drain();
    out.recovered = text();
    out.cachedMarks = await fire();
    await open(snapshot(before));
    await finish(bad);
    reply = snapshot(before);
    openAlerts();
    await drain();
    out.priorFailure = await fire();
    await open(snapshot(before));
    await finish(snapshot(before));
    reply = bad; await loadAlerts();
    reply = snapshot(before); await loadAlerts();
    out.lateFailure = await fire();
    await open(empty);
    await finish(empty);
    out.empty = text();

    // 第一份已读名单已经保存，回执仍在路上。重复按下后才到的新告警不应被第二次写入清掉。
    await open(snapshot(before));
    await finish(snapshot(before));
    $('#al-all').click();
    await drain();
    $('#al-all').click();
    reply=snapshot(...reply.alerts,after);
    releaseAll();
    await api._q; await drain();
    out.doubleRead={allWrites,unread:$('#bell-n').textContent,enabled:!!$('#al-all:enabled')};
    if ($('#al-all')) $('#al-all').click();
    await api._q; await drain();
    out.nextRead={allWrites,hidden:$('#bell-n').hidden};

    await open(snapshot(before));
    await finish(snapshot(before));
    reply = snapshot(after);
    $('#al-clear').click();
    $('#al-clear-confirm').click();
    await api._q; await drain();
    out.clearFailure = headers();
    out.partial = $('#toast-t').textContent;
    out.clearMarks = await fire();
    return out;
  });
  assert.deepEqual(errors,[]);
  assert.deepEqual(result.window,['before']);
  assert.deepEqual(result.noInitial,[]);
  assert.deepEqual(result.changed,[]);
  assert.deepEqual(result.priorSession,[]);
  assert.deepEqual(result.absentAtFirstRead,[]);
  const expected = ['卡1','卡2','卡1次月','应用甲','应用乙','日限额','同日月限额','次日限额'];
  assert.deepEqual(result.details,expected);
  assert.deepEqual(result.quotaMarks,expected.slice().reverse());
  assert.deepEqual(result.collapsed,['head']);
  assert.deepEqual(result.groupMarks,['head']);
  assert.deepEqual(result.expanded,['head','hidden']);
  assert.deepEqual(result.manual,['hidden']);
  assert.deepEqual(result.again,['head']);
  assert.deepEqual(result.earlyExpansion,['head']);
  assert.match(result.hiddenOnly.label,/1 条未读/);
  assert.equal(result.hiddenOnly.action,false);
  assert.deepEqual(result.hiddenOnly.marked,[]);
  assert.match(result.loading,/正在读取/);
  for (const state of [result.loading,result.cold,result.cached]) assert.doesNotMatch(state,/一切正常/);
  for (const state of [result.cold,result.cached]) assert.match(state,/读取失败[\s\S]*重试/);
  assert.match(result.cached,/上次[\s\S]*记录 before/);
  assert.match(result.retry,/记录 before/);
  assert.match(result.recovered,/记录 after/);
  assert.doesNotMatch(result.recovered,/读取失败|记录 before/);
  assert.deepEqual(result.retryMarks,[]);
  assert.deepEqual(result.cachedMarks,[]);
  assert.deepEqual(result.priorFailure,[]);
  assert.deepEqual(result.lateFailure,[]);
  assert.match(result.empty,/一切正常/);
  assert.deepEqual(result.doubleRead,{allWrites:1,unread:'1',enabled:true});
  assert.deepEqual(result.nextRead,{allWrites:2,hidden:true});
  assert.deepEqual(result.clearFailure,['after']);
  assert.match(result.partial,/部分/);
  assert.deepEqual(result.clearMarks,[]);
  console.log('PASS 首次显示、首次回读、提交时三次核对，双卡与账期、应用和设备周期，折叠与逐条已读，冷读与缓存失败重试，清空失败回读');
}
(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await check(browser); } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
