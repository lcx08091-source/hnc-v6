// node test/js/alert_clear650.cjs [webroot]
// Chromium 只读取离线夹具，延迟写入回执以检查关闭、重绘和重复操作。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser) {
  const writes = [];
  let respond;
  let list = Array.from({length:65}, (_,i) => ({
    id:'a'+i, kind:'watchdog_stall', detail:'记录'+i, seen:true, ts:1700000000+i, extra:{uid:10001 + Math.max(i,1)}
  }));
  const {page,origin,errors} = await panel(browser,'devices',async (url,req) => {
    if (url.pathname === '/api/alerts') {
      return {json:{ok:true,alerts:list,unread:list.filter(a => !a.seen).length}};
    }
    if (url.pathname === '/api/action') {
      writes.push(req.postDataJSON());
      return new Promise(resolve => { respond = resolve; });
    }
  });
  const focus = () => page.evaluate(() => document.activeElement.id);
  const tap = selector => page.locator(selector).tap();
  const open = async () => {
    await page.locator('#bell').focus();
    await page.keyboard.press('Enter');
    await page.locator('#sheet.show #al-clear').waitFor();
  };
  const ask = async () => {
    await tap('#al-clear');
    assert.equal(await page.locator('#sheet.show #al-clear-confirm').count(),1,'首按须在告警面板内确认');
    assert.equal(await focus(),'al-clear-cancel');
  };
  const submit = async () => {
    const n = writes.length;
    const sent = page.waitForRequest(req => new URL(req.url()).pathname === '/api/action');
    await page.evaluate(() => {
      const confirm = $('#al-clear-confirm');
      confirm.focus();
      confirm.click();
      confirm.click();
      renderAlertsSheet(true);
      $('#al-clear').click();
    });
    await sent;
    assert.equal(await page.locator('#al-clear[aria-busy="true"]:disabled').count(),1);
    assert.equal(writes.length,n+1);
    assert.deepEqual(writes[n],{action:'alert_clear',params:{}});
  };
  const finish = async (ok = true) => {
    assert.ok(respond);
    respond(ok ? {json:{ok:true}} : {status:503,json:{ok:false,error:'清空失败'}});
    respond = null;
    await page.evaluate(() => api._q);
    await page.waitForFunction(() => !api.writeInFlight && !api.queuedActions);
  };
  await page.setViewportSize({width:320,height:640});
  await page.goto(origin+'/');
  await page.waitForFunction(() => S.booted && !booting && S.alerts.list.length === 65);
  await open();
  assert.equal(await page.locator('#sheet [data-alid]').count(),60);
  await page.evaluate(() => { sheetBodyEl().scrollTop = 108; });
  await ask();
  const scope = await page.locator('#al-clear-scope').innerText();
  for (const term of ['全部告警','已读','未读','折叠','未显示','无法恢复','告警设置','系统更新提醒']) {
    assert.ok(scope.includes(term),term);
  }
  for (const [width,height] of [[320,640],[390,844],[640,320]]) {
    await page.setViewportSize({width,height});
    const fit = await page.evaluate(() => $$('#al-clear-scope,#al-clear-cancel,#al-clear-confirm').every(el => {
      const r = el.getBoundingClientRect();
      return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight &&
        el.scrollWidth <= el.clientWidth + 1 && (el.tagName !== 'BUTTON' || r.height >= 44);
    }));
    assert.equal(fit,true,'窄屏可见且不溢出 '+width);
  }
  await page.setViewportSize({width:320,height:640});
  await page.evaluate(() => {
    window.previousConfirm = $('#al-clear-confirm');
    window.firstRow = $('[data-alid="a64"]');
    previousConfirm.focus();
    window.originalScroll = sheetBodyEl().scrollTop;
  });
  list[63].ts = list[64].ts + 1;
  list[64].detail = '后台新内容';
  await page.evaluate(() => loadAlerts());
  assert.ok(await page.evaluate(() => previousConfirm === document.activeElement && originalScroll === sheetBodyEl().scrollTop));
  assert.ok(await page.evaluate(() => firstRow === $('[data-alid="a64"]')),'顺序变化后原告警保留自己的节点');
  assert.match(await page.locator('#sheet').innerText(),/后台新内容/);
  await tap('#al-clear-cancel');
  assert.equal(await focus(),'al-clear');
  await page.evaluate(() => { previousConfirm.click(); });
  // 已读状态可能改变底部按钮数。第二次落在原位置的点按不能变成确认。
  const separate = await page.evaluate(() => {
    const original = S.alerts;
    const result = [0,1].map(unread => {
      S.alerts = {unread,list:original.list.map((a,i) => i ? a : {...a,seen:!unread})};
      renderAlertsSheet(true);
      const trigger = $('#al-clear').getBoundingClientRect();
      $('#al-clear').click();
      const ok = $('#al-clear-confirm').getBoundingClientRect();
      $('#al-clear-cancel').click();
      return ok.right <= trigger.left;
    });
    S.alerts = original;
    renderAlertsSheet(true);
    return result;
  });
  assert.deepEqual(separate,[true,true],'连按清空告警的位置不会点到确认');
  await ask();
  await page.keyboard.press('Enter');
  assert.equal(await focus(),'al-clear','连按回车时默认取消');
  await ask();
  await page.keyboard.press('Escape');
  assert.equal(await focus(),'al-clear');
  assert.equal(await page.locator('#sheet.show #al-clear-confirm').count(),0);
  await page.keyboard.press('Escape');
  assert.equal(await focus(),'bell');
  assert.deepEqual(writes,[],'取消和已失效的按钮均不得写入');

  await open();
  await ask();
  await submit();
  await finish(false);
  await page.waitForFunction(() => !$('#al-clear').disabled);
  assert.equal(await focus(),'al-clear');
  assert.match(await page.locator('#toast-t').textContent(),/清空失败/);
  assert.equal(await page.evaluate(() => S.alerts.list.length),65);

  await ask();
  await submit();
  await tap('#sheet [data-close]');
  assert.equal(await focus(),'bell');
  await open();
  assert.equal(await page.locator('#al-clear').isDisabled(),true,'未收到回执时重新打开仍需防重复提交');
  await tap('#sheet [data-close]');
  const refresh = page.waitForResponse(r => new URL(r.url()).pathname === '/api/alerts');
  list = [];
  await finish();
  await refresh;
  await page.waitForFunction(() => S.alerts.list.length === 0);
  await page.evaluate(() => renderAlertsSheet(true));
  assert.equal(await page.locator('#sheet.show').count(),0);
  assert.equal(await focus(),'bell');

  list = [{id:'later',kind:'watchdog_stall',detail:'新告警',seen:true,ts:1700000100}];
  await page.evaluate(() => loadAlerts());
  await open();
  await ask();
  await page.evaluate(() => invalidateDpiSession('断开后重新连接'));
  await tap('#al-clear-confirm');
  assert.equal(writes.length,2,'换代后不能沿用之前的确认');
  assert.equal(await focus(),'al-clear');
  await ask();
  await submit();
  await page.evaluate(() => invalidateDpiSession('断开后重新连接'));
  await finish();
  await page.waitForFunction(() => !$('#al-clear').disabled);
  assert.equal(await page.evaluate(() => S.alerts.list[0].id),'later','旧连接的成功回执不能清空本次数据');
  await ask();
  await submit();
  list = [{id:'another',kind:'watchdog_stall',detail:'清空后产生的告警',seen:true,ts:1700000120}];
  await finish();
  await page.waitForFunction(() => S.alerts.list[0]?.id === 'another');
  assert.match(await page.locator('#sheet.show').innerText(),/清空后产生的告警/);
  assert.equal(await focus(),'al-close','成功后保留面板内的安全焦点');
  await ask();
  await submit();
  await page.evaluate(() => {
    sheet('<h3>其他面板</h3><button id="other">当前按钮</button>',{kind:'other'});
    $('#other').focus();
  });
  list = [];
  await finish();
  await page.waitForFunction(() => S.alerts.list.length === 0);
  assert.equal(await focus(),'other');
  assert.equal(await page.locator('#sheet.show').getAttribute('data-kind'),'other');
  assert.equal(writes.length,5);
  assert.deepEqual(errors,[]);
  console.log('PASS 清空范围、取消与焦点、窄屏、异步重绘、重复提交防护、失败重试、关闭后回执与其他面板');
}

async function checkActions(browser) {
  const mac = '02:ab:cd:00:00:01', id = 'new-device', writes = [];
  const alert = {mac,id,kind:'unknown_device',detail:'客厅',seen:false,ts:1700000020};
  let fail = '', blocked = false;
  const {page,origin,errors} = await panel(browser,'devices',async (url,req) => {
    if (url.pathname === '/api/alerts') return {json:{ok:true,alerts:[alert],unread:alert.seen ? 0 : 1}};
    if (url.pathname === '/api/devices' && blocked) return {json:{devices_available:true,rules_available:true,
      devices:[{mac,status:'blocked',online:false}],hotspot_active:false}};
    if (url.pathname === '/api/action') {
      const data = req.postDataJSON();
      writes.push(data);
      if (data.action === fail) return {status:429,json:{ok:false,error:'稍后重试'}};
      if (data.action === 'bl_add') {
        blocked = true;
        return {json:{ok:true,status:'verified',steps:{rules:'verified',v4_block:'verified',v6_block:'not_applicable'}}};
      }
      if (data.action === 'alert_mark_seen') alert.seen = true;
      return {json:{ok:true}};
    }
  });
  await page.goto(origin+'/');
  await page.waitForFunction(() => S.booted && !booting && S.alerts.list.length === 1);
  const checkWrites = expected => assert.deepEqual(writes.splice(0), expected);
  const known = {action:'alert_mark_known',params:{mac}};
  const seen = {action:'alert_mark_seen',params:{ids:id}};
  const rename = name => ({action:'device_rename',params:{mac,name}});
  const toast = () => page.locator('#toast-t').textContent();
  const settle = async () => {
    await page.waitForFunction(mac => !SM.closing && !S.busy[mac] && !api.writeInFlight && !api.queuedActions, mac);
    await page.evaluate(() => api._q);
  };
  const edit = async value => {
    await page.evaluate(value => {
      renderAlertsSheet(false);
      $('[data-al="rename"]').click();
      if (!$('#sheet').textContent.includes('认识的设备')) throw Error('起名前应告知确认效果');
      if (value == null) $('#sheet [data-close]').click();
      else { $('#rn').value = value; $('#rn-ok').click(); }
    }, value);
    await settle();
  };
  await edit(null);
  checkWrites([]);
  await page.evaluate(() => {
    renderAlertsSheet(false);
    $('[data-al="rename"]').click();
    $('#rn').value = '重连前的备注';
    invalidateDpiSession('断开后重新连接');
    $('#rn-ok').click();
  });
  assert.match(await toast(),/连接已变化/);
  await page.locator('#sheet [data-close]').tap();
  await settle();
  checkWrites([]);
  await edit('   ');
  checkWrites([rename('')]);
  fail = 'device_rename';
  await edit('新设备');
  checkWrites([rename('新设备')]);
  fail = 'alert_mark_known';
  await edit(' 新设备 ');
  checkWrites([rename('新设备'),known]);
  assert.match(await toast(),/备注已保存，认识状态未确认/);
  await page.evaluate(() => { openAlerts(); $('[data-al="known"]').click(); });
  await settle();
  await page.waitForTimeout(950);
  checkWrites([known]);
  assert.match(await toast(),/认识状态未确认/);
  fail = 'alert_mark_seen';
  await page.evaluate(() => $('[data-al="seen"]').click());
  await settle();
  checkWrites([seen]);
  assert.match(await toast(),/已读未确认/);
  await page.evaluate(() => $('[data-al="known"]').click());
  await settle();
  checkWrites([known,seen]);
  assert.match(await toast(),/已记为认识的设备，已读未确认/);
  fail = '';
  await edit(' 电视 ');
  await page.waitForFunction(() => S.alerts.unread === 0);
  checkWrites([rename('电视'),known,seen]);
  alert.seen = false;
  await page.evaluate(async () => {
    await loadAlerts();
    renderAlertsSheet(false);
    $('[data-al="block"]').click();
  });
  await page.waitForFunction(() => S.alerts.unread === 0);
  checkWrites([{action:'bl_add',params:{mac}},seen]);
  assert.deepEqual(errors,[]);
  await page.close();
  console.log('PASS 告警起名取消、重连、空备注、写入失败、认识与已读先后顺序、封锁保持陌生');
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await check(browser); await checkActions(browser); } finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
