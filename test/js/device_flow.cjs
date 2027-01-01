// 用法：NODE_PATH=... CHROMIUM_PATH=... node ./test/js/device_flow.cjs [预览 HTML]
// 只连接拦截的预览页面。真实页面事件、表单、请求序列化和回显，设备与 HTTP 回包由测试提供。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');

async function check(page, preview) {
  const base = 'http://hnc.invalid';
  const issues = [], posts = [];
  const ok = { ok: true, status: 'applied', steps: { down: 'applied', up: 'applied' } };
  let answer = () => ok, devicesReply, flowReply, firewallReply, deviceReads = 0;
  const cuts = [];
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(String(e)));
  await page.route('**/*', async route => {
    const req = route.request();
    if (req.url() === base + '/') return route.fulfill({ path: preview, contentType: 'text/html; charset=utf-8' });
    if (req.url() === base + '/api/local_apps/firewall' && firewallReply) {
      assert.equal(req.method(), 'GET');
      return route.fulfill({ json: firewallReply });
    }
    if ([base + '/api/devices', base + '/api/live?devices=1'].includes(req.url()) && devicesReply) {
      deviceReads++;
      assert.equal(req.method(), 'GET');
      const json = req.url().includes('/api/live?') ? { hotspot_active: true, rx_bps: 0, app_controls_available: true, ...devicesReply } : devicesReply;
      return route.fulfill({ json });
    }
    if (req.url().startsWith(base + '/api/v6/scalpel/flows?') && flowReply) {
      assert.equal(req.method(), 'GET');
      const query = new URL(req.url()).searchParams;
      assert.equal(query.get('scope'), 'hotspot');
      assert.equal(query.get('mac'), observed.mac);
      assert.equal(query.get('ip'), observed.ip);
      return route.fulfill({ json: flowReply });
    }
    if (req.url() === base + '/api/v6/scalpel/cut') {
      assert.equal(req.method(), 'POST');
      assert.equal(req.headers()['x-hnc-csrf'], '1');
      cuts.push(req.postDataJSON());
      return route.fulfill({ json: { ok: false, error: '未清理' } });
    }
    if (req.url() !== base + '/api/action') return route.abort();
    const body = req.postDataJSON();
    posts.push(body);
    assert.equal(req.method(), 'POST');
    assert.equal(req.headers()['x-hnc-csrf'], '1');
    const { http = 200, ...json } = await answer(body, posts.length - 1);
    if (http === 0) return route.abort('failed');
    return route.fulfill({ status: http, json });
  });
  await page.addInitScript(() => { window.testFetch = window.fetch.bind(window); });
  await page.goto(base + '/');
  await page.locator('#dev-list .dev').first().waitFor();
  // 预览已经画出首屏时再启动一次聚合读，验证在途响应完全结束后才能安装夹具。
  await page.waitForFunction(() => {
    if (!S.booted || booting || tickN < 1 || pollBusy) return false;
    pollOnce();
    return pollBusy;
  });
  await pausePreview(page);
  const devs = await page.evaluate(async () => {
    await api._q;
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离的预览页面');
    const local = req;
    window.fetch = window.testFetch;
    window.req = function (method, url, data, options) {
      if (url === '/api/action') return fetchReq(method, url, data, options);
      return local(...arguments);
    };
    // 保留点击前的设备快照，使后续读取独立于正在模拟的执行器状态。
    window.testLoadDevices = loadDevices;
    window.loadDevices = async () => S.devices;
    window.testToasts = [];
    const show = toast, undo = undoToast;
    window.toast = function (msg, tone) { testToasts.push([msg, tone]); return show(...arguments); };
    window.undoToast = function (msg, fn, opt) {
      testToasts.push([msg, opt && opt.kind]);
      window.testUndo = fn;
      return undo(...arguments);
    };
    window.testDevices = S.devices.filter(d => !d.sim && d.online && !d.blocked).slice(0, 2).map(d => ({
      ...d, sqm: false, appQos: false, hasDelay: false, delay: 0, jitter: 0, loss: 0,
      limitOn: false, down: 0, up: 0, limitMode: '', delayMode: '', eff: null
    }));
    return testDevices.map(d => ({ name: d.name, mac: d.mac }));
  });
  assert.equal(devs.length, 2);
  const setup = async ({ caps = {}, dev = {}, tpl = {}, batch = false, connection = false } = {}) => {
    answer = () => ok;
    posts.length = 0;
    await page.evaluate(({ caps, dev, tpl, batch, connection }) => {
      clearTimeout(pollT); stopSlowPolls(); dismissUndo(true);
      S.page = 'devices'; S.open = {}; S.batch = batch; S.devTab = {}; S.filter = 'all'; S.q = '';
      S.caps = { tc_htb: true, tc_netem: true, uplink_supported: true, uplink_police_supported: true, ...caps };
      S.devices = testDevices.map(d => ({ ...d, ...dev }));
      if (connection) { S.open[testDevices[0].mac] = true; S.devTab[testDevices[0].mac] = 'conn'; }
      S.picked = {}; S.appLimits = [];
      if (batch) S.devices.forEach(d => { S.picked[d.mac] = true; });
      S.templates = [{ name: '联测', down: 10, up: 4, delay: 101, jitter: 10, loss: 1.25, ...tpl }];
      document.querySelector('#p-devices').replaceChildren();
      renderDevices(false);
      window.testUndo = null;
      testToasts.length = 0;
    }, { caps, dev, tpl, batch, connection });
  };
  const card = i => page.locator('#dev-list [data-dev="' + devs[i].mac + '"]');
  const field = f => card(0).locator('[data-f="' + f + '"]');
  const tap = async elem => {
    await elem.evaluate(async el => {
      // 展开时控件会继续向下移动，过早居中会让底栏截获点击。只等上层实际展开结束。
      if (!el.closest('.dev .fold')) return el.scrollIntoView({ block: 'center', behavior: 'instant' });
      const transitions = [];
      for (let p = el.parentElement; p; p = p.parentElement) {
        if (p.matches('.fold,.fold-in')) transitions.push(...p.getAnimations()
          .filter(a => ['grid-template-rows', 'transform', 'opacity'].includes(a.transitionProperty))
          .map(a => a.finished.catch(() => {})));
      }
      await Promise.all(transitions);
      el.scrollIntoView({ block: 'center', behavior: 'instant' });
      await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
      const r = el.getBoundingClientRect(), hit = document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2);
      if (!el.contains(hit)) throw new Error('折叠内控件被遮挡 ' + el.outerHTML.slice(0, 90) + ' ← ' + hit?.outerHTML.slice(0, 90));
    });
    await elem.click();
  };
  const open = (i = 0) => tap(card(i).locator('.dev-h'));
  const action = op => tap(card(0).locator('[data-act="' + op + '"]'));
  const delayInputs = () => tap(card(0).locator('[data-key^="dly-"]'));
  const template = async (batch = false, refresh = false) => {
    if (batch) await tap(page.locator('[data-act="b-tpl"]'));
    else await action('tpl');
    const first = page.locator('#sheet [data-tpl-i="0"]');
    assert.equal(await first.locator('.t').textContent(), '联测', '演示模板不可覆盖测试输入');
    if (refresh) {
      // 模板列表已经打开时执行一次真实聚合轮询，确认弹层的快照不随全局数组换位。
      await page.evaluate(() => pollOnce());
      await pausePreview(page);
      assert.notEqual(await page.evaluate(() => S.templates[0].name), '联测', '聚合轮询应实际刷新模板列表');
      assert.equal(await first.locator('.t').textContent(), '联测', '弹层应保留用户看到的模板');
    }
    await tap(first);
  };
  const finish = async () => {
    await page.waitForFunction(() => !api.writeInFlight && !Object.keys(S.busy).length && !_tplApplying && testToasts.length > 0);
    await page.evaluate(() => api._q);
    assert.deepEqual(issues, []);
    return page.evaluate(() => testToasts[testToasts.length - 1]);
  };
  const noUp = { uplink_supported: false, uplink_police_supported: false };
  await setup(); await open(); await open(1);
  await template(false, true); await finish();
  assert.deepEqual(posts.map(p => [p.action, p.params.mac]), [
    ['rule_set', devs[0].mac], ['delay_set', devs[0].mac]
  ], '卡片模板不可覆盖其他展开设备');
  assert.deepEqual(posts[0].params, { mac: devs[0].mac, rate_down: '10mbit', rate_up: '4mbit' });
  assert.deepEqual(posts[1].params, { mac: devs[0].mac, delay_ms: '101', jitter_ms: '10', loss_pct: '1.25' });
  console.log('PASS 手机卡片模板只操作当前设备，限速和弱网请求与选中模板一致');

  for (const [down, expected] of [[0.064, '64kbit'], [0.1, '100kbit'], [1, '1mbit'], [1.001, '1001kbit']]) {
    await setup({ dev: { limitOn: true, down } }); await open();
    assert.equal(Number(await field('down').inputValue()), down / 8);
    await field('up').fill('0.45'); await action('apply-limit'); await finish();
    assert.deepEqual(posts, [{ action: 'rule_set', params: { mac: devs[0].mac, rate_down: expected, rate_up: '3600kbit' } }]);
  }
  console.log('PASS 修改上行保留下行千比特精度');
  await setup(); await open(); await open(1);
  await field('down').fill('1'); await field('up').fill('1.5');
  await action('apply-limit'); await finish();
  assert.deepEqual(posts, [{ action: 'rule_set', params: { mac: devs[0].mac, rate_down: '8mbit', rate_up: '12mbit' } }]);
  console.log('PASS 两张设备卡同时展开，1 和 1.5 MB/s 分别提交给选中设备的下行和上行');
  const night = { limitOn: true, down: 2, up: 1, eff: { reason: 'schedule', down_mbps: 2, up_mbps: 1,
    manual_limit: { down_mbps: 10, up_mbps: 5 }, applied: true, observation_available: true } };
  await setup({ dev: night }); await open();
  assert.equal(await field('down').inputValue(), '1.25');
  assert.equal(await field('up').inputValue(), '0.625');
  await field('down').fill('1.5'); await action('apply-limit'); await finish();
  assert.equal(posts[0].params.rate_up, '5mbit', '另一方向应保留手动值');
  await setup({ dev: night }); await open();
  await action('clear-limit'); await finish();
  await tap(page.locator('#undo-btn'));
  await page.waitForFunction(() => testToasts.length > 1);
  await finish();
  assert.deepEqual(posts.map(p => p.action), ['rule_clear', 'rule_set']);
  assert.deepEqual(posts[1].params, { mac: devs[0].mac, rate_down: '10mbit', rate_up: '5mbit' });
  await setup({ dev: { ...night, eff: { ...night.eff, reason: 'quota', manual_limit: null } } }); await open();
  await action('clear-limit'); await finish();
  assert.equal(await page.evaluate(() => window.testUndo), null, '缺少手动目标时不可用临时值撤销');
  console.log('PASS 时段限速下只改一个方向及清除撤销不会带入临时目标');
  const windows = [
    { days: [1], start: '00:00', end: '00:00', down_mbps: 2, up_mbps: 1, block: false },
    { days: [], start: '23:00', end: '06:00', down_mbps: 0, up_mbps: 0, block: false }
  ];
  await setup({ dev: { ...night, sched: { windows } } }); await open();
  await tap(card(0).locator('[data-seg="dev-tab"] [data-v="quota"]'));
  await tap(card(0).locator('[data-key^="s-"]'));
  await action('sched-edit');
  await tap(page.locator('#sw-save'));
  const saved = await finish();
  assert.equal(posts.length, 1, '合法的全天与不限速窗口应能原值保存 ' + saved[0]);
  assert.equal(posts[0].action, 'schedule_set');
  assert.deepEqual(JSON.parse(posts[0].params.windows), windows);
  console.log('PASS 全天限速与跨夜不限速规则可以原样保存');
  // 弹层打开或配额有草稿后，后台刷新了另一位操作者的新定义。
  // 使用草稿开始时的版本提交，409 不得提示保存成功。
  for (const quota of [false, true]) {
    await setup({ dev: { ...night, sched: { windows }, scheduleRevision: 's1',
      quota: { daily_gb: 1, monthly_gb: 10, action: 'block' }, quotaRevision: 'q1' } });
    await open();
    await tap(card(0).locator('[data-seg="dev-tab"] [data-v="quota"]'));
    await tap(card(0).locator(quota ? '[data-key^="q-"]' : '[data-key^="s-"]'));
    if (quota) await field('q-month').fill('12');
    else await action('sched-edit');
    await page.evaluate(() => {
      const d = S.devices[0];
      d.scheduleRevision = 's2';
      d.sched.windows[1].end = '05:45';
      d.quotaRevision = 'q2';
      d.quota.daily_gb = 2;
      refreshCard(d.mac);
    });
    answer = () => ({ http: 409, ok: false, error: 'conflict', detail: '配置已更新，本次未保存' });
    if (quota) await action('quota-save');
    else await tap(page.locator('#sw-save'));
    const notice = await finish();
    assert.equal(posts.length, 1);
    assert.equal(posts[0].params.revision, quota ? 'q1' : 's1');
    assert.match(notice[0], /配置已更新/);
    assert.equal(notice[1], 'err');
  }
  console.log('PASS 已打开的时段和配额草稿不会在重绘时冒用新版本');

  await setup({ dev: { ...night, sched: null } }); await open();
  await tap(card(0).locator('[data-seg="dev-tab"] [data-v="quota"]'));
  await tap(card(0).locator('[data-key^="s-"]'));
  await action('sched-edit');
  await page.locator('#sw-list [data-k="end"]').fill('22:00');
  await tap(page.locator('#sw-save'));
  const sameTime = await finish();
  assert.deepEqual(posts, [], '新建时段不能因起止时间相同而意外设置全天断网');
  assert.match(sameTime[0], /不能相同/);
  await tap(page.locator('#sheet [data-close]').first());
  console.log('PASS 新建时段防止相同起止时间误设全天断网');
  await setup({ caps: noUp, dev: { limitOn: true, up: 8 } }); await open();
  assert.equal(await field('up').inputValue(), '1');
  assert.equal(await card(0).locator('[data-lcc-preset="0"].on').count(), 0);
  await action('apply-limit'); await finish();
  assert.deepEqual(posts, [], '能力下降后未修改的上行目标不能触发清除');
  await setup({ dev: { hasDelay: true, jitter: 25 } }); await open(); await delayInputs();
  const off = card(0).locator('[data-seg="delay-pre"] button[data-v="0"]');
  assert.equal(await off.evaluate(el => el.classList.contains('on')), false);
  await field('jitter').fill('0'); await field('loss').fill('0.25');
  assert.equal(await off.evaluate(el => el.classList.contains('on')), false);
  await tap(off); await action('apply-delay'); await finish();
  assert.deepEqual(posts.map(x => x.action), ['delay_clear']);
  console.log('PASS 单上行、纯抖动、纯丢包的显示和清除');

  for (const [f, value] of [['down', '-1'], ['up', '-1'], ['delay', '-1'], ['delay', '0.45'], ['jitter', '5001'], ['loss', '0.001'], ['loss', '101']]) {
    const limit = f === 'down' || f === 'up';
    await setup(); await open();
    if (!limit) await delayInputs();
    await field(f).fill(value);
    await action(limit ? 'apply-limit' : 'apply-delay');
    const [, tone] = await finish();
    assert.deepEqual(posts, [], f + '=' + value + ' 不应发送清除或限速请求');
    assert.ok(tone === 'err' || tone === 'warn');
    assert.equal(await field(f).inputValue(), value, '输入有误时要保留原值');
  }
  console.log('PASS 非法参数不会变成清除请求');

  const partial = { ok: true, status: 'partial', steps: { down: 'applied', up: 'unsupported' } };
  const pending = { ok: true, status: 'partial', steps: { down: 'pending', up: 'unsupported' } };
  const busy = { http: 409, ok: false, status: 'failed', error: 'tc_busy', detail: '队列正忙' };
  // SQM 保留且限速刚撤销时，下一次弱网设置可能因 TC 锁冲突返回 409。
  // 使用实际的设备读取路径，确认不自动重发，也不把刷新当作写入成功。
  await setup({ dev: { sqm: true } }); await open(); await delayInputs();
  await page.evaluate(() => {
    window.busySavedReq = req;
    window.busySavedLoad = loadDevices;
    window.loadDevices = testLoadDevices;
    window.req = function (method, url, data, options) {
      if (url === '/api/devices' || url === '/api/live?devices=1') return fetchReq(method, url, data, options);
      return busySavedReq(...arguments);
    };
  });
  const activeRows = devs.map(d => ({ mac: d.mac, hostname: d.name, online: true, sqm_enabled: true }));
  devicesReply = { devices_available: true, rules_available: true, devices: activeRows };
  const weakFields = ['delay', 'jitter', 'loss'];
  const weakDraft = ['40', '9', '1.25'];
  for (const [i, name] of weakFields.entries()) await field(name).fill(weakDraft[i]);
  answer = () => busy;
  await action('apply-delay');
  const [busyText, busyTone] = await finish();
  assert.equal(busyTone, 'err');
  assert.match(busyText, /队列正忙/);
  assert.deepEqual(posts, [{ action: 'delay_set', params: {
    mac: devs[0].mac, delay_ms: '40', jitter_ms: '9', loss_pct: '1.25'
  } }]);
  assert.equal(deviceReads, 1);
  assert.deepEqual(await Promise.all(weakFields.map(name => field(name).inputValue())), weakDraft);
  assert.equal(await page.evaluate(() => testUndo), null);
  assert.equal(await page.evaluate(() => api.syncBusy), '');
  assert.equal(await card(0).locator('[data-act="apply-delay"]').isEnabled(), true);

  await setup({ batch: true, dev: { sqm: true, hasDelay: true, delay: 40 } });
  devicesReply.devices = [{ ...activeRows[0], delay_enabled: true, delay_ms: 40 }, activeRows[1]];
  answer = q => q.params.mac === devs[0].mac ? busy : ok;
  await tap(page.locator('[data-act="b-cdelay"]')); await tap(page.locator('#cf-ok'));
  const [mixText, mixTone] = await finish();
  assert.equal(mixTone, 'warn');
  assert.match(mixText, /清除弱网 1\/2 台完成.*1 台失败/);
  assert.deepEqual(posts, devs.map(d => ({ action: 'delay_clear', params: { mac: d.mac } })));
  assert.equal(deviceReads, 2);
  assert.deepEqual(await page.evaluate(() => testDevices.map(d => devBy(d.mac).delay)), [40, 0]);
  console.log('PASS 弱网 409 保留草稿、仅刷新一次且无撤销，批量只计算完成的设备');

  // 封锁脚本可能在写入后超时。名单反映配置，不能替代动作回执和两族规则核验。
  const blocked = { ok:true, status:'verified', steps:{rules:'verified',script:'verified',v4_block:'verified',v6_block:'verified'} };
  const interrupted = { http:500, ok:false, error:'partial', status:'partial', detail:'操作中断，重新核对后设备已封锁',
    steps:{...blocked.steps,reconciliation:'verified'} };
  const blockSetup = async (on, statuses, batch=false) => {
    await setup({batch,connection:!batch,dev:{blocked:on,eff:{manual_blocked:on},ip:'192.168.43.22'}});
    deviceReads=0;
    devicesReply={devices_available:true,rules_available:true,devices:activeRows.map((d,i)=>({...d,status:statuses[i] || 'allowed'}))};
  };
  const checkBlock = async (op, expected, level, batch=false, extra={}) => {
    const [text,tone]=await finish();
    assert.match(text,expected);assert.equal(tone,level,text);
    assert.deepEqual(posts,devs.slice(0,batch?2:1).map(d=>({action:op,params:{mac:d.mac,...extra}})));
    assert.equal(deviceReads,1,'一次名单回读，不补写');
    assert.equal(await page.evaluate(()=>api.syncBusy),'');
    if(level!=='ok') assert.equal(await page.evaluate(()=>!!testUndo),false);
  };
  await blockSetup(false,['blocked']);
  answer=()=>interrupted;
  await card(0).locator('[data-act="hold"]').click({delay:950});
  await checkBlock('bl_add',/未完整执行.*操作中断.*已封锁/,'warn');
  assert(await card(0).locator('[data-act="unblock"]').isVisible());
  for(const [reply,expected,tone,status] of [
    [{http:0},/结果未确认/,'warn','allowed'],
    [{...blocked,http:500},/结果未确认/,'warn','allowed'],
    [{...blocked,ok:false},/结果未确认/,'warn','allowed'],
    [{http:500,ok:false,status:'failed',detail:'timeout after 10s'},/结果未确认/,'warn','allowed'],
    [{http:500,ok:false,status:'failed',steps:{reconciliation:'verified'},detail:'原规则已恢复'},/失败.*原规则已恢复/,'err','blocked'],
    [{ok:true,status:'applied'},/规则未核验/,'warn','allowed'],
    [{...blocked,steps:{...blocked.steps,v6_block:'unknown'}},/规则未核验/,'warn','allowed'],
    [blocked,/不一致/,'warn','blocked'],
    [blocked,/名单未确认/,'warn','unknown']
  ]){
    await blockSetup(true,[status]);answer=()=>reply;await action('unblock');
    await checkBlock('bl_del',expected,tone);
    assert.equal(await page.evaluate(()=>devBy(testDevices[0].mac).blocked),status==='blocked');
  }
  await blockSetup(true,['allowed']);
  devicesReply.devices[0].effective={manual_blocked:false};
  answer=()=>({...blocked,undo_token:'device-change',steps:{...blocked.steps,v6_block:'not_applicable'}});
  await action('unblock');
  await checkBlock('bl_del',/已解除封锁/,'ok');
  assert.equal(await page.evaluate(()=>!!testUndo),true);
  await page.evaluate(()=>{testUndo=null;testToasts.length=0;});
  posts.length=deviceReads=0;devicesReply.devices[0].status='blocked';devicesReply.devices[0].effective={manual_blocked:true};answer=()=>blocked;
  await tap(page.locator('#undo-btn'));
  await checkBlock('bl_add',/已封锁/,'ok',false,{undo_token:'device-change'});
  assert(await card(0).locator('[data-act="unblock"]').isVisible());
  assert.deepEqual(await page.evaluate(async result=>{
    const item={mac:testDevices[0].mac,sim:false,block:true,result}, prior=await readDeviceBlocks();
    const status=()=>deviceBlockFeedback(item,prior).mode;
    const fresh=status();
    await loadDevices();
    return [fresh,status()];
  },blocked),['complete','unknown'],'不能复用被后续读取淘汰的名单');
  console.log('PASS 设备封锁和解封按回执与名单回读确认，超时不重发，核验后可撤销');
  await blockSetup(false,['blocked','blocked'],true);
  answer=(_,i)=>i===0?blocked:interrupted;
  await tap(page.locator('[data-act="b-block"]'));await tap(page.locator('#cf-ok'));
  await checkBlock('bl_add',/封锁 1\/2 台完成.*1 台部分完成.*操作中断/,'warn',true);
  assert.deepEqual(await page.evaluate(()=>testDevices.map(d=>devBy(d.mac).blocked)),[true,true]);
  await blockSetup(true,['allowed','blocked'],true);
  answer=(_,i)=>i===0?{http:0}:blocked;
  await tap(page.locator('[data-act="b-unblock"]'));await tap(page.locator('#cf-ok'));
  await checkBlock('bl_del',/解除封锁 0\/2 台完成.*2 台未核验/,'warn',true);
  assert.deepEqual(await page.evaluate(()=>testDevices.map(d=>devBy(d.mac).blocked)),[false,true]);
  console.log('PASS 批量封锁和解封只计回执及名单均确认的设备，共用一次回读');
  await page.evaluate(() => { window.req = busySavedReq; window.loadDevices = busySavedLoad; });
  devicesReply = undefined;

  await setup(); await open(); await delayInputs(); await field('jitter').fill('25');
  answer = () => partial;
  await action('apply-delay');
  let [msg, tone] = await finish();
  assert.match(msg, /仅下行/); assert.equal(tone, 'warn');
  assert.ok(await page.locator('#undo-ic').evaluate(el => el.style.color.includes('--orange')));
  answer = () => ({ ok: true, status: 'applied', steps: { down: 'unknown', up: 'unknown' } });
  await tap(page.locator('#undo-btn'));
  await page.waitForFunction(() => testToasts.length > 1);
  [msg, tone] = await finish();
  assert.equal(posts[1].action, 'delay_clear'); assert.match(msg, /未核验|待核验|无法核验/); assert.equal(tone, 'warn');
  await setup({ caps: noUp, dev: { targetUp: 5, down: 10, up: 0, limitOn: true } }); await open();
  assert.equal(await field('up').inputValue(), '0.625');
  answer = () => pending;
  await action('apply-limit');
  [msg, tone] = await finish();
  assert.equal(posts[0].params.rate_up, '5mbit');
  assert.match(msg, /待同步/); assert.match(msg, /上行/); assert.doesNotMatch(msg, /已应用下行/);
  assert.equal(tone, 'warn');
  console.log('PASS 弱网、撤销和离线限速按方向确认');

  for (const [steps,expected,absent] of [
    [{rollback:'compensated'},/旧限速已恢复并核验/,/最新配置|待修复/],
    [{reconcile:'verified'},/已按最新配置核验/,/恢复|回滚/],
    [{rollback:'failed',repair:'pending'},/恢复未确认.*待修复/,/已恢复|已核验/],
    [{repair:'failed'},/修复未确认/,/已恢复|已核验/],
    [{app_limits:'failed',readback:'verified'},/设备限速已核验.*应用限速同步失败/,/已恢复/],
    [{app_limits:'failed'},/设备限速未核验.*应用限速同步失败/,/已核验/],
    [null,/未确认.*核对/,/已恢复|已核验/]
  ]) {
    await setup();await open();await field('down').fill('1.25');
    answer=()=>steps?{http:500,ok:false,status:steps.rollback==='compensated'?'failed':'partial',
      error:'apply failed',detail:'error: tc failed limit_rollback=verified',steps}:{http:0};
    await action('apply-limit');[msg,tone]=await finish();
    assert.equal(tone,'err');assert.match(msg,expected);assert.doesNotMatch(msg,absent);
    assert.equal(await field('down').inputValue(),'1.25');
    assert.equal(await page.evaluate(()=>!!testUndo),false);
    assert.deepEqual(posts.map(p=>p.action),['rule_set']);
  }
  await setup();await open();await field('down').fill('1.25');
  answer=()=>({ok:true,status:'verified',steps:{down:'verified',app_limits:'pending'}});
  await action('apply-limit');[msg,tone]=await finish();
  assert.equal(tone,'warn');assert.match(msg,/限速已核验.*应用限速待同步/);
  assert.doesNotMatch(msg,/上行/);
  await setup({tpl:{up:0,delay:0,jitter:0,loss:0}});await open();
  answer=()=>({ok:true,status:'applied',steps:{down:'applied',app_limits:'failed'}});
  await template();[msg,tone]=await finish();
  assert.equal(tone,'warn');assert.match(msg,/已应用 0\/1.*应用限速同步失败/);
  assert.doesNotMatch(msg,/仅下行|上行/);
  await setup({batch:true});
  answer=(_,i)=>i===0?{ok:false,status:'partial',steps:{repair:'pending'}}:
    {ok:true,status:'verified',steps:{down:'verified',up:'verified',app_limits:'pending'}};
  await tap(page.locator('[data-act="b-clear"]'));await tap(page.locator('#cf-ok'));
  [msg,tone]=await finish();
  assert.equal(tone,'warn');assert.match(msg,/0\/2/);assert.match(msg,/待修复/);assert.match(msg,/应用限速待同步/);
  assert.deepEqual(posts.map(p=>p.action),['rule_clear','rule_clear']);
  console.log('PASS 限速失败按回执区分已恢复、最新配置和待修复，应用同步异常与方向分开，断线不重放');

  for (const [control,mode] of [['delay','set'],['delay','clear'],['sqm','set'],['sqm','clear']]) {
    const isSQM = control === 'sqm';
    await setup({ dev: mode === 'clear' ? (isSQM ? { sqm: true } : { hasDelay: true, delay: 25 }) : {} });
    await open();
    if (!isSQM) {
      await delayInputs();
      if (mode === 'set') await field('delay').fill('150');
      else await tap(card(0).locator('[data-seg="delay-pre"] button[data-v="0"]'));
    }
    const button = card(0).locator(isSQM ? '[data-cc-tog="sqm"]' : '[data-act="apply-delay"]');
    await page.evaluate(() => {
      window.savedLoadDevices = loadDevices;
      window.delayReads = 0;
      window.loadDevices = async () => { delayReads++; return S.devices; };
    });
    let unblock,seen;
    const arrived = new Promise(res => { seen = res; });
    answer = () => new Promise(res => { unblock = res; seen(); });
    await tap(button);
    await page.waitForFunction(() => api.syncBusy && api.writeInFlight === 1);
    assert.equal(await button.isDisabled(), true);
    assert.match(await page.evaluate(async sqm => {
      try { await api.action(sqm ? 'rule_sqm' : 'delay_set', { mac: testDevices[0].mac, ...(sqm ? { enabled: 'true' } : { delay_ms: 75 }) }); }
      catch (e) { return e.message; }
    },isSQM), /正在执行.*未提交/);
    await arrived;
    unblock(mode === 'set' ? { http: 0 } : { http: 500, ok: false, status: 'partial', steps: { rollback: 'failed' }, detail: '上一组规则恢复未核实' });
    [msg, tone] = await finish();
    assert.equal(tone, 'err');
    assert.match(msg, mode === 'set' ? /回执.*未确认/ : /未完整执行.*恢复未核实/);
    assert.equal(posts.length, 1);
    assert.equal(posts[0].action, isSQM ? 'rule_sqm' : 'delay_' + mode);
    if (isSQM) assert.equal(posts[0].params.enabled, String(mode === 'set'));
    assert.equal(await page.evaluate(() => { window.loadDevices = savedLoadDevices; return delayReads; }), 1);
    assert.equal(await page.evaluate(() => api.syncBusy), '');
    assert.equal(await page.evaluate(() => !!testUndo), false);
  }
  console.log('PASS 弱网与 SQM 下发和清理占用时拒绝重复提交，断开与回滚未核实只重读且不提供撤销');

  await setup({ batch: true });
  answer = q => q.action === 'delay_set' ? partial : ok;
  await template(true);
  [msg, tone] = await finish();
  assert.equal(posts.length, 4); assert.match(msg, /已应用 0\/2/); assert.match(msg, /2 台.*仅下行/);
  assert.equal(tone, 'warn');
  await setup({ tpl: { delay: 0, jitter: 0, loss: 0 } }); await open();
  answer = () => ({ ok: true, status: 'pending_sync', steps: { down: 'pending', up: 'pending' } });
  await template();
  [msg, tone] = await finish();
  assert.match(msg, /待同步/); assert.equal(tone, 'warn');
  await setup({ dev: { down: 4, up: 2, limitOn: true }, caps: { tc_netem: false }, tpl: { down: 0, up: 0 } });
  await open(); await template();
  [msg, tone] = await finish();
  assert.deepEqual(posts, []); assert.match(msg, /未改动/); assert.equal(tone, 'warn');
  console.log('PASS 模板全量预检、部分下发、待同步与批量统计');

  for (const firstFails of [true, false]) {
    await setup(); await open(); await field('down').fill('1.25');
    answer = q => (q.action === 'delay_set' || firstFails) ? busy : ok;
    await template();
    [msg, tone] = await finish();
    assert.equal(tone, 'warn');
    assert.match(msg, /失败|未完成/);
    assert.equal(await field('down').inputValue(), '1.25');
    assert.equal(posts.length, firstFails ? 1 : 2);
    if (!firstFails) { assert.match(msg, /限速/); assert.match(msg, /弱网/); }
  }
  console.log('PASS 模板失败保留输入并说明已执行步骤');

  await setup({ batch: true });
  answer = (_, index) => index === 0 ? partial : pending;
  await tap(page.locator('[data-act="b-clear"]'));
  await tap(page.locator('#cf-ok'));
  [msg, tone] = await finish();
  assert.equal(posts.length, 2);
  assert.match(msg, /0\/2/); assert.match(msg, /部分/); assert.match(msg, /待同步/);
  assert.equal(tone, 'warn');
  console.log('PASS 批量清除逐项核对回包');

  await setup(); await open(); await field('down').fill('0.3');
  await tap(page.locator('[data-key="gops"]'));
  await tap(page.locator('[data-act="clear-all"]'));
  const warning = await page.locator('#sheet .sub').textContent();
  assert.match(warning, /10 分钟/); assert.match(warning, /重启/);
  await tap(page.locator('#cf-ok'));
  [msg, tone] = await finish();
  assert.equal(posts[0].action, 'cleanup_rules');
  assert.match(msg, /暂时|临时/); assert.match(msg, /恢复/);
  assert.equal(await field('down').inputValue(), '0.3');
  console.log('PASS 暂时撤销不会被误认为永久清空或抹掉未提交内容');

  await setup({ dev: {
    eff: { reason: 'quota', blocked: true, apply_state: 'unavailable', observation_available: false },
    quota: { state: 'exceeded', action: 'throttle', triggered: true, applied: true, daily_gb: 0.001,
      monthly_gb: 1.234, throttle_mbps: 1.001, throttle_up_mbps: 0.125 }
  } });
  await open();
  const limitPane = card(0).locator('[data-dev-pane="limit"]');
  assert.doesNotMatch(await limitPane.innerText(), /当前生效/);
  assert.match(await limitPane.innerText(), /无法读取|不可观测|无法核验/);
  await tap(card(0).locator('[data-seg="dev-tab"] [data-v="quota"]'));
  await tap(card(0).locator('[data-key^="q-"]'));
  assert.equal(await field('q-daily').inputValue(), '0.001');
  assert.equal(await field('q-month').inputValue(), '1.234');
  assert.equal(Number(await field('q-thr-up').inputValue()), 0.125 / 8);
  await field('q-month').fill('2.008');
  const quotaBox = card(0).locator('[data-foldkey^="q-"]');
  await tap(quotaBox.locator('[data-seg="q-act"] [data-v="block"]'));
  const patchQuota = async (patch, expected = 'block') => {
    const changed = await page.evaluate(patch => {
      const d = S.devices[0], before = shapeOf();
      d.quota = { ...d.quota, ...patch };
      if (shapeOf() === before) return false;
      renderDevList(false);
      return true;
    }, patch);
    assert.equal(changed, true, '配额刷新必须更新卡片');
    assert.equal(await field('q-month').inputValue(), '2.008', '刷新配额时保留输入草稿');
    assert.equal(await quotaBox.locator('[data-seg="q-act"] button.on').getAttribute('data-v'), expected, '保留草稿且接受已保存策略变化');
  };
  await patchQuota({ used_month: 2 * 1073741824, exceeded_period: 'monthly', history_status: 'partial' });
  assert.match(await quotaBox.innerText(), /部分记录[\s\S]*本月已达配额/);
  assert.equal(await quotaBox.locator('.pbar').count(), 0);
  await patchQuota({ state: 'unknown', history_status: 'unavailable', preserved: true, used_month: 0 });
  assert.match(await quotaBox.innerText(), /历史不可用[\s\S]*暂保留/);
  assert.doesNotMatch(await quotaBox.innerText(), /已达配额|已超|用量超额|0 B|%/);
  await patchQuota({ state: 'ok', history_status: 'ok', preserved: false, used_month: 100000000 });
  assert.equal(await quotaBox.locator('.pbar').count(), 1);
  assert.match(await quotaBox.locator('.qrow').first().innerText(), /待核实/);
  await patchQuota({ used_today: 0 });
  assert.equal(await quotaBox.locator('.pbar').count(), 2);
  const stat = await quotaBox.locator('.qrow').last().innerText();
  await patchQuota({ used_month: 200000000 });
  assert.notEqual(await quotaBox.locator('.qrow').last().innerText(), stat, '只更新月读数时也要重绘');
  assert.deepEqual(posts, [], '读回不重复发送策略');
  await tap(quotaBox.locator('[data-seg="q-act"] [data-v="throttle"]'));
  await patchQuota({ action: 'block' });
  await patchQuota({ action: 'throttle' }, 'throttle');
  console.log('PASS 配额历史缺损与恢复同步重绘，未提交的月上限仍保留');
  await action('quota-save'); await finish();
  assert.deepEqual(posts, [{ action: 'quota_set', params: {
    mac: devs[0].mac, daily_gb: '0.001', monthly_gb: '2.008', action: 'throttle',
    throttle_mbps: '1.001', throttle_up_mbps: '0.125'
  } }]);
  console.log('PASS 配额状态不虚报，修改月上限保留小配额和双向限速');

  const sqm = card(0).locator('[data-cc-tog="sqm"]');
  const appqos = card(0).locator('[data-cc-tog="appqos"]');
  await setup(); await open();
  answer = () => partial;
  await tap(sqm); [msg, tone] = await finish();
  assert.equal(tone, 'warn'); assert.match(msg, /仅下行/);
  assert.equal(posts[0].action, 'rule_sqm');
  await setup({ dev: { sqm: true } }); await open();
  assert.equal(await appqos.isDisabled(), true);
  await delayInputs();
  await field('delay').fill('101'); await action('apply-delay'); await finish();
  assert.equal(posts[0].action, 'delay_set');
  await setup({ dev: { hasDelay: true, loss: 2 } }); await open();
  answer = () => ({ ok: true, status: 'pending_sync', steps: { sqm: 'pending' } });
  await tap(sqm); [msg, tone] = await finish();
  assert.deepEqual(posts.map(x => x.params.enabled), ['true']);
  assert.match(msg, /待同步/); assert.equal(tone, 'warn');
  await setup({ dev: { sqm: true, appQos: true, hasDelay: true, loss: 2 }, caps: { tc_htb: false } });
  await open();
  assert.equal(await sqm.isEnabled(), true); assert.equal(await appqos.isEnabled(), true);
  await tap(sqm); await finish();
  assert.deepEqual(posts.map(x => x.params.enabled), ['false']);
  console.log('PASS 队列冲突只能阻止开启，弱网可以临时覆盖低延迟配置');

  const settings = async ({ cfg = {}, caps = {} } = {}) => {
    answer = () => ok;
    posts.length = 0;
    await page.evaluate(({ cfg, caps }) => {
      clearTimeout(pollT); stopSlowPolls(); dismissUndo(true);
      S.caps = { tc_htb: true, uplink_supported: true, ...caps };
      S.page = 'settings'; S.setLv = 'all';
      S.open = { 'scard-qos': true, 'scard-guard': true, gs: true, autorate: true };
      S.cfg = { ...S.cfg, global_shaper_enabled: true, global_shaper_down: '1001kbit',
        global_shaper_up: '8mbit', autorate: { enabled: false }, ...cfg };
      S.shaper = null;
      window.loadConfig = async () => S.cfg;
      document.querySelector('#p-devices').classList.remove('on');
      const pane = document.querySelector('#p-settings');
      pane.classList.add('on'); pane.replaceChildren();
      renderSettings(false);
      testToasts.length = 0;
    }, { cfg, caps });
  };
  const gApply = page.locator('[data-act="gs-apply"]');
  const arToggle = page.locator('[data-set="autorate"]');
  await settings();
  answer = () => partial;
  await tap(gApply); [msg, tone] = await finish();
  assert.match(msg, /仅下行/); assert.equal(tone, 'warn');
  assert.deepEqual(posts, [{ action: 'global_shaper_set', params: {
    enabled: 'true', autorate_enabled: 'false', rate_down: '1001kbit', rate_up: '8mbit'
  } }]);
  await settings();
  await page.locator('#gs-up').fill('-1'); await tap(gApply); await finish();
  assert.deepEqual(posts, []);
  await settings();
  answer = () => ({ ok: false, status: 'partial', detail: '上行恢复失败', error: 'partial' });
  await tap(gApply); [msg, tone] = await finish();
  assert.match(msg, /上行恢复失败/); assert.equal(tone, 'err');
  await settings({ caps: { tc_htb: false } });
  const disableGs = page.locator('[data-set="gs"]');
  assert.equal(await disableGs.isEnabled(), true);
  await tap(disableGs); await finish();
  assert.deepEqual(posts, [{ action: 'global_shaper_set', params: { enabled: 'false' } }]);
  console.log('PASS 静态全局整形按方向反馈，能力丢失仍可关闭');

  await settings();
  await page.locator('#ar-delta').fill('251'); await tap(arToggle); await finish();
  assert.deepEqual(posts, []);
  await settings();
  answer = () => pending;
  await tap(arToggle); [msg, tone] = await finish();
  assert.match(msg, /待同步/); assert.equal(tone, 'warn');
  assert.deepEqual(posts.map(p => p.action), ['autorate_set'], '自适应开关不可先清除已有静态基准');
  await settings();
  await page.locator('#ar-dmin').fill('100');
  await page.locator('#ar-dmax').fill('50');
  await tap(page.locator('[data-act="ar-save"]')); await finish();
  assert.deepEqual(posts, []);
  await settings({ cfg: { autorate: { enabled: true } }, caps: { tc_htb: false } });
  await page.locator('#ar-delta').fill('999');
  await tap(arToggle); await finish();
  assert.deepEqual(posts, [{ action: 'autorate_set', params: { autorate_enabled: 'false' } }]);
  console.log('PASS 自适应开关保留静态基准，校验先于写入，关闭不会提交无关草稿');

  const modeButton = page.locator('[data-seg="guard-mode"] [data-v="on"]');
  for (const [r, expected, kind, saved] of [
    [{ ok: false, http: 500, error: 'write failed' }, /未保存/, 'err', 'auto'],
    [{ ok: false, status: 'pending_sync', steps: { config: 'verified', runtime: 'pending' } }, /已保存.*待同步/, 'warn', 'on'],
    [{ ok: true, status: 'partial', detail: { mode: 'on', clsact: 'degraded', offload_state: 'IDLE' } }, /已保存.*部分/, 'warn', 'on']
  ]) {
    await settings({ cfg: { clsact_bpf_mode: 'auto' } });
    answer = () => r;
    await tap(modeButton); [msg, tone] = await finish();
    assert.match(msg, expected); assert.equal(tone, kind);
    assert.deepEqual(posts, [{ action: 'clsact_mode_set', params: { mode: 'on' } }]);
    assert.equal(await page.locator('[data-seg="guard-mode"] button.on').getAttribute('data-v'), saved);
    assert.match(await page.locator('#guard-s').innerText(), expected);
  }
  console.log('PASS 兜底配置未保存、已保存待同步、部分完成与分段控件和详情一致');
  await page.evaluate(() => {
    S.page = 'stats'; S.aseg = 'dpi'; S.open = {};
    document.querySelector('#p-settings').classList.remove('on');
    const pane = document.querySelector('#p-stats');
    pane.classList.add('on'); pane.innerHTML = dpiBody();
    S.hotspot.active = true; S.probe = { af_packet_available: true, conntrack_readable: true };
    S.dpiUnk[S.dpiDays] = { r: { items: [], total_unknown_bytes: 0 } };
  });
  const capture = (status, stats, reason, sampled = 50) => page.evaluate(({ status, stats, reason, sampled }) => {
    ingestDpiState({
      available: true, capture_status: status, capture_reason: reason, capture_available: status === 'active',
      state: { mode: 'ok', health: 'ok', stats, generated_at: 50, stats_sampled_at: sampled,
        capture_status: 'active', capture_available: true, clients: { c: { mac: 'c', name: '历史终端' } },
        unidentified_ratio: { total_bytes: 1000, ratio: 0.2 } }
    });
    paintDpi();
  }, { status, stats, reason, sampled });
  const hero = page.locator('#dpi-hero'), packets = hero.locator('[data-mkey="dpim:packets"] .num');
  await capture('blind', { packets: 413 }, '采集受限');
  await hero.scrollIntoViewIfNeeded();
  await page.waitForFunction(() => document.querySelector('#dpi-hero').innerText.includes('采集受限'));
  assert.match(await hero.innerText(), /采集受限/);
  assert.equal(await packets.innerText(), '—');
  assert.equal(await page.locator('#dpi-cov-ring').count(), 0);
  assert.doesNotMatch(await page.locator('#dpi-clients').innerText(), /历史终端/);
  assert.doesNotMatch(await page.locator('#dpi-unk2').innerText(), /全部精准识别/);
  await capture('waiting', { packets: 0 }, '暂无采样', 0);
  assert.equal(await packets.innerText(), '—');
  await capture('waiting', { packets: 0 }, '本次绑定没有可解析事件');
  assert.equal(await packets.innerText(), '0');
  await capture('active', { packets: 42 }, '近期有样本');
  assert.equal(await packets.innerText(), '42');
  assert.equal(await page.locator('#dpi-cov-ring').count(), 1);
  assert.equal(await hero.locator('[data-mkey="dpim:kernel_drops"] .num').innerText(), '—');
  await capture('stale', { packets: 42 }, '快照已过期');
  assert.equal(await packets.innerText(), '—');
  assert.equal(await page.locator('#dpi-cov-ring').count(), 0);
  assert.deepEqual(issues, []);
  console.log('PASS DPI 采集受限、待采样、真实零值、恢复与过期展示');
  await capture('disabled', { packets: 0 }, '已关闭');
  assert.equal(await page.locator('[data-act="dpi-rebind"]').count(),0);
  await capture('blind', { packets: 0 }, '采集受限');
  await page.evaluate(()=>{
    S.connected=true;
    window.dpiReads=0;
    window.beforeDpiReq=req;
    window.req=function(method,url) {
      if (url==='/api/dpi_state') {
        dpiReads++;
        return Promise.resolve({available:true,capture_status:'waiting',capture_available:false,capture_reason:'等待重绑后的新包',state:{stats_sampled_at:0}});
      }
      return beforeDpiReq(...arguments);
    };
  });
  posts.length=0;
  for (const [reply,tone,pattern] of [
    [{ok:true,status:'verified',steps:{binding:'verified'},detail:'已核验 DPI 绑定到 ap1，流量可见性请以新采样为准'},'ok',/绑定到 ap1/],
    [{ok:false,status:'pending_sync',steps:{binding:'pending'},detail:'等待热点开启'},'warn',/待同步.*热点/],
    [{ok:false,status:'partial',steps:{config:'verified',binding:'failed'},detail:'采集器异常'},'warn',/已保存.*采集器异常/],
    [{ok:false,status:'failed',steps:{binding:'failed'},detail:'新采集句柄打开失败'},'err',/打开失败/],
    [{ok:true,detail:'rebind requested'},'warn',/旧版未报告/]
  ]) {
    answer=()=>reply;
    const count=posts.length+1;
    await page.evaluate(()=>{testToasts=[];});
    await page.locator('[data-act="dpi-rebind"]').tap();
    await page.waitForFunction(n=>testToasts.length && dpiReads===n && !api.syncBusy,count);
    const [msg,kind]=await page.evaluate(()=>testToasts.at(-1));
    assert.equal(kind,tone); assert.match(msg,pattern);
    assert.match(await hero.innerText(),/等待重绑后的新包/);
    assert.equal(await packets.innerText(),'—');
    assert.equal(posts.length,count);
    assert.deepEqual(posts.at(-1),{action:'dpi_rebind',params:{}});
  }
  console.log('PASS 采集受限时可以重绑，关闭时隐藏，五种回执只各读一次，不把等待样本判为可见流量');
  const cases=await page.evaluate(async()=>{
    const samples={total_rx:0,total_tx:0,by_hour:Array(24).fill({rx:0,tx:0}),by_app:[],sample_count:1};
    const box=document.createElement('div');
    box.innerHTML='<div data-trend></div>';
    const result=[];
    for(const item of [
      {history_status:'empty',sample_count:0},
      {history_status:'available'},
      {history_status:'unavailable',history_reason:'writer_failed',sample_count:0},
      {history_status:'partial',history_reason:'invalid_row',total_rx:100},
      {history_status:'available',total_rx:100,by_app:[{app_id:'test',rx:0,tx:0}]}
    ]){
      const d={...samples,...item};
      S.appUsage[S.dpiDays]={d:{readable:false,total_down:4096}};
      S.dpiHist[S.dpiDays]={d};
      paintDpiHist();
      window.req=async()=>d;
      await loadTrend(testDevices[0],box);
      result.push([document.querySelector('#dpi-hist').textContent,box.textContent]);
    }
    S.appUsage[S.dpiDays]={d:{readable:true,total_down:4096,total_up:20,by_hour:[],by_app:[]}};
    S.dpiHist[S.dpiDays]={d:{history_status:'unavailable',history_reason:'read_failed'}};
    paintDpiHist();
    result.push([document.querySelector('#dpi-hist').textContent]);
    window.req=beforeDpiReq;
    return result;
  });
  for (const [i,re] of [/暂无可用/,/样本合计 0 B/,/写入异常/,/仅汇总已读取.*记录异常/,/样本合计/,/内核连接表可见流量.*历史读取失败/].entries()) {
    for(const text of cases[i]) {
      assert.match(text,re);
      assert.doesNotMatch(text,/NaN|Infinity/);
      if (i===0 || i===2) assert.doesNotMatch(text,/合计|0 B/);
    }
  }
  assert.deepEqual(issues,[]);
  console.log('PASS DPI 总表与设备七日趋势区分空、零值、不可用和部分样本，独立连接表计数不受影响');

  await page.evaluate(() => {
    document.querySelector('#p-stats').classList.remove('on');
    document.querySelector('#p-devices').classList.add('on');
    S.live = { online: 1, total: 1, hotspot_active: true, rx_bps: 0, tx_bps: 0 };
    S.hotspot.active = true;
    S.connected = true;
    S.lastOk = Date.now();
  });
  await setup({ dev: { down: 8, up: 2, limitOn: true } }); await open();
  await field('down').fill('1.125');
  await page.evaluate(() => {
    window.loadDevices = window.testLoadDevices;
    const previous = req;
    window.req = function (method, url, data, options) {
      if (url === '/api/devices') return fetchReq(method, url, data, options);
      return previous(...arguments);
    };
  });
  const refresh = async reply => {
    devicesReply = reply;
    await page.evaluate(async () => {
      await loadDevices();
      renderDevList(false); paintHero(false); paintFresh();
    });
  };
  const observed = { mac: devs[0].mac, ip: '192.168.1.5', online: true, hostname: devs[0].name,
    down_mbps: 16, up_mbps: 4, limit_enabled: true, rx_bps: 2000000, tx_bps: 500000 };
  await refresh({ devices: [], devices_available: false, rules_available: true });
  assert.match(await page.locator('#fresh').innerText(), /设备暂不可读.*缓存/);
  assert.equal(await page.locator('#h-on').innerText(), '—');
  assert.equal(await page.locator('#h-dn').innerText(), '—');
  assert.equal(await field('down').inputValue(), '1.125');
  await refresh({ devices: [{ mac: observed.mac }], rules_available: false, devices_available: true });
  assert.match(await page.locator('#fresh').innerText(), /规则暂不可读.*缓存/);
  assert.equal(await field('down').inputValue(), '1.125');
  assert.equal(await field('up').inputValue(), '0.25');
  await refresh({ devices: [observed], rules_available: true, devices_available: true });
  assert.match(await page.locator('#fresh').innerText(), /^(刚刚|\d+ 秒前)更新 · 均衡模式$/);
  assert.equal(await page.locator('#fresh.stale, #fresh.err').count(), 0);
  assert.equal(await page.locator('#h-on').innerText(), '1');
  assert.equal(await page.locator('#h-dn').innerText(), '0.00');
  assert.equal(await card(0).locator('.dev-rate .d').textContent(), '↓ 2.00 MB/s');
  assert.equal(await card(0).locator('.dev-rate .u').textContent(), '↑ 500 KB/s');
  assert.equal(await field('down').inputValue(), '1.125');
  assert.equal(await field('up').inputValue(), '0.5');
  assert.deepEqual(issues, []);
  console.log('PASS 设备或规则不可读保留上次完整值，恢复时仅更新未修改的表单');

  // 轮询中新出现的规则读回差异、SQM 提示和 MAC 合并建议，均可能改变输入框前的节点数。
  const other = { ...observed, mac: devs[1].mac, hostname: devs[1].name, ip: '192.168.1.6', down_mbps: 4 };
  const fields = ['down', 'up', 'delay', 'jitter', 'loss'];
  const drafts = ['2.375', '3.25', '101', '9', '3.75'];
  const readDrafts = () => Promise.all(fields.map(f => field(f).inputValue()));
  await refresh({ devices: [observed, other] });
  await open(1);
  await delayInputs();
  for (const [i, f] of fields.entries()) await field(f).fill(drafts[i]);
  const degraded = { ...observed, up_mbps: 0, limit_target_up_mbps: 4, limit_apply_mode: 'down_only', sqm_enabled: true,
    effective: { reason: 'manual', down_mbps: 16, up_mbps: 4, apply_state: 'partial', observed: { down_mbps: 16, up_mbps: 0 } } };
  await refresh({ devices: [degraded, other] });
  assert.match(await card(0).locator('.bw-ctrl').innerText(), /规则读回/);
  assert.match(await card(0).locator('[data-foldkey^="dly-"]').innerText(), /恢复 SQM/);
  assert.deepEqual(await readDrafts(), drafts, '新增提示不能丢掉限速和弱网草稿');
  await refresh({ devices: [observed, other] });
  assert.deepEqual(await readDrafts(), drafts, '撤下提示也应保留草稿');
  assert.equal(await page.evaluate(() => document.activeElement.dataset.f), 'loss', '提示变化不能中断输入');
  await refresh({ devices: [{ ...observed, merge_suggestion: { old_mac: '02:23:45:67:89:ab', score: 90 } }, other] });
  assert.deepEqual(await readDrafts(), drafts, '合并建议不能替换设备表单');
  assert.equal(await card(1).locator('[data-f="down"]').inputValue(), '0.5', '另一台设备不能继承草稿');
  devicesReply = { devices: [{ ...observed, down_mbps: 19, up_mbps: 26 }, other] };
  await action('apply-limit'); await finish();
  assert.deepEqual(posts.at(-1), { action: 'rule_set', params: { mac: observed.mac, rate_down: '19mbit', rate_up: '26mbit' } });
  await refresh({ devices: [observed] });
  assert.deepEqual(await readDrafts(), ['2', '0.5', ...drafts.slice(2)], '限速已保存只释放带宽输入，弱网仍待提交');
  devicesReply = { devices: [{ ...observed, delay_enabled: true, delay_ms: 101, jitter_ms: 9, loss_pct: 3.75 }] };
  await action('apply-delay'); await finish();
  assert.deepEqual(posts.at(-1), { action: 'delay_set', params: { mac: observed.mac, delay_ms: '101', jitter_ms: '9', loss_pct: '3.75' } });
  await refresh({ devices: [observed] });
  assert.deepEqual(await readDrafts(), ['2', '0.5', '', '', ''], '已提交的弱网参数应跟随最新回读');
  console.log('PASS 读回差异、SQM 和合并建议变化保留同一设备的未提交输入');

  const sample = { scope: 'hotspot', mac: observed.mac, src_ip: observed.ip, sport: 49152,
    dst_ip: '198.51.100.1', dport: 443, proto: 'tcp' };
  flowReply = { ok: true, readable: false, flows: [] };
  await page.evaluate(() => {
    const previous = req;
    window.req = function (method, url, data, options) {
      if (url.startsWith(V6_API.scalpelFlows + '?') || url === V6_API.scalpelCut) return fetchReq(method, url, data, options);
      return previous(...arguments);
    };
    const d = S.devices[0];
    S.conn[d.mac] = { at: Date.now(), ip: d.ip, sim: !!d.sim, r: { readable: true, mac: d.mac,
      conns: [{ name: '只读样本', dst: '198.51.100.1', dport: 443, bps: 1000 }] } };
    openScalpelDrawer(d.mac, d.ip, d.name, 'hotspot');
    v6StopScalpelTimer();
  });
  const list = page.locator('#v6-scalpel-list');
  await page.waitForFunction(() => !V6.scalpel.loading);
  assert.match(await list.innerText(), /仅供参考/);
  assert.match(await page.locator('#v6-sc-cnt-pill').innerText(), /读取失败/);
  assert.equal(await list.locator('button').count(), 0);
  flowReply = { ok: true, readable: true, scope: 'hotspot', flows: [
    sample, { ...sample, sport: 49153, proto: '' }, { ...sample, sport: 49154 }
  ] };
  await page.evaluate(() => v6FetchScalpelFlows());
  assert.match(await list.innerText(), /只读/);
  const actions = list.locator('[data-v6-act="scalpel-cut-once"]');
  assert.equal(await actions.count(), 2);
  await page.locator('[data-v6-act="scalpel-pause"]').click();
  await actions.nth(1).click();
  await page.waitForFunction(() => testToasts.some(t => t[0] === '未清理' && t[1] === 'err'));
  assert.deepEqual(cuts, [{ ...sample, sport: 49154, mode: 'cut_once' }]);
  assert.equal(await actions.count(), 2);
  await page.locator('[data-v6-act="scalpel-close"]').click();
  assert.deepEqual(issues, []);
  console.log('PASS 实时连接失效后缓存只读，恢复后仅提交所选完整记录，失败不隐藏原记录');

  const uid = 14561, pkg = 'example.test.app';
  const fw = (mode, sync_dirty = false) => ({ ok: true, sync_dirty, blocked_domains: [], uid_rules: [
    { uid, pkg, mode, app_name: '测试应用', block_targets: ['198.51.100.16'] }
  ] });
  firewallReply = fw('block_all');
  posts.length = 0;
  await page.evaluate(({ uid, pkg }) => {
    testToasts.length = 0;
    const previous = req;
    window.req = function (method, url, data, options) {
      if (url === V6_API.localFirewall) return fetchReq(method, url, data, options);
      if (url.startsWith(V6_API.scalpelFlows + '?')) return Promise.resolve({
        readable: true, scope: 'host', host_readable: true, host_uid_readable: false, flows: []
      });
      return previous(...arguments);
    };
    V6.host.fwLoadedAt = 0;
    V6.mutUntil.hostFw = 0;
    v6OpenHostAppSheet(uid, pkg, '测试应用', false);
    v6PauseHostAppSheetTimer();
  }, { uid, pkg });
  const picker = page.locator('#v6-host-fw-picker');
  const allow = picker.locator('[data-fw-mode="allow"]');
  const activeMode = () => picker.locator('.on').getAttribute('data-fw-mode');
  await picker.locator('[data-fw-mode="block_all"].on').waitFor();
  // 防火墙配置和 UID 归属由两次异步读取提供，分别等待可见结果。
  const flows = page.locator('#v6-host-sheet-flows');
  await flows.locator('.note.err').waitFor({ state: 'visible' });
  assert.equal(await page.locator('#v6-host-sheet-cnt').innerText(), '读取失败');
  assert.match(await flows.innerText(), /UID 归属/);
  answer = () => { firewallReply = {}; return { ok: false, error: '无法应用' }; };
  await allow.click();
  await page.waitForFunction(() => !V6.host.fwSaving && testToasts.some(t => t[0].includes('无法应用')));
  assert.equal(await picker.locator('.on').count(), 0);
  assert.match(await page.locator('#v6-host-sheet-ips').innerText(), /请刷新/);
  assert.equal(posts.length, 1);
  assert.equal(posts[0].action, 'self_firewall_set');
  assert.equal(posts[0].params.mode, 'allow');
  assert.equal(posts[0].params.block_targets, undefined);
  firewallReply = fw('block_all');
  await page.evaluate(() => v6LoadHostFirewall(true));
  assert.equal(await activeMode(), 'block_all');
  answer = () => { firewallReply = fw('allow', true); return { ok: true }; };
  await allow.click();
  await page.waitForFunction(() => !V6.host.fwSaving && testToasts.some(t => t[0].includes('同步尚未确认') && t[1] === 'warn'));
  assert.equal(await activeMode(), 'allow');
  assert.match(await page.locator('#v6-host-sheet-ips').innerText(), /待防火墙同步/);
  answer = () => { firewallReply = fw('block_cleartext'); return { ok: true }; };
  await picker.locator('[data-fw-mode="block_cleartext"]').click();
  await page.waitForFunction(() => !V6.host.fwSaving && testToasts.some(t => t[0].includes('已保存「测试应用」')));
  assert.equal(await activeMode(), 'block_cleartext');
  assert.match(await page.locator('#v6-host-sheet-ips').innerText(), /198\.51\.100\.16/);
  assert.equal(posts.length, 3);
  assert.deepEqual(issues, []);
  console.log('PASS 本机防火墙写入失败、复读失败、恢复、待同步与保留 IP 目标');

}

// 针对真实设置页的写入和回读竞态。整个 localhost 路由受控，所有其他地址一律拒绝。
async function checkSettings(page, preview) {
  const base = 'http://localhost', errors = [], posts = [];
  let config, alerts, unavailable = true, dropPost = false, hold;
  let dnsError = false, aclScenario = '', accessReads = 0;
  const dns = {ok:true, enabled:true, active:true, healthy:true, state:'active', cleanup_pending:false, rules_verified:true,
    block_mode:'nxdomain', log_queries:false, log_redact:true, stats:{queries:0,cached:0,blocked:0,p50_ms:0,p95_ms:0}};
  function pauseRead(path) {
    let start, release;
    const entered = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(Error('未收到请求 ' + path)), 9000);
      start = snapshot => { clearTimeout(timer); resolve(snapshot); };
    });
    const wait = new Promise(resolve => { release = resolve; });
    hold = { path, start, wait };
    return { entered, release };
  }
  page.setDefaultTimeout(9000);
  page.on('pageerror', e => errors.push(String(e)));
  await page.route('**/*', async route => {
    const req = route.request(), url = req.url();
    if (url === base + '/') return route.fulfill({path:preview,contentType:'text/html;charset=utf-8'});
    if (!url.startsWith(base + '/api/')) return route.abort();
    const path = url.slice(base.length);
    if (path === '/api/action') {
      assert.equal(req.method(), 'POST');
      assert.equal(req.headers()['x-hnc-csrf'], '1');
      const body = req.postDataJSON();
      posts.push(body);
      const on = body.params.enabled === 'true';
      if (body.action === 'remote_enabled_set') config.remote_enabled = on;
      else if (body.action === 'alert_config_set') {
        const p = body.params;
        if (p.section === 'master') alerts.enabled = on;
        else {
          const part = alerts[p.section];
          part.enabled = on;
          if (p.limit_gb != null) Object.assign(part,{limit_bytes:Math.floor(Number(p.limit_gb)*1073741824),warn_at_pct:Number(p.warn_pct)});
          if (p.ratio != null) Object.assign(part,{ratio_threshold:Number(p.ratio),min_bytes:Number(p.min_mb)*1048576});
          if (p.quiet_start != null) Object.assign(part,{quiet_hour_start:Number(p.quiet_start),quiet_hour_end:Number(p.quiet_end),min_interval_sec:Number(p.min_interval_sec)});
        }
      }
      else if (body.action === 'webui_access_set') {
        const p = body.params, s = aclScenario;
        if (['self_lockout','repair_busy'].includes(s)) return route.fulfill({status:409,json:{ok:false,error:s}});
        const mode = s === 'conflict' ? 'local_only' : p.mode;
        const macs = s === 'mismatch' ? ['192.0.2.55'] : p.macs.includes('AA-BB')
          ? ['aa:bb:cc:dd:ee:01','2001:db8::1','192.0.2.20'] : p.macs.split(',').filter(Boolean);
        const firewall = ['partial','failed'].includes(s) ? s : 'verified';
        config.webui_access = {mode,macs,config_valid:true,firewall:firewall==='verified'?'applied mode='+mode:firewall};
        if (s === 'drop') return route.abort('failed');
        if (s === 'legacy') return route.fulfill({json:{ok:true,detail:'WEBUI_GUARD=applied'}});
        return route.fulfill({json:{ok:true,status:firewall==='verified'?'verified':'partial',steps:{http:'verified',firewall}}});
      }
      else if (body.action === 'autorate_set') {
        config.autorate = { enabled:body.params.autorate_enabled === 'true' };
        for (const key of ['down_min_mbps','down_max_mbps','up_min_mbps','up_max_mbps','rtt_delta_ms']) {
          if (body.params[key] != null) config.autorate[key] = Number(body.params[key]);
        }
        return route.fulfill({json:{ok:true,status:'verified',steps:{down:'verified',up:'verified'}}});
      }
      else if (body.action === 'dns_takeover_set') {
        if (body.params.log_queries != null) {
          dns.log_queries = body.params.log_queries === 'true';
          return route.fulfill({json:{ok:true,status:'verified'}});
        }
        Object.assign(dns, { enabled:on, active:false, healthy:false, cleanup_pending:!on, rules_verified:false,
          state:on ? 'waiting_hotspot' : 'error', last_error:on ? '' : '未确认旧规则撤销' });
        return route.fulfill({json:{ok:on,status:on?'pending_sync':'partial',steps:{config:'verified',runtime:'pending'}}});
      } else throw Error('未预期的测试写入 ' + body.action);
      if (dropPost) { dropPost = false; return route.abort('failed'); }
      return route.fulfill({ json: {ok:true} });
    }
    if (path === '/api/dns') return dnsError ? route.fulfill({status:503,json:{ok:false,error:'dns_unavailable'}}) : route.fulfill({json:dns});
    if (!['/api/config','/api/alert_config'].includes(path)) return route.abort();
    assert.equal(req.method(),'GET');
    if (unavailable) return route.fulfill({ status:503, json:{ok:false,error:'config_unavailable',detail:'本机配置暂不可读'} });
    if (aclScenario && path === '/api/config') accessReads++;
    // 捕获当时的完整响应，避免后续写入通过共享嵌套对象篡改已挂起的旧响应。
    const json = JSON.parse(JSON.stringify(path === '/api/config' ? config : alerts));
    if (hold && hold.path === path) {
      const paused = hold; hold = null;
      paused.start(json); await paused.wait;
    }
    return route.fulfill({ json });
  });
  await page.addInitScript(() => { window.testFetch = window.fetch.bind(window); });
  await page.goto(base + '/');
  await pausePreview(page, 'alertCfg');
  [config,alerts] = await page.evaluate(async () => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离的预览页面');
    await api._q;
    const local = req, show = toast;
    window.previewReq = local;
    window.fetch = window.testFetch;
    window.notices = [];
    window.toast = function (msg, tone) { notices.push([msg, tone]); return show(...arguments); };
    window.req = function (method, path, data, opt) {
      if (path === '/api/action' && ['alert_config_set','remote_enabled_set','dns_takeover_set','autorate_set','webui_access_set'].includes(data.action)) return fetchReq(method,path,data,opt);
      // 在聚合快照不提供配置的后端，设置页只会收到直接读取的那份配置。
      if (path.startsWith('/api/vector_sync')) return local(...arguments).then(r => {
        const live = {...r}; delete live.config; delete live.cfg; return live;
      });
      if (path === '/api/dns') return fetchReq(method,path,data,opt);
      if (path === '/api/config' || path === '/api/alert_config') {
        return fetchReq(method,path,data,window.shortRead ? {timeout:120} : opt);
      }
      return local(...arguments);
    };
    return [{...S.cfg,remote_enabled:false}, {...S.alertCfg,enabled:false}];
  });
  const open = async key => {
    const card = page.locator('[data-foldkey="' + key + '"]');
    const button = card.locator('[data-key="' + key + '"]').first();
    await button.scrollIntoViewIfNeeded();
    if (!await card.evaluate(el => el.classList.contains('open'))) {
      await button.tap();
      // ensureAboveTabbar 在折叠动画后调整滚动位置，最大移动 320px。等卡片真正停稳后再触控。
      await card.evaluate(el=>new Promise((resolve,reject)=>{
        const start=performance.now(), delay=motionOn() ? themePhys().foldMs : 30;
        let last, stable=0;
        function frame(now) {
          const rect=el.getBoundingClientRect(), key=rect.top+'|'+rect.bottom;
          stable=key===last && now-start>delay ? stable+1 : 0;
          if (stable>=3 && el.classList.contains('open')) return resolve();
          if (now-start>4000) return reject(Error('折叠卡片尚未稳定'));
          last=key;
          requestAnimationFrame(frame);
        }
        requestAnimationFrame(frame);
      }));
    }
    return card;
  };
  await page.evaluate(() => go('settings'));
  await page.waitForFunction(() => S.cfgError && S.alertCfgError);
  const remote = await open('scard-rem');
  const retry = remote.locator('[data-act="cfg-retry"]'), toggle = remote.locator('[data-set="remote"]');
  await retry.waitFor();
  assert.equal(await toggle.count(),0);
  assert.doesNotMatch(await remote.innerText(),/已关闭/);
  assert.equal(await remote.locator('[data-key="tokens"]').count() > 0,true);
  const alarm = await open('scard-alert');
  const master = alarm.locator('[data-set="amaster"]');
  assert.equal(await master.count(),0);
  assert.doesNotMatch(await alarm.innerText(),/已开启/);
  unavailable = false;
  await alarm.locator('[data-act="alert-retry"]').tap();
  await master.waitFor();
  await retry.tap();
  await toggle.waitFor();
  assert.equal(await toggle.getAttribute('aria-checked'),'false');
  assert.equal(await master.getAttribute('aria-checked'),'false');
  assert.equal(posts.length,0);
  console.log('PASS 配置或告警 503 保留重读和撤销入口，未核验时不展示默认开关');
  const old = pauseRead('/api/alert_config');
  await page.evaluate(() => { window.early = loadAlertConfig(); });
  await old.entered;
  await master.tap();
  await page.waitForFunction(() => S.alertCfg.enabled === true && !document.querySelector('[data-set="amaster"].pending'));
  old.release(); await page.evaluate(async () => { await early; renderSettings(false); });
  assert.equal(await master.getAttribute('aria-checked'),'true');
  assert.equal(posts.length,1);
  console.log('PASS 告警跨代次旧响应不覆盖较新的写入读回');
  const timed = pauseRead('/api/config');
  await page.evaluate(() => { window.shortRead = true; });
  await toggle.tap();
  await timed.entered;
  await retry.waitFor();
  timed.release();
  assert.equal(config.remote_enabled,true);
  assert.equal(await toggle.count(),0);
  assert.doesNotMatch(await remote.innerText(),/已关闭/);
  assert.match(await page.evaluate(() => notices.at(-1)[0]),/已保存.*未确认/);
  await page.evaluate(() => { window.shortRead = false; });
  await retry.tap(); await toggle.waitFor();
  assert.equal(await toggle.getAttribute('aria-checked'),'true');
  assert.equal(posts.length,2);
  dropPost = true;
  await toggle.tap();
  await page.waitForFunction(() => S.cfg.remote_enabled === false && notices.at(-1)[0].includes('提交异常'));
  assert.equal(await toggle.getAttribute('aria-checked'),'false');
  assert.equal(posts.length,3);
  console.log('PASS 远程访问写入后回读超时与写入回执丢失，恢复只读不重复提交');
  const early = pauseRead('/api/config');
  await page.evaluate(() => { window.early = loadConfig(); });
  await early.entered;
  config.remote_enabled = true;
  await page.evaluate(() => loadConfig());
  early.release(); await page.evaluate(async () => { await window.early; renderSettings(false); });
  assert.equal(await toggle.getAttribute('aria-checked'),'true');
  assert.equal(posts.length,3);
  assert.deepEqual(errors,[]);
  console.log('PASS 同一写入代次后台重启或外部变更，旧配置回包不覆盖新结果');

  await open('scard-dpi');
  const dnsCard = await open('dnst');
  const dnsButton = dnsCard.locator('[data-set="dnst"]'), dnsRetry = dnsCard.locator('[data-act="dns-read"]');
  await dnsRetry.waitFor();
  assert.match(await dnsCard.innerText(),/转发规则已核验/);
  assert.doesNotMatch(await dnsCard.innerText(),/P50|今天已解析/);
  await dnsButton.tap();
  await page.waitForFunction(() => S.dns.cleanup_pending && notices.at(-1)[0].includes('撤销待核验'));
  assert.equal(await dnsButton.getAttribute('aria-checked'),'false');
  assert.match(await dnsCard.innerText(),/旧规则撤销待核验/);
  assert.equal(await page.evaluate(() => notices.at(-1)[1]),'warn');
  await dnsButton.tap();
  await page.locator('#cf-ok').tap();
  await page.waitForFunction(() => S.dns.state === 'waiting_hotspot' && notices.at(-1)[0].includes('待同步'));
  assert.equal(await dnsButton.getAttribute('aria-checked'),'true');
  assert.match(await dnsCard.innerText(),/等待热点/);
  dnsError = true;
  await dnsRetry.tap();
  await page.waitForFunction(() => S.dns.err);
  assert.equal(await dnsButton.count(),0);
  assert.match(await dnsCard.innerText(),/配置未确认/);
  dnsError = false;
  Object.assign(dns, { active:true, healthy:true, state:'active', rules_verified:true });
  await dnsRetry.tap(); await dnsButton.waitFor();
  await dnsCard.locator('[data-set="dnslog"]').tap();
  await page.waitForFunction(() => S.dns.log_queries && notices.at(-1)[0].includes('规则已核验'));
  assert.equal(await dnsCard.locator('[data-set="dnslog"]').getAttribute('aria-checked'),'true');
  assert.equal(posts.length,6);
  assert.deepEqual(errors,[]);
  console.log('PASS DNS 撤销未核验、待热点、读取失败、恢复与查询日志实际保存状态');

  // 服务端按二进制 GB 转整数字节，例值来自持久化文件。显示和再次保存都必须保持精度。
  const refreshAlerts = () => page.evaluate(async () => { await loadAlertConfig(); renderSettings(false); });
  alerts.anomaly_traffic = {enabled:false,ratio_threshold:1.1,min_bytes:0};
  alerts.unknown_device = {enabled:true,quiet_hour_start:23,quiet_hour_end:7,min_interval_sec:75};
  for (const [gb, bytes] of [['0.01',10737418], ['0.09',96636764], ['1.25',1342177280]]) {
    alerts.monthly_quota = {enabled:false,limit_bytes:bytes,warn_at_pct:90};
    await refreshAlerts();
    const card = await open('aq');
    assert.equal(await card.locator('#aq-gb').inputValue(),gb);
    await card.locator('[data-act="aq-save"]').tap();
    await page.waitForFunction(() => S.alertCfg.monthly_quota.enabled && !document.querySelector('[data-act="aq-save"].busy'));
    assert.deepEqual(posts.at(-1).params,{section:'monthly_quota',enabled:'true',limit_gb:gb,warn_pct:'90'});
    assert.equal(alerts.monthly_quota.limit_bytes,bytes);
  }
  const an = await open('aa');
  assert.equal(await an.locator('#aa-mb').inputValue(),'0');
  await an.locator('[data-act="aa-save"]').tap();
  await page.waitForFunction(() => S.alertCfg.anomaly_traffic.enabled);
  assert.deepEqual(posts.at(-1).params,{section:'anomaly_traffic',enabled:'true',ratio:'1.1',min_mb:'0'});
  const ud = await open('ud');
  assert.equal(await ud.locator('#ud-iv').inputValue(),'1.25');
  await ud.locator('[data-set="ud"]').tap();
  await page.waitForFunction(() => !S.alertCfg.unknown_device.enabled);
  assert.deepEqual(posts.at(-1).params,{section:'unknown_device',enabled:'false'});
  assert.equal(alerts.unknown_device.min_interval_sec,75);
  alerts.monthly_quota = {enabled:true,limit_bytes:5368709,warn_at_pct:90};
  await refreshAlerts();
  const aq = await open('aq');
  await aq.locator('[data-set="aq"]').tap();
  await page.waitForFunction(() => !S.alertCfg.monthly_quota.enabled);
  assert.deepEqual(posts.at(-1).params,{section:'monthly_quota',enabled:'false'});
  assert.equal(alerts.monthly_quota.limit_bytes,5368709);
  assert.deepEqual(errors,[]);
  console.log('PASS 月额度 0.01、0.09、1.25 GB 逐字节保真，异常 0 MB、75 秒、旧额度开关保留阈值');

  const demo = await page.evaluate(async () => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('仅允许开发预览');
    const post = (action,params) => previewReq('POST','/api/action',{action,params});
    await post('alert_config_set',{section:'monthly_quota',enabled:'true',limit_gb:'0.09',warn_pct:'92'});
    await post('alert_config_set',{section:'monthly_quota',enabled:'false'});
    await post('alert_config_set',{section:'anomaly_traffic',enabled:'true',min_mb:'0',ratio:'3'});
    const settings = await previewReq('GET','/api/alert_config');
    await post('hotspot_stop',{});
    const waiting = await post('dns_takeover_set',{enabled:'true'});
    const held = await previewReq('GET','/api/dns');
    await post('hotspot_start',{});
    const running = await previewReq('GET','/api/dns');
    await post('dns_takeover_set',{enabled:'false'});
    const off = await previewReq('GET','/api/dns');
    return [settings.monthly_quota,settings.anomaly_traffic.min_bytes,waiting.status,held.state,
      running.rules_verified,running.active,off.state,off.rules_verified,off.cleanup_pending];
  });
  assert.deepEqual(demo,[{enabled:false,limit_bytes:96636764,warn_at_pct:92},0,'pending_sync','waiting_hotspot',true,true,'off',true,false]);
  assert.deepEqual(errors,[]);
  console.log('PASS 仅开发预览的告警阈值、DNS 待热点、接管和撤销契约');

  await page.evaluate(() => {
    const previous = req;
    const sample = {ok:true,hotspot_active:true,summary:{controlled_devices:1,hitting_count:1},devices:[{mac:'0a:00:00:00:00:01',verdict:'hit',down_delta_bytes:1}]};
    window.calls = [];
    window.req = function (method,url,data,opt) {
      if (url === '/api/action' && data.action === 'dataplane_verify_run') {
        calls.push([method,opt.timeout,opt.maxTime]);
        if (data.params.resync === '1') return new Promise((resolve,reject) => {
          window.breakRepair = () => { window.breakRepair = null; reject(HttpError('回执中断',0)); };
        });
        return Promise.resolve(sample);
      }
      if (url.startsWith('/api/dataplane_verify')) { calls.push([method,'sample']); return Promise.resolve(sample); }
      if (url.startsWith('/api/health_check')) { calls.push([method,'health']); return Promise.resolve({cards:[{id:'dataplane',status:'ok'}]}); }
      return previous(...arguments);
    };
  });
  const diag = await open('scard-dpv');
  const repair = diag.locator('[data-dpv-act="repair"]');
  await repair.tap();
  await page.waitForFunction(() => api.repairBusy && window.breakRepair);
  assert.equal(await repair.isDisabled(),true);
  assert.deepEqual(await page.evaluate(async () => {
    const conflict = api.action('alert_config_set',{section:'master',enabled:'false'}).then(()=>0,e=>e.status);
    const duplicate = execQuickHealthFix('dataplane_verify_run');
    return Promise.race([Promise.all([conflict,duplicate]),new Promise(resolve => setTimeout(()=>resolve(null),600))]);
  }), [409,false]);
  await page.evaluate(() => breakRepair());
  await page.waitForFunction(() => !DPV_STATE.loading && DPV_STATE.lastData.restore_issue);
  assert.match(await diag.innerText(),/重下发未确认/);
  assert.equal(await repair.isDisabled(),false);
  await diag.locator('[data-dpv-act="run"]').tap();
  await page.waitForFunction(() => !DPV_STATE.loading && !DPV_STATE.lastData.restore_issue);
  await page.evaluate(() => renderQuickHealthSheet({cards:[{id:'dataplane',status:'fail',fix_action:'dataplane_verify_run'}]}));
  const healthRepair = page.locator('[data-qh-fix="dataplane_verify_run"]');
  await healthRepair.tap();
  await page.waitForFunction(() => api.repairBusy && window.breakRepair);
  assert.equal(await healthRepair.isDisabled(),true);
  await page.evaluate(async () => { await HNCDataPlaneVerify.repair(); breakRepair(); });
  await page.waitForFunction(() => !S.quickRepairBusy && S.quickHealth && S.quickHealth.subline && S.quickHealth.subline.includes('未确认'));
  assert.deepEqual(await page.evaluate(() => calls), [
    ['POST',180000,175], ['GET','sample'], ['POST',25000,22], ['POST',180000,175], ['GET','health']
  ]);
  assert.equal(posts.length,12);
  assert.deepEqual(errors,[]);
  console.log('PASS 设置和健康页仅手动修复使用长预算，跨入口防重、占用即拒绝、断连只读');
  for(const pending of [true,false]) {
    const text=await page.evaluate(value=>{
      renderQuickHealthSheet({overall:'ok',items:[{id:'shaping_offload',status:'ok',
        verdict:'规则检查通过',metrics:{app_limits_pending:value}}]},true);
      return document.querySelector('#sheet').textContent;
    },pending);
    if(pending){assert.match(text,/应用限速待同步/);assert.doesNotMatch(text,/规则检查通过/);}
    else {assert.doesNotMatch(text,/应用限速待同步/);assert.match(text,/规则检查通过/);}
  }
  console.log('PASS 健康卡收到应用限速待同步标记时不显示规则已通过，复测清除后正常展示');


  config.global_shaper_enabled = false;
  config.autorate = {enabled:false, down_min_mbps:1, up_min_mbps:1, down_max_mbps:10, up_max_mbps:9, rtt_delta_ms:5};
  await page.evaluate(async () => {
    closeSheet(0);
    S.caps = {tc_htb:true, uplink_supported:true};
    await loadConfig();
    renderSettings(false);
  });
  await open('scard-qos');
  const ar = await open('autorate');
  const apply = ar.locator('[data-act="ar-save"]');
  const edit = async (id, value) => {
    await ar.locator('#ar-'+id).fill(value);
    await ar.locator('#ar-'+id).blur();
  };
  await edit('dmax','4.999'); await apply.tap();
  assert.match(await page.evaluate(() => notices.at(-1)[0]),/下行.*5/);
  await edit('dmax','5'); await edit('umax','1.999'); await apply.tap();
  assert.match(await page.evaluate(() => notices.at(-1)[0]),/上行.*2/);
  assert.equal(posts.length,12);
  await edit('umax','2');
  const delayed = pauseRead('/api/config');
  await apply.tap();
  const previous = await delayed.entered;
  assert.equal(config.autorate.enabled,true);
  assert.equal(config.global_shaper_enabled,false);
  config.autorate.down_max_mbps = 6; // 提交已核验，随后有更新的配置，手动刷新先返回。
  await page.evaluate(() => loadConfig());
  assert.equal(previous.autorate.down_max_mbps,5, '在途旧回执必须仍是保存时的 5 Mbps');
  const observed = await page.evaluate(() => {
    const current = { ...S.cfg.autorate, cur_down_mbps:5, cur_up_mbps:2, state:'active' };
    const stale = { ...current, down_max_mbps:320, cur_down_mbps:120 };
    function observe(autorate) {
      applyLive({ ...S.live, autorate });
      return [
        S.cfg.autorate.down_max_mbps, S.cfg.autorate.enabled,
        document.querySelector('[data-foldkey="autorate"] .row-h .s').textContent,
        document.querySelector('#ar-observation').textContent,
        document.querySelector('#ar-dmax').value
      ];
    }
    return [observe(current), observe(stale), observe(current), observe(undefined)];
  });
  for (const [index, [max,enabled,summary,detail,draft]] of observed.entries()) {
    assert.deepEqual([max,enabled,draft], [6,true,'5'], '轮询不能改写已确认的上限、开关或草稿');
    if (index % 2 === 0) {
      assert.match(summary,/↓5/); assert.match(detail,/目标 ↓5/);
    } else {
      assert.doesNotMatch(summary+detail,/↓|动态巡航/);
      assert.match(summary,/等待状态/);
    }
  }
  delayed.release();
  await page.waitForFunction(() => !bandwidthBusy);
  assert.equal(await page.evaluate(() => S.cfg.autorate.down_max_mbps),6);
  assert.match(await page.evaluate(() => notices.at(-1)[0]),/回读.*不一致/);
  assert.equal(await page.evaluate(() => notices.at(-1)[1]),'warn');
  assert.equal(await ar.locator('#ar-dmax').inputValue(),'5', '冲突时保留正在编辑的草稿');
  assert.equal(posts.length,13);
  await apply.tap();
  await page.waitForFunction(() => !bandwidthBusy && S.cfg.autorate.down_max_mbps === 5);
  assert.equal(posts.length,14);
  assert.match(await page.evaluate(() => notices.at(-1)[0]),/已核验/);
  const baseline = await page.evaluate(async () => {
    const post = (action,params) => previewReq('POST','/api/action',{action,params});
    await post('global_shaper_set',{enabled:'false'});
    await post('autorate_set',{autorate_enabled:'true',down_max_mbps:'8',up_max_mbps:'3'});
    const cfg = await previewReq('GET','/api/config');
    return [cfg.global_shaper_enabled,cfg.autorate.enabled];
  });
  assert.deepEqual(baseline,[false,true]);
  assert.deepEqual(errors,[]);
  console.log('PASS 自适应峰值下界、配置外部变更和同代旧回读、保留输入及静态基准');

  await open('scard-rem');
  const access = await open('webacc');
  const selectAccess = mode => access.locator('[data-seg="webacc-mode"] [data-v="'+mode+'"]').tap();
  const saveAccess = access.locator('[data-act="webacc-save"]'), addresses = access.locator('#webacc-macs');
  const notice = () => page.evaluate(()=>notices.at(-1));
  const sendAccess = async scenario => {
    aclScenario = scenario;
    const last = await page.evaluate(()=>notices.length), count = posts.length;
    await saveAccess.tap();
    await page.waitForFunction(n=>notices.length > n && !document.querySelector('[data-act="webacc-save"].pending'),last);
    assert.equal(posts.length,count+1);
    return notice();
  };
  await selectAccess('local_only');
  const denied = await sendAccess('repair_busy');
  assert.doesNotMatch(denied[0],/锁在|白名单/);
  assert.match(denied[0],/修复/);
  assert.equal(await page.evaluate(()=>S.cfg.webui_access.mode),'all');
  assert.match((await sendAccess('self_lockout'))[0],/锁在/);
  assert.equal(accessReads,2);
  await selectAccess('allowlist');
  await addresses.fill('AA-BB-CC-DD-EE-01，aa:bb:cc:dd:ee:01;2001:0db8::1 ::ffff:192.0.2.20');
  const partial = await sendAccess('partial');
  assert.equal(partial[1],'warn');
  assert.match(partial[0],/HTTP.*防火墙.*部分/);
  assert.match(await access.innerText(),/上次防火墙记录/);
  assert.equal(await addresses.inputValue(),'aa:bb:cc:dd:ee:01, 2001:db8::1, 192.0.2.20');
  const failed = await sendAccess('failed');
  assert.equal(failed[1],'warn'); assert.match(failed[0],/HTTP.*防火墙.*未/);
  const legacy = await sendAccess('legacy');
  assert.equal(legacy[1],'warn'); assert.match(legacy[0],/防火墙.*未/);
  const success = await sendAccess('verified');
  assert.match(success[0],/HTTP.*防火墙.*已核验/);
  assert.equal(success[1],'ok');
  await selectAccess('local_only');
  const drop = await sendAccess('drop');
  assert.equal(drop[1],'warn'); assert.match(drop[0],/未确认.*回读/);
  assert.equal(await page.evaluate(()=>S.cfg.webui_access.mode),'local_only');
  await selectAccess('all');
  const conflict = await sendAccess('conflict');
  assert.equal(conflict[1],'warn'); assert.match(conflict[0],/回读.*不一致/);
  assert.equal(await page.evaluate(()=>S.cfg.webui_access.mode),'local_only');
  await selectAccess('allowlist');
  const mismatch = await sendAccess('mismatch');
  assert.equal(mismatch[1],'warn'); assert.match(mismatch[0],/回读.*不一致/);
  const slowACL = pauseRead('/api/config');
  aclScenario = 'verified';
  await addresses.fill('192.0.2.21');
  await saveAccess.tap(); await slowACL.entered;
  assert.equal(await saveAccess.isDisabled(),true);
  await addresses.fill('192.0.2.22');
  await addresses.blur();
  slowACL.release();
  await page.waitForFunction(()=>!webAccessBusy);
  assert.equal(await addresses.inputValue(),'192.0.2.22');
  assert.deepEqual(await page.evaluate(()=>S.cfg.webui_access.macs),['192.0.2.21']);
  unavailable = true;
  const unknown = await sendAccess('verified');
  assert.equal(unknown[1],'warn'); assert.match(unknown[0],/未确认|未核验/);
  await retry.waitFor();
  assert.equal(await saveAccess.count(),0);
  unavailable = false;
  config.webui_access = {mode:'local_only',macs:[],config_valid:false,firewall:'applied stale'};
  await retry.tap(); await open('webacc');
  assert.match(await access.innerText(),/配置不可读.*仅本机/);
  assert.doesNotMatch(await access.innerText(),/applied stale/);
  const before = posts.length;
  await saveAccess.tap(); await page.locator('#cf-ok').waitFor();
  assert.match(await page.locator('#sheet').innerText(),/重建.*名单/);
  await page.locator('#sheet [data-close]').first().tap();
  assert.equal(posts.length,before);
  await saveAccess.tap(); await page.locator('#cf-ok').tap();
  await page.waitForFunction(()=>S.cfg.webui_access.config_valid === true && !webAccessBusy);
  assert.equal(posts.length,before+1);
  assert.equal(await page.evaluate(()=>S.cfg.webui_access.mode),'local_only');
  assert.deepEqual(errors,[]);
  console.log('PASS WebUI 访问模式、名单规范化、分层核验、409 分流、旧版本、断连、编辑冲突、配置损坏重建');

  const bundle = '{"files":{"templates.json":{"simple":{"down_mbps":8.50}}},"file_count":1,"sha256":"'+'a'.repeat(64)+'"}';
  await page.evaluate(raw=>{
    const prior = req;
    window.restores=[];
    window.backupReads=0;
    window.req = function(method,path,body,opt) {
      if (path==='/api/backup' && method==='GET') {
        backupReads++;
        return Promise.resolve(opt.rawJSON ? raw : JSON.parse(raw));
      }
      if (path==='/api/backup' && method==='POST') {
        restores.push({body,seconds:opt.maxTime,ms:opt.timeout});
        return Promise.resolve({ok:true,status:'partial',restored_count:1,warnings:['防火墙待核验'],dataplane_reloaded:false});
      }
      return prior(...arguments);
    };
  },bundle);
  const exportSnapshot=async (button, count)=>{
    const wait=page.waitForEvent('download');
    await button.tap();
    const file=await wait;
    assert.match(file.suggestedFilename(),/^hnc-backup-.*\.json$/);
    assert.equal(await page.evaluate(()=>backupReads),count);
    const raw=fs.readFileSync(await file.path(),'utf8');
    assert.equal(raw,bundle);
    return raw;
  };
  const vault = await open('scard-maint');
  const first=await exportSnapshot(vault.locator('[data-set-vault="export"]'),1);
  await vault.locator('[data-set-vault="import"]').tap();
  await page.locator('#sv-paste-txt').fill(first);
  await page.locator('#sv-apply-btn').tap();
  const confirmRestore = async n=>{
    await page.locator('#cf-ok').waitFor();
    assert.match(await page.locator('#sheet').innerText(),/SHA256/);
    const prior = await page.evaluate(()=>notices.length);
    await page.locator('#cf-ok').tap();
    await page.waitForFunction(([count,prior])=>restores.length===count && notices.length>prior && notices.at(-1)[0].includes('防火墙待核验') && !api.syncBusy,[n,prior]);
    assert.equal((await notice())[1],'warn');
    assert.match(await vault.innerText(),/防火墙待核验/);
  };
  await confirmRestore(1);
  const cockpit = await open('scard-v6');
  const second=await exportSnapshot(cockpit.locator('[data-v6-act="backup-export"]'),2);
  const pick = cockpit.locator('[data-v6-act="backup-import-pick"]');
  const choose = async content=>{
    const picker = page.waitForEvent('filechooser');
    await pick.tap();
    await (await picker).setFiles({name:'hnc-test.json',mimeType:'application/json',buffer:Buffer.from(content)});
  };
  await choose('{"files":{}}');
  await page.waitForFunction(()=>notices.at(-1)[0].includes('缺少 SHA256'));
  assert.equal(await page.evaluate(()=>restores.length),1);
  await choose(second); await confirmRestore(2);
  const saved = await page.evaluate(()=>restores);
  assert.equal(saved.length,2);
  assert.deepEqual(saved[0],{body:bundle,seconds:425,ms:430000});
  assert.deepEqual(saved[0],saved[1]);
  assert.deepEqual(errors,[]);
  console.log('PASS 设置与护航各读取并下载一份原文，粘贴和文件导入保留小数、摘要校验、手动确认、恢复回读及部分警告');

  const presentation=await page.evaluate(()=>{
    const old=V6.multiIface;
    const snap={updated_at:Math.floor(Date.now()/1000),managed_downstreams:[{}],shape_targets:['ap03'],tun0_guard:{vpn_active:true,ip_rules_known:false,low16_mark_safe:true,loop_risk_detected:false}};
    function run(s,cache){
      v6ApplyMultiIfaceData(s,cache);
      const h=document.createElement('div');
      h.innerHTML=v6RenderBlackboxCardHtml();
      return h.textContent;
    }
    const out=[run({snapshot:snap}),run({snapshot:{...snap,managed_downstreams:null,shape_targets:null}}),run(snap,true),run({snapshot:{...snap,managed_downstreams:[],shape_targets:[]}})];
    V6.multiIface=old;
    return out;
  });
  assert.match(presentation[0],/整形目标.*ap03/);
  assert.match(presentation[0],/防环待核验/);
  assert.doesNotMatch(presentation.slice(1).join(''),/ap03|安全隔离/);
  assert.match(presentation[3],/暂无整形目标/);
  console.log('PASS 多网目标为未知和空集时清除旧接口，探测失败后聚合缓存不能恢复旧状态');
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-ui-flow-'));
  const html = process.argv[2] || path.join(dir, 'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), html]);
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
    for (const run of [check, checkSettings]) await run(await browser.newPage({
      viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true,
      colorScheme: 'light', reducedMotion: 'reduce', locale: 'zh-CN'
    }), html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch(e => { console.error(e); process.exitCode = 1; });
