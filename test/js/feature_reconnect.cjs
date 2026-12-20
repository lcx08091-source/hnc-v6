// node test/js/feature_reconnect.cjs [webroot]
// 真实移动版弹层和请求处理，所有回执离线构造，不连接设备或发送通知。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

function notifications(changed = false) {
  return {ok:true, local:true, revision:changed?'notice-v2':'notice-v1', last:null,
    config:{enabled:!changed,mode:changed?'root':'shell',unknown:true,anomaly:true,quota:true,
      online:false,offline:false,network:true,security:true,quiet_start:23,quiet_end:7}};
}

function hotspot(changed = false) {
  return {ok:true, local:true, revision:changed?'settings-v2':'settings-v1',
    usb:changed ? {enabled:true,available:true,active:false,state:'failed',detail:'系统拒绝 USB 共享请求，请使用系统设置。'}
      : {enabled:true,available:true,active:true,state:'verified',detail:'已核实 USB 共享接口，未检测对端能否上网。'},
    perf:changed ? {enabled:false,available:false,active:false,state:'restore_pending',detail:'接收队列恢复待核实，已暂停写入'}
      : {enabled:true,available:true,active:true,state:'active',detail:'ap0 接收队列已回读确认，RPS 掩码 0x0f'}};
}

const error = status => ({status,json:{ok:false,error:'PRIVATE_DETAIL'}});

// 隔离确认、写操作和计时器。只取出延时检查，绝不提交资源释放请求。
async function mockRelease(page) {
  const calls = await page.evaluate(async () => {
    const original = {confirmSheet, setTimeout, toast}, action = api.action, calls = [];
    try {
      window.confirmSheet = async () => true;
      api.action = async name => { calls.push(name); return {ok:true}; };
      window.toast = () => {};
      window.setTimeout = (fn,delay) => { calls.push(delay); window.releaseCheck = fn; };
      doRelease();
      await Promise.resolve(); await Promise.resolve();
      return calls;
    } finally {
      api.action = action;
      Object.assign(window,original);
    }
  });
  assert.deepEqual(calls,['cleanup_all',10000]);
}

async function exercise(browser, key) {
  const notify = key === 'notify', path = notify ? '/api/notifications' : '/api/hotspot_features';
  const snapshot = notify ? notifications : hotspot;
  let state = snapshot(), denied = false, disconnected = false, post, gate;
  const events = [];
  function hold(method) {
    let release, receive;
    const done = new Promise(resolve => { release = resolve; });
    const received = new Promise(resolve => { receive = resolve; });
    gate = {method,done,receive,release};
    return {release, async entered() {
      let timer;
      const timeout = new Promise((_,reject) => {
        timer = setTimeout(() => reject(Error('没有收到 '+method+' '+path)), 7000);
      });
      try { await Promise.race([received,timeout]); }
      finally { clearTimeout(timer); }
    }};
  }
  const {page,origin,errors} = await panel(browser,'devices',async (url,req) => {
    const p = url.pathname, method = req.method();
    if (p === '/api/vector_sync') return disconnected ? error(403) : {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
    if (p === '/api/health' && disconnected) return error(503);
    if (p !== path && p !== path+'/test') return;
    // 暂扣在途回执，确保它携带的是断线前或进入后台前的快照。
    const body = method === 'POST' ? req.postDataJSON() : null;
    const response = body ? post(body) : denied ? error(403) : {json:structuredClone(state)};
    events.push({method:p === path ? method : 'TEST',body,status:response.status||200});
    if (gate && gate.method === method) {
      gate.method = null; gate.receive();
      await gate.done;
    }
    return response;
  });
  const el = selector => page.locator(selector);
  const tap = selector => el(selector).tap();
  const text = selector => el(selector).textContent();
  const msg = () => text('#'+key+'-status');
  const idle = () => el('#'+key+'-panel[aria-busy="false"]').waitFor();
  const close = async () => {
    await tap('#'+key+'-panel [data-close]');
    await el('#sheet.show, #sheet.closing').waitFor({state:'detached'});
  };
  const open = async () => {
    await tap(notify ? '#bell' : '#roster-more');
    await tap(notify ? '#sheet.show [data-act="notifications-open"]' : '#sheet.show [data-tool="hotspot"]');
    await el('#'+key+'-panel').waitFor();
  };
  const visibility = hidden => page.evaluate(hidden => {
    if (hidden) Object.defineProperty(document,'hidden',{value:true,configurable:true});
    else delete document.hidden;
    document.dispatchEvent(new Event('visibilitychange'));
  }, hidden);
  const resume = async (panelOpen = true) => {
    await visibility(false);
    await page.waitForFunction(() => S.booted && S.connected && !pollBusy);
    if (panelOpen) await idle();
  };
  const bootAs = async offline => {
    disconnected = offline;
    await page.evaluate(retry => { clearTimeout(pollT); return boot(retry); },offline);
    assert.equal(await page.evaluate(() => S.connected),!offline);
  };
  const finish = async block => {
    block.release();
    await page.evaluate(() => Promise.all(window.featureTasks));
    gate = null;
  };
  function expectCalls(sequence) {
    assert.equal(events.map(e=>e.method+e.status).join(' '),sequence,key+' 请求顺序');
    return events.splice(0);
  }
  const usb = '[data-hotspot-feature="usb"]', perf = '[data-hotspot-feature="perf"]';
  const enabled = '[data-local="notify-enabled"]', action = notify ? '#notify-test' : usb;
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && !booting && !pollBusy);
    assert.equal(await page.evaluate(() => !!KSU),false);
    await page.evaluate(path => {
      window.featureTasks = [];
      window.hiddenRequests = [];
      for (const method of ['get','post']) {
        const original = api[method];
        api[method] = function (url) {
          const p = original.apply(this,arguments);
          if (url === path || url === path+'/test') {
            if (document.hidden) hiddenRequests.push([method,url]);
            featureTasks.push(p.catch(()=>{}));
          }
          return p;
        };
      }
    },path);

    const old = hold('GET');
    await open(); await old.entered();
    await bootAs(true);
    assert.equal(await el(action).count(),0);
    state = snapshot(true);
    await bootAs(false);
    assert.equal(await page.evaluate(()=>featureTasks.length),2,key+' 重连后未发起新读取');
    await idle();
    await finish(old); await idle();
    expectCalls('GET200 GET200');
    if (notify) {
      assert.equal(await el('#notify-mode').inputValue(),'root');
      assert.equal(await el(enabled).getAttribute('aria-checked'),'false');

      await mockRelease(page);
      disconnected = true;
      await page.evaluate(() => { clearTimeout(pollT); releaseCheck(); });
      await page.waitForFunction(() => !S.connected && !booting);
      assert.equal(await el(action).count(),0,'延时检查失败后应撤下旧操作');
      state = notifications();
      await bootAs(false); await idle();
      assert.equal(await el('#notify-mode').inputValue(),'shell');
      expectCalls('GET200');

      await mockRelease(page);
      await bootAs(true); await bootAs(false); await idle();
      expectCalls('GET200');
      const stale = await page.evaluate(() => {
        const session = S.dpiSession, get = api.get, reads = [];
        api.get = async path => { reads.push(path); return {}; };
        try {
          releaseCheck();
          return {reads,current:S.dpiSession === session && S.connected && S.booted};
        } finally { api.get = get; }
      });
      assert.deepEqual(stale,{reads:[],current:true});
      console.log('资源释放替身 · 当前检查失败撤下旧状态，过期检查不读取或中断新连接');
    } else {
      assert.match(await text('#hf-usb-state'),/操作失败.*系统拒绝 USB 共享/);
      assert.match(await text('#hf-perf-state'),/等待恢复/);
      assert.ok(await el(perf).isDisabled());
    }
    console.log(key,'重连丢弃旧响应，按新配置和实际状态显示');

    await visibility(true);
    denied = true;
    await resume();
    assert.match(await msg(),/授权失效/);
    assert.equal(await el(action).count(),0);
    denied = false; state = snapshot();
    await tap('#'+key+'-read'); await idle();
    expectCalls('GET403 GET200');

    if (notify) {
      state.last = {category:'quota',via:'root',status:'failed',ts:1700000000,detail:'系统拒绝通知请求。'};
      await el('#notify-mode').selectOption('auto');
      await el('#notify-start').selectOption('0');
      await tap(enabled);
      await visibility(true); await resume();
      assert.equal(await el('#notify-mode').inputValue(),'auto');
      assert.equal(await el('#notify-start').inputValue(),'0');
      assert.equal(await el(enabled).getAttribute('aria-checked'),'false');
      assert.match(await text('#notify-last'),/流量配额.*系统拒绝通知请求/);
      await tap(action);
      assert.match(await msg(),/先保存/);
      state = notifications(true);
      await visibility(true); await resume();
      assert.match(await msg(),/未套用旧草稿/);
      assert.equal(await el('#notify-mode').inputValue(),'root');
      expectCalls('GET200 GET200');
      // 新会话的默认值可能恰好与上一个会话相同，也不能擅自接续修改。
      await el('#notify-mode').selectOption('auto');
      await bootAs(true); await bootAs(false); await idle();
      assert.equal(await el('#notify-mode').inputValue(),'root');
      assert.match(await msg(),/未套用旧草稿/);
      expectCalls('GET200');
      const test = detail => ({json:{ok:true,result:{category:'test',via:'shell',status:'failed',ts:1700000000,detail}}});
      post = () => test('HNC 通知测试 · 0007 · 系统拒绝通知请求。');
      await tap(action); await idle();
      assert.match(await text('#notify-last'),/0007.*发送失败.*系统拒绝通知请求.*权限/);
      post = () => test('HNC 通知测试 · 0008 · PRIVATE_DETAIL');
      await tap(action); await idle();
      assert.match(await text('#notify-last'),/0008.*发送失败/);
      assert.doesNotMatch(await text('#notify-last'),/PRIVATE_DETAIL|系统拒绝/);
      post = () => error(429);
      await tap(action); await idle();
      assert.match(await msg(),/频繁/);
      expectCalls('TEST200 TEST200 TEST429 GET200');
      const lateTest = hold('POST');
      post = () => {
        const response = test('HNC 通知测试 · 0009 · 系统拒绝通知请求。');
        state.last = response.json.result;
        return response;
      };
      await tap(action); await lateTest.entered();
      await visibility(true); await finish(lateTest); await resume();
      expectCalls('TEST200 GET200');
      assert.match(await text('#notify-last'),/0009.*系统拒绝通知请求/);
    } else {
      // 两个开关不变时，USB 检测与接收队列恢复情况仍会变化。
      const next = hotspot(true);
      state.usb = next.usb; state.perf = {...next.perf,enabled:true};
      await visibility(true); await resume();
      assert.match(await text('#hf-usb-state'),/系统拒绝/);
      assert.match(await text('#hf-perf-state'),/等待恢复/);
      assert.ok(await el(perf).isEnabled());
      state.usb = {enabled:false,active:false,available:true,state:'off',detail:''};
      state.revision = 'usb-off';
      await tap('#hf-read'); await idle();
      await tap(usb); await el('#hf-enable').waitFor();
      await visibility(true); await resume();
      assert.equal(await el('#hf-enable').count(),0);
      expectCalls('GET200 GET200 GET200');
      post = () => { state = hotspot(); return {json:structuredClone(state)}; };
      await tap(usb); await tap('#hf-enable'); await idle();
      assert.match(await msg(),/已保存并核对/);
      const [write] = expectCalls('POST200 GET200');
      assert.deepEqual(write.body,{feature:'usb',enabled:true,revision:'usb-off'});
    }
    const op = notify ? 'TEST' : 'POST';
    const previous = state.revision;
    post = () => { state = snapshot(!notify); return error(409); };
    await tap(action); await idle();
    assert.match(await msg(),/设置已变/);
    assert.equal(expectCalls(op+'409 GET200')[0].body.revision,previous);
    console.log(key,'读取拒绝可重试，前台恢复重新核对，旧版本写入仅回读一次');

    const blocked = hold('POST');
    post = body => {
      if (notify) {
        state = {...notifications(true),config:body.config};
        return {json:structuredClone(state)};
      }
      return error(503);
    };
    if (notify) { await tap(enabled); await tap('#notify-save'); }
    else await tap(usb);
    await blocked.entered();
    await visibility(true); await finish(blocked);
    assert.deepEqual(await page.evaluate(()=>hiddenRequests),[]);
    await resume();
    if (notify) assert.match(await msg(),/已保存并核对/);
    else {
      assert.match(await msg(),/保存结果待确认/);
      assert.match(await text('#hf-perf-state'),/等待恢复/);
    }
    expectCalls(notify ? 'POST200 GET200' : 'POST503 GET200');

    // 提交后重连，前台恢复仍须等待上次操作结束，不能将旧会话的回执当作当前确认。
    const pending = hold('POST');
    post = body => {
      state = snapshot();
      if (notify) state.config = body.config;
      else state.usb.enabled = body.enabled;
      return {json:structuredClone(state)};
    };
    if (notify) { await tap(enabled); await tap('#notify-save'); }
    else await tap(usb);
    await pending.entered();
    await visibility(true); await visibility(false);
    await visibility(true); await visibility(false);
    assert.equal(await el(action).count(),0);
    await bootAs(true);
    await finish(pending);
    await bootAs(false); await idle();
    assert.match(await msg(),/上次.*待确认/);
    expectCalls('POST200 GET200');

    const closing = hold('POST');
    post = () => error(403);
    if (!notify && await el(usb).getAttribute('aria-checked') === 'false') {
      await tap(usb); await tap('#hf-enable');
    } else await tap(action);
    await closing.entered();
    await close(); await open();
    assert.equal(await el(action).count(),0);
    await finish(closing); await idle();
    expectCalls(op+'403 GET200');

    // 已有保存回执，核对 GET 晚于恢复后的新状态才到。旧核对不能重新授予操作权限。
    const checking = hold('GET');
    post = body => {
      if (notify) state.config = body.config;
      else state.perf.enabled = body.enabled;
      state.revision = 'saved';
      return {json:structuredClone(state)};
    };
    if (notify) { await tap(enabled); await tap('#notify-save'); }
    else await tap(perf);
    await checking.entered();
    await visibility(true); state.local = false; await resume();
    await finish(checking); await idle();
    assert.match(await text('#'+key+'-fields'),/远程只读/);
    assert.doesNotMatch(await msg(),/已保存并核对/);
    expectCalls('POST200 GET200 GET200');
    state.local = true;
    await tap('#'+key+'-read'); await idle();
    expectCalls('GET200');

    post = () => { state.local = false; return error(403); };
    await tap(notify ? action : perf); await idle();
    expectCalls(op+'403 GET200');
    assert.match(await msg(),/无权/);
    assert.match(await text('#'+key+'-fields'),/远程只读/);
    assert.ok(await el(notify ? enabled : usb).isDisabled());
    if (notify) assert.equal(await el(action).count(),0);
    else assert.ok(await el(perf).isDisabled());
    await close(); await visibility(true); await resume(false);
    assert.deepEqual(await page.evaluate(()=>hiddenRequests),[]);
    expectCalls('');
    assert.deepEqual(errors,[]);
    console.log(key,'后台零请求，跨会话和关闭重开无重复提交，权限变化后只读');
  } finally {
    if (gate) gate.release();
    await page.context().close();
  }
}
(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { for (const key of ['hf','notify']) await exercise(browser,key); }
  finally { await browser.close(); }
})().catch(e => { console.error(e); process.exitCode = 1; });
