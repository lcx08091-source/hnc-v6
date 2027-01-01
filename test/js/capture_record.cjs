// 用实际自检面板的录制逻辑和可控的健康回执检查轮询，不打开网络。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const script = fs.readFileSync(path.resolve(__dirname, '../../webroot/js/settings_panel.js'), 'utf8');
const source = script.slice(script.indexOf('var REC ='), script.indexOf('var DPV_API_PATH'));
const settle = () => new Promise(resolve => setImmediate(resolve));

async function run() {
  const timers = new Map(), listeners = new Set(), actions = [], hint = {};
  let state = {recording: true, started_at: Date.now() / 1000, minutes: 1};
  let serial = 0;
  const ctx = vm.createContext({
    S: {page: 'settings'},
    document: {hidden: false, getElementById: name => name === 'rec-hint' ? hint : null,
      addEventListener: (_, fn) => listeners.add(fn), removeEventListener: (_, fn) => listeners.delete(fn)},
    setInterval: (fn, ms) => { timers.set(++serial, {fn, ms}); return serial; },
    clearInterval: id => timers.delete(id),
    toast: () => {}, errText: String, detailJSON: r => JSON.parse(r.detail),
    api: {
      action: async action => { actions.push(action); return {ok:true,detail:'{}'}; },
      getSafe: async (_, params, fallback) => state === 'error' ? fallback : {capture_rec: state}
    }
  });
  vm.runInContext(source, ctx);
  const tick = async next => {
    state = next;
    assert.equal(timers.size, 1);
    [...timers.values()][0].fn();
    await settle();
  };
  ctx.recStart();
  await settle();
  assert.match(hint.textContent, /^录制中/);
  await tick('error');
  assert.match(hint.textContent, /未知.*上次确认/);
  assert.equal(listeners.size, 1);
  const delays = [];
  for (const next of [null, {}, 'error', 'error', 'error', 'error']) {
    await tick(next);
    delays.push([...timers.values()][0].ms);
    assert.match(hint.textContent, /未知/);
  }
  assert.ok(Math.max(...delays) > 5000 && Math.max(...delays) <= 30000);
  await tick({recording:true, minutes:1, started_at:Date.now()/1000});
  assert.match(hint.textContent, /^录制中/);
  assert.equal([...timers.values()][0].ms, 5000);
  ctx.recStart();
  await settle();
  assert.deepEqual(actions, ['capture_record']);
  state = {recording:false, stopping:true};
  ctx.recStop();
  await settle();
  assert.match(hint.textContent, /停止|保存/);
  await tick({recording:false, state:'saved', name:'rec-20261230-120000-123.pcap'});
  assert.match(hint.textContent, /已保存/);
  assert.equal(timers.size, 0);
  assert.equal(listeners.size, 0);
  assert.deepEqual(actions, ['capture_record', 'capture_record_stop']);
  console.log('录制中 → 读取失败及缺字段保留上次确认，退避毫秒', delays, '→ 恢复 → 停止中 → 已保存');

  // 停止已在后台确认后，旧的在录查询才返回，不能重新开启轮询。
  const get = ctx.api.getSafe;
  state = {recording:false, requested:true, state:'queued'};
  ctx.recStart();
  await settle();
  assert.match(hint.textContent, /等待/);
  let release;
  ctx.api.getSafe = () => new Promise(resolve => { release = resolve; });
  await tick('pending');
  ctx.api.getSafe = get;
  state = {recording:false,state:'cancelled'};
  ctx.recStop();
  await settle();
  assert.match(hint.textContent,/已取消/);
  release({capture_rec:{recording:true,minutes:10}});
  await settle();
  assert.match(hint.textContent,/已取消/);
  assert.equal(timers.size,0);
  assert.equal(listeners.size,0);

  // 自检窗口关闭后立即重开。排队中的开始动作还没送达，此时读到的空闲不能终结轮询。
  state = {recording:false,state:'idle'};
  ctx.api.action = () => new Promise(resolve => { release = resolve; });
  ctx.recStart();
  ctx.stopRecPolling();
  ctx.syncRecPolling();
  await settle();
  state = {recording:true,minutes:10};
  release({ok:true,detail:'{"requested":true}'});
  await settle();
  assert.match(hint.textContent,/^录制中/,'重开窗口后须核对未完成动作的最终状态');
  assert.equal(timers.size,1);
  assert.equal(listeners.size,1);
  ctx.stopRecPolling();

  // 切后台前读取的旧空闲快照不能在恢复后终结当前录制。
  ctx.api.getSafe = () => new Promise(resolve => { release = resolve; });
  ctx.syncRecPolling();
  ctx.document.hidden = true;
  ctx.syncRecPolling();
  ctx.api.getSafe = get;
  ctx.document.hidden = false;
  ctx.syncRecPolling();
  await settle();
  release({capture_rec:{recording:false,state:'idle'}});
  await settle();
  assert.match(hint.textContent,/^录制中/,'恢复前台应忽略旧空闲快照');
  assert.equal(timers.size,1);
  ctx.stopRecPolling();

  // 页面关闭时尚未收到停止请求的响应，回包后不得重建监听。
  ctx.api.action = () => new Promise(resolve => { release = resolve; });
  ctx.recStop();
  ctx.stopRecPolling();
  release({ok:true,detail:'{"stopping":true}'});
  await settle();
  assert.equal(timers.size,0);
  assert.equal(listeners.size,0);
  console.log('延迟的旧在录查询和弹层关闭后的动作响应均未重建轮询');
}
run().catch(e => { console.error(e); process.exitCode = 1; });
