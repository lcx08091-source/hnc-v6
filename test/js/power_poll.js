// 运行真实的前端轮询函数，在 Promise 完成前切后台，检查后续请求和定时器。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const {load} = require('./extract_fns');
const file = name => path.resolve(__dirname, '../../webroot/js', name + '.js');
const settle = () => new Promise(resolve => setImmediate(resolve));

async function pollTest() {
  const S = { connected: true, booted: true, page: 'devices', refreshMode: 'powersave', devices: [],
    live: { online: 1 }, devLoaded: true, vectorSyncState: 'supported' };
  const document = { hidden: false };
  let complete, reject, blocked = false;
  const calls = [];
  const ctx = load(file('main'), ['pollDelay', 'pollOnce'], {
    S, document, burstUntil: Date.now() + 10000, num: Number, api: { writeGen: 0, writeInFlight: 0 },
    tickN: 0, pollBusy: false, hncControlBlocked: () => blocked, shapeOf: () => '',
    loadVectorSync: () => new Promise((res, rej) => { calls.push('sync'); complete = res; reject = rej; }),
    loadLive: () => calls.push('live'), loadLiveAndDevices: () => calls.push('live+devices'),
    loadDevices: () => calls.push('devices'), loadConnCounts: () => calls.push('conns'),
    v6OnPollTick: () => calls.push('vector'), schedulePoll: () => calls.push('timer'),
    paintHero: () => {}, drawSpark: () => {}, paintFresh: () => {}
  });
  assert.equal(ctx.pollDelay(), 3000);
  S.live.hotspot_active = false;
  assert.equal(ctx.pollDelay(), 15000);
  S.refreshMode = 'balanced';
  assert.equal(ctx.pollDelay(), 250);
  S.connected = false;
  assert.equal(ctx.pollDelay(), 4000);
  S.connected = true;
  ctx.pollOnce();
  document.hidden = true;
  complete({live: {devices_sig: 'changed'}});
  await settle();
  assert.equal(ctx.pollBusy, false);
  ctx.pollOnce();
  assert.deepEqual(calls, ['sync']);
  document.hidden = false;
  ctx.pollOnce();
  blocked = true;
  reject({isVectorSyncUnsupported: true});
  await settle();
  ctx.pollOnce();
  assert.deepEqual(calls, ['sync', 'sync']);
  blocked = false;
  ctx.pollOnce();
  complete({live: S.live});
  await settle();
  assert.deepEqual(calls, ['sync', 'sync', 'sync', 'vector', 'timer']);
}
async function recordTest() {
  let listener, timer, calls = 0, blocked = false;
  const hint = {};
  const document = {hidden: false, getElementById: () => hint,
    addEventListener: (type, fn) => { listener = fn; }, removeEventListener: () => { listener = null; }};
  const ctx = load(file('settings'), ['recStart', 'recPoll', 'syncRecPolling', 'stopRecPolling'], {
    S: {page: 'settings'}, REC: {}, document, toast: () => {}, hncControlBlocked: () => blocked,
    setInterval: fn => (timer = fn), clearInterval: () => { timer = null; },
    api: {action: async () => {}, getSafe: async () => { calls++; return {capture_rec: {recording: true, minutes: 10}}; }}
  });
  ctx.recStart();
  await settle();
  assert.equal(calls, 1);
  document.hidden = true;
  listener();
  assert.equal(timer, null);
  ctx.recPoll();
  assert.equal(calls, 1);
  document.hidden = false;
  listener();
  await settle();
  assert.equal(calls, 2);
  blocked = true;
  timer();
  assert.equal(calls, 2);
  assert.equal(timer, null);
  assert.equal(listener, null);
}
pollTest().then(recordTest).then(() => console.log('OK: 省电刷新、后台切换、服务暂停、录制状态轮询'))
  .catch(err => { console.error(err); process.exitCode = 1; });
