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
    reportsReady: false,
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
  S.page = 'apps';
  assert.equal(ctx.pollDelay(), 5000, '离开设备页后不沿用快轮询');
  S.page = 'devices';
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
async function recoveryTest() {
  const S = { connected: true, booted: true, page: 'devices', refreshMode: 'balanced', devices: [],
    live: { online: 0, devices_sig: 'aa' }, sig: 'aa', devLoaded: true, fullDevicesAt: Date.now() - 30000,
    vectorSyncState: 'supported', lastOk: Date.now() };
  const document = { hidden: false };
  let response, legacy = 0, full = 0, timer = 0, reboot = 0, stops = 0, invalidations = 0;
  const ctx = load(file('main'), ['pollOnce'], {
    reportsReady: true,
    S, document, burstUntil: 0, num: Number, api: { writeGen: 0, writeInFlight: 0 },
    tickN: 0, pollBusy: false, hncControlBlocked: () => false, shapeOf: () => '',
    loadVectorSync: async () => { if (response instanceof Error) throw response; return response; },
    loadLive: async () => { legacy++; return S.live; },
    loadLiveAndDevices: async () => { legacy++; full++; return S.live; },
    loadDevices: async () => { full++; S.fullDevicesAt = Date.now(); S.rulesStale = false; },
    stopSSE: () => stops++, stopSlowPolls: () => stops++, boot: () => reboot++, invalidateDpiSession: () => invalidations++,
    schedulePoll: () => timer++, errText: String,
    paintHero: () => {}, drawSpark: () => {}, paintFresh: () => {}, patchRates: () => {}, renderDevices: () => {}
  });
  const tick = async () => { ctx.pollOnce(); await settle(); assert.equal(ctx.pollBusy, false); };
  response = { live: S.live, got: { devices: true } };
  await tick();
  assert.equal(full, 1, '简版签名不变也应定期同步完整规则');
  await tick();
  assert.equal(full, 1, '避免重复拉取');
  S.rulesStale = true; S.devRetryAt = Date.now() + 5000;
  await tick();
  assert.equal(full, 1, '等待退避时间');
  S.devRetryAt = 0;
  await tick();
  assert.equal(full, 2, '同一签名下规则恢复');
  S.devRefreshPending = true;
  response = Object.assign(new Error('坏的聚合快照'), { status: 502 });
  await tick();
  assert.equal(legacy, 1); assert.equal(full, 3, '合并回退不应重复读取设备');
  await tick();
  assert.equal(legacy, 2); assert.equal(full, 3, '聚合降级期间保留实时读取');
  S.vectorRetryAt = 0;
  response = Object.assign(new Error('访问被拒'), { status: 401 });
  await tick();
  assert.equal(legacy, 2, '鉴权失败不应重试另一套接口');
  assert.equal(stops, 2, '失联后停止后台任务');
  assert.equal(invalidations, 1, '短暂聚合失败可回退，确认断开后才清空当前采样');
  assert.equal(S.connected, false);
  assert.equal(timer, 7);
  await tick();
  assert.equal(reboot, 1, '重新连接必须重走初始化');
}

async function eventStreamTest() {
  let timer = 0, blocked = false;
  const document = { hidden: false }, S = { connected: true, booted: true }, sources = [];
  class Source {
    constructor() { sources.push(this); }
    addEventListener(type, handler) { this[type] = handler; }
    close() { this.closed = true; }
  }
  const ctx = load(file('main'), ['startSSE', 'stopSSE'], {
    es: null, esRetryT: 0, esBackoff: 3000, EventSource: Source, S, document, KSU: false,
    hncControlBlocked: () => blocked, clearTimeout: () => {}, setTimeout: () => timer++,
    schedulePoll: () => timer++, burstUntil: 0
  });
  ctx.startSSE();
  ctx.startSSE();
  assert.equal(sources.length, 1);
  sources[0].onopen();
  sources[0].changed();
  assert.equal(timer, 1);
  assert.ok(S.sse && S.devRefreshPending);
  assert.equal(ctx.burstUntil, 0, '事件只触发即时补读，不能无条件连续加速');
  ctx.stopSSE();
  ctx.startSSE();
  sources[1].onopen();
  sources[0].onerror(); sources[0].changed();
  assert.ok(S.sse && timer === 1, '旧事件源不得覆盖新连接或额外轮询');
  ctx.stopSSE();
  blocked = true; ctx.startSSE();
  assert.equal(sources.length, 2);
}

async function pendingEventTest() {
  const S = { connected:true, booted:true, page:'devices', refreshMode:'balanced', devices:[], live:{online:0},
    devLoaded:true, sig:'one', renderedDeviceShape:'before', vectorSyncState:'supported' };
  const queued = [], paints = [];
  let next = 'one', shape = 'after', source, complete;
  class Source {
    constructor() { source = this; }
    addEventListener(type, handler) { this[type] = handler; }
  }
  const ctx = load(file('main'), ['pollOnce', 'pollDelay', 'startSSE'], {
    S, api:{writeGen:0, writeInFlight:0}, document:{hidden:false}, reportsReady:false, num:Number,
    shapeOf:()=>shape, tickN:0, pollBusy:false, burstUntil:0, hncControlBlocked:()=>false,
    es:null, esRetryT:0, esBackoff:3000, EventSource:Source, KSU:false, clearTimeout:()=>{},
    loadVectorSync:async()=>({live:{devices_sig:next},got:{devices:true}}),
    loadDevices:()=>new Promise(resolve=>{complete=resolve;}),
    renderDevList:()=>{paints.push(shape);S.renderedDeviceShape=shape;},
    paintHero:()=>{}, drawSpark:()=>{}, paintFresh:()=>{}, patchRates:()=>{},
    schedulePoll:ms=>queued.push(ms)
  });
  ctx.startSSE(); source.onopen(); source.changed({data:'{"reason":"connect"}'});
  assert.deepEqual(queued,[0]);
  ctx.pollOnce(); await settle();
  source.changed({data:'{"reason":"devices"}'}); ctx.pollOnce();
  complete(); await settle();
  assert.equal(queued.at(-1),0,'完整读取期间的事件需优先补读');
  assert.deepEqual(paints,['after'],'前一帧在后台变更，当前请求拿到同一值仍要修复旧行');
  assert.equal(ctx.pollDelay(),15000,'连接事件和计数更新不追加快轮询');
  ctx.pollOnce(); await settle(); complete(); await settle();
  assert.equal(S.devRefreshPending,0);
  assert.equal(queued.at(-1),undefined,'已消费的事件不重试');
  assert.equal(paints.length,1);
  next='two'; shape='new-mac';
  ctx.pollOnce(); await settle(); complete(); await settle();
  assert.equal(ctx.pollDelay(),250,'确认设备变化后才限时加速');
  const burst = ctx.burstUntil;
  ctx.burstUntil = burst - 1000;
  source.changed({data:'{"reason":"devices"}'});
  ctx.pollOnce(); await settle(); complete(); await settle();
  assert.equal(ctx.burstUntil,burst-1000,'相同设备重复通知不续期');
  S.refreshMode='powersave'; next='three'; shape='new-ip';
  ctx.burstUntil = 0;
  ctx.pollOnce(); await settle(); complete(); await settle();
  assert.equal(ctx.burstUntil,0);
  assert.deepEqual(paints,['after','new-mac','new-ip']);
}

async function recordTest() {
  let listener, timer, calls = 0, blocked = false;
  const hint = {};
  const document = {hidden: false, getElementById: () => hint,
    addEventListener: (type, fn) => { listener = fn; }, removeEventListener: () => { listener = null; }};
  const ctx = load(file('settings_panel'), ['recStart', 'recAction', 'recPoll', 'syncRecPolling', 'stopRecPolling'], {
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
async function vectorPollTest() {
  const S = { page: 'vector' }, V6 = { apiSupported: {}, subtab: 'host',
    host: { mode: 'live', appSheet: { open: true } }, scalpel: { open: true } };
  const timers = new Set(), requests = [], paints = [], ignore = () => {};
  let open = true, stopped = 0, flows = 0;
  const api = { writeGen: 0, get: () => new Promise(resolve => requests.push(resolve)) };
  const ctx = load(file('vector_v6'), [
    'v6StartScalpelTimer', 'v6StopScalpelTimer', 'v6StartHostAppSheetTimer', 'v6PauseHostAppSheetTimer',
    'v6SyncHostPollTimer', 'v6StopExpressWatch', 'v6OnVisibility', 'v6LoadCockpitAll'
  ], {
    S, V6, api, V6_API: {}, document: { hidden: false }, v6CockpitRead: null, backgroundReadsAllowed: () => open,
    setInterval: fn => { timers.add(fn); return fn; }, clearInterval: fn => timers.delete(fn),
    v6StopLeakGuardSSE: () => stopped++, v6EnsureLeakStream: ignore, v6EnsureHostModeLoaded: ignore, v6LoadLeakGuard: ignore,
    v6FetchScalpelFlows: () => { flows++; V6.scalpel.loading = true; },
    v6FetchHostAppFlows: () => { flows++; V6.host.appSheet.loading = true; },
    v6LoadHostTraffic: () => { flows++; V6.host.trafficLoading = true; },
    v6ApplyExpressData: x => paints.push(x), v6ApplyLeashData: ignore, v6ApplyThermoData: ignore, v6ApplyScalpelData: ignore,
    v6ApplyBlackboxData: ignore, v6ApplyMultiIfaceData: ignore, v6PaintHeaderBadges: ignore, v6RefreshDevicesBannerDom: ignore,
    v6RefreshHeroDom: ignore, v6RefreshNavBadges: ignore, v6RefreshActiveSubviewDom: ignore
  });
  ctx.v6OnVisibility(false);
  const slow = ctx.v6LoadCockpitAll();
  assert.equal(requests.length, 6, '同一写入周期内六个慢读取各执行一次');
  assert.equal(timers.size, 3);
  for (let i = 0; i < 8; i++) timers.forEach(fn => fn());
  assert.equal(flows, 3, '慢请求完成前轮询不得重复发起');
  V6.host.appSheet.loading = V6.host.trafficLoading = V6.scalpel.loading = false;
  timers.forEach(fn => fn());
  assert.equal(flows, 6);
  api.writeGen++;
  const fresh = ctx.v6LoadCockpitAll();
  assert.equal(requests.length, 12);
  requests.slice(6).forEach(resolve => resolve('fresh')); await fresh;
  requests.slice(0, 6).forEach(resolve => resolve('old')); await slow;
  assert.deepEqual(paints, ['fresh']);
  const hidden = ctx.v6LoadCockpitAll();
  ctx.v6OnVisibility(true);
  assert.equal(stopped, 1);
  assert.equal(timers.size, 0, '文档仍可见但断连时也要强制回收');
  open = false;
  requests.slice(12).forEach(resolve => resolve('hidden')); await hidden;
  assert.deepEqual(paints, ['fresh']);
  ctx.v6OnVisibility(false);
  assert.equal(timers.size, 0);
  open = true;
  S.hotspotRev = 1;
  const pending = ctx.v6LoadCockpitAll();
  S.hotspotRev = 2;
  requests.slice(18).forEach(resolve => resolve('other-hotspot')); await pending;
  assert.deepEqual(paints, ['fresh'], '切网时上个热点的在途优先策略不能重新生效');
}

async function expressWatchTest() {
  const timers=new Set(),reads=[],ex={dataplane_status:'pending_sync'};
  const V6={express:ex},api={writeGen:0,get:()=>new Promise(resolve=>reads.push(resolve))};
  let visible=true,updates=0,active=true;
  const h=load(file('vector_v6'),['v6WatchExpress','v6StopExpressWatch'],{
    api,V6,V6_API:{express:'/api/v6/express'},backgroundReadsAllowed:()=>visible,v6IsHotspotActive:()=>active,
    v6ApplyExpressData:r=>{ex.dataplane_status=r.status;updates++;},v6RefreshExpress:()=>{},
    setTimeout:fn=>{timers.add(fn);return fn;},clearTimeout:fn=>timers.delete(fn)
  });
  const tick=()=>{assert.equal(timers.size,1);const fn=[...timers][0];timers.delete(fn);fn();};
  h.v6WatchExpress();h.v6WatchExpress();
  for(let i=0;i<3;i++){
    tick();assert.equal(timers.size,0,'上一请求未返回前不再计划');
    reads.shift()({status:'pending_sync'});await settle();
  }
  assert.equal(timers.size,0,'连续待同步也只复查三次');
  assert.equal(updates,3);assert(!ex.watching);
  h.v6WatchExpress();tick();api.writeGen++;
  reads.shift()({status:'verified'});await settle();
  assert.equal(updates,3,'新配置生效后丢弃旧检查');
  h.v6WatchExpress();visible=false;tick();
  assert.equal(reads.length,0,'后台或断连不发请求');
  visible=true;active=false;
  h.v6WatchExpress();tick();reads.shift()({status:'pending_sync'});await settle();
  assert.equal(timers.size,0,'待热点只读取一次');
  h.v6WatchExpress();tick();h.v6StopExpressWatch();reads.shift()({status:'verified'});await settle();
  assert.equal(updates,4,'取消后的慢请求不能覆盖当前状态');
}

async function hotspotWaitTest() {
  const timers = [], reads = [], messages = [];
  let requests = 0, open = true, refreshed = 0, now = 0;
  const ctx = load(file('settings_panel'), ['hsStart'], {
    hotspotStarting: false, backgroundReadsAllowed: () => open, Date: { now: () => now },
    setTimeout: fn => timers.push(fn), loadLive: (_,strict) => { assert.equal(strict,true); return new Promise(resolve => reads.push(resolve)); },
    api: { action: async () => requests++ }, globalRefresh: () => refreshed++, toast: msg => messages.push(msg)
  });
  await ctx.hsStart();
  await ctx.hsStart();
  assert.equal(requests, 1);
  timers.shift()();
  assert.equal(timers.length, 0, '上次请求结束前不应继续轮询');
  open = false;
  reads.shift()({ hotspot_active: true }); await settle();
  assert.equal(refreshed, 0);
  assert.equal(ctx.hotspotStarting, false);
  open = true;
  await ctx.hsStart();
  timers.shift()();
  now = 25000;
  reads.shift()({ hotspot_active: false }); await settle();
  assert.equal(timers.length, 0);
  assert.match(messages.at(-1), /尚未确认/);
  await ctx.hsStart();
  timers.shift()();
  reads.shift()({ hotspot_active: true }); await settle();
  assert.equal(refreshed, 1);
  assert.match(messages.at(-1),/接口已开启/);
  await ctx.hsStart(true);
  timers.shift()();
  reads.shift()({}); await settle();
  assert.equal(timers.length,1,'缺字段不代表已停止');
  timers.shift()();
  reads.shift()({hotspot_active:false,hotspot_state_available:false}); await settle();
  assert.equal(timers.length,1,'读取失败不能确认关闭');
  assert.equal(refreshed,1);
  timers.shift()();
  reads.shift()({hotspot_active:false}); await settle();
  assert.equal(refreshed,2);
  assert.match(messages.at(-1),/已确认热点关闭/);
  const prior=requests;
  ctx.api.action=async()=>{requests++;throw Object.assign(Error('断开'),{status:0});};
  const lost=ctx.hsStart();
  await settle();
  reads.shift()({hotspot_active:true});await lost;
  assert.equal(requests,prior+1,'丢失回执只读，不重新启动热点');
  assert.match(messages.at(-1),/未确认.*接口当前开启/);
  const unconfirmed=ctx.hsStart(true);
  await settle();
  reads.shift()({hotspot_active:false,hotspot_state_available:false});await unconfirmed;
  assert.match(messages.at(-1),/待确认/);
  assert.doesNotMatch(messages.at(-1),/当前关闭/);
  const stale=load(file('core'),['loadLive'],{
    api:{get:async()=>({hotspot_active:false})},S:{live:{hotspot_active:true}},statusReader:()=>()=>false
  });
  assert.equal(await stale.loadLive(undefined,true),null,'代次失效不能回退到缓存活动状态');
}
pollTest().then(recoveryTest).then(eventStreamTest).then(pendingEventTest).then(recordTest).then(vectorPollTest).then(expressWatchTest).then(hotspotWaitTest).then(() => console.log('OK: 省电刷新、后台切换、断线与聚合回退、慢读取期间补读、事件源回收、服务暂停、录制状态轮询、热点待机、优先规则有限复查、慢查询与强制回收'))
  .catch(err => { console.error(err); process.exitCode = 1; });
