// node test/js/live_shaper.cjs
'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const {extract} = require('./extract_fns');

const names = {
  core: 'num trim0 cleanVer statusReader resetConnectionReads hotspotChanged applyLive applyDevices noteCoreSnap applyVectorSyncPayload',
  devices: 'activeLimiterBarHtml',
  vector_v6: 'v6ArbiterSrcZh v6ApplyArbiterData v6ActiveLimiterInfo v6IsHotspotActive v6RenderArbiterBarHtml v6ResetHotspotReadings v6IngestVectorSync v6ExpressSnapshot v6ExpressConfig v6ApplyExpressData v6ExpressReading v6RecordTier v6ValidMac'
};
const script = new vm.Script(Object.entries(names).map(([file, list]) => {
  const src = fs.readFileSync(path.resolve(__dirname, '../../webroot/js', file + '.js'), 'utf8');
  return list.split(' ').map(name => extract(src, name)).join('\n');
}).join('\n'));

function setup() {
  const S = {page:'devices', connected:false, hotspot:{active:null}, devices:[], spark:[], sparkTx:[]};
  const V6 = {express:{directAt:0,readAt:0}, leash:{}, mutUntil:{}, _committed:{}};
  const h = vm.createContext({S, V6, api:{writeGen:0,writeInFlight:0}, statusReadSeq:0, deviceRead:null, mapDevice:d=>d,
    V6_ARBITER_SRC_ZH:{static_shaper:'全局静态限速'}, escapeHtml:String, esc:String, document:{hidden:false},
    v6ApplyHostFirewallSummary(){}, v6PaintHeaderBadges(){}, v6RefreshNavBadges(){},
    v6StopExpressWatch(){}, v6RefreshDevicesBannerDom(){}, v6RefreshHeroDom(){}});
  script.runInContext(h);
  const bars = () => [h.v6RenderArbiterBarHtml(),h.activeLimiterBarHtml()];
  return {h, S, bars};
}
const verified = {hotspot_active:true, hotspot_iface:'wlan2', hotspot_ifindex:4, shaper_status:'verified',
  effective_down_kbps:12000, effective_up_kbps:2000, winning_source:'static_shaper',
  throttle_sources:['static_shaper'], active_limiter_reason:'当前总上限 12 Mbps'};
const withdrawn = {...verified, shaper_status:'withdrawn', effective_down_kbps:0, effective_up_kbps:0,
  winning_source:'', throttle_sources:[], active_limiter_reason:''};

test('完整名册先发现同名热点重开，两页撤下上代回执，重新核验后允许相同速率', () => {
  const {h, bars} = setup();
  h.applyLive({...verified});
  for (const bar of bars()) assert.match(bar,/12 Mbps/);
  h.applyDevices({hotspot_active:true,hotspot_iface:'wlan2',hotspot_ifindex:7,devices:[]});
  assert.deepEqual(bars(),['','']);
  h.applyLive({...verified,hotspot_ifindex:7});
  for (const bar of bars()) assert.match(bar,/12 Mbps/);
});

test('初次连接、断开和真实撤销均不显示限速已生效', () => {
  const {h,S,bars} = setup();
  assert.deepEqual(bars(),['','']);
  h.applyLive({...verified});
  S.connected = false;
  assert.deepEqual(bars(),['','']);
  h.applyLive({...withdrawn});
  assert.deepEqual(bars(),['','']);
});

test('总带宽栏保留两个方向的 kbit/s 精度', () => {
  const {h,bars} = setup();
  h.applyLive({...verified,effective_down_kbps:64,effective_up_kbps:128,active_limiter_reason:'已核验'});
  assert.match(bars()[0],/下行上限 0\.064 Mbps · 上行上限 0\.128 Mbps/);
});

function frame(seq, at, instance, live = verified) {
  return {seq, generated_mono_ns:at, core_instance:instance, healthy:true, generated_at:100, live:{...live}};
}

for (const cold of [true,false]) {
  test((cold?'首次收到':'再次收到') + '早于直接回读的聚合包时，保留撤销状态和新热点，独立模块仍可更新', () => {
    const {h,S,bars} = setup();
    const cached = frame(1,100,'alpha');
    if (!cold) h.applyVectorSyncPayload(cached,h.statusReader());
    const hotspot_ifindex = cold ? 7 : 4;
    h.applyLive({...withdrawn,hotspot_ifindex,rx_bps:200,generated_mono_ns:200,core_instance:'alpha'});
    assert.deepEqual(bars(),['','']);
    h.applyVectorSyncPayload({...cached,app_limits:{items:[{mac:'02:00:00:00:00:01'}]}},h.statusReader());
    assert.deepEqual(bars(),['','']);
    assert.equal(S.live.rx_bps,200);
    assert.equal(S.hotspot.ifindex,hotspot_ifindex);
    assert.equal(S.appLimits.length,1);
    h.applyVectorSyncPayload(frame(2,300,'alpha',{...verified,hotspot_ifindex}),h.statusReader());
    for (const bar of bars()) assert.match(bar,/12 Mbps/);
  });
}

test('服务重启和切换后端允许相同秒数、相同终值以及时钟和序号重置', () => {
  const {h,S,bars} = setup();
  h.applyVectorSyncPayload(frame(9,900,'alpha'),h.statusReader());
  h.applyLive({...withdrawn,generated_mono_ns:1000,core_instance:'alpha'});
  h.applyVectorSyncPayload(frame(1,1,'beta'),h.statusReader());
  assert.equal(S.coreSnap.seq,1);
  for (const bar of bars()) assert.match(bar,/12 Mbps/);
  h.applyVectorSyncPayload({...frame(1,1,'gamma',withdrawn),generated_at:50},h.statusReader());
  assert.deepEqual(bars(),['','']);
  h.applyVectorSyncPayload({...frame(1,1,undefined),generated_at:10},h.statusReader());
  for (const bar of bars()) assert.match(bar,/12 Mbps/);
});

test('没有进程标识的兼容帧也不能用同一序号覆盖更新的直接回读', () => {
  const {h,bars} = setup();
  const old = frame(1,100,undefined);
  h.applyVectorSyncPayload(old,h.statusReader());
  h.applyLive({...withdrawn});
  h.applyVectorSyncPayload(old,h.statusReader());
  assert.deepEqual(bars(),['','']);
  h.applyVectorSyncPayload(frame(2,300,undefined),h.statusReader());
  for (const bar of bars()) assert.match(bar,/12 Mbps/);
});

test('首次命中切网前的缓存不能把上个热点的护航已核验回执带过来', () => {
  const {h,S} = setup();
  h.applyLive({...withdrawn,hotspot_ifindex:7,generated_mono_ns:200,core_instance:'alpha'});
  const express = {enabled:true,auto_detect:true,active:true,dataplane_mode:'full',dataplane_status:'verified'};
  const cached = {...frame(1,100,'alpha'),extensions:{v6:{express},dataplane_tier:{active_tier:'tier2_native_netlink'}}};
  const ingest = h.v6IngestVectorSync;
  h.v6IngestVectorSync = undefined;
  h.applyVectorSyncPayload(cached,h.statusReader());
  h.v6IngestVectorSync = ingest;
  ingest(S.pendingVectorSync,S.pendingVectorHotspotRev);
  assert.equal(h.v6ExpressReading(h.V6.express).verified,false);
  assert.equal(h.V6.express.tier,undefined);
  assert.equal(S.hotspot.ifindex,7);
  h.applyVectorSyncPayload({...cached,live:{...verified,hotspot_ifindex:7}},h.statusReader());
  assert.equal(h.v6ExpressReading(h.V6.express).verified,true);
  assert.equal(h.V6.express.tier,'tier2_native_netlink');
});

test('切换后端后即使序号和采样时间完全相同也保留第一次速率采样', () => {
  const {h,S} = setup();
  for (const instance of ['a','a','b','b']) {
    h.applyVectorSyncPayload(frame(1,100,instance,{...verified,rx_bps:10}),h.statusReader());
  }
  assert.deepEqual(S.spark,[10,10]);
});
