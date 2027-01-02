// node test/js/express_roster.cjs
// 离线执行护航页和设备卡片的实际渲染函数。名单、策略、连接统计是三个独立来源。
'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const {extract} = require('./extract_fns');
const source = fs.readFileSync(path.join(__dirname, '../../webroot/js/vector_v6.js'), 'utf8')
  .replace('window.v6DeviceEscortStripHtml = function (', 'function v6DeviceEscortStripHtml(');
const functions = [
  'v6ExpressConfig', 'v6ExpressSnapshot', 'v6ApplyExpressData', 'v6ExpressReading', 'v6ValidMac',
  'v6IsHotspotActive', 'v6OnlineClientCount', 'v6IsDeviceEscorted', 'v6UniqueEscortCount',
  'v6DeviceShapeSig', 'v6DeviceBadgesHtml', 'v6DeviceEscortStripHtml', 'v6DevicesStripHtml',
  'v6FriendlyDevLabel', 'v6BuildExpressDeviceList', 'v6RenderExpressCardHtml',
  'v6HeroHeadlineInfo', 'v6RenderHeroCardHtml', 'v6RenderScalpelCardHtml'
];
// 允许将同一测试应用于旧代码，未定义的名册函数不做替身。
for (const name of ['v6DeviceRoster', 'v6ExpressTargets']) {
  if (source.includes('function ' + name + '(')) functions.push(name);
}
const code = new vm.Script(functions.map(name => extract(source, name)).join('\n'));
const text = html => html.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim();
const nothing = () => '';
const target = '02:aa:00:00:00:01', pin = '02:aa:00:00:00:02';

function fixture() {
  const client = {mac: target, name: '自动目标A', online: true};
  const pinned = {mac: pin, name: '常驻目标B', online: false};
  const S = {devLoaded: true, connected: true, hotspot: {active: true}, devices: [client, pinned], live: {online: 2}};
  const V6 = {express: {}, _committed: {}, mutUntil: {}, leash: {}, thermo: {}, advOpen: {}, scalpel: {}, lg: {}};
  const ui = vm.createContext({
    S, V6, devBy: m => S.devices && S.devices.find(item => m === item.mac),
    v6RecordTier: nothing, v6ActiveLimiterInfo: nothing, v6LeashReading: () => ({text: '待核验'}),
    v6HotspotFlowCount: () => 37, v6HostFlowCount: () => 15, v6IsDeviceLeashed: () => false,
    v6BulkheadHumanHtml: verdict => verdict ? {overall: {ok: true}} : '',
    v6EffectiveTempC: () => 0, v6IsThermoSensorUnreadable: () => true, v6ActiveLeashedCount: () => 0,
    v6UnreadLeakHits: () => 0, v6Svg: nothing, gi: nothing, ico: nothing, num: Number, toggle: nothing,
    v6RenderArbiterBarHtml: nothing, v6DataplaneTierZh: nothing, v6RenderLatencyCompareHtml: nothing, escapeHtml: String
  });
  code.runInContext(ui);
  const snapshot = {enabled: true, auto_detect: true, active: true, forced_macs: [pin],
    escorted_macs: [target, target.toUpperCase()], dataplane_status: 'verified', dataplane_mode: 'full'};
  ui.v6ApplyExpressData({ok: true, snapshot}, true);
  return {S, V6, ui, client, pinned, snapshot};
}

test('读到名单时区分在线、真实离线和有效空名单，重复选中 MAC 只计一次', () => {
  const {S, ui, client} = fixture();
  assert.equal(ui.v6OnlineClientCount(), 1);
  assert.equal(ui.v6UniqueEscortCount(), 1);
  assert.match(text(ui.v6RenderHeroCardHtml()), /优先目标 1 台 · 双向规则已核验/);
  assert.match(text(ui.v6RenderExpressCardHtml()), /自动目标A · 策略选中/);
  assert.match(text(ui.v6RenderExpressCardHtml()), /常驻目标B · 离线常驻/);
  assert.match(text(ui.v6DeviceBadgesHtml(client)), /双向规则已核验/);
  assert.equal(ui.v6IsDeviceEscorted(target), true);
  client.online = false;
  assert.equal(ui.v6UniqueEscortCount(), 0);
  assert.equal(ui.v6IsDeviceEscorted(target), false);
  S.devices = [];
  assert.equal(ui.v6OnlineClientCount(), 0);
  assert.equal(ui.v6UniqueEscortCount(), 0);
  assert.match(ui.v6HeroHeadlineInfo().title, /暂无接入设备/);
});

for (const field of ['devicesStale', 'rulesStale', 'devLoaded', 'devices']) {
  test(field + ' 无法读取当前名单时不沿用在线数，不把未知标成离线', () => {
    const {S, ui} = fixture();
    S[field] = field === 'devices' ? null : field !== 'devLoaded';
    assert.equal(ui.v6OnlineClientCount(), null);
    assert.equal(ui.v6UniqueEscortCount(), null);
    assert.match(ui.v6HeroHeadlineInfo().title, /设备列表.*刷新/);
    assert.match(text(ui.v6DevicesStripHtml()), /设备列表.*刷新/);
    const hero = text(ui.v6RenderHeroCardHtml());
    // 只检查设备计数。正常的“后台更新限幅”磁贴也含“台”。
    assert.doesNotMatch(hero, /\d+\s*台|null|undefined|NaN|暂无接入设备|已连接/);
    assert.match(hero, /双向规则已核验/);
    assert.match(hero, /热点连接 37/);
  });
}

test('无法读取名单时隐藏自动候选和旧地址，保留已核对的常驻配置、草稿与独立执行回执', () => {
  const {S, V6, ui, client, pinned} = fixture();
  S.devicesStale = true;
  V6.express.saving = true;
  const state = JSON.stringify(V6.express);
  const card = ui.v6RenderExpressCardHtml();
  assert.doesNotMatch(card, /自动目标A|离线常驻|策略选中<\/span><b>\d|is-auto/);
  assert.match(text(card), /策略选中 — 台/);
  assert.match(card, /设备列表.*刷新/);
  assert.match(card, /双向规则已核验/);
  assert.ok(card.includes('data-mac="' + pin + '"'));
  assert.equal(ui.v6BuildExpressDeviceList()[0].online, null);
  assert.equal(ui.v6IsDeviceEscorted(target), false);
  assert.doesNotMatch(ui.v6DeviceBadgesHtml(client), /优先 ·|规则已核验/);
  assert.doesNotMatch(ui.v6DeviceEscortStripHtml(client), /is-on|策略选中/);
  assert.match(text(ui.v6DeviceEscortStripHtml(pinned)), /常驻.*待刷新/);
  assert.doesNotMatch(ui.v6DeviceEscortStripHtml(pinned), /设备离线/);
  assert.equal(JSON.stringify(V6.express), state);
  S.devicesStale = false;
  assert.match(text(ui.v6RenderExpressCardHtml()), /自动目标A · 策略选中/);
  assert.equal(ui.v6UniqueEscortCount(), 1);
});

test('收到新执行回执时，设备名单的可用性不改变策略结果', () => {
  const {S, ui, client, snapshot} = fixture();
  const selected = ui.v6DeviceShapeSig(client);
  S.rulesStale = true;
  assert.notEqual(ui.v6DeviceShapeSig(client), selected);
  ui.v6ApplyExpressData({...snapshot, dataplane_status: 'partial', dataplane_mode: 'down_only'}, true);
  assert.match(text(ui.v6RenderExpressCardHtml()), /仅下行 · 部分执行/);
  assert.equal(ui.v6UniqueEscortCount(), null);
  S.rulesStale = false;
  assert.equal(ui.v6UniqueEscortCount(), 1);
  assert.match(text(ui.v6DeviceBadgesHtml(client)), /仅下行 · 部分执行/);
  assert.equal(ui.v6IsDeviceEscorted(target), false);
  ui.v6ApplyExpressData({...snapshot, active: false, escorted_macs: [], dataplane_mode: 'off'}, true);
  assert.equal(ui.v6UniqueEscortCount(), 0);
  assert.match(text(ui.v6RenderExpressCardHtml()), /已核验撤销/);
  assert.doesNotMatch(ui.v6RenderExpressCardHtml(), /自动目标A · 策略选中/);
});

test('无常驻配置时不可读的设备列表不显示为空，排障页保留两个独立连接数', () => {
  const {S, ui, snapshot} = fixture();
  ui.v6ApplyExpressData({...snapshot, forced_macs: []}, true);
  S.devicesStale = true;
  for (const page of [ui.v6RenderExpressCardHtml(), ui.v6RenderScalpelCardHtml()]) {
    assert.doesNotMatch(page, /自动目标A|当前暂无在线/);
    assert.match(page, /设备列表.*刷新/);
  }
  const diagnostics = text(ui.v6RenderScalpelCardHtml());
  assert.match(diagnostics, /热点设备连接 37/);
  assert.match(diagnostics, /本机应用连接 15/);
  S.devicesStale = false;
  assert.match(ui.v6RenderScalpelCardHtml(), /自动目标A/);
});

test('策略快照过期或断开后不冒用旧的选中结果，名单独立失效', () => {
  const {S, V6, ui, client} = fixture();
  V6.express.readAt -= 31000;
  assert.equal(ui.v6OnlineClientCount(), 1);
  assert.equal(ui.v6UniqueEscortCount(), null);
  assert.doesNotMatch(ui.v6RenderExpressCardHtml(), /自动目标A · 策略选中|is-auto/);
  assert.doesNotMatch(ui.v6DeviceEscortStripHtml(client), /策略选中/);
  assert.match(text(ui.v6RenderExpressCardHtml()), /状态待刷新/);
  S.connected = false;
  assert.equal(ui.v6OnlineClientCount(), null);
  assert.doesNotMatch(ui.v6RenderScalpelCardHtml(), /自动目标A/);
});

test('普通摘要不抹去常驻名单和确认时间，显式空名单清空，明细失败撤销确认', () => {
  const {ui, V6, snapshot} = fixture();
  const summary = {...snapshot};
  delete summary.forced_macs;
  const start = V6.express.directAt;
  ui.Date = {now: () => start + 15000};
  ui.v6ApplyExpressData(summary, false, true);
  assert.equal(V6.express.macsAt, start);
  assert.match(text(ui.v6RenderExpressCardHtml()), /常驻目标B · 离线常驻/);
  assert.equal(V6._committed.express.forced_macs.join(), pin);
  ui.v6ApplyExpressData({...summary,forced_macs:[]}, false, true);
  assert.equal(V6.express.macsKnown, true);
  assert.equal(V6.express.macsAt, start + 15000);
  assert.doesNotMatch(text(ui.v6RenderExpressCardHtml()), /离线常驻/);
  ui.v6ApplyExpressData(snapshot,true);
  ui.v6ApplyExpressData(null,true);
  ui.Date = {now: () => start + 30000};
  ui.v6ApplyExpressData(summary, false, true);
  assert.equal(V6.express.macsKnown,false);
  assert.match(text(ui.v6RenderExpressCardHtml()), /名单未读到/);
});

test('实时读回取代缓存的总带宽上限，未核实的方向不再显示', () => {
  const {S, V6, ui} = fixture();
  ui.V6_ARBITER_SRC_ZH = {static_shaper: '全局静态限速'};
  ui.trim0 = s => String(Number(s));
  new vm.Script(['v6ArbiterSrcZh', 'v6ApplyArbiterData', 'v6ActiveLimiterInfo', 'v6RenderArbiterBarHtml']
    .map(name => extract(source, name)).join('\n')).runInContext(ui);
  const render = () => text(ui.v6RenderArbiterBarHtml());
  S.live = {throttle_sources: ['static_shaper']};
  V6._rawSyncArbiter = {throttle_sources: ['static_shaper'], active_limiter_reason: '已核实',
    effective_down_kbps: 12000, effective_up_kbps: 2000};
  assert.match(render(), /下行上限 12 Mbps · 上行上限 2 Mbps/);
  S.live = {shaper_status: 'withdrawn', throttle_sources: [], active_limiter_reason: '',
    effective_down_kbps: 0, effective_up_kbps: 0};
  assert.equal(render(), '');
  S.live = {shaper_status: 'partial', throttle_sources: ['static_shaper'], active_limiter_reason: '上行目标已保留',
    effective_down_kbps: 20000, effective_up_kbps: 0};
  assert.match(render(), /下行上限 20 Mbps.*上行目标已保留/);
  assert.doesNotMatch(render(), /上行上限/);
  S.live = {...S.live, shaper_status: 'applied', effective_down_kbps: 0, active_limiter_reason: '已下发'};
  assert.match(render(), /上限待核验/);
  assert.doesNotMatch(render(), /生效中|Mbps/);
});
