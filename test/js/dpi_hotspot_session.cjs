// node test/js/dpi_hotspot_session.cjs
// 仅用合成的 /api/live、/api/dpi_state、/api/connections、scalpel 响应和可控时钟。
'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const {extract} = require('./extract_fns');
const functions = {
  core: 'num ago cleanVer devBy clearDeviceActivity resetConnectionReads hotspotChanged applyLive applyDevices dpiClockAnchor dpiServerNow dpiObservation ingestDpiState loadDpiState freshNetworkSample liveFlowCount statusReader',
  stats: 'dpiClientAddress dpiClientAddresses dpiClientAge dpiClientRecent paintClients',
  devices: 'simOn connCountText paintConnCounts loadConnCounts devHotspotFlows paintFresh',
  vector_v6: 'v6FlowNumber v6IsHotspotActive v6DeviceRoster v6HotspotFlowCount v6HostFlowCount v6ApplyScalpelData v6RenderScalpelCardHtml v6LoadCockpitAll v6IngestVectorSync closeScalpelDrawer v6NormScalpelFlowList'
};
const code = Object.entries(functions).map(([file, names]) => {
  const source = fs.readFileSync(path.resolve(__dirname, '../../webroot/js', file + '.js'), 'utf8');
  return names.split(' ').map(name => extract(source, name)).join('\n');
}).join('\n');
const now = 1800000000, mac = '02:00:00:00:00:01', client = '192.0.2.10';
function live(iface) {
  return {hotspot_active:!!iface, hotspot_state_available:true, hotspot_iface:iface, iface,
    devices_available:true, rules_available:true, active_flows:0, rx_bps:0, tx_bps:0, hotspot_flows:0, host_flows:3, online:iface ? 1 : 0};
}
function snapshot(extra = {}) {
  const state = {hotspot_session_ns:'1800000000000000001', mode:'ok', health:'ok',
    hotspot_evidence_ready:true, interface:'wlan2', generated_at:now, stats_sampled_at:now,
    capture_checked_at:now, last_capture_event_at:now, capture_status:'active', capture_available:true,
    capture_reason:'近期已观察到可解析的热点事件', stats:{packets:8,tls_events:2}, self:{enabled:true},
    clients:{[mac]:{client_mac:mac, client_ip:client, last_seen:now-4, dns_events:4, tls_events:2}}, ...extra};
  const {capture_available, capture_status, capture_reason} = state;
  return {available:true, capture_available, capture_status, capture_reason, state};
}
const source = {readable:true, sampled_at:now, count_partial:false, hotspot_readable:true,
  host_readable:true, host_uid_readable:false, count_source:'conntrack'};
function summary(n) {
  // vector_sync 的 CoreHub 摘要只能为非零的一侧确认可见性。
  return {...source, count_source:'hub_summary', hotspot_readable:n>0, hotspot_flows:n, active_flows:n,
    host_flows:3, total_flows:n+3, active_rules:0, host_active_rules:0, cut_total:0, host_cut_total:0, guard_blocked:0};
}
const emptyFlows = {...source, ok:true, scope:'all', hotspot_flows:0, host_flows:0, total:0, flows:[], active_rules:[]};
const connections = {...source, ok:true, ts:now, acct:true, hotspot_flows:2, active_flows:2, host_flows:3,
  counts:{[mac]:{n:2,bps:0}}};
function setup() {
  let clock = now * 1000;
  const pending = [], clients = {}, count = {}, head = {};
  const api = {writeGen:0, writeInFlight:0, get:() => new Promise(resolve => pending.push(resolve)),
    getSafe:() => Promise.resolve(api.reply)};
  const S = {cfg:{}, devLoaded:true, connected:true, devices:[{online:true, ip:client, mac, name:'设备 A', icon:''}],
    hotspot:{active:true, iface:'wlan2', ip:'192.0.2.1'}, live:live('wlan2'), lastOk:now*1000, spark:[], sparkTx:[],
    dpiSpark:{packets:[], tls_events:[]}, dpiFilter:'active', connCounts:{}, conn:{}};
  const V6 = {apiSupported:{}, scalpel:{hasSplitCounts:false, readable:true, hotspotFlows:0, hostFlows:0}};
  const h = vm.createContext({S, V6, api, Date:class extends Date {static now(){return clock}}, URL,
    statusReadSeq:0, deviceRead:null, dpiRead:null, window:{}, clearInterval, isMac:() => true, mapDevice:d => d,
    $:id => id === '#dpi-clients' ? clients : null,
    document:{getElementById:id => id === 'list-hs-flows' ? head : id.startsWith('ct-') ? count : null},
    focusLayout:() => true, ico:() => '', gi:() => '', esc:String, escapeHtml:String, v6Svg:() => '', v6FocusOptions:() => ''});
  vm.runInContext(code, h);
  const plain = s => s.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim();
  return {h, S, V6, api, pending, count, head, advance:seconds => {clock += seconds * 1000},
    paint:() => {h.paintClients(); return plain(clients.innerHTML)}, card:() => plain(h.v6RenderScalpelCardHtml())};
}

for (const iface of ['ap0', '']) {
  test('切换到' + (iface || '待机') + '清退旧热点画像，独立本机快照仍可用', async () => {
    const {h,S,paint,pending} = setup();
    h.ingestDpiState(snapshot());
    assert.match(paint(), /设备 A/);
    const old = h.loadDpiState();
    h.applyLive(live(iface));
    assert.equal(h.dpiObservation().status, iface ? 'blind' : 'idle');
    assert.doesNotMatch(paint(), /设备 A/);
    assert.equal(S.self.enabled, true);
    const fresh = h.loadDpiState();
    assert.equal(pending.length, 2);
    pending[1](snapshot(iface ? {interface:iface, hotspot_session_ns:'1800000000000000002', clients:{}} : {
      mode:'blind', blind_reason:'no hotspot iface detected', interface:'', health:'', capture_status:'idle',
      capture_available:false, capture_reason:'等待可用的热点接口', hotspot_evidence_ready:false,
      stats:{packets:0}, stats_sampled_at:undefined, last_capture_event_at:undefined, clients:{}}));
    assert.equal(await fresh, true);
    pending[0](snapshot());
    assert.equal(await old, false);
    assert.doesNotMatch(paint(), /设备 A/);
    assert.equal(h.dpiObservation().active, !!iface);
  });
}
test('完整列表先发现切网时，迟到的读取和仍属旧接口的快照都不能恢复旧画像', async () => {
  const {h,S,paint,pending} = setup();
  const old = h.loadDpiState();
  h.applyDevices({...live('ap0'), devices:S.devices});
  pending[0](snapshot());
  assert.equal(await old, false);
  h.ingestDpiState(snapshot());
  assert.equal(h.dpiObservation().hasStats, false);
  assert.doesNotMatch(paint(), /设备 A/);
  assert.equal(S.self.enabled, true);
});
test('同接口重连后只画当前会话，纳秒标识不能转为浮点数', () => {
  const {h,S,advance} = setup();
  h.ingestDpiState(snapshot());
  advance(5);
  h.ingestDpiState(snapshot({hotspot_session_ns:'1800000000000000002', generated_at:now+5, stats_sampled_at:now+5,
    capture_checked_at:now+5, last_capture_event_at:now+5, stats:{packets:10,tls_events:1}}));
  assert.deepEqual(S.dpiSpark, {packets:[10], tls_events:[1]});
});
test('保留零样本等待、采集受限原因和旧快照超时提示', () => {
  const {h,paint,advance} = setup();
  h.ingestDpiState(snapshot({capture_status:'waiting', capture_available:false, capture_reason:'本次绑定尚未捕获数据包，无法确认实际流量为零',
    stats:{packets:0}, last_capture_event_at:undefined, clients:{}}));
  assert.equal(h.dpiObservation().label, '等待样本');
  h.ingestDpiState(snapshot({hotspot_evidence_ready:false, capture_status:'blind', capture_available:false,
    capture_reason:'热点采集会话尚未核实，等待恢复'}));
  assert.match(paint(), /会话尚未核实/);
  const legacy = snapshot({hotspot_session_ns:undefined, hotspot_evidence_ready:undefined,
    last_capture_event_at:undefined, capture_checked_at:undefined});
  assert.equal(h.ingestDpiState(legacy).active, true);
  advance(46);
  assert.equal(h.ingestDpiState(legacy).status, 'stale');
});
test('采集器正在重绑时保留服务端诊断，不发布旧计数', () => {
  const {h,paint} = setup();
  h.ingestDpiState(snapshot({mode:'blind', blind_reason:'capture rebinding', health:'', capture_status:'waiting',
    capture_available:false, capture_reason:'正在连接热点采集接口', hotspot_evidence_ready:false,
    stats:{packets:0}, stats_sampled_at:undefined, last_capture_event_at:undefined}));
  assert.equal(h.dpiObservation().label, '等待样本');
  assert.equal(h.dpiObservation().hasStats, false);
  assert.match(paint(), /正在连接热点采集接口/);
});
test('汇总未区分来源时，零不等于可见的零', () => {
  const {h,S,card} = setup();
  assert.match(card(), /热点设备连接 — 条 本机应用连接 3 条/);
  assert.equal(h.devHotspotFlows(), '—');
  S.live.host_flows = 0;
  assert.equal(h.v6HostFlowCount(), '—');
  h.v6ApplyScalpelData(summary(0), false);
  assert.match(card(), /热点设备连接 — 条 本机应用连接 3 条/);
  h.v6ApplyScalpelData(emptyFlows, false);
  assert.match(card(), /热点设备连接 0 条 本机应用连接 0 条/);
});
test('状态不可读时保留本机计数，明确待机时才显示热点零连接', () => {
  const {h,card} = setup();
  // 对齐 TestReadonlyStatus620Live 的两种 /api/live 响应。
  h.applyLive({...live(''), hotspot_state_available:false, devices_available:false, rules_available:false});
  assert.match(card(), /热点设备连接 — 条 本机应用连接 3 条/);
  assert.match(card(), /热点状态待确认/);
  h.applyLive(live(''));
  assert.equal(h.v6HotspotFlowCount(), 0);
});
test('切网后过期的分域计数不能覆盖新热点，本机计数仍独立', () => {
  const {h,card,advance} = setup();
  h.v6ApplyScalpelData(summary(9), false);
  assert.match(card(), /热点设备连接 9 条/);
  h.applyLive(live('ap0'));
  assert.match(card(), /热点设备连接 — 条 本机应用连接 3 条/);
  h.v6ApplyScalpelData(summary(4), false);
  assert.equal(h.v6HotspotFlowCount(), 4);
  advance(16);
  assert.equal(h.v6HostFlowCount(), '—');
  assert.equal(h.v6HotspotFlowCount(), '—');
});
test('延迟加载的聚合快照与在途排障请求都不能复活上一热点的计数', async () => {
  const {h,api,pending} = setup();
  const noop = () => {};
  Object.assign(h, {v6CockpitRead:null, V6_API:{scalpelFlows:'/api/v6/scalpel/flows'}, backgroundReadsAllowed:() => true,
    v6ApplyExpressData:noop, v6ApplyLeashData:noop, v6ApplyThermoData:noop, v6ApplyBlackboxData:noop,
    v6ApplyMultiIfaceData:noop, v6ApplyHostFirewallSummary:noop, v6ApplyArbiterData:noop, v6RecordTier:noop,
    v6PaintHeaderBadges:noop, v6RefreshDevicesBannerDom:noop, v6RefreshNavBadges:noop});
  api.get = path => path === h.V6_API.scalpelFlows ? new Promise(resolve => pending.push(resolve)) : Promise.resolve({});
  const old = h.v6LoadCockpitAll();
  h.applyLive(live('ap0'));
  h.v6IngestVectorSync({extensions:{v6:{scalpel:summary(4)}}});
  assert.equal(h.v6HotspotFlowCount(), 4);
  pending[0](emptyFlows);
  await old;
  assert.equal(h.v6HotspotFlowCount(), 4);
  h.v6IngestVectorSync({extensions:{v6:{scalpel:summary(9)}}}, 0);
  assert.equal(h.v6HotspotFlowCount(), 4);
});
test('换网关闭旧热点连接抽屉，保留本机连接抽屉', () => {
  for (const scope of ['host','hotspot','all']) {
    const {h,V6} = setup();
    Object.assign(V6.scalpel, {open:true, scopeDomain:scope, reqSeq:3, drawerFlows:[]});
    h.applyLive(live('ap0'));
    assert.equal(V6.scalpel.open, scope === 'host');
    assert.equal(V6.scalpel.reqSeq, scope === 'host' ? 3 : 4);
  }
});
test('设备页优先同次响应的汇总，总计可能还包含未归属连接', async () => {
  const {h,api,head,count} = setup();
  api.reply = connections;
  await h.loadConnCounts();
  assert.equal(head.textContent, 2);
  assert.match(count.textContent, /2 条连接/);
  api.reply = {...connections, hotspot_flows:5, active_flows:5};
  await h.loadConnCounts();
  assert.equal(head.textContent, 5);
});
test('设备页总数与卡片同步到期，失败不视作零，旧版可读的空表例外', async () => {
  const {h,api,head,count,advance} = setup();
  api.reply = connections;
  await h.loadConnCounts();
  advance(15);
  h.paintFresh();
  assert.match(count.textContent, /2 条连接/);
  advance(1);
  h.paintFresh();
  assert.equal(count.textContent, '');
  assert.equal(head.textContent, '—');
  for (const flags of [{readable:false}, {hotspot_readable:false}, {count_partial:true}, {sampled_at:now+17}]) {
    api.reply = {...connections, sampled_at:now+16, ...flags};
    await h.loadConnCounts();
    assert.equal(head.textContent, '—');
  }
  api.reply = {ok:true, readable:true, acct:true, counts:{}};
  await h.loadConnCounts();
  assert.equal(head.textContent, 0);
  api.reply = {...api.reply, counts:connections.counts};
  await h.loadConnCounts();
  assert.equal(head.textContent, 2);
  advance(16);
  h.paintFresh();
  assert.equal(head.textContent, '—');
});

test('换接口后本地刷新即撤回旧连接数', async () => {
  const {h,api,head,count} = setup();
  api.reply = connections;
  await h.loadConnCounts();
  assert.match(count.textContent, /2 条连接/);
  h.applyLive(live('ap0'));
  h.paintFresh();
  assert.equal(count.textContent, '');
  assert.equal(head.textContent, '—');
});
