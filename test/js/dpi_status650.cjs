// node test/js/dpi_status650.cjs
// 取实际的渲染器及状态读取函数。只核对页面状态，不据此推断网络性能。
'use strict';
const assert = require('node:assert/strict');
const {test} = require('node:test');
const path = require('node:path');
const {load} = require('./extract_fns');
const js = name => path.resolve(__dirname, '../../webroot/js', name + '.js');
const plain = value => value.replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ');
const noop = () => {};

test('本机自评使用 QUIC 的共有样本数，启动天数、切换、可判事件分开统计', () => {
  const S = {}, body = {setAttribute: noop}, summary = {};
  const ui = load(js('settings'), ['paintEval', 'evalSumTxt', 'evalReadError', 'evalHistoryState', 'evalFootHtml',
    'evalAcc', 'evalCoverage', 'evalForegroundHtml', 'lanSelfConsistencyHtml'], {
    S, EVAL_M:[], $: id => id === '#eval-sum' ? summary : body, num: n => Number(n) || 0, esc: String,
    pct100: n => 100*n, seg: () => '', placeSegs: noop
  });
  const quic = {samples: 4, fp_with_qtp: {coverage:.75, judged:2, accuracy:.5}, fp_ja4_only:{coverage:0, judged:0, accuracy:0}};
  const startup = {days:3, switches:0, switch_rate:0, events:4, events_judged:0, event_accuracy:0};
  const paint = (s, q = quic, generated_at = 1800000000) => {
    S.eval = {enabled:true, generated_at, samples:10, methods:{combined:{samples:10, coverage:.5, judged:2, accuracy:.5}}, quic:q, startup:s};
    ui.paintEval();
    return plain(body.innerHTML);
  };
  const first = paint(startup);
  assert.match(summary.textContent, /本机 10 条样本.*准确 50%/);
  assert.match(first, /可判 2 条.*不能推算热点/);
  assert.match(first, /历史样本回算时间 /);
  assert.ok(first.includes(new Date(1800000000 * 1000).toLocaleString().replace(/\s+/g, ' ')));
  assert.match(first, /普通域名.*保留未知.*加密特征.*单独统计/);
  for (const invalid of [0, -1, '1800000000', 8640000000001]) {
    assert.doesNotMatch(paint(startup, quic, invalid), /回算时间|Invalid Date/);
  }
  assert.match(first, /QUIC .*覆盖 75% · 准确 50%.*覆盖 0% · 准确 —.*共 4 条样本/);
  assert.match(first, /切换识别率 —.*事件准确率 —/);
  assert.match(paint({...startup, switches:2}), /切换识别率 0%.*事件准确率 —/);
  assert.match(paint({...startup, events_judged:3}), /切换识别率 —.*事件准确率 0%.*可判 3\/4/);
  assert.match(paint({...startup, events_judged:3, event_accuracy:1}), /事件准确率 100%/);
  assert.match(paint({...startup, events_judged:6}), /事件准确率 —/);
  assert.match(paint({...startup, events_judged:undefined}), /事件准确率 —/);
  assert.match(paint({...startup, events_judged:undefined, switches:1}), /事件准确率 0%.*旧版统计/);
  assert.doesNotMatch(paint({...startup, days:1}, {...quic, samples:0}), /QUIC|切换识别率|事件准确率/);
});

test('两种应用布局只在热点采集活跃时亮绿灯，本机 UID 独立判断', () => {
  const S = {hotspot:{active:true,iface:'ap0'}}, now = 1700000000;
  const core = load(js('core'), ['dpiClockAnchor','dpiServerNow','dpiObservation'], {S});
  const ui = load(js('apps'), ['focusHotspotApps','appsHeroHtml'], {
    S, dpiObservation:core.dpiObservation, esc:String, ico:()=>'', ifaceChips:()=>'',
    appsOverview:()=>({attr:{complete:S.uidReady,label:'本机'}, active:1, hsAppCnt:1, pend:0})
  });
  for (const status of ['waiting','idle','disabled','blind','unknown','active']) {
    S.uidReady = status !== 'active';
    S.dpi = {available:true,capture_status:status,capture_available:true,state:{
      capture_checked_at:now,generated_at:now,stats_sampled_at:now,last_capture_event_at:now,stats:{packets:1}
    }};
    assert.equal(core.dpiObservation().usable, true);
    assert.equal(ui.focusHotspotApps().includes('fd-led ok'), status === 'active');
    assert.equal(ui.appsHeroHtml().includes('breathe off'), status !== 'active');
  }
  S.dpi.state.last_capture_event_at = now-46;
  assert.doesNotMatch(ui.focusHotspotApps(), /fd-led ok/);
  assert.match(ui.appsHeroHtml(), /breathe off/);
});

test('非 KSU 进程检查支持失败退避、手动重试和失联恢复，避免重复扫描', async () => {
  let now = 100000;
  const S = {dpiSession:1}, pending = [];
  const api = {get: url => {
    assert.equal(url,'/api/proc_health');
    return new Promise((resolve,reject)=>pending.push({resolve,reject}));
  }};
  const ui = load(js('stats'), ['loadDpi','loadProcHealth'], {
    S,api,KSU:false,Date:{now:()=>now},loadDpiState:()=>true,loadDpiProbe:noop,loadDpiHist:noop,
    loadAppUsage:noop,loadDpiUnk:noop,loadDisc:noop,loadSelfStudio:noop,paintAppsDot:noop
  });
  const a = ui.loadDpi(true), b = ui.loadDpi(true);
  assert.equal(pending.length,1);
  pending.shift().reject(Error('timeout'));
  await Promise.all([a,b]);
  assert.equal(S.procHealthOk,false);
  await ui.loadDpi(true);
  await ui.loadDpi(false,true);
  assert.equal(pending.length,0);
  const manual = ui.loadDpi(true,true);
  pending.shift().resolve({ok:false,status:'ok'});
  await manual;
  assert.equal(S.proc,null);
  now += 30000;
  const retry = ui.loadDpi(true);
  pending.shift().resolve({status:'warn'});
  await retry;
  assert.equal(S.proc.status,'warn');
  const late = ui.loadDpi(true);
  S.dpiSession++;
  const fresh = ui.loadDpi(true);
  pending.pop().resolve({status:'ok'});
  await fresh;
  pending.shift().reject(Error('old'));
  await late;
  assert.equal(S.proc.status,'ok');
  assert.equal(S.procHealthOk,true);
});

test('热点连接表区分启动、近期实测零值与缺失，换代后旧样本失效', () => {
  const S = {hotspotRev:2,dpiHotspotRev:2,hotspot:{active:true,iface:'ap0'}};
  const ui = load(js('stats'), ['dpiL2ProbeRow','stRow','dpiProbeKey'], {S,api:{writeGen:1}});
  const boot = {conntrack_readable:false}, state = {hotspot_evidence_ready:true,interface:'ap0',
    conntrack_available:true,conntrack_readable:true,conntrack_flows:0};
  const render = item => plain(ui.dpiL2ProbeRow(boot,item));
  assert.match(render(state), /启动时不可读.*近期可读 · 热点 0 条/);
  assert.match(render({...state, conntrack_flows:42}), /热点 42 条/);
  for (const change of [{conntrack_available:false},{conntrack_readable:false},{conntrack_flows:'0'},
    {conntrack_flows:-1},{interface:'ap1'},{hotspot_evidence_ready:false}]) {
    assert.doesNotMatch(render({...state,...change}), /近期可读|热点 \d+ 条/);
  }
  const key = ui.dpiProbeKey();
  S.hotspotRev++;
  assert.notEqual(ui.dpiProbeKey(), key);
  assert.doesNotMatch(render(state), /近期可读/);
  assert.match(render(null), /启动时不可读/);
});

test('挂载结果不能覆盖未知热点、换接口或更晚的复测', async () => {
  const S = {hotspotRev:1,dpiSession:1,hotspot:{active:true,iface:'ap0'}}, reads=[];
  const ui = load(js('settings'), ['clsactSummary','clsactCheck'], {
    S, detailJSON: r => r, api:{action:()=>new Promise(resolve=>reads.push(resolve))}
  });
  const good = {check_available:true,ok:true,iface:'ap0',clsact:true,bpf_filter:true,egress_filter:true,map:true};
  const bad = {...good,ok:false,egress_filter:false};
  assert.match(ui.clsactSummary(good).label,/双向挂载已核验/);
  S.live = {hotspot_state_available:false};
  assert.match(ui.clsactSummary(good).label,/待确认/);
  assert.ok(!ui.clsactSummary(bad).repair);
  S.live = {};
  assert.ok(!ui.clsactSummary({...bad,iface:'ap1'}).repair);
  delete S.hotspot.active;
  assert.ok(!ui.clsactSummary(bad).repair);
  S.hotspot.active = true;
  const old = ui.clsactCheck(true), fresh = ui.clsactCheck(true);
  reads.pop()(bad);
  await fresh;
  reads.pop()(good);
  await old;
  assert.ok(ui.clsactSummary(S.clsact).repair);
  const switched = ui.clsactCheck(true);
  S.hotspotRev++;
  reads.pop()(good);
  await switched;
  assert.match(ui.clsactSummary(S.clsact).label,/已变更/);
  assert.ok(!ui.clsactSummary(S.clsact).repair);
});

test('计费榜单独计算模拟用量，名单缺失、已过期或不完整时不推断离线', () => {
  const S = {usage:{data_status:'ok',devices:{a:{rx:45,tx:15},b:{rx:40,tx:0},c:{rx:400,tx:0,sim:true}}}};
  const devices = {a:{name:'A',online:true},c:{sim:true,name:'C',online:false}};
  const ui = load(js('stats'), ['hsMonthRankHtml'], {
    S,num:Number,esc:String,bytes:n=>n+' B',devBy:mac=>devices[mac],activeHistColors:()=>['gray'],sum:(a,f)=>a.reduce((v,x)=>v+f(x),0)
  });
  const parts = () => ui.hsMonthRankHtml().split('模拟设备 · 估算预览');
  const [real, sim] = parts();
  assert.match(real,/60 B · 60%.*40 B · 40%/);
  assert.match(real,/在线状态未知/);
  assert.doesNotMatch(real,/is-offline|data-jump-mac="b"/);
  assert.match(sim,/is-offline.*400 B · 100%/);
  S.live = {hotspot_state_available:false};
  assert.doesNotMatch(parts()[0], /is-offline|data-jump-mac=/);
  assert.match(parts()[1], /data-jump-mac="c"/);
  S.devicesStale = true;
  assert.doesNotMatch(ui.hsMonthRankHtml(),/is-offline|data-jump-mac=/);
  S.usage.data_status = 'partial';
  assert.doesNotMatch(plain(ui.hsMonthRankHtml()),/%/);
  S.usage.data_status = 'ok';
  delete S.usage.devices.a;
  delete S.usage.devices.b;
  assert.match(parts()[0],/暂无真实/);
  assert.match(parts()[1],/400 B · 100%/);
});
