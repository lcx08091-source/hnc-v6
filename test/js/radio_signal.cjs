// node test/js/radio_signal.cjs
// Run the actual signal-sheet renderer with synthetic history and no network or device.
'use strict';
const { load } = require('./extract_fns.js');
const assert = require('node:assert/strict');
const path = require('node:path');
const view = load(path.join(__dirname, '../../webroot/js/main.js'), [
  'clearSignalClientHistory', '_sigCtxKeyOf', '_sigSyncContext', '_sigValidDbm', 'rsrpTone', '_sigRsrpLabel',
  '_sigHasSinr', '_sigHasRsrq', '_sigNormPoint', 'ingestSignalSample', '_mergeSigHistory', '_svgCoord',
  '_sigMonotoneCubicD', 'sigShortCarrier', '_sigIsWifiMlo', '_sigEffectiveQuality',
  '_buildSigCarrierStripHtml', '_buildSigWaveCardHtml', '_buildSigIntfCardHtml', 'signalSheetHtml'
], {
  _sigClientHist: [], _sigHistKey: '', _sigTechFoldOpen: false, S: {}, radioEntry: '', esc: String,
  num: (n, d = 0) => Number.isFinite(Number(n)) ? Number(n) : d,
  clamp: (n, l, h) => Math.max(l, Math.min(n, h)), autorateRttReading: () => ({current: null, delta: null})
});
const ref = 1800000000;
const point = (age, pci, band = 'n78') => ({ts: ref - age, pci, has_pci: true, band, rsrp_dbm: -85});
function draw(history, overrides = {}) {
  view.clearSignalClientHistory();
  const sig = {available: true, updated_at: ref, slot: 1, mode: 'cellular', history, ...overrides};
  return view._buildSigWaveCardHtml(sig, false, -85, 0);
}
// The graph keeps ten minutes, but the five-minute tally must exclude changes earlier
// than the cutoff even when every pair of observations is less than 300 s apart.
const old = [point(570, 4), point(480, 0), point(330, 3), point(100, 3), point(0, 3)];
assert.equal(draw(old).handoverCount, 0, 'counted changes older than five minutes');
assert.equal(draw(old, {handover_count: 1}).handoverCount, 1, 'lost authoritative count');
assert.equal(draw([point(600, 0), point(300, 2), point(0, 2)]).handoverCount, 1, 'inclusive cutoff');
assert.equal(draw([point(580, 1), point(60, 0)]).handoverCount, 0, 'bridged a long gap');
assert.equal(draw([point(200, 1), point(60, 0, 'n41'), point(0, 1, 'n41')]).handoverCount, 2,
  'PCI zero or simultaneous band and PCI change counted incorrectly');
view.clearSignalClientHistory();
view.S.signal = {available: true, mode: 'cellular', updated_at: ref, history: old, rsrp_dbm: -85,
  rsrq_db: -18, has_rsrq: true, speed_potential_pct: 95, rf_ceiling_factor: 0.95};
const html = view.signalSheetHtml();
assert.match(html, /上网卡未确认/);
assert.match(html, /接收质量偏低/);
assert.match(html, /射频上限系数/);
assert.match(html, /PCI 或主频段变化次数.*?0 次/);
assert.doesNotMatch(html, /基站切换|基站空闲|当前基站上网人数|基站拥塞|可跑满|网速发挥|卡1 ·/);
console.log('PASS 近五分钟变化计数、时间边界、测量中断、PCI 零值、未确认卡槽和信号文案');

function render(values) {
  view.clearSignalClientHistory();
  view.S.signal = {available:true, mode:'cellular', updated_at:ref, ...values};
  return view.signalSheetHtml();
}
const nr = render({
  slot:2, carrier:'中国移动', display_rat:'5G-A', band:'n41', band_combo:'n41+n28', total_bw_mhz:130,
  rsrp_dbm:-84, sinr_db:0, has_sinr:true, has_rsrq:false,
  carriers:[{is_primary:true,band:'n41',arfcn:504990,has_pci:true,bw_mhz:100},
            {is_primary:false,band:'n28',arfcn:145600,pci:192,bw_mhz:30}],
  speed_potential_pct:74, speed_potential_text:'可跑满套餐峰值', interference_sources:[
    {name:'多径',available:false,value:'0%',pct:0},{name:'链路',available:true,value:'20ms',pct:75}]
});
const first = nr.split('<details')[0];
assert.match(first,/n41[\s\S]*PCI 0[\s\S]*ARFCN 504990/);
assert.match(first,/n28[\s\S]*PCI 192[\s\S]*ARFCN 145600/);
assert.match(first,/SINR[\s\S]*?\b0(?:\s|<)/);
assert.doesNotMatch(nr,/sig-ibar|sig-ca-chip|可跑满|底层射频工程参数|实时多维/);
assert.match(nr,/射频上限系数[\s\S]*?74%/);
assert.match(nr,/多径[\s\S]*?未上报/);
assert.match(nr,/链路[\s\S]*?20ms/);
const wifi = render({
  mode:'wifi_sta',wifi_gen:'Wi-Fi 7',wifi_rssi_dbm:-51,wifi_link_mbps:2880,has_sinr:false,
  mlo_links:[{band:'5GHz',channel:44,bw_mhz:160},{band:'2.4GHz',channel:6,bw_mhz:40}]
});
assert.match(wifi,/MLO/);
assert.match(wifi,/5GHz[\s\S]*?CH44[\s\S]*?2\.4GHz[\s\S]*?CH6/);
assert.doesNotMatch(wifi,/PCI|上网卡未确认|ARFCN/);
// Go hostSignalStatus 用 omitempty 输出 rsrq_db，has_rsrq 能区分合法的零值。
assert.match(render({has_rsrq:true}).replace(/<[^>]+>/g,' '),/RSRQ\s+0\s+dB/);
assert.match(render({has_rsrq:false}).replace(/<[^>]+>/g,' '),/RSRQ\s+—/);
assert.match(render({available:false,reason_cn:'请打开移动数据'}),/请打开移动数据/);
assert.match(render({available:false,reason_cn:'读取受限',reason_code:'permission_denied'}),/读取受限[\s\S]*?permission_denied/);
assert.doesNotMatch(render({has_sinr:false,has_rsrq:false}),/PCI 0|ARFCN 0|0 dBm|0%/);
console.log('PASS 主辅载波、PCI 0、信噪比 0、MLO 链路、未上报与估算分开呈现');
