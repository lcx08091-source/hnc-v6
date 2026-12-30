// node test/js/radio_signal.cjs
// Run the actual signal-sheet renderer with synthetic history and no network or device.
'use strict';
const { load } = require('./extract_fns.js');
const assert = require('node:assert/strict');
const path = require('node:path');
const view = load(path.join(__dirname, '../../webroot/js/main.js'), [
  'clearSignalClientHistory', '_sigCtxKeyOf', '_sigSyncContext', '_sigValidDbm', 'rsrpTone', 'signalPowerGrade', '_sigRsrpLabel',
  '_sigHasSinr', '_sigHasRsrq', '_sigPci', '_sigNormPoint', 'ingestSignalSample', '_mergeSigHistory', '_svgCoord',
  '_sigMonotoneCubicD', 'sigShortCarrier', '_sigIsWifiMlo', '_sigEffectiveQuality',
  '_buildSigCarrierStripHtml', '_buildSigWaveCardHtml', '_buildSigIntfCardHtml', 'signalSheetHtml'
], {
  _SIG_PILL_Q_CLS: ['q-excellent','q-good','q-fair','q-weak','q-critical','q-unknown'],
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

// 直接检查三栏展示，单项分级不能来自顶栏综合质量或用户的主题颜色。
function readings(values) {
  const html = render(values).split('<div class="sg-readings">')[1];
  const cells = [...html.matchAll(/<div data-grade="([^"]+)"><span>([^<]+)<\/span><b>(.*?)<\/b><em class="sg-grade">([^<]+)<\/em>/g)];
  assert.equal(cells.length,3);
  return cells.map(([,grade,title,number,label]) => [grade,label,number.replace(/<[^>]+>/g,''),title]);
}
for (const [dbm,grade,label] of [
  [-85,'good','极强'],[-95,'good','良好'],[-96,'fair','一般'],[-105,'fair','一般'],
  [-106,'fair','偏弱'],[-115,'fair','偏弱'],[-116,'poor','极弱']
]) {
  assert.deepEqual(readings({rsrp_dbm:dbm,quality:'critical'})[0],[grade,label,dbm+' dBm','信号 RSRP']);
}
for (const [value,grade] of [[20,'good'],[13,'good'],[12,'fair'],[3,'fair'],[2,'poor'],[0,'poor'],[-25,'poor']]) {
  const sinr = readings({sinr_db:value,has_sinr:true})[1];
  assert.equal(sinr[0],grade);
  assert.equal(sinr[2],value+' dB');
}
for (const [value,grade,label] of [
  [0,'good','优良'],[-10,'good','优良'],[-14,'good','正常'],[-15,'fair','偏低'],
  [-17,'fair','偏低'],[-18,'poor','较差'],[-30,'poor','较差']
]) {
  assert.deepEqual(readings({rsrq_db:value,has_rsrq:true})[2],[grade,label,value+' dB','质量 RSRQ']);
}
for (const props of [{}, {rsrp_dbm:0,sinr_db:0,has_sinr:false,rsrq_db:0,has_rsrq:false},
    {rsrp_dbm:2147483647,sinr_db:2147483647,has_sinr:true,rsrq_db:-999,has_rsrq:true}]) {
  for (const cell of readings(props)) assert.deepEqual(cell.slice(0,3),['unknown','未上报','—']);
}
assert.deepEqual(readings({has_rsrq:true})[2].slice(0,3),['good','优良','0 dB']);
console.log('PASS 蜂窝三指标沿用独立分级，合法零值、缺报、哨兵值和边界状态');

for (const [dbm,snr,powerGrade,snrGrade] of [
  [-68,20,'good','good'],[-69,19,'fair','fair'],[-77,12,'fair','fair'],
  [-85,11,'fair','poor'],[-86,0,'poor','poor']
]) {
  const [power,noise,link] = readings({mode:'wifi_sta',wifi_rssi_dbm:dbm,sinr_db:snr,has_sinr:true,wifi_link_mbps:1200});
  assert.equal(power[0],powerGrade);
  assert.equal(noise[0],snrGrade);
  assert.equal(noise[2],snr+' dB');
  assert.deepEqual(link,['unknown','非实测速率','1200 Mbps','协商速率']);
}
assert.deepEqual(readings({mode:'wifi_sta',sinr_db:0})[1].slice(0,3),['unknown','未上报','—']);
console.log('PASS Wi-Fi RSSI 和 SNR 使用 Wi-Fi 阈值，协商速率与实测吞吐分开显示');

for (const quality of [undefined,null,'','okay','good weak','class name','constructor',['good']]) {
  assert.equal(view._sigEffectiveQuality({quality},false,-82),'unknown');
}
for (const quality of ['excellent','good','fair','weak','critical','unknown']) {
  assert.equal(view._sigEffectiveQuality({quality},false,-82),quality);
}
assert.equal(view._sigEffectiveQuality({quality:'good'},true,-88),'critical');
for (const sinr_db of [undefined,null,'',false,NaN,2147483647,-26,51]) {
  const sample = {sinr_db,has_sinr:true,ts:ref};
  assert.deepEqual(readings(sample)[1].slice(0,3),['unknown','未上报','—']);
  assert.equal(view._sigNormPoint(sample,false,0).has_sinr,false);
}
assert.equal(view._sigNormPoint({ts:ref,sinr_db:0,has_sinr:true},false,0).has_sinr,true);
assert.doesNotMatch(render({rat:'5G NSA',has_lte_sinr:false,lte_sinr_db:12}),/4G 锚点/);
assert.match(render({rat:'5G NSA',display_rat:'5G-A',has_lte_sinr:true,lte_sinr_db:0}),/4G 锚点[\s\S]*?SINR 0 dB/);
console.log('PASS 未知质量保持中性，非法 SINR 不制造零值曲线或 4G 锚点读数');

// 同一份 LTE 读数在 4G 下也会出现在 lte_sinr_db，只有 NSA 才能作为锚点。
for (const rat of ['4G LTE','5G SA','Unknown',undefined]) {
  const sample = {rat,display_rat:rat==='4G LTE'?'4G+':undefined,
    has_sinr:true,sinr_db:0,has_lte_sinr:true,lte_sinr_db:0};
  assert.doesNotMatch(render(sample),/4G 锚点/);
  assert.equal(readings(sample)[1][2],'0 dB');
}
assert.match(render({available:false,diagnosis_cn:'上网卡槽待确认，请等待网络稳定后刷新。'}),/上网卡槽待确认/);
// 5G NSA 时顶层 PCI 是 NR 小区，LTE 主载波无标识时不能用它填空。
const mixed = {rat:'5G NSA',display_rat:'5G-A',band:'B3',band_combo:'B3+n78',
  pci:817,has_pci:true,arfcn:640128,has_lte_pci:true,lte_pci:17,
  carriers:[{net_type:'LTE',is_primary:true,band:'B3',bw_mhz:20},
    {net_type:'NR',is_primary:false,band:'n78',pci:817,arfcn:640128}]};
const mixedHtml = render(mixed);
const rows = mixedHtml.split('<details')[0].split('<div class="sg-link"');
assert.equal(rows.length,3);
assert.match(rows[1],/B3/);
assert.doesNotMatch(rows[1],/PCI 817|ARFCN 640128/);
assert.match(rows[2],/PCI 817.*ARFCN 640128/);
assert.match(mixedHtml,/4G 锚点.*?PCI 17/);
assert.doesNotMatch(render({...mixed,carriers:[{net_type:'LTE',is_primary:true,band:'B3',bw_mhz:20}]}).split('<details')[0],/PCI 817|ARFCN 640128/);
assert.doesNotMatch(render({...mixed,pci:186,carriers:[]}).split('<details')[0],/PCI 186/);
assert.match(render({...mixed,carriers:[{is_primary:true,net_type:'LTE',has_pci:true,band:'B3'}]}),/B3.*PCI 0/);
assert.doesNotMatch(render({...mixed,carriers:[{is_primary:true,net_type:'LTE',pci:818,has_pci:true,band:'B3'}]}),/PCI 818/);
assert.doesNotMatch(render({...mixed,has_lte_pci:false}),/PCI 17/);
assert.equal(draw([point(5,1),{...point(0,10),has_pci:false}]).handoverCount,0);
assert.equal(draw([point(5,1),point(0,2147483647)]).handoverCount,0);
console.log('PASS 4G、5G SA 与未知制式不误报锚点，NSA 逐载波不借用 NR PCI、频点或无效读数');
