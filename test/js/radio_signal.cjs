// node test/js/radio_signal.cjs
// Run the actual signal-sheet renderer with synthetic history and no network or device.
'use strict';
const { load } = require('./extract_fns.js');
const assert = require('node:assert/strict');
const path = require('node:path');
const view = load(path.join(__dirname, '../../webroot/js/main.js'), [
  'clearSignalClientHistory', '_sigCtxKeyOf', '_sigSyncContext', '_sigValidDbm', 'rsrpTone', '_sigRsrpLabel',
  '_sigHasSinr', '_sigHasRsrq', '_sigNormPoint', 'ingestSignalSample', '_mergeSigHistory', '_svgCoord',
  '_sigMonotoneCubicD', 'sigShortCarrier', '_sigIsWifiMlo', 'sigFallbackTrait', '_sigEffectiveQuality',
  '_buildSigCarrierStripHtml', '_buildSigWaveCardHtml', '_sigIntfRowTone', '_buildSigIntfCardHtml', 'signalSheetHtml'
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
