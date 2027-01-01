'use strict';
// 运行实际按钮分支。保留可读的旧列表，确保“能读到一台在线”不能冒充扫描回执。
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const { extract } = require('./extract_fns.js');
const src = file => fs.readFileSync(path.resolve(__dirname, '../../webroot/js/' + file + '.js'), 'utf8');
const core = src('core'), main = src('main'), settings = src('settings'), devices = src('devices');
const branch = name => {
  const start = main.indexOf("case '" + name + "':");
  assert(start >= 0);
  return main.slice(start, main.indexOf('break;', start) + 6);
};
const summary = {}, body = {}, messages = [], rows = [{ online: true, last_seen: 70 }];
const S = { page: 'settings', devices: rows };
const noop = () => {};
let power, scan;
const ctx = vm.createContext({
  S, a: {}, statusReadSeq: 0, toast: (text, tone) => messages.push([text, tone]), errText: e => String(e),
  $: s => s === '#pwr-body' ? body : summary, esc: String, val: String, ago: at => (100 - at) + ' 秒前',
  renderDevList: noop, resetCleanDevInputs: noop, paintHero: noop, paintFresh: noop, pend: noop,
  loadLive: async () => ({}), loadDevices: async () => rows, loadAppLimits: async () => [],
  loadLiveAndDevices: async () => ({ devices: rows, devices_available: true, rules_available: true }),
  KSU: false, setTimeout, clearTimeout,
  fetch: async (url, options) => {
    if (options.method === 'GET') {
      assert.match(url, /^\/api\/power(?:\?refresh=1)?$/);
      const result = await power;
      if (result instanceof Error) throw result;
      return { ok: true, status: 200, text: async () => JSON.stringify(result) };
    }
    assert.equal(options.method, 'POST');
    assert.equal(url, '/api/action');
    assert.equal(JSON.parse(options.body).action, 'refresh');
    const status = scan.status === 'failed' ? 500 : scan.status === 'pending_sync' ? 202 : 200;
    return { ok: status < 400, status, text: async () => JSON.stringify(scan) };
  }
});
vm.runInContext([
  ...['HttpError','responseError','parseJSON','postJSONText','fetchReq','req','qs','statusReader'].map(name => extract(core, name)),
  core.slice(core.indexOf('function isDataplaneRepair('), core.indexOf('function errText(')),
  ...['loadPower','powerSchedule','powerSummary','paintPower'].map(name => extract(settings, name)),
  extract(devices, 'busyWhile'), extract(devices, 'globalRefresh'),
  'function click(key){switch(key){', branch('pwr-refresh'), branch('refresh'), '}}'
].join('\n'), ctx);
async function click(button, expected, tone) {
  messages.length = 0;
  ctx.click(button);
  await new Promise(r => setImmediate(r));
  assert.equal(messages.length, 1);
  const [text, got] = messages[0];
  console.log(button, text, got || '');
  assert.match(text, expected);
  assert.equal(got || 'ok', tone);
  if (tone !== 'ok') assert.doesNotMatch(text, /已刷新/);
}
async function powerCases() {
  const good = { sampled_at: 95, ts: 100, available: true, total: { cpu_available: true, cpu_pct_5m: 0 } };
  power = new Error('读取异常');
  await click('pwr-refresh', /读取失败/, 'err');
  assert.match(summary.textContent, /读取失败/);
  power = { reason_code: 'power_stats_read_failed', refreshed: false };
  await click('pwr-refresh', /读取失败/, 'err');
  power = { ...good, reason_code: 'power_stats_stale', refreshed: false };
  await click('pwr-refresh', /已过期/, 'warn');
  power = { ...good, ts: 696, refreshed: true };
  await click('pwr-refresh', /已过期/, 'warn');
  power = { ...good, reason_code: 'power_stats_invalid', refreshed: false };
  await click('pwr-refresh', /无效/, 'warn');
  power = { ...good, reason_code: 'power_stats_missing', refreshed: false };
  await click('pwr-refresh', /暂无/, 'warn');
  power = { ...good, ts: undefined, refreshed: true };
  await click('pwr-refresh', /无效/, 'warn');
  power = { ...good, refreshed: false };
  await click('pwr-refresh', /沿用.*5 秒前/, 'warn');
  power = { ...good, refreshed: true, available: false, reason_code: 'power_stats_pending' };
  await click('pwr-refresh', /等待.*窗口/, 'warn');
  power = { ...good };
  await click('pwr-refresh', /未确认/, 'warn');
  power = { ...good, refreshed: true, persisted: false };
  await click('pwr-refresh', /保存失败/, 'warn');
  power = { ...good, refreshed: true, persisted: true };
  await click('pwr-refresh', /已刷新/, 'ok');
  let resolve;
  power = new Promise(r => { resolve = r; });
  const old = ctx.loadPower(false);
  power = { ...good, sampled_at: 100, refreshed: true };
  await click('pwr-refresh', /已刷新/, 'ok');
  resolve(null);
  await old;
  assert.equal(S.power.sampled_at, 100);
}
async function scanCases() {
  S.page = 'devices';
  scan = {ok: true, detail: '1'};
  await click('refresh', /未确认/, 'warn');
  scan = {ok: false, status:'pending_sync', observed_at:70, steps:{scan:'pending',fallback:'skipped'}};
  await click('refresh', /等待.*回执.*30 秒前/, 'warn');
  scan.steps.fallback = 'failed';
  await click('refresh', /备用.*读取失败/, 'warn');
  scan = {...scan, ok:true, status:'partial', steps:{scan:'pending',fallback:'verified'}};
  await click('refresh', /已读取备用.*等待.*回执/, 'warn');
  scan = {ok:false,status:'failed',observed_at:70,steps:{scan:'failed',fallback:'skipped'}};
  await click('refresh', /失败.*30 秒前/, 'err');
  scan = {ok:true,status:'verified',steps:{scan:'verified',fallback:'skipped'}};
  await click('refresh', /已刷新.*1 台在线/, 'ok');
  S.devicesStale = true;
  await click('refresh', /状态刷新失败/, 'warn');
}
(async () => {
  for (const run of [powerCases,scanCases]) {
    try { await run(); } catch(e) { console.error(e); process.exitCode = 1; }
  }
})();
