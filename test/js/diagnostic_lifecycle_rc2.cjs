'use strict';
// UI request ordering only. Exercise the shipped panel and health sheet with
// individually released promises. No throughput or device results are inferred.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { extract } = require('./extract_fns.js');
const src = name => fs.readFileSync(path.join(__dirname, '../../webroot/js', name + '.js'), 'utf8');
const core = src('core'), sheets = src('sheets');
const ui = src('settings_panel') + '\n' + sheets.slice(sheets.indexOf('var QH_DEF_META ='), sheets.indexOf('function jumpQuickHealthTarget('));

function panel() {
  const calls = [], notes = [], settings = [], body = { scrollTop: 0 }, entry = { parentNode: {} };
  const S = { page: 'settings', dpiSession: 1 };
  const modal = { dataset: {}, classList: { contains: () => !!modal.dataset.kind } };
  function request(method, name, args) {
    return new Promise((resolve, reject) => calls.push({ method, name, args, resolve, reject }));
  }
  const ctx = vm.createContext({
    S, LS: { get: (_, fallback) => fallback }, api: { get: (...a) => request('GET', ...a), action: (...a) => request('POST', ...a) },
    document: { addEventListener() {}, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [] },
    $: id => id === '#sheet' ? modal : id === '#p-settings [data-act="quick-health"]' ? entry : null,
    morphOuter: (el, html) => { el.outerHTML = html; }, sheetBodyEl: () => body, esc: String,
    ico: () => '', gi: () => '', uiSvg: () => '', sheet: (html, opt) => { modal.dataset.kind = opt.kind; body.innerHTML = html; },
    renderSettings: () => settings.push(S.quickHealth), toast: text => notes.push(text),
    clearInterval, setTimeout: cb => cb()
  });
  ctx.window = ctx;
  for (const fn of ['isDataplaneRepair', 'errText', 'detailJSON']) vm.runInContext(extract(core, fn), ctx);
  vm.runInContext(ui, ctx);
  return { ctx, S, modal, settings, body, entry, calls, notes, dpv: ctx.HNCDataPlaneVerify, state: ctx.DPV_STATE };
}
const report = { ok: true, verdict: 'unavailable', unavailable_reason: '尚未连接设备' };
const health = { overall: 'warn', items: [{ id: 'hotspot_forward', status: 'warn', verdict: '请核对转发开关' }] };

async function admission() {
  const { ctx, dpv, state, calls, notes } = panel();
  const reading = ctx.dpvLoadSilent();
  await dpv.refresh(true, false);
  await dpv.repair();
  await dpv.setOffloadGuardAlways();
  assert.equal(await ctx.execQuickHealthFix('dataplane_verify_run'), false);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].method, 'GET');
  assert.equal(notes.filter(n => /未提交/.test(n)).length, 4);
  calls[0].resolve(report);
  await reading;
  assert.equal(state.reading, null);
  assert.equal(calls.length, 1, '拒绝的操作不能在读取结束后自动提交');
  for (const repair of [false, true]) {
    const start = calls.length;
    const busy = dpv.refresh(true, repair);
    await ctx.dpvLoadSilent();
    await dpv.repair();
    assert.equal(await ctx.execQuickHealthFix('dataplane_verify_run'), false);
    assert.equal(calls[start].method, 'POST');
    calls[start].reject(Object.assign(new Error('busy'), { status: 429, body: { error: 'diagnostic busy' } }));
    await busy;
    assert.equal(calls.length, start + 1, '忙状态不能触发重试或被额外 GET 掩盖');
    assert.equal(state.loading, false);
    assert.match(state.lastData.unavailable_reason, /未提交/);
  }
  const fix = ctx.execQuickHealthFix('dataplane_verify_run');
  await ctx.dpvLoadSilent();
  await dpv.repair();
  assert.equal(calls.length, 4);
  calls[3].reject(Object.assign(new Error('回执中断'), { status: 0 }));
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls[4].name, '/api/health_check');
  calls[4].resolve(health);
  assert.equal(await fix, false);
  assert.equal(calls.length, 5);
  assert.match(ctx.S.quickHealth.subline, /未确认/);
}

async function reconnect() {
  const { ctx, dpv, state, calls, S } = panel();
  const first = ctx.dpvLoadSilent();
  state.leakEnabled = true;
  const queued = ctx.dpvLoadSilent();
  S.dpiSession++;
  ctx.HNCSettingsPanel.resetSelfcheck();
  const current = ctx.dpvLoadSilent();
  calls[0].resolve(report);
  await Promise.all([first, queued]);
  assert.equal(calls.length, 2, '不能在新会话中重发旧会话的排队读取');
  assert.equal(state.lastData, null);
  assert.ok(state.reading);
  calls[1].resolve(report);
  await current;
  const late = dpv.repair();
  S.dpiSession++;
  ctx.HNCSettingsPanel.resetSelfcheck();
  calls[2].reject(Object.assign(new Error('回执中断'), { status: 0 }));
  await late;
  assert.equal(calls.length, 3, '旧修复的响应中断不能在新会话追加读取');
  assert.equal(state.lastData, null);
  assert.equal(state.loading, false);
}

async function staleHealth() {
  const { ctx, calls, body, S, modal, notes, settings } = panel();
  const first = ctx.openQuickHealthSheet(false), next = ctx.openQuickHealthSheet(true);
  calls[1].reject(new Error('读取失败'));
  await next;
  calls[0].resolve(health);
  await first;
  assert.match(body.innerHTML, /读取失败/);
  assert.equal(S.quickHealth._err, '读取失败');
  assert.deepEqual(settings, [S.quickHealth]);
  const stale = ctx.openQuickHealthSheet(true), latest = ctx.openQuickHealthSheet(true);
  calls[3].resolve(health);
  await latest;
  calls[2].reject(new Error('过期错误'));
  await stale;
  assert.equal(S.quickHealth, health);
  assert.match(body.innerHTML, /请核对转发开关/);
  const malformed = ctx.openQuickHealthSheet(true);
  calls[4].resolve({ overall: 'ok', items: [null] });
  await malformed;
  assert.match(S.quickHealth._err, /未收到完整/);
  const closed = ctx.openQuickHealthSheet(true);
  modal.dataset.kind = 'other';
  body.innerHTML = '其它弹层';
  calls[5].reject(new Error('连接超时'));
  await closed;
  assert.equal(body.innerHTML, '其它弹层');
  assert.equal(notes.length, 0);
  assert.equal(ctx.qhSummaryState({ overall: 'ok', items: [{ id: 'system', status: 'unavailable' }] }).status, 'unavailable');
}

async function fixes() {
  const { ctx, S, body, entry, calls } = panel();
  const legacy = { overall: 'fail', items: [{ id: 'hotspot_forward', status: 'fail', reason_code: 'ip_forward_disabled',
    detail: '点击即可恢复网关转发', fix_action: 'refresh', fix_label: '一键恢复转发' }] };
  ctx.renderQuickHealthSheet(legacy);
  assert.match(body.innerHTML, /重新扫描设备/);
  assert.doesNotMatch(body.innerHTML, /恢复.*转发/);
  const stale = ctx.openQuickHealthSheet(true);
  const scan = ctx.execQuickHealthFix('refresh');
  assert.equal(await ctx.execQuickHealthFix('refresh'), false);
  await ctx.openQuickHealthSheet(true);
  assert.equal(calls.length, 2);
  calls[1].resolve({ ok: true });
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(calls[2].name, '/api/health_check');
  calls[2].resolve(health);
  assert.equal(await scan, true);
  calls[0].resolve(legacy);
  await stale;
  assert.match(S.quickHealth.subline, /已请求重新扫描设备/);
  assert.equal(S.quickHealth.overall, 'warn');
  const old = ctx.execQuickHealthFix('cache_clear');
  S.dpiSession++;
  ctx.HNCSettingsPanel.resetSelfcheck();
  calls[3].resolve({ ok: true });
  assert.equal(await old, false);
  assert.equal(calls.length, 4, '断线后不能继续第二步写入');
  assert.equal(S.quickHealth, null);
  assert.equal(S.quickHealthFixBusy, false);
  assert.match(body.innerHTML, /连接已断开/);
  assert.match(entry.parentNode.outerHTML, /待检查/);
  assert.doesNotMatch(entry.parentNode.outerHTML, /b-ok/);
}

const deadline = setTimeout(() => { throw new Error('诊断异步调用未收敛'); }, 5000);
(async () => {
  for (const run of [admission, reconnect, staleHealth, fixes]) {
    await run();
    console.log('PASS', run.name);
  }
})().catch(e => { console.error(e); process.exitCode = 1; }).finally(() => clearTimeout(deadline));
