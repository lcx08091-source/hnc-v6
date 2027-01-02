// node test/js/billing_contract.cjs [后端仓库根目录]
// 仅网卡计数、SIM 和告警出口使用 puFake。真实 Go 采样、落盘、校准和读写处理函数。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const pausePreview = require('./preview_idle.cjs');
const runContract = require('./ui_contract.cjs');
const source = fs.readFileSync(path.join(__dirname, 'fixtures/billing_contract_test.go'), 'utf8');
runContract('Billing', source, verify).catch(err => { console.error(err); process.exitCode = 1; });

async function verify(page, html, call) {
  const base = 'http://localhost', errors = [], replies = [];
  console.log('Chromium', page.context().browser().version(), 'Go httptest', new Date().toISOString());
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(String(e)));
  await page.route('**/*', async route => {
    const req = route.request(), url = req.url(), headers = req.headers();
    if (url === base + '/') return route.fulfill({ path: html, contentType: 'text/html;charset=utf-8' });
    if (![base + '/api/phone_usage?period=cycle', base + '/api/action'].includes(url)) {
      errors.push('未预期的请求 ' + url);
      return route.abort();
    }
    const out = await call('request', { method: req.method(), path: url.slice(base.length),
      body: req.postData(), csrf: headers['x-hnc-csrf'], contentType: headers['content-type'] });
    replies.push({ method: req.method(), status: out.status, data: JSON.parse(out.body) });
    return route.fulfill({ status: out.status, body: out.body, contentType: 'application/json' });
  });
  await page.addInitScript(() => { window.testFetch = window.fetch.bind(window); });
  await page.goto(base + '/', { timeout: 30000 });
  await pausePreview(page);
  await page.evaluate(async () => {
    await api._q;
    const local = req;
    window.fetch = testFetch;
    window.req = function (method, url, body, opt) {
      if (url.startsWith('/api/phone_usage?') || url === '/api/action') return fetchReq(method, url, body, opt);
      return local(...arguments);
    };
    document.documentElement.dataset.glass = 'liquid';
    document.documentElement.dataset.layout = 'fusion';
    $('#p-devices').classList.remove('on');
    $('#p-stats').classList.add('on');
    S.page = S.aseg = 'stats'; S.puPeriod = 'cycle'; S.pu = {}; S.puCfg = null;
    S.open['fd-sims'] = S.open.puset = true;
    renderStats(false);
  });

  const g = 2 ** 30, plan = 5 * g;
  const refresh = () => page.evaluate(() => refreshPU(true));
  const tap = selector => page.locator(selector).tap();
  const response = (method, status) => {
    const r = replies.shift();
    assert.ok(r, '未收到 ' + method + ' 的回执');
    assert.deepEqual([r.method, r.status], [method, status]);
    return r.data;
  };
  async function check(used, label, detail, alarm, raw, pending = 0) {
    const data = response('GET', 200), row = data.by_sim[0];
    assert.deepEqual([data.config.warn_percent, row.slot, row.plan_bytes, row.cycle_used], [80, 1, plan, used]);
    // 夹具在账期中途才开始采样，卡片和告警区必须同时说明计量起点。
    assert.equal(data.sources.history_incomplete, true);
    assert.match(data.sources.history_note, /未覆盖整个账期/);
    const card = await page.locator('.pu-sim').innerText();
    assert.ok(card.includes('本期已用 ' + label + ' · ' + detail), card);
    if (used === plan) assert.doesNotMatch(card, /已超出|剩余/);
    assert.ok((await page.locator('[data-key="fd-sims"]').innerText()).includes('卡1 ' + label));
    const alarms = await page.locator('#pu-body .note.warn').allInnerTexts();
    const expected = alarm ? ['卡1 ' + label + ' ' + alarm] : [];
    assert.deepEqual(alarms, [...expected, data.sources.history_note]);
    if (raw !== undefined) {
      // 补采立即进入蜂窝总账，下一次后台采样确认卡槽后才归入该卡。
      assert.equal(data.totals.cellular.total, raw);
      assert.equal(data.unattributed_cell_bytes, pending);
      assert.equal(data.unattributed_cycle_bytes, pending);
      assert.deepEqual([row.raw_cycle_used, row.total, row.cycle_used_source], [raw - pending, raw - pending, 'carrier_anchor']);
      assert.equal(row.total + data.unattributed_cell_bytes, raw);
      assert.match(card, /已按掌厅账单校准/);
    }
    console.log('PASS', used, 'B', 'API', row.used_pct + '%', '页面', label, detail, alarm, row.cycle_used_source || '');
  }

  const near = '接近套餐上限', full = '已达套餐上限';
  for (const [bytes, alert, used, label, detail, alarm] of [
    [4 * g - 1, undefined, 4 * g - 1, '<80%', '按现有记录剩余 1.00 GB', ''],
    [g, 'warn', plan - 1, '<100%', '按现有记录剩余 1 B', near],
    [1, 'over', plan, '100%', full, full],
    [1, undefined, plan + 1, '>100%', '已超出套餐 1 B', full] // 同一档不重复通知
  ]) {
    const sample = await call('sample', { bytes });
    assert.equal(sample.alert, alert);
    if (sample.notice) console.log('Go 告警', sample.notice);
    if (used === plan) assert.match(sample.notice, /已达套餐上限/);
    await refresh();
    await check(used, label, detail, alarm);
  }

  // 录入前已有 128 MiB 尚未采样，校准后只有新增的 512 MiB 可以计入。
  await call('pending', { bytes: g / 8 });
  await tap('[data-act="pu-sim-edit"][data-slot="1"]');
  await page.locator('#pu-in-anc-1').fill('3.5');
  const saved = page.waitForResponse(r => r.url() === base + '/api/action');
  await tap('[data-act="pu-inline-save"]');
  await saved;
  await page.waitForFunction(() => !puSaving && !puRead);
  assert.equal(response('POST', 200).ok, true);
  assert.match(await page.locator('#toast-t').innerText(), /已保存卡1/);
  const atAnchor = plan + 1 + g / 8;
  await check(3.5 * g, '70%', '按现有记录剩余 1.50 GB', '', atAnchor, g / 8);
  await call('sample', { bytes: g / 2 });
  await refresh();
  const calibrated = () => check(4 * g, '80%', '按现有记录剩余 1.00 GB', near, atAnchor + g / 2);
  await calibrated();

  const { day } = await call('corrupt');
  await refresh();
  const failed = response('GET', 503);
  assert.equal(failed.ok, false);
  assert.equal(failed.error, 'usage_unavailable');
  assert.equal(failed.by_sim, undefined);
  assert.ok(failed.detail.includes(day));
  assert.ok((await page.locator('#pu-body .note.err').innerText()).includes(failed.detail));
  assert.equal(await page.locator('.pu-sim,#pu-bd,#pu-body .note.warn,.fd-usage-total,[data-key="fd-sims"]').count(), 0);
  assert.equal(await page.locator('#pu-set-s').innerText(), '');
  console.log('PASS 503', failed.detail, '已清除套餐和提醒');
  await call('restore');
  await tap('[data-act="pu-reload"]');
  await page.locator('#pu-bd').waitFor();
  await calibrated();
  assert.equal(await page.locator('#pu-body .note.err,[data-act="pu-reload"]').count(), 0);
  assert.deepEqual([...errors, ...replies], []);
  console.log('PASS 原文件恢复后同页重新读取');
}
