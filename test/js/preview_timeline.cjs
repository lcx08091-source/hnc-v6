// 同一台预览设备在 1/3/7 天视图中的日期、前台会话和每应用合计应相符。
'use strict';
const path = require('node:path'), fs = require('node:fs'), os = require('node:os');
const assert = require('node:assert/strict');
const {pathToFileURL} = require('node:url');
const {execFileSync} = require('node:child_process');
const {chromium} = require('playwright');

async function check(browser, html, time) {
  const page = await browser.newPage({offline:true, timezoneId:'America/New_York'});
  const errors = [];
  page.on('pageerror', err => errors.push(String(err)));
  page.on('request', req => { if (!/^(file|data|blob):/.test(req.url())) errors.push(req.url()); });
  await page.clock.setFixedTime(new Date(time));
  await page.goto(pathToFileURL(html).href);
  const replies = await page.evaluate(async () => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要离线演示页');
    HNCMock.pause();
    const devices = (await api.get('/api/devices')).devices;
    const selected = [devices.find(d => d.fg && d.fg.app_id), devices.find(d => !d.online)];
    if (selected.some(d => !d)) throw Error('缺少前台或离线样例');
    const result = [];
    for (const d of selected) {
      const views = [];
      for (const days of [1, 3, 7]) {
        const now = new Date(), start = new Date(now.getFullYear(), now.getMonth(), now.getDate() + 1 - days);
        const row = await api.get('/api/fg_timeline', {mac:d.mac, days});
        views.push({row, expectedStart:start.getTime() / 1000});
      }
      result.push({views, current:d.fg && d.fg.app_id});
    }
    return result;
  });
  for (const {views, current} of replies) {
    for (const {row,expectedStart} of views) {
      const byApp = new Map();
      const now = Date.parse(time) / 1000;
      let total = 0, previous = expectedStart;
      for (const s of row.sessions) {
        assert(s.start >= previous && s.end > s.start && s.end <= now, JSON.stringify(s));
        previous = s.end;
        const agg = byApp.get(s.app_id) || {count:0, seconds:0};
        agg.count++;
        agg.seconds += s.end - s.start;
        byApp.set(s.app_id, agg);
        total += s.end - s.start;
      }
      assert.equal(row.window_start, expectedStart);
      assert.equal(row.now, now);
      assert.equal(row.total_fg_sec, total);
      assert.equal(row.by_app.length, byApp.size);
      for (const a of row.by_app) {
        assert.deepEqual(byApp.get(a.app_id), {seconds:a.fg_sec, count:a.sessions});
      }
      if (current) {
        assert.equal(row.sessions.at(-1).app_id, current);
        assert.equal(row.sessions.at(-1).end, now);
        assert.equal(row.sessions.at(-1).open, true);
      } else {
        assert.equal(row.current, null);
      }
      for (const narrow of views.filter(x => x.expectedStart > expectedStart)) {
        assert.deepEqual(row.sessions.filter(s => s.start >= narrow.expectedStart), narrow.row.sessions);
      }
    }
  }
  assert.deepEqual(errors, []);
  await page.close();
  console.log('PASS', time, 'online/offline × 1/3/7 days');
}

// 使用演示页自己的读写接口。只推进页面时钟，校准前后的窗口流量须保持可比。
async function checkPlan(browser, html) {
  const page = await browser.newPage({offline:true, timezoneId:'UTC'});
  const errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.on('request', r => { if (!/^(file|data|blob):/.test(r.url())) errors.push(r.url()); });
  const get = period => page.evaluate(period => api.get('/api/phone_usage',{period}), period);
  const set = params => page.evaluate(params => api.action('phone_usage_set',params), params);
  const at = t => page.clock.setFixedTime(new Date('2026-03-' + t + 'Z'));
  try {
    await at('16T23:59:52');
    await page.goto(pathToFileURL(html).href);
    await page.waitForFunction(() => window.__HNC_MOCK_PREVIEW__ && S.booted);
    const before = await get('cycle');
    await set({plan_sim1_gb:'30.1', plan_sim2_gb:'0.03125', anchor_sim1_gb:'2.3', anchor_sim2_gb:'0'});
    const bill = await get('cycle');
    console.log('双卡套餐和校准',bill.by_sim.map(r=>[r.plan_bytes,r.cycle_used,r.cycle_used_source]),bill.config);
    assert.deepEqual(bill.by_sim.map(r=>r.cycle_used),[2469606195,0]);
    assert.deepEqual(bill.by_sim.map(r=>r.plan_bytes),[32319628902,33554432]);
    assert.deepEqual(bill.by_sim.map(r=>r.raw_cycle_used),before.by_sim.map(r=>r.cycle_used));
    assert.deepEqual(bill.by_sim.map(r=>r.cycle_used_source),['carrier_anchor','carrier_anchor']);
    assert.deepEqual([bill.config.anchor_sim1_gb,bill.config.anchor_sim2_gb],[2.3,0]);
    assert.deepEqual(bill.totals,before.totals);
    await at('16T23:59:57');
    const day = await get('today');
    for (const [i,row] of day.by_sim.entries()) {
      const delta = row.raw_cycle_used - bill.by_sim[i].raw_cycle_used;
      assert(delta > 0);
      assert.equal(row.cycle_used, bill.by_sim[i].cycle_used + delta);
    }
    await set({billing_day:'17',use_netstats:'prefer'});
    const moved = await get('7d');
    assert.deepEqual(moved.by_sim.map(r=>r.cycle_used),day.by_sim.map(r=>r.cycle_used));
    assert.deepEqual(moved.by_sim.map(r=>r.raw_cycle_used),moved.by_sim.map(r=>r.netstats_cycle_used));
    await set({anchor_sim1_gb:'-1'});
    const clear = await get('30d');
    assert.equal(clear.config.anchor_sim1_gb,null);
    assert.equal(clear.by_sim[0].cycle_used,clear.by_sim[0].netstats_cycle_used);
    assert.equal(clear.by_sim[1].cycle_used,day.by_sim[1].cycle_used);
    await at('17T00:00:03');
    const next = await get('cycle');
    assert.equal(next.config.anchor_sim2_gb,null);
    assert.equal(next.by_sim[1].cycle_used,next.by_sim[1].netstats_cycle_used);
    assert.deepEqual(errors,[]);
    console.log('PASS 小数套餐、双卡校准与增量、改计费日、单独清除、自然跨期');
  } finally { await page.close(); }
}

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-fg-'));
  const html = process.argv[2] || path.join(tmp, 'mock.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), '--sealed', html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await checkPlan(browser,html);
    for (const time of ['2026-03-09T00:03:00-04:00','2026-11-02T17:55:00-05:00']) await check(browser, html, time);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(tmp, {recursive:true, force:true});
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
