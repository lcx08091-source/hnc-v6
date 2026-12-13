// 用法：NODE_PATH=... CHROMIUM_PATH=... node ./test/js/device_flow.cjs [预览 HTML]
// 只连接拦截的预览页面。真实页面事件、表单、请求序列化和回显，设备与 HTTP 回包由测试提供。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');

async function check(page, preview) {
  const base = 'http://hnc.invalid';
  const issues = [], posts = [];
  const ok = { ok: true, status: 'applied', steps: { down: 'applied', up: 'applied' } };
  let answer = () => ok;
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(String(e)));
  await page.route('**/*', async route => {
    const req = route.request();
    if (req.url() === base + '/') return route.fulfill({ path: preview, contentType: 'text/html; charset=utf-8' });
    if (req.url() !== base + '/api/action') return route.abort();
    const body = req.postDataJSON();
    posts.push(body);
    assert.equal(req.method(), 'POST');
    assert.equal(req.headers()['x-hnc-csrf'], '1');
    const { http = 200, ...json } = await answer(body, posts.length - 1);
    return route.fulfill({ status: http, json });
  });
  await page.addInitScript(() => { window.testFetch = window.fetch.bind(window); });
  await page.goto(base + '/');
  await page.locator('#dev-list .dev').first().waitFor();
  await page.waitForFunction(() => S.booted && !booting && tickN > 0 && !pollBusy);
  const devs = await page.evaluate(async () => {
    clearTimeout(pollT);
    stopSlowPolls();
    await api._q;
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离的预览页面');
    const local = req;
    window.fetch = window.testFetch;
    window.req = function (method, url, data, options) {
      if (url === '/api/action') return fetchReq(method, url, data, options);
      return local(...arguments);
    };
    // 保留点击前的设备快照，使后续读取独立于正在模拟的执行器状态。
    window.loadDevices = async () => S.devices;
    window.testToasts = [];
    const show = toast, undo = undoToast;
    window.toast = function (msg, tone) { testToasts.push([msg, tone]); return show(...arguments); };
    window.undoToast = function (msg, fn, opt) {
      testToasts.push([msg, opt && opt.kind]);
      window.testUndo = fn;
      return undo(...arguments);
    };
    window.testDevices = S.devices.filter(d => !d.sim && d.online && !d.blocked).slice(0, 2).map(d => ({
      ...d, sqm: false, appQos: false, hasDelay: false, delay: 0, jitter: 0, loss: 0,
      limitOn: false, down: 0, up: 0, limitMode: '', delayMode: '', eff: null
    }));
    return testDevices.map(d => ({ name: d.name, mac: d.mac }));
  });
  assert.equal(devs.length, 2);
  const setup = async ({ caps = {}, dev = {}, tpl = {}, batch = false } = {}) => {
    answer = () => ok;
    posts.length = 0;
    await page.evaluate(({ caps, dev, tpl, batch }) => {
      clearTimeout(pollT); stopSlowPolls();
      S.page = 'devices'; S.open = {}; S.batch = batch; S.devTab = {}; S.filter = 'all'; S.q = '';
      S.caps = { tc_htb: true, tc_netem: true, uplink_supported: true, uplink_police_supported: true, ...caps };
      S.devices = testDevices.map(d => ({ ...d, ...dev }));
      S.picked = {}; S.appLimits = [];
      if (batch) S.devices.forEach(d => { S.picked[d.mac] = true; });
      S.templates = [{ name: '联测', down: 10, up: 4, delay: 101, jitter: 10, loss: 1.25, ...tpl }];
      document.querySelector('#p-devices').replaceChildren();
      renderDevices(false);
      window.testUndo = null;
      testToasts.length = 0;
    }, { caps, dev, tpl, batch });
  };
  const card = i => page.locator('#dev-list [data-dev="' + devs[i].mac + '"]');
  const field = f => card(0).locator('[data-f="' + f + '"]');
  const tap = async elem => {
    await elem.evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'instant' }));
    await elem.click();
  };
  const open = (i = 0) => tap(card(i).locator('.dev-h'));
  const action = op => tap(card(0).locator('[data-act="' + op + '"]'));
  const delayInputs = () => tap(card(0).locator('[data-key^="dly-"]'));
  const template = async (batch = false) => {
    if (batch) await tap(page.locator('[data-act="b-tpl"]'));
    else await action('tpl');
    await tap(page.locator('#sheet [data-tpl-i="0"]'));
  };
  const finish = async () => {
    await page.waitForFunction(() => !api.writeInFlight && !Object.keys(S.busy).length && !_tplApplying && testToasts.length > 0);
    await page.evaluate(() => api._q);
    assert.deepEqual(issues, []);
    return page.evaluate(() => testToasts[testToasts.length - 1]);
  };
  const noUp = { uplink_supported: false, uplink_police_supported: false };
  await setup(); await open(); await open(1);
  await template(); await finish();
  assert.deepEqual(posts.map(p => [p.action, p.params.mac]), [
    ['rule_set', devs[0].mac], ['delay_set', devs[0].mac]
  ], '卡片模板不可覆盖其他展开设备');
  console.log('PASS 手机卡片模板只操作当前设备');

  for (const [down, expected] of [[0.064, '64kbit'], [0.1, '100kbit'], [1, '1mbit'], [1.001, '1001kbit']]) {
    await setup({ dev: { limitOn: true, down } }); await open();
    assert.equal(Number(await field('down').inputValue()), down / 8);
    await field('up').fill('0.45'); await action('apply-limit'); await finish();
    assert.deepEqual(posts, [{ action: 'rule_set', params: { mac: devs[0].mac, rate_down: expected, rate_up: '3600kbit' } }]);
  }
  console.log('PASS 修改上行保留下行千比特精度');
  await setup({ caps: noUp, dev: { limitOn: true, up: 8 } }); await open();
  assert.equal(await field('up').inputValue(), '1');
  assert.equal(await card(0).locator('[data-lcc-preset="0"].on').count(), 0);
  await action('apply-limit'); await finish();
  assert.deepEqual(posts, [], '能力下降后未修改的上行目标不能触发清除');
  await setup({ dev: { hasDelay: true, jitter: 25 } }); await open(); await delayInputs();
  const off = card(0).locator('[data-seg="delay-pre"] button[data-v="0"]');
  assert.equal(await off.evaluate(el => el.classList.contains('on')), false);
  await field('jitter').fill('0'); await field('loss').fill('0.25');
  assert.equal(await off.evaluate(el => el.classList.contains('on')), false);
  await tap(off); await action('apply-delay'); await finish();
  assert.deepEqual(posts.map(x => x.action), ['delay_clear']);
  console.log('PASS 单上行、纯抖动、纯丢包的显示和清除');

  for (const [f, value] of [['down', '-1'], ['up', '-1'], ['delay', '-1'], ['delay', '0.45'], ['jitter', '5001'], ['loss', '0.001'], ['loss', '101']]) {
    const limit = f === 'down' || f === 'up';
    await setup(); await open();
    if (!limit) await delayInputs();
    await field(f).fill(value);
    await action(limit ? 'apply-limit' : 'apply-delay');
    const [, tone] = await finish();
    assert.deepEqual(posts, [], f + '=' + value + ' 不应发送清除或限速请求');
    assert.ok(tone === 'err' || tone === 'warn');
    assert.equal(await field(f).inputValue(), value, '输入有误时要保留原值');
  }
  console.log('PASS 非法参数不会变成清除请求');
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-ui-flow-'));
  const html = process.argv[2] || path.join(dir, 'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), html]);
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
    await check(await browser.newPage({
      viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true,
      colorScheme: 'light', reducedMotion: 'reduce', locale: 'zh-CN'
    }), html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
main().catch(e => { console.error(e); process.exitCode = 1; });
