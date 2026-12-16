// node test/js/device_tabs.cjs [预览 HTML]
// 隔离预览中保留真实分栏事件、详情读取和绘制，仅记录调用。关闭自动轮询，避免掩盖漏刷。
'use strict';
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { execFileSync } = require('node:child_process');
const pausePreview = require('./preview_idle.cjs');

async function check(page, html) {
  const errors = [], base = 'http://hnc.invalid/';
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(String(e)));
  await page.route('**/*', route => route.request().url() === base
    ? route.fulfill({ path: html, contentType: 'text/html; charset=utf-8' }) : route.abort());
  await page.goto(base);
  await pausePreview(page);
  const mac = await page.evaluate(() => {
    const read = loadConns;
    window.tabReads = [];
    window.loadConns = function (mac) {
      tabReads.push(mac);
      return read(...arguments);
    };
    return S.devices.find(d => d.online && !d.blocked && !d.sim).mac;
  });
  const card = page.locator('#dev-list [data-dev="' + mac + '"]');
  const tab = key => card.locator('[data-seg="dev-tab"] [data-v="' + key + '"]').tap();
  const pane = key => card.locator('[data-dev-pane="' + key + '"]');
  const field = key => card.locator('[data-f="' + key + '"]');
  const reads = () => page.evaluate(() => tabReads);
  await card.locator('.dev-h').tap();
  await pane('limit').waitFor();
  assert.equal(await pane('conn').isVisible(), false);
  assert.deepEqual(await reads(), [], '默认展开网络控制不应读取隐藏的连接详情');
  await field('up').fill('8.25');
  for (let visit = 1; visit <= 2; visit++) {
    await tab('conn');
    await pane('conn').waitFor();
    assert.deepEqual(await reads(), Array(visit).fill(mac), '每次进入连接详情应立即读取当前设备一次');
    await page.waitForFunction(mac => !!S.conn[mac]?.r, mac);
    await pane('conn').locator('[data-conn-mini] .cn-sum').waitFor();
    await tab('limit');
    await pane('limit').waitFor();
    assert.deepEqual(await reads(), Array(visit).fill(mac), '返回网络控制不应再读取连接');
    assert.equal(await field('up').inputValue(), '8.25', '切换分栏应保留限速草稿');
    if (visit === 1) await page.evaluate(mac => { delete S.conn[mac]; }, mac);
  }
  console.log('PASS 隐藏连接页不读详情，首次进入和缓存失效后重入均立即读取，切回保留草稿');

  const preset = card.locator('[data-lcc-preset="5"]');
  await preset.waitFor();
  assert.deepEqual((await preset.innerText()).match(/\d+(?:\.\d+)?/g), ['5', '2.5'],
    '快捷档位应直接显示下行和上行数值，不能只修改无障碍标签');
  await preset.tap();
  assert.equal(await field('down').inputValue(), '5');
  assert.equal(await field('up').inputValue(), '2.5');
  assert.deepEqual(errors, []);
  console.log('PASS 双向快捷档位可见的 5 和 2.5 MB/s 与填入值一致');
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-device-tabs-'));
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
