// node test/js/glass650.cjs
// 隔离预览只检查真实页面的样式、焦点和命中区域，不产生网络回执。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');
const pausePreview = require('./preview_idle.cjs');

async function settle(page) {
  await page.evaluate(async () => {
    for (let i = 0; i < 3; i++) await new Promise(requestAnimationFrame);
  });
}

async function visit(page, key) {
  await page.evaluate(k => go(k), key);
  await page.locator('#p-' + key + '.on').waitFor();
  await settle(page);
}

async function checkGlass(page, theme, mode) {
  await page.evaluate(([theme, mode]) => {
    setTheme(theme);
    HNCOptics.mode(mode);
  }, [theme, mode]);
  await visit(page, 'devices');
  assert.equal(await page.evaluate(() => document.documentElement.dataset.theme), theme);
  assert.equal(await page.evaluate(() => document.documentElement.hasAttribute('data-optics-lite')), mode === 'lite');
  const filter = el => getComputedStyle(el).backdropFilter;
  const flat = async selector => {
    const states = await page.locator(selector).evaluateAll(els =>
      els.map(el => [el.id || el.className, getComputedStyle(el).backdropFilter]));
    assert(states.length, selector);
    assert.deepEqual(states.filter(([, value]) => value !== 'none'), [], selector);
  };
  await flat('#dev-list, #dev-list .dev, .device-actions, .device-query .dd-btn, #qpill-bar');
  await flat('#p-devices .search');
  assert.notEqual(await page.locator('.tabbar-bg').evaluate(filter), 'none');
  assert.notEqual(await page.locator('#sheet').evaluate(filter), 'none');
  assert(await page.locator('.net-overview').evaluate(el =>
    el.hasAttribute('data-refract') || getComputedStyle(el).backdropFilter !== 'none'));

  await visit(page, 'apps');
  await flat('#p-apps .search, #p-apps .seg');
  await visit(page, 'stats');
  await flat('.counters, .counter, #p-stats .seg, #p-stats .pu');
  assert.equal(await page.locator('.counter:visible').count(), 4);
  const dividers = await page.locator('.counter+.counter').evaluateAll(els =>
    els.map(el => getComputedStyle(el).borderInlineStartWidth));
  assert.deepEqual(dividers, ['1px','1px','1px']);

  await visit(page, 'settings');
  await flat('.scard-stack, .settings-query, .tool-rack, #p-settings .seg');
  await flat('.scard-stack .seg:not(.small)');
  await page.locator('#set-q').focus();
  assert.equal(await page.locator('.settings-query').evaluate(el => getComputedStyle(el).outlineWidth), '2px');
  await page.keyboard.press('Tab');
  assert(await page.evaluate(() => document.activeElement.matches('.tool-rack button:focus-visible') &&
    parseFloat(getComputedStyle(document.activeElement).outlineOffset) < 0));
  console.log('PASS',theme,mode,'列表、计数、分段和表单无二次模糊，保留状态与浮层，搜索和键盘焦点可见');
}

async function checkTint(page) {
  await page.setViewportSize({width:1024, height:768});
  await page.evaluate(() => HNCOptics.mode('auto'));
  await visit(page, 'settings');
  await page.locator('[data-key=scard-look]').first().click();
  const input = page.locator('#appearance-tint');
  await input.waitFor();
  await settle(page);
  const values = await input.evaluate(async input => {
    const panes = [...document.querySelectorAll('.settings-query,.scard-stack,.tool-rack,.set-top-meta>.seg,.set-top-meta>.linkish')];
    const colors = () => panes.map(el => {
      const cs = getComputedStyle(el);
      return [cs.backgroundColor, cs.backdropFilter];
    });
    const before = colors();
    input.value = '92';
    input.dispatchEvent(new Event('input',{bubbles:true}));
    await new Promise(requestAnimationFrame);
    const moving = colors();
    input.dispatchEvent(new Event('change',{bubbles:true}));
    await new Promise(requestAnimationFrame);
    const right = panes.filter(el => el.getBoundingClientRect().left > innerWidth / 2 &&
      el.matches('.scard-stack:not([data-refract])') && getComputedStyle(el).backdropFilter !== 'none');
    return {before, moving, after:colors(), right:right.length};
  });
  assert(values.right > 0, '双栏右侧设置保留一层原生玻璃');
  assert.notDeepEqual(values.before, values.moving);
  assert.deepEqual(values.after, values.moving, '松开滑杆前后保持同一配方');
  console.log('PASS 双栏设置调节浓度时前后颜色一致');
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-glass650-'));
  const file = path.join(dir, 'preview.html'), errors = [];
  let browser;
  try {
    execFileSync(process.execPath,[path.resolve(__dirname, '../../tools/ui_mock/build.js'), '--sealed', '--scope=full', '--variant=pure', file]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const page = await browser.newPage({viewport:{width:390,height:844}, locale:'zh-CN',
      isMobile:true, hasTouch:true, reducedMotion:'reduce'});
    const url = 'http://hnc.invalid/';
    page.setDefaultTimeout(7500);
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*', r => {
      if (r.request().url() === url) return r.fulfill({path:file, contentType:'text/html;charset=utf-8'});
      errors.push(r.request().url());
      return r.abort();
    });
    await page.goto(url);
    await pausePreview(page);
    for (const theme of ['light', 'dark']) {
      for (const mode of ['auto', 'lite']) await checkGlass(page, theme, mode);
    }
    await checkTint(page);
    assert.deepEqual(errors, []);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
