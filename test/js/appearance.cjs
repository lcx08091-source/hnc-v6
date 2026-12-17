// node test/js/appearance.cjs [预览 HTML]
// 走移动端原有设置入口，在同一隔离来源验证持久化，图片仅来自测试页面自身。
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {execFileSync} = require('node:child_process');
const pause = require('./preview_idle.cjs');

// 实际收起外观面板再验收。切换风格后按钮、ARIA、页面和着色层应处于同一个位置。
async function checkNavigation(p, style, route) {
  await p.waitForSelector('#p-' + route + '.on:visible');
  await p.waitForFunction(name => {
    const tab = document.querySelector('#tabs [aria-selected=true].on');
    if (!tab || tab.dataset.tab !== name || tab.tabIndex !== 0) return false;
    const a = tab.getBoundingClientRect(), b = document.querySelector('#lens').getBoundingClientRect();
    return a.width > 0 && b.height > 0 && Math.abs(a.left - b.left) < 1 && Math.abs(a.right - b.right) < 1;
  }, route);
  const nav = await p.evaluate(() => {
    const css = sel => getComputedStyle(document.querySelector(sel));
    const bar = document.querySelector('#tabbar').getBoundingClientRect();
    const selected = css('#tabs .tab.on');
    // color-mix() 结果与 rgb() 的序列化格式不同，按渲染出的 sRGB 字节比较。
    const ctx = document.createElement('canvas').getContext('2d', {willReadFrequently:true});
    function color(value) {
      ctx.clearRect(0,0,1,1);
      ctx.fillStyle = value;
      ctx.fillRect(0,0,1,1);
      return [...ctx.getImageData(0,0,1,1).data];
    }
    return {
      theme: document.documentElement.dataset.theme,
      active: document.querySelectorAll('#tabs [aria-selected=true]').length,
      slots: document.querySelectorAll('#tabs [role=tab]').length,
      inView: bar.left >= 0 && bar.right <= innerWidth && bar.top > 0 && bar.bottom <= innerHeight,
      floating: bar.left > 0 && bar.bottom < innerHeight,
      accent: color(css('html').getPropertyValue('--ink-brand').trim()),
      selected: color(selected.color),
      rest: color(css('#tabs .tab:not(.on)').color),
      mirror: css('#lens-in').display !== 'none',
      mirrorTab: document.querySelector('#lens-in .tab.on').dataset.tab,
      mirrorColor: color(css('#lens-in .tab.on').color),
      masked: css('#tabs').maskImage !== 'none',
      lensHeight: parseFloat(css('#lens').height),
      lens: color(css('#lens').backgroundColor),
      tint: color(css('#lens .lens-tint').backgroundColor),
      backdrop: css('.tabbar-bg').backdropFilter
    };
  });
  const context = style + '/' + route;
  assert.equal(nav.theme,'dark',context);
  assert.equal(nav.slots,5,context);
  assert.equal(nav.active,1,context);
  assert(nav.inView,context);
  assert.equal(nav.mirror,style === 'cyber',context);
  assert.equal(nav.masked,style === 'cyber',context);
  if (style === 'cyber') {
    assert.equal(nav.mirrorTab,route,context);
    assert(nav.tint[3] > 0 && nav.lensHeight > 20,context);
    assert.notDeepEqual(nav.mirrorColor,nav.tint,context);
    assert.notDeepEqual(nav.mirrorColor,nav.rest,context);
  } else {
    assert.notDeepEqual(nav.selected,nav.rest,context);
    if (style === 'default') {
      assert(nav.lensHeight <= 4,context);
      assert.deepEqual(nav.tint,nav.selected,context);
    } else {
      assert.deepEqual(nav.selected,nav.accent,context);
      assert.notEqual(nav.backdrop,'none',context);
      if (style === 'liquid') assert(nav.floating && nav.lens[3] > 0,context);
    }
  }
}

async function check(p, html) {
  const url = 'http://hnc.invalid/', errors = [];
  p.setDefaultTimeout(30000);
  p.on('pageerror', e => errors.push(String(e)));
  await p.route('**/*', r => r.request().url() === url
    ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  const open = async () => {
    await pause(p);
    await p.tap('#tabs [data-tab=settings]');
    await p.tap('#p-settings [data-tool=look]');
    await p.waitForSelector('#sheet.show #look-hex');
  };
  const tap = sel => p.tap('#sheet ' + sel);
  const hex = p.locator('#look-hex');
  const enter = async value => { await hex.fill(value); await hex.press('Enter'); };
  const tint = p.locator('#sheet [data-look-tint][aria-pressed=true]');
  await p.goto(url);
  await open();
  await tap('[data-style-pick=liquid]');
  // 旧版连续值处于两档之间，打开面板必须有回显且不能改写。
  await p.evaluate(() => { setGlassTint(38); syncLookPicker(); });
  assert.equal(await tint.getAttribute('data-look-tint'), '25');
  assert.equal(await p.evaluate(() => S.glassTint),38);
  const surface = () => p.locator('.net-overview').first().evaluate(el => {
    const css = getComputedStyle(el); return css.backgroundColor + css.backgroundImage;
  });
  const different = new Set();
  for (const v of [0,25,50,75,100]) {
    await tap('[data-look-tint="' + v + '"]');
    assert.equal(await tint.getAttribute('data-look-tint'),String(v));
    different.add(await surface());
  }
  assert.equal(different.size,5);
  await tap('[data-accent="#00887e"]');
  assert.equal(await hex.inputValue(),'#00887E');
  await p.locator('#look-picker-color').evaluate(el => {
    el.value = '#be8631'; el.dispatchEvent(new Event('change',{bubbles:true}));
  });
  assert.equal(await hex.inputValue(),'#BE8631');
  await enter('d42e51');
  await enter('#12xxx');
  assert.equal(await hex.inputValue(),'#D42E51');
  await tap('[data-theme-pick=dark]');
  for (const s of ['default','cyber','frosted','liquid']) {
    await tap('[data-style-pick=' + s + ']');
    assert.equal(await p.locator('#sheet [data-style-pick][aria-pressed=true]').getAttribute('data-style-pick'),s);
    assert.equal(await p.locator('#sheet [data-theme-pick][aria-pressed=true]').getAttribute('data-theme-pick'),'dark');
    assert.equal(await p.locator('.look-glass').isVisible(),s === 'liquid' || s === 'frosted');
    assert.equal(await p.locator('.look-formula').isVisible(),s === 'liquid');
    await tap('.look-title [data-close]');
    await p.waitForSelector('#sheet.show',{state:'detached'});
    await checkNavigation(p,s,'settings');
    await p.tap('#tabs [data-tab=devices]');
    await checkNavigation(p,s,'devices');
    if (s !== 'liquid') await open();
  }
  console.log('PASS 五档玻璃浓度与旧值回显，预设、取色、无效色号，四主题深色底栏');
  await p.reload();
  await open();
  assert.equal(await hex.inputValue(),'#D42E51');
  assert.equal(await tint.getAttribute('data-look-tint'),'100');
  await tap('[data-accent=""]');
  assert.equal(await hex.inputValue(),'');
  assert.equal(await p.locator('html').getAttribute('data-accent'),null);
  await tap('[data-theme-pick=auto]');
  await p.emulateMedia({colorScheme:'light'});
  await p.waitForSelector('html[data-theme=light]');
  await p.setViewportSize({width:320,height:620});
  assert(await p.locator('#sheet-body').evaluate(el => el.scrollWidth <= el.clientWidth+1));
  const image = await p.screenshot();
  const [chooser] = await Promise.all([p.waitForEvent('filechooser'),tap('[data-act=wp-upload]')]);
  await chooser.setFiles({name:'appearance.png',mimeType:'image/png',buffer:image});
  await p.waitForSelector('html[data-wp-ready="1"]');
  await tap('[data-wp-pick=none]');
  await p.waitForFunction(() => S.wpId === 'none' && !document.querySelector('html[data-has-wp="1"]'));
  assert(await p.locator('#sheet [data-wp-pick=none]').isHidden());
  assert.deepEqual(errors,[]);
  console.log('PASS 重载与重置、跟随系统、320px 小屏、从外观面板导入及移除壁纸');
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-look-'));
  let browser;
  try {
    const file = process.argv[2] || path.join(dir,'preview.html');
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),file]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const p = await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,locale:'zh-CN',colorScheme:'dark',reducedMotion:'reduce'});
    await check(p,file);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
