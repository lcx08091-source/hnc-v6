// node test/js/appearance.cjs [预览 HTML]
// 走移动端原有设置入口，在同一隔离来源验证持久化，图片仅来自测试页面自身。
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {execFileSync} = require('node:child_process');
const pause = require('./preview_idle.cjs');

async function check(p, html) {
  const url = 'http://hnc.invalid/', errors = [];
  p.setDefaultTimeout(8000);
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
    assert.equal(await p.locator('.look-glass').isVisible(),s === 'liquid' || s === 'frosted');
    await p.waitForFunction(style => {
      const css = sel => getComputedStyle(document.querySelector(sel));
      const selected = css('#tabs .tab.on'), mirror = css('#lens-in .tab.on');
      const accent = css('#sheet .look-title button').color;
      return selected.backgroundColor === 'rgba(0, 0, 0, 0)' && selected.color === mirror.color &&
        (style === 'default' ? css('#lens').backgroundColor === accent && selected.color !== accent : selected.color === accent);
    }, s);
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
