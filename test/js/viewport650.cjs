// node test/js/viewport650.cjs
// Chromium 触屏预览。只模拟宿主报告的可视区和键盘矩形，命中检测使用实际布局。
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
async function viewport(page, height, offset = 0, keyboard = 0, event = 'resize') {
  await page.evaluate(([height, offset, keyboard, event]) => {
    for (const [key,value] of Object.entries({height,offsetTop:offset})) {
      if (value) Object.defineProperty(visualViewport, key, {configurable:true, value});
      else delete visualViewport[key];
    }
    navigator.virtualKeyboard.boundingRect = keyboard ?
      new DOMRect(0,keyboard,innerWidth,innerHeight-keyboard) : new DOMRect();
    (event === 'geometrychange' ? navigator.virtualKeyboard : visualViewport).dispatchEvent(new Event(event));
  }, [height, offset, keyboard, event]);
  await settle(page);
}
async function room(page, editing) {
  await settle(page);
  const actual = await page.evaluate(() => {
    const host = document.querySelector('.page.on'), style = getComputedStyle(host);
    const nav = document.getElementById('tabbar'), vv = visualViewport;
    const hidden = getComputedStyle(nav).visibility === 'hidden';
    const vk = navigator.virtualKeyboard.boundingRect;
    const edge = hidden ? Math.min(vv.offsetTop + vv.height, vk.height ? vk.top : innerHeight)
      : nav.getBoundingClientRect().top;
    return {hidden, expected:host.getBoundingClientRect().bottom - edge + 12,
      padding:parseFloat(style.paddingBottom), scroll:parseFloat(style.scrollPaddingBottom)};
  });
  assert.equal(actual.hidden,editing);
  assert(Math.abs(actual.padding - actual.expected) <= 1 && actual.padding === actual.scroll, JSON.stringify(actual));
}
async function reachable(loc, focused = false) {
  const state = await loc.evaluate(el => {
    const vv = visualViewport, vk = navigator.virtualKeyboard.boundingRect;
    const dock = document.getElementById('tabbar');
    const host = el.closest('#sheet-body,#v6-scalpel-body,#dev-side,.page');
    const area = host.getBoundingClientRect(), heading = host.querySelector(':scope > [data-side] .side-head');
    const top = Math.max(vv.offsetTop, area.top, heading ? heading.getBoundingClientRect().bottom : 0);
    const limit = Math.min(vv.offsetTop + vv.height, vk.height ? vk.top : innerHeight, area.bottom,
      host.id === 'sheet-body' || getComputedStyle(dock).visibility === 'hidden' ? innerHeight : dock.getBoundingClientRect().top);
    const r = el.getBoundingClientRect();
    const at = document.elementFromPoint(r.x + r.width/2, r.y + r.height/2);
    return {top, limit, y:r.top, bottom:r.bottom, x:r.left, right:r.right, width:innerWidth,
      focused:el === document.activeElement, hit:el.contains(at)};
  });
  assert(state.hit && state.y >= state.top - 1 && state.bottom <= state.limit + 1 &&
    state.x >= -1 && state.right <= state.width + 1 && (!focused || state.focused),
    String(loc) + ' ' + JSON.stringify(state));
}
async function lastRow(page) {
  await page.locator('#p-settings').evaluate(el => { el.scrollTop = el.scrollHeight; });
  await settle(page);
  await reachable(page.locator('#p-settings [data-key=scard-about]'));
  await reachable(page.locator('#hnc-build-wm'));
}
async function open(page, keys) {
  for (const key of keys) {
    await page.locator('[data-foldkey="' + key + '"]').evaluate((el,key) => {
      if (!el.classList.contains('open')) el.querySelector('[data-key="' + key + '"]').click();
    }, key);
  }
  await settle(page);
}

async function settings(page, width, height, visible) {
  await page.setViewportSize({width,height});
  await page.evaluate(() => go('settings'));
  await page.locator('#set-q').waitFor();
  await room(page, false);
  await open(page,['scard-qos','gs']);
  const field = page.locator('#gs-up'), button = page.locator('[data-act=gs-apply]');
  await field.fill('7.125');
  await viewport(page,visible);
  await room(page,true);
  await reachable(field,true);
  if (visible < 250) {
    // 过矮的横屏无法同时容纳表单说明及按钮，仍须能滚到按钮。
    await button.evaluate(el => el.scrollIntoView({block:'end',behavior:'instant'}));
    await settle(page);
  }
  await reachable(button);
  await viewport(page,visible,87,0,'scroll');
  await room(page,true);
  await reachable(field,true);
  await lastRow(page);
  await viewport(page,0);
  await room(page,false);
  assert.equal(await field.inputValue(),'7.125');
  await reachable(page.locator('#hnc-build-wm'));
  await field.blur();

  await open(page,['scard-maint','ttl']);
  const ttl = page.locator('#ttl-days');
  await ttl.focus();
  await viewport(page,0,0,visible,'geometrychange');
  await room(page,true);
  await reachable(ttl,true);
  await reachable(page.locator('[data-act=ttl-save]'));
  await viewport(page,visible - 30,0,visible);
  await room(page,true);
  await reachable(ttl,true);
  await viewport(page,0);
  await room(page,false);
  await ttl.blur();
  console.log('PASS',width,height,'可视区缩放与平移、覆盖式键盘、末行命中、收起后草稿和滚动位置');
}

async function sheet(page) {
  await lastRow(page);
  const before = await page.locator('#p-settings').evaluate(el => el.scrollTop);
  await page.locator('#p-settings [data-tool=look]').evaluate(el => el.click());
  const field = page.locator('#look-hex');
  await field.focus();
  await viewport(page,342,43);
  await reachable(field,true);
  await page.locator('#sheet-body').evaluate(el => {el.scrollTop = el.scrollHeight;});
  await settle(page);
  await reachable(page.locator('#sheet [data-act=wp-upload]'));
  await viewport(page,0);
  await field.blur();
  await page.evaluate(() => closeSheet(0));
  await room(page,false);
  assert.equal(await page.locator('#p-settings').evaluate(el => el.scrollTop),before);
  await reachable(page.locator('#hnc-build-wm'));
  console.log('PASS 弹窗色号输入与最后一排按钮均能露出，背景页面保留滚动位置');
}

async function drawer(page) {
  await page.evaluate(() => go('vector'));
  await settle(page);
  await page.evaluate(() => openScalpelDrawer());
  const input = page.locator('#v6-sc-q');
  await input.focus();
  await viewport(page,198);
  await reachable(input,true);
  await reachable(input.locator('..'));
  await viewport(page,0);
  await input.blur();
  await page.evaluate(() => closeScalpelDrawer(false));
  await room(page,false);
  console.log('PASS 连接抽屉在短可视区完整显示搜索框');
}

async function device(page, width, height, visible) {
  await page.setViewportSize({width,height});
  await page.evaluate(() => go('devices'));
  await page.locator('#dev-list .dev-h').first().evaluate(el => el.click());
  const wide = width >= 900;
  const host = page.locator(wide ? '#dev-side' : '#dev-list .dev.open').first();
  const input = host.locator('[data-f=up]'), apply = host.locator('[data-act=apply-limit]');
  await input.fill('1.25');
  await page.setViewportSize({width,height:visible});
  await room(page,true);
  await reachable(input,true);
  if (wide && visible < 250) {
    await apply.evaluate(el => el.scrollIntoView({block:'end',behavior:'instant'}));
    await settle(page);
  }
  await reachable(apply);
  await page.setViewportSize({width,height});
  await room(page,false);
  assert.equal(await input.inputValue(),'1.25');
  if (wide) {
    const gap = await host.evaluate(el => document.getElementById('tabbar').getBoundingClientRect().top - el.getBoundingClientRect().bottom);
    assert(gap >= 11, '双栏详情被底栏遮挡 ' + gap);
  }
  await input.blur();
  console.log('PASS',width,visible,'缩短窗口不重复预留键盘高度，上行与应用限速可操作');
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-viewport650-'));
  const file = path.join(dir, 'preview.html'), errors = [];
  let browser;
  try {
    execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),'--sealed','--scope=full',file]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const page = await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,
      locale:'zh-CN',reducedMotion:'reduce'});
    page.setDefaultTimeout(7500);
    page.on('pageerror',e => errors.push(e.message));
    const url = 'http://hnc.invalid/';
    await page.route('**/*',r => r.request().url() === url ?
      r.fulfill({path:file,contentType:'text/html;charset=utf-8'}) : r.abort());
    await page.addInitScript(() => {
      const keyboard = new EventTarget();
      keyboard.boundingRect = new DOMRect();
      Object.defineProperty(navigator,'virtualKeyboard',{value:keyboard});
    });
    await page.goto(url);
    await pausePreview(page);
    const cdp = await page.context().newCDPSession(page);
    for (const bottom of [33,0]) {
      await cdp.send('Emulation.setSafeAreaInsetsOverride',{insets:{bottom}});
      await room(page,false);
    }
    await cdp.detach();
    await settings(page,320,720,360);
    await sheet(page);
    await drawer(page);
    await settings(page,390,844,410);
    await settings(page,640,320,202);
    await settings(page,1180,820,440);
    await device(page,390,844,410);
    await device(page,915,412,202);
    assert.deepEqual(errors,[]);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e => {console.error(e);process.exitCode = 1;});
