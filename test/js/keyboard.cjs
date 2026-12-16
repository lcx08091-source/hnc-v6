// node test/js/keyboard.cjs [预览 HTML]
// Chromium 触控输入与视口尺寸变化。模拟键盘占位，不能证明 Android 输入法实际状态。
'use strict';
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const { execFileSync } = require('node:child_process');
const pausePreview = require('./preview_idle.cjs');

async function check(browser, html, touch) {
  const portrait = { width: 390, height: 844 }, short = { width: 390, height: 502 };
  const page = await browser.newPage({ viewport: touch ? portrait : { width: 1180, height: 840 },
    hasTouch: touch, isMobile: touch, locale: 'zh-CN' });
  const errors = [], url = 'http://hnc.invalid/';
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => route.request().url() === url
    ? route.fulfill({ path: html, contentType: 'text/html;charset=utf-8' }) : route.abort());
  await page.goto(url);
  await pausePreview(page);
  await page.evaluate(() => {
    // 同时检查实际可见区域及五个按钮的点击命中，防止透明底栏继续挡住触控。
    window.keyboardProbe = () => {
      const nav = document.querySelector('#tabbar'), r = nav.getBoundingClientRect(), cs = getComputedStyle(nav);
      const inView = r.width && r.height && r.top < innerHeight && r.bottom > 0 && r.left < innerWidth && r.right > 0;
      const visible = !!inView && cs.visibility === 'visible' && +cs.opacity > .01;
      const hits = Array.from(nav.querySelectorAll('#tabs [data-tab]')).filter(el => {
        const b = el.getBoundingClientRect();
        return el.contains(document.elementFromPoint(b.x+b.width/2, b.y+b.height/2));
      }).length;
      const shade = getComputedStyle(document.body,'::after');
      const haze = shade.content !== 'none' && shade.display !== 'none' && shade.visibility !== 'hidden' &&
        +shade.opacity > .01 && parseFloat(shade.height) > 0 && shade.backgroundImage !== 'none';
      return { visible, hits, haze, top:Math.round(r.top), height:innerHeight, focus:document.activeElement.id || document.activeElement.dataset.f };
    };
  });
  const bar = async (shown, action) => {
    // 等待连续三帧相同结果，避免刚切换焦点时把上一帧误判为最终状态。
    const result = await page.evaluate(async expected => {
      const start = performance.now();
      let n = 0, state;
      do {
        await new Promise(requestAnimationFrame);
        state = window.keyboardProbe();
        n = (expected || !state.haze) && state.visible === expected && state.hits === (expected ? 5 : 0) ? n+1 : 0;
      } while (n < 3 && performance.now()-start < 2000);
      return { n, state };
    }, shown);
    assert.equal(result.n, 3, action + ' ' + JSON.stringify(result.state));
  };
  // 视口内且中心可点，防止底栏已收起但输入框被顶部栏、弹窗边界或键盘裁掉。
  const visibleField = async loc => {
    const result = await loc.evaluate(async el => {
      const start = performance.now();
      let state, n = 0;
      do {
        await new Promise(requestAnimationFrame);
        const r = el.getBoundingClientRect(), vv = visualViewport;
        const center = document.elementFromPoint(r.x+r.width/2, r.y+r.height/2);
        state = { top:r.top, bottom:r.bottom, viewportTop:vv.offsetTop, viewportBottom:vv.height+vv.offsetTop,
          target:center && center.tagName, active:el === document.activeElement };
        n = state.active && center === el && r.top >= state.viewportTop && r.bottom <= state.viewportBottom ? n+1 : 0;
      } while (n < 3 && performance.now()-start < 2000);
      return { state, n };
    });
    assert.equal(result.n, 3, '活动输入框应可见可点 ' + JSON.stringify(result.state));
  };
  const focused = loc => loc.evaluate(el => el === document.activeElement);
  const search = page.locator('#set-q');
  const tab = key => page.locator('#tabs [data-tab="' + key + '"]');
  await bar(true, '初始底栏');
  if (!touch) {
    await tab('settings').click();
    for (const viewport of [{ width:1180, height:840 }, portrait]) {
      await page.setViewportSize(viewport);
      await search.click();
      await search.fill('PCI');
      assert(await focused(search));
      await bar(true, '鼠标点击搜索框时底栏应保持可用');
      await search.blur();
    }
    console.log('PASS 桌面鼠标在双栏和窄窗口输入时不误隐藏底栏');
  } else {
    await tab('settings').tap();
    await search.tap();
    await search.fill('PCI');
    await page.setViewportSize(short);
    await bar(false, '搜索输入时底栏应避让缩小的视口');
    await visibleField(search);
    await page.setViewportSize(portrait);
    await bar(true, '保持焦点收键盘时应恢复底栏');
    assert(await focused(search));
    assert.equal(await search.inputValue(), 'PCI');
    await search.blur();
    await search.tap();
    await bar(false, '触控重新编辑时视口还未收缩也要避让');
    await search.blur();
    await bar(true, '未触发 resize 的输入框失焦时应恢复底栏');
    console.log('PASS 触控搜索避让、视口恢复时焦点与查询保留、无尺寸变化时失焦恢复');

    // 有些宿主只改变 visualViewport。此处只模拟该浏览器事件，不改页面状态。
    const visualHeight = h => page.evaluate(height => {
      if (height) Object.defineProperty(visualViewport, 'height', { configurable:true, value:height });
      else delete visualViewport.height;
      visualViewport.dispatchEvent(new Event('resize'));
      return innerHeight;
    }, h);
    await search.tap();
    assert.equal(await visualHeight(short.height), portrait.height);
    await bar(false, '只缩小可视区时应避让');
    await visibleField(search);
    await visualHeight(0);
    await bar(true, '只恢复可视区时底栏应恢复');
    assert(await focused(search));
    await search.tap();
    await bar(false, '收键盘后再次点击仍有焦点的搜索框应重新避让');
    await search.fill('');
    await search.blur();
    console.log('PASS 单独模拟 visualViewport 高度变化，收起后仍保留焦点');

    await page.locator('#p-settings [data-tool=look]').tap();
    const hex = page.locator('#sheet #look-hex');
    await hex.tap();
    await page.setViewportSize({ width:390, height:392 });
    await visibleField(hex);
    await hex.blur();
    await page.setViewportSize(portrait);
    await page.locator('#sheet .look-title [data-close]').tap();
    await bar(true, '外观弹窗收起后应恢复底栏');
    console.log('PASS 主题外观弹窗色号输入未被裁掉');

    await tab('devices').tap();
    const first = page.locator('#dev-list .dev').first();
    const down = first.locator('[data-f=down]'), up = first.locator('[data-f=up]');
    await first.locator('.dev-h').tap();
    await down.waitFor();
    await down.evaluate(el => el.closest('.page').scrollBy({ top:el.getBoundingClientRect().bottom-648, behavior:'instant' }));
    await down.tap();
    await down.fill('7.25');
    await page.setViewportSize(short);
    await bar(false, '设备卡输入时应隐藏底栏');
    await visibleField(down);
    await page.evaluate(() => {
      undoToast('已设置上下行限速', () => {}, {duration:12000});
      toast('这台设备还有操作在进行', 'warn');
    });
    await page.waitForSelector('#undo-pill.show');
    await page.waitForSelector('#toast.show');
    const floating = await down.evaluate(input => {
      const rect = el => el.getBoundingClientRect();
      const undo = rect(document.querySelector('#undo-pill')), toastBox = rect(document.querySelector('#toast'));
      const btn = document.querySelector('#undo-btn'), button = rect(btn);
      const separate = (a,b) => a.bottom <= b.top || a.top >= b.bottom;
      return separate(undo,toastBox) && separate(undo,rect(input)) && separate(toastBox,rect(input)) &&
        btn.contains(document.elementFromPoint(button.left+button.width/2,button.top+button.height/2));
    });
    assert(floating,'撤销与普通消息必须分开显示，不能挡住输入和撤销按钮');
    await page.evaluate(() => { dismissUndo(true); document.querySelector('#toast').classList.remove('show'); });
    console.log('PASS 同时出现的撤销与普通提示不遮挡输入框或彼此');
    await page.evaluate(() => {
      window.keyboardFrames = [];
      const sample = () => {
        window.keyboardFrames.push(window.keyboardProbe());
        window.keyboardFrame = requestAnimationFrame(sample);
      };
      sample();
    });
    await up.tap();
    await up.fill('2.75');
    assert(await focused(up));
    await bar(false, '切换输入后应继续隐藏底栏');
    await visibleField(up);
    const flashes = await page.evaluate(() => {
      cancelAnimationFrame(window.keyboardFrame);
      return window.keyboardFrames.filter(f => f.visible || f.hits || f.haze);
    });
    assert.deepEqual(flashes, [], '切换上下行不能闪现底栏');
    await up.blur();
    await page.setViewportSize(portrait);
    await bar(true, '设备卡结束输入应恢复底栏');
    assert.equal(await down.inputValue(), '7.25');
    assert.equal(await up.inputValue(), '2.75');
    console.log('PASS 上下行之间切换无底栏闪现，收起后双向草稿保留');

    await page.setViewportSize({ width:844, height:390 });
    await bar(true, '横屏不应误判为输入法');
    await tab('settings').tap();
    await search.tap();
    await page.setViewportSize({ width:844, height:228 });
    await bar(false, '横屏编辑应避让底栏');
    await page.setViewportSize(short);
    await bar(false, '输入法保持打开切回竖屏，底栏不应出现');
    assert(await focused(search));
    await page.setViewportSize(portrait);
    await bar(true, '旋转后保持焦点收起输入法，应恢复导航');
    await page.setViewportSize({width:844,height:390});
    await bar(true, '保持焦点转为横屏，不能误判为键盘');
    await page.setViewportSize({width:844,height:228});
    await bar(false, '转屏后原输入框再次唤起键盘也要避让');
    await search.blur();
    await page.setViewportSize(portrait);
    await bar(true, '旋转后应恢复底栏');
    await tab('devices').tap();
    await page.locator('#p-devices.on').waitFor();
    console.log('PASS 横屏编辑和回到竖屏后可使用导航');
  }
  assert.deepEqual(errors, []);
  await page.close();
}

(async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'hnc-keyboard-'));
  const html = process.argv[2] || path.join(dir, 'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), html]);
    browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
    for (const touch of [false,true]) await check(browser, html, touch);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir, { recursive:true, force:true });
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
