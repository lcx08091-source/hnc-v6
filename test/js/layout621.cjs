// node test/js/layout621.cjs [前端仓库目录]
// 本机 Chromium 触屏预览。CDP 模拟系统上报的安全区，放大实际字形模拟大字体。
// 不监听端口、不联网，不代替 Android WebView 的状态栏和软键盘实测。
'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { chromium } = require('playwright');
const pausePreview = require('./preview_idle.cjs');

async function settings(page) {
  await page.goto('http://hnc.invalid/');
  await pausePreview(page);
  await page.evaluate(() => go('settings'));
  await page.waitForSelector('#set-q');
  await page.evaluate(() => Promise.all(document.querySelector('#p-settings').getAnimations().map(a => a.finished.catch(() => {}))));
}

async function smallScreen(page) {
  for (const width of [320, 360, 390, 430]) {
    await page.setViewportSize({width, height:844});
    for (const scale of [1, 1.3, 1.5]) {
      const issues = await page.evaluate(async scale => {
        const bar = document.querySelector('.set-top-bar');
        const all = [...bar.querySelectorAll('*')];
        const fontsReady = () => Promise.all(bar.getAnimations({subtree:true})
          .filter(a => a.transitionProperty === 'font-size').map(a => a.finished.catch(() => {})));
        all.forEach(el => el.style.removeProperty('font-size'));
        await fontsReady();
        const sizes = all.map(el => parseFloat(getComputedStyle(el).fontSize));
        all.forEach((el, i) => el.style.setProperty('font-size',sizes[i] * scale + 'px','important'));
        await fontsReady();
        const limits = bar.getBoundingClientRect(), bad = [];
        for (const el of bar.querySelectorAll('.search,#set-q,.seg,.seg button,.set-top-meta,.linkish')) {
          const r = el.getBoundingClientRect();
          if (Math.abs(parseFloat(getComputedStyle(el).fontSize) - sizes[all.indexOf(el)] * scale) > .01 ||
            r.left < limits.left - 1 || r.right > limits.right + 1 || r.width < 1 ||
            (el.id === 'set-q' && r.width < limits.width / 2) ||
            (el.matches('button') && (el.scrollWidth > el.clientWidth + 1 || el.scrollHeight > el.clientHeight + 1))) {
            bad.push([el.id || el.className || el.textContent,r.left,r.right,el.scrollWidth,el.clientWidth]);
          }
        }
        return bad;
      },scale);
      assert.deepEqual(issues,[], '设置栏内容溢出 ' + width + 'px × ' + scale);
    }
  }
  await page.locator('#set-q').fill('顶部安全区');
  assert.equal(await page.locator('#p-settings .scard:not([hidden])').count(),1);
  await page.locator('#top-inset').waitFor();
  console.log('PASS 窄屏设置栏和大字体，搜索可到达顶部安全区选项');
}

async function insets(page) {
  const cdp = await page.context().newCDPSession(page);
  const setTop = top => cdp.send('Emulation.setSafeAreaInsetsOverride',{insets:{top}});
  const measure = () => page.evaluate(async () => {
    // 主题切换和顶部留白调整均会触发 padding 过渡，等该次布局完成再读取最终位置。
    await Promise.all(['body','.header','#p-settings'].flatMap(s => document.querySelector(s).getAnimations())
      .filter(a => a instanceof CSSTransition).map(a => a.finished.catch(() => {})));
    return ['#v6-nav-btn','#bell','#theme-btn','.set-top-bar'].map(selector => {
      const el = document.querySelector(selector), r = el.getBoundingClientRect();
      if (selector !== '.set-top-bar' && !el.contains(document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2))) {
        throw Error(selector + ' 触控中心被覆盖');
      }
      return r.y;
    });
  });
  await page.setViewportSize({width:360,height:844});
  await settings(page);
  let base = await measure();
  const check = async delta => {
    const got = await measure();
    got.forEach((v,i) => assert(Math.abs(v - base[i] - delta) <= 1, '顶部偏移应为 ' + delta + '，实际 ' + (v - base[i])));
  };
  await setTop(30); await check(30);
  await page.locator('#set-q').fill('状态栏');
  const select = page.locator('#top-inset');
  await select.selectOption('32');
  await page.evaluate(() => { document.querySelector('#p-settings').scrollTop = 0; });
  await check(32);
  await setTop(45); await check(45);
  await setTop(0);
  await settings(page);
  await check(32);
  assert.equal(await select.inputValue(),'32');
  await page.locator('#set-q').fill('顶部安全区');
  await select.selectOption('0');
  await settings(page);
  await check(0);
  await page.evaluate(() => localStorage.setItem('hnc6.top_inset','800'));
  await settings(page);
  await check(0);
  for (const style of ['frosted','default','cyber','alpha2','liquid']) {
    await page.evaluate(style => {
      S.style = style === 'frosted' ? 'liquid' : style;
      S.glassMode = style === 'frosted' ? 'frosted' : 'liquid';
      applyTheme();
    },style);
    assert.equal(await page.evaluate(() => motionTheme()),style);
    base = await measure();
    await setTop(45); await check(45);
    await setTop(0); await check(0);
  }
  console.log('PASS 五主题顶栏按钮与内容同步下移，取较大安全区，刷新保留、恢复自动及非法值回退');
}

async function immediateEdit(page, reducedMotion) {
  await page.emulateMedia({reducedMotion});
  await page.setViewportSize({width:390,height:844});
  await settings(page);
  for (const key of ['scard-alert','aq','aa']) {
    const card = page.locator('[data-foldkey="' + key + '"]');
    if (await card.evaluate(el => el.classList.contains('open'))) {
      await card.locator('[data-key="' + key + '"]').first().tap();
    }
    await card.locator('[data-key="' + key + '"]').first().tap();
  }
  // 重现焦点滚入折叠容器之后，保存按钮在触摸与合成 click 之间滑离手指的问题。
  await page.locator('#aa-mb').fill('0');
  const motion = await page.locator('[data-act="aa-save"]').evaluate(async btn => {
    const y = [], end = performance.now() + 420;
    do {
      y.push(btn.getBoundingClientRect().top);
      await new Promise(requestAnimationFrame);
    } while (performance.now() < end);
    return {frames:y.length, delta:Math.max(...y)-Math.min(...y)};
  });
  assert(motion.frames >= 2 && motion.delta <= 1, reducedMotion + ' 告警保存键漂移 ' + JSON.stringify(motion));
  console.log('PASS 展开异常流量后立即编辑，保存键位置稳定', reducedMotion, motion);
}

(async () => {
  const root = path.resolve(process.argv[2] || path.join(__dirname,'../..'));
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-layout-'));
  const html = path.join(dir,'preview.html');
  let browser;
  try {
    execFileSync(process.execPath,[path.join(root,'tools/ui_mock/build.js'),html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const page = await browser.newPage({isMobile:true,hasTouch:true,locale:'zh-CN',reducedMotion:'reduce',viewport:{width:390,height:844}});
    page.setDefaultTimeout(7000);
    const errors = [];
    page.on('pageerror',e => errors.push(String(e)));
    await page.route('**/*',r => r.request().url() === 'http://hnc.invalid/'
      ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
    await settings(page);
    await smallScreen(page);
    await insets(page);
    await immediateEdit(page,'reduce');
    await immediateEdit(page,'no-preference');
    assert.deepEqual(errors,[]);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e => { console.error(e); process.exitCode = 1; });
