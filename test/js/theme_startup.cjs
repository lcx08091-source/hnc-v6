// node test/js/theme_startup.cjs
// 用原始 index.html 和资源核对生产偏好。浏览器只读取前端文件，接口一律离线。
'use strict';
const {chromium} = require('playwright');
const assert = require('node:assert/strict');
const path = require('node:path');

(async () => {
  const root = path.resolve(__dirname,'../../webroot');
  const url = 'https://isolated.invalid/';
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    const p = await browser.newPage({
      viewport:{width:390,height:844},isMobile:true,hasTouch:true,reducedMotion:'reduce',serviceWorkers:'block'
    });
    const errors = [];
    p.on('pageerror',error=>errors.push(error.message));
    await p.route('**/*',route=>{
      const target = new URL(route.request().url());
      if (target.origin !== new URL(url).origin) return route.abort();
      const file = target.pathname.slice(1) || 'index.html';
      if (/^(?:index\.html|hyalite\.js|css\/[\w-]+\.css|js\/[\w-]+\.js)$/.test(file))
        return route.fulfill({path:path.join(root,file)});
      return route.fulfill({status:503,contentType:'application/json',body:'{"ok":false,"error":"offline test"}'});
    });
    async function boot(style, scope, blur, manual) {
      await p.goto(url);
      await p.waitForFunction(()=>typeof setLgScope==='function' && S.wpBlur!=null);
      const actual = await p.evaluate(() => [
        motionTheme(),document.documentElement.dataset.lgScope,S.wpBlur,S.wpBlurManual
      ]);
      assert.deepEqual(actual,[style,scope,blur,manual]);
    }
    await boot('default','controls',0,false);
    // A manual choice takes precedence over the OS colour scheme.
    await p.emulateMedia({colorScheme:'light'});
    await p.evaluate(()=>setTheme('dark'));
    assert.equal(await p.locator('meta[name=theme-color]').getAttribute('content'),'#161618');
    await p.reload();
    await p.waitForFunction(()=>typeof setTheme==='function');
    assert.equal(await p.locator('meta[name=theme-color]').getAttribute('content'),'#161618');
    await p.evaluate(()=>setTheme('auto'));
    assert.equal(await p.locator('meta[name=theme-color]').getAttribute('content'),'#F5F5F7');
    await p.evaluate(()=>{setStyle('liquid');setLgScope('full')});
    await boot('liquid','full',0,false);
    await p.evaluate(()=>setStyle('alpha2'));
    await boot('alpha2','full',8,false);
    assert.deepEqual(await p.evaluate(()=>[
      S.style,document.documentElement.hasAttribute('data-glass'),HNCOptics.info.path,
      localStorage.getItem('hnc6.wp_blur')
    ]),['alpha2',false,'off',null]);
    await p.evaluate(()=>{setWpBlur(0);setStyle('frosted');setStyle('alpha2')});
    await boot('alpha2','full',0,true);
    await p.evaluate(()=>{resetWpBlur();setStyle('liquid');setLgScope('controls')});
    await boot('liquid','controls',0,false);
    assert.equal(await p.evaluate(()=>localStorage.getItem('hnc6.lg_scope')),'controls');
    await p.evaluate(()=>{
      localStorage.setItem('hnc6.style','bad');
      localStorage.setItem('hnc6.lg_scope','bad');
    });
    await boot('default','controls',0,false);
    await p.evaluate(()=>localStorage.setItem('hnc6.style','apple'));
    await boot('cyber','controls',0,false);
    assert.deepEqual(errors,[]);
    console.log('PASS 生产页面首次启动、初代玻璃与分层偏好、手动零模糊、恢复主题默认、非法值和旧偏好迁移');
  } finally {
    await browser.close();
  }
})().catch(e=>{console.error(e);process.exitCode=1});
