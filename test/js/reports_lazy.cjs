// node test/js/reports_lazy.cjs [webroot]
// 浏览器加载真实脚本。所有静态资源和业务回执均在路由拦截中提供，无网络监听和 Root 桥。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const {createHash} = require('node:crypto');
const {chromium} = require('playwright');

const root = path.resolve(process.argv[2] || path.join(__dirname, '../../webroot'));
const origin = 'https://hnc-reports.invalid';
const optional = new Set(['hyalite.js', 'js/vector_v6.js', 'js/radio.js',
  'js/settings_panel.js', 'js/apps.js', 'js/stats.js']);
const scripts = new Map();
// 模拟 HTTP 索引的内容版本和占位符，保留打包器实际生成的每份脚本。
const index = fs.readFileSync(path.join(root, 'index.html'), 'utf8')
  .replace(/<script src="([\w./-]+\.js)">/g, (_, file) => {
    const body = fs.readFileSync(path.join(root, file));
    const hash = createHash('sha256').update(body).digest('hex');
    scripts.set('/'+file,{body,hash});
    return '<script ' + (optional.has(file) ? 'data-hnc-' : '') + 'src="' + file + '?v=' + hash + '">';
  });
assert.match(index, /<script src="js\/observations\.js\?v=/);
assert.match(index, /data-hnc-src="js\/apps\.js\?v=/);
assert.match(index, /data-hnc-src="js\/stats\.js\?v=/);

function fixture(url) {
  if (url.pathname === '/api/devices') return {devices:[], devices_available:true, rules_available:true, hotspot_active:false};
  if (url.pathname === '/api/live') return {hotspot_active:false, online:0, total:0, rx_bps:0, tx_bps:0};
  if (url.pathname === '/api/stats') return {ok:true,range:url.searchParams.get('range'),data_status:'empty',buckets:[]};
  return {};
}

async function check(browser, scenario) {
  const page = await browser.newPage({viewport:{width:390,height:844}, locale:'zh-CN',
    isMobile:true, hasTouch:true, reducedMotion:'reduce', serviceWorkers:'block',offline:true});
  const errors = [], calls = [], attempts = {'/js/apps.js':[], '/js/stats.js':[]};
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const retry = scenario === 'retry';
  const link = scenario === 'link';
  const saved = retry ? 'stats' : link ? 'settings' : 'devices';
  page.setDefaultTimeout(10000);
  page.on('pageerror',error => errors.push(error.message));
  await page.addInitScript(first => {
    localStorage.setItem('hnc6.style','liquid');
    localStorage.setItem('hnc6.lg_layout','fusion');
    localStorage.setItem('hnc6.page',first);
  }, saved);
  await page.route('**/*',async route => {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    if (url.origin === origin) {
      if (p === '/') return route.fulfill({contentType:'text/html;charset=utf-8',body:index});
      if (p.startsWith('/api/')) {
        calls.push(p);
        if (req.resourceType() === 'eventsource') return route.fulfill({contentType:'text/event-stream',body:': fixture\n\n'});
        return route.fulfill({json:fixture(url)});
      }
      if (p === '/favicon.ico') return route.fulfill({status:204});
      if (/^\/css\/[\w.-]+\.css$/.test(p)) return route.fulfill({path:path.join(root,p)});
      if (scripts.has(p)) {
        const {body,hash} = scripts.get(p);
        if (url.searchParams.get('v') !== hash) errors.push('内容版本不匹配 '+p);
        if (attempts[p]) {
          const n = attempts[p].push(url.search);
          if (retry && p === '/js/apps.js' && n === 1) return route.fulfill({status:503});
          if (!retry && p === '/js/stats.js') await gate;
        }
        return route.fulfill({contentType:'text/javascript; charset=utf-8',body});
      }
    }
    errors.push('未预期的请求 '+url.href);
    return route.abort();
  });
  const tap = selector => page.locator(selector).tap();
  const tab = name => tap('#tabs [data-tab="'+name+'"]');
  const openWhileBlocked = async open => {
    await Promise.all([
      page.waitForRequest(r => new URL(r.url()).pathname === '/js/stats.js'),
      open()
    ]);
    await page.locator('#p-apps.on [data-reports-placeholder]').waitFor();
    assert.equal(await app.count(),0);
  };
  const app = page.locator('#p-apps.on #apps-sub');
  const stats = page.locator('#p-stats.on #aseg-body');
  const again = page.locator('[data-reports-retry]:visible');
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => window.__hnc6?.S.booted);
    if (retry) {
      // 从保存的分析页启动，一份脚本失败后只重试失败的资源。
      await again.waitFor();
      assert.equal(await stats.count(),0);
      assert.equal(calls.includes('/api/stats'),false);
      await again.tap();
      await stats.waitFor();
      await page.waitForFunction(() => window.__hnc6.S.stats?.today != null);
      assert.equal(calls.filter(p => p === '/api/phone_usage').length,1);
      assert.match(attempts['/js/apps.js'][1],/^\?v=[a-f0-9]{64}&retry=[1-9]\d*$/);
      await tab('apps');
      await app.waitFor();
    } else {
      // 跨过预绘和护航预热定时器，防止预绘引发隐藏页下载。
      await page.waitForTimeout(1480);
      assert.deepEqual(attempts,{'/js/apps.js':[], '/js/stats.js':[]});
      if (link) {
        await tap('#p-settings [data-key="scard-dpi"]');
        await openWhileBlocked(() => tap('#p-settings [data-act="go-rules-hub"]'));
        release();
        await app.waitFor();
        await page.locator('#p-apps [data-seg="apps-sub"] [data-v="rules"].on').waitFor();
      } else {
        await openWhileBlocked(() => tab('apps'));
        await tab('stats');
        await page.locator('#p-stats.on [data-reports-placeholder]').waitFor();
        await tab('settings');
        await page.locator('#set-q').fill('主题');
        release();
        await page.waitForFunction(() => typeof renderStats === 'function' && typeof renderApps === 'function');
        await page.waitForTimeout(200);
        assert.deepEqual(await page.evaluate(() => [window.__hnc6.S.page,document.activeElement.id,
          document.querySelector('#set-q').value]),['settings','set-q','主题']);
        assert.equal(calls.includes('/api/phone_usage'),false);
        assert.equal(calls.includes('/api/stats'),false);
        await page.locator('#set-q').blur();
        await tab('apps');
        await app.waitFor();
      }
      await tab('stats');
      await stats.waitFor();
      await page.waitForFunction(() => window.__hnc6.S.stats?.today != null);
    }
    assert.equal(attempts['/js/apps.js'].length,retry ? 2 : 1);
    assert.equal(attempts['/js/stats.js'].length,1);
    assert.equal(await again.count(),0);
    assert.deepEqual(errors,[]);
    console.log('PASS',scenario, saved, '→', await page.evaluate(() => window.__hnc6.S.page));
  } catch (error) {
    console.error(scenario,{errors,attempts,route:await page.evaluate(() => window.__hnc6?.S.page)});
    throw error;
  } finally {
    release();
    await page.context().close();
  }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    for (const scenario of ['switch','retry','link']) await check(browser,scenario);
  } finally { await browser.close(); }
})().catch(error => {console.error(error); process.exitCode = 1;});
