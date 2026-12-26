// node test/js/json_health.cjs [webroot]
// 独立页使用真实资源。所有桥接回调和 HTTP 响应都来自内存，不调用设备命令。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const {chromium} = require('playwright');

const root = path.resolve(process.argv[2] || path.join(__dirname, '../../webroot'));
const origin = 'https://hnc-health.invalid';
const report = {ok:true,overall:'ok',json_doctor_rc:0,files:{'rules.json':'ok'},backup_count:3};
function init({mode,report}) {
  localStorage.setItem('hnc6.style','liquid');
  localStorage.setItem('hnc6.lg_variant','prism');
  localStorage.setItem('hnc6.theme','auto');
  window.calls = [];
  // 只缩短故障用例的请求超时，模拟不支持主动中止的旧 WebView。
  const timer = window.setTimeout;
  window.setTimeout = function (fn, ms, ...args) {
    return timer(fn, window.stall && ms >= 15000 ? 40 : ms, ...args);
  };
  if (mode === 'http') {
    window.AbortController = undefined;
    const request = window.fetch;
    window.fetch = function (url,...args) {
      calls.push(url);
      if (window.stall === url) {
        return new Promise(resolve => {
          window.release = () => resolve(new Response(JSON.stringify({...report,overall:'fail',name:'late.zip'})));
        });
      }
      return request.call(this,url,...args);
    };
    return;
  }
  const exec = function (...args) {
    const command = args[0], n = args.length;
    const probe = command.startsWith('printf ');
    const task = probe ? 'probe' : command.endsWith('/json_health_panel.sh status') ? 'status' :
      command.endsWith('/json_export_for_web.sh') ? 'export' : 'unexpected';
    calls.push([task,n]);
    const failed = task === 'export' && window.failExport;
    const payload = task === 'status' ? report : failed ? {ok:false,rc:1,error:'归档未完成'} : {ok:true,path:'fixture.tar.gz'};
    const out = probe ? 'HNC_A\nHNC_B' : JSON.stringify(payload,null,2);
    if (mode === 'promise') {
      if (window.stall === task) return new Promise(() => {});
      return Promise.resolve({stdout:out,errno:failed ? 1 : 0});
    }
    if (mode === 'three' && n !== 3) throw new Error('需要三个参数');
    if (n === 1) return out.split('\n').pop(); // Next 同步接口只返回末行。
    if (window.hold && task === 'status') {
      window.hold = false;
      window.release = () => window[args[n-1]](0,JSON.stringify({...report,overall:'warn',last_bundle:'old.tar.gz'}),'');
      return;
    }
    if (window.stall !== task) timer(() => window[args[n-1]](failed ? 1 : 0,out,''),1);
    if (mode === 'next1') return 'queued';
  };
  Object.defineProperty(exec,'length',{value:mode === 'legacy' ? 2 : mode === 'next1' ? 1 : 0});
  window.ksu = {exec};
}

async function check(browser,mode) {
  const page = await browser.newPage({viewport:{width:360,height:760},isMobile:true,hasTouch:true,
    serviceWorkers:'block',offline:true,locale:'zh-CN',colorScheme:'dark'});
  const errors = [], posts = [];
  page.setDefaultTimeout(15000);
  page.on('pageerror',e => errors.push(e.message));
  await page.addInitScript(init,{mode,report});
  await page.route('**/*',route => {
    const req = route.request(), url = new URL(req.url()), p = url.pathname;
    if (url.origin === origin) {
      if (/^\/(?:json-health\.html|hyalite\.js|js\/[\w.-]+\.js|css\/[\w.-]+\.css)$/.test(p))
        return route.fulfill({path:path.join(root,p)});
      if (p === '/favicon.ico') return route.fulfill({status:204});
      if (mode === 'http') {
        if (p === '/api/live') return route.fulfill({json:{backend_version:'v6'}});
        if (p === '/api/json_health') return route.fulfill({json:report});
        if (p === '/api/export') {
          posts.push([req.method(),req.postDataJSON().notes,req.headers()['x-hnc-csrf']]);
          return route.fulfill({json:{name:'fixture.zip'}});
        }
        if (p === '/api/exports/fixture.zip') return route.fulfill({contentType:'application/zip',body:'fixture'});
      }
    }
    errors.push('意外请求 '+url.href);
    return route.abort();
  });
  async function click(id) {
    await page.locator('#'+id).tap();
    await page.waitForFunction(id => !document.getElementById(id).disabled,id);
  }
  try {
    await page.goto(origin+'/json-health.html');
    await page.waitForFunction(() => !document.getElementById('refreshBtn').disabled);
    const summary = page.locator('#summaryCard'), log = page.locator('#log');
    assert.match(await summary.innerText(),/整体状态[\s\S]*正常 \(ok\)/);
    assert.equal(await page.evaluate(() => !!(window.HNCLiquid && window.HNCOptics)),true);
    assert.equal(await page.locator('html').getAttribute('data-lg-variant'),'prism');
    assert.equal(await page.locator('html').getAttribute('data-theme'),'dark');
    await page.emulateMedia({colorScheme:'light'});
    await page.waitForFunction(() => document.documentElement.dataset.theme === 'light');
    await click('refreshBtn');
    if (mode === 'http') {
      const [file] = await Promise.all([page.waitForEvent('download'),click('exportBtn')]);
      assert.equal(file.suggestedFilename(),'fixture.zip');
      assert.deepEqual(posts,[['POST',['json-health-panel'],'1']]);
      assert.deepEqual(await page.evaluate(() => calls),['/api/live','/api/json_health','/api/json_health','/api/export','/api/json_health']);
    } else {
      await click('exportBtn');
      const arity = mode === 'promise' ? 1 : mode === 'three' ? 3 : 2;
      assert.deepEqual(await page.evaluate(() => calls.filter(c => c[0] !== 'probe')),
        ['status','status','export','status'].map(task => [task,arity]));
      assert.match(await log.innerText(),/导出完成.*fixture\.tar\.gz/);
    }
    if (mode === 'next0') {
      await page.evaluate(() => { window.hold = true; });
      await page.locator('#refreshBtn').tap();
      await page.waitForFunction(() => window.release && document.querySelector('#refreshBtn').disabled);
      await click('exportBtn');
      await page.evaluate(() => window.release());
      assert.equal(await summary.locator('.jh-overall .ok').count(),1);
      assert.doesNotMatch(await summary.innerText(),/old\.tar\.gz/);
    }
    if (mode === 'http' || mode === 'next0' || mode === 'promise') {
      await page.evaluate(isHttp => { window.stall = isHttp ? '/api/json_health' : 'status'; },mode === 'http');
      await click('refreshBtn');
      assert.match(await summary.innerText(),/读取失败[\s\S]*超时/);
      await page.evaluate(() => { window.stall = ''; });
      await click('refreshBtn');
      if (mode === 'http') {
        await page.evaluate(() => window.release());
        assert.equal(await summary.locator('.jh-overall .ok').count(),1);
        await page.evaluate(() => { window.stall = '/api/export'; });
        await click('exportBtn');
        assert.match(await log.innerText(),/导出失败.*超时/);
        await page.evaluate(() => window.release());
        assert.doesNotMatch(await log.innerText(),/late\.zip/);
      } else {
        assert.equal(await page.evaluate(() => Object.keys(window).filter(k => k.startsWith('__hnc6_cb_')).length),0);
        await page.evaluate(() => { window.failExport = true; });
        await click('exportBtn');
        assert.match(await log.innerText(),/导出失败 rc=1 归档未完成/);
      }
      assert.match(await summary.innerText(),/正常 \(ok\)/);
    }
    assert.deepEqual(errors,[]);
    console.log('PASS',mode,'多行诊断、刷新、单次导出、自动日夜切换');
  } finally { await page.close(); }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    for (const mode of ['next0','next1','legacy','promise','three','http']) await check(browser,mode);
  } finally { await browser.close(); }
})().catch(error => { console.error(error); process.exitCode = 1; });
