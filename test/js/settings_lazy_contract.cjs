// 使用真实索引重写、静态路由和移动浏览器。只模拟业务 API，所有请求在本地拦截。
// HNC_TEST_WEBROOT 可指向同一次构建解压的 webroot，验证真实压缩脚本。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const runContract = require('./ui_contract.cjs');

const source = String.raw`package main

import (
    "encoding/json"
    "net/http"
    "net/http/httptest"
    "os"
    "path/filepath"
    "strings"
    "testing"
)

func TestWebUISettingsLazyContract(t *testing.T) {
    dir := t.TempDir()
    old := webrootDiskDir
    defer func() { webrootDiskDir = old }()
    h := newServer(dir).handler()
    in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
    for {
        var msg struct{ Op, Root string }
        if err := in.Decode(&msg); err != nil { return }
        webrootDiskDir = filepath.Clean(msg.Root) + "/"
        if msg.Op != "/" && !strings.HasPrefix(msg.Op, "/js/") &&
           !strings.HasPrefix(msg.Op, "/css/") && !strings.HasPrefix(msg.Op, "/hyalite.js") {
            t.Fatal("仅可请求页面静态资源")
        }
        req := httptest.NewRequest(http.MethodGet, msg.Op, nil)
        req.RemoteAddr = "127.0.0.1:41917"
        res := httptest.NewRecorder()
        h.ServeHTTP(res, req)
        if err := out.Encode(map[string]any{"contract": true, "code": res.Code, "body": res.Body.Bytes(),
            "mime": res.Header().Get("Content-Type"), "cache": res.Header().Get("Cache-Control")}); err != nil {
            t.Fatal(err)
        }
    }
}
`;

function apiFixture(f) {
  if (f === '/api/dns') return {enabled:true,log_queries:true,active:true};
  if (f === '/api/dns/log') return {entries:[{qname:'late.example'}]};
  if (f === '/api/stats_health') return {issues:[{id:'ct_events_off',level:'warn',text_cn:'连接事件未订阅'}]};
  if (f === '/api/devices') return {devices:[],devices_available:true,rules_available:true,hotspot_active:false};
  if (f === '/api/live') return {hotspot_active:false,online:0,total:0,rx_bps:0,tx_bps:0};
  return {};
}

function eventFixture(route) {
  return route.fulfill({contentType:'text/event-stream', body:': fixture\n\n'});
}

// 玻璃与护航使用真实 Chromium 脚本节点和加载时序。静态文件仍经 Go handler，业务响应及断网受控。
async function optionalAssets(page, root, call) {
  const origin = 'http://optional.invalid', vector = '/js/vector_v6.js', glass = '/hyalite.js';
  const gets = { [vector]:[], [glass]:[] }, errors = [];
  let release, resumePreheat, offline = false;
  const old = new Promise(resolve => { release = resolve; });
  const hold = () => new Promise(resolve => { resumePreheat = resolve; });
  let preheat = hold();
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url()), f = u.pathname;
    if (u.origin !== origin) { errors.push(u.origin); return route.abort(); }
    if (f.startsWith('/api/')) {
      if (offline) return route.abort('internetdisconnected');
      if (route.request().resourceType() === 'eventsource') return eventFixture(route);
      return route.fulfill({json:apiFixture(f)});
    }
    if (f !== '/' && !/^\/(css\/|js\/|hyalite\.js)/.test(f)) return route.abort();
    if (gets[f]) {
      const attempt = gets[f].push(u.search);
      if (f === glass && attempt === 1) return route.fulfill({status:503});
      if ((f === glass && attempt === 2) || (f === vector && attempt === 1)) await old;
      if (f === vector && attempt >= 3) await preheat;
    }
    const asset = await call(f + u.search, {root});
    await route.fulfill({body:Buffer.from(asset.body, 'base64'), status:asset.code, contentType:asset.mime});
  });
  await page.addInitScript(() => {
    if (location.hostname !== 'optional.invalid') return;
    localStorage.setItem('hnc6.style','liquid');
    localStorage.setItem('hnc6.lg_variant','prism');
    localStorage.setItem('hnc6.glass_mode','liquid');
  });
  const go = name => page.evaluate(name => window.__hnc6.go(name), name);
  const privacy = page.locator('#v6-nav-btn'), hero = page.locator('#p-vector #v6-hero-mount');
  const retry = page.locator('#vector-script-retry');
  const warm = () => page.waitForFunction(() => !!document.querySelector('script[src^="js/vector_v6.js?"]'));
  try {
    await page.goto(origin + '/', {waitUntil:'domcontentloaded'});
    await warm();
    await go('settings');
    await page.locator('#p-settings [data-seg="set-lv"]').waitFor();
    // remove() 不保证取消下载。等真实 load 事件确认旧 JS 最终也执行了。
    await page.evaluate(() => {
      window.lateAssets = [];
      for (const src of ['js/vector_v6.js', 'hyalite.js']) {
        const el = document.querySelector('script[src^="' + src + '?"]');
        el.addEventListener('load', () => window.lateAssets.push(src), {once:true});
      }
    });
    offline = true;
    await page.evaluate(() => window.__hnc6.boot(true));
    assert.equal(await page.evaluate(() => window.__hnc6.S.connected), false);
    offline = false;
    await page.evaluate(() => window.__hnc6.boot(true));
    await page.waitForFunction(() => window.__hnc6.S.connected && window.__hnc6.S.booted);
    await page.locator('#p-settings [data-seg="set-lv"]').waitFor();
    await privacy.tap();
    await retry.waitFor({timeout:17000});
    assert.match(await page.locator('#p-vector').innerText(),/加载超时/);
    assert.equal(gets[vector].length,1);
    assert.equal(gets[glass].length,2);
    await retry.tap();
    await hero.waitFor();
    await page.waitForFunction(() => window.HNCVectorV6.V6.subtab === 'privacy');
    await page.evaluate(() => window.__hnc6.setLgVariant('prism'));
    await page.waitForFunction(() => window.Hyalite && window.HNCOptics &&
      getComputedStyle(document.querySelector('#tabbar > .tabbar-bg')).backdropFilter.includes('blur') &&
      (Hyalite.supported() ? HNCOptics.info.path === 'webgl' : HNCOptics.info.path === 'native'));
    const health = page.locator('#p-vector [data-v6-act="toggle-health"]');
    const report = page.locator('#v6-health-drawer');
    // The fixture hasn't reported health yet, so the first report is
    // automatically visible. Close it before explicitly opening a report
    // to test that the user's choice survives the late script.
    await report.waitFor();
    assert.equal(await health.getAttribute('aria-expanded'),'true');
    assert.equal(await page.evaluate(() => window.HNCVectorV6.V6.healthOpen),false);
    await health.tap();
    await report.waitFor({state:'hidden'});
    await page.evaluate(() => window.HNCVectorV6.renderVectorPage(false));
    await health.waitFor();
    assert.equal(await health.getAttribute('aria-expanded'),'false');
    assert.equal(await report.isVisible(),false);
    await health.tap();
    await report.waitFor();
    await page.waitForFunction(() => window.HNCVectorV6.V6.healthOpen);
    await page.evaluate(() => {
      window.savedVector = window.HNCVectorV6;
      window.savedState = window.HNCVectorV6.V6;
      window.savedGlass = window.Hyalite;
    });
    release();
    await page.waitForFunction(() => window.lateAssets.length === 2);
    assert(await page.evaluate(() => window.savedVector === window.HNCVectorV6 &&
      window.savedState === window.HNCVectorV6.V6 && window.savedState.healthOpen && window.savedGlass === window.Hyalite));
    assert.equal(await report.isVisible(),true);
    assert.equal(await health.getAttribute('aria-expanded'),'true');
    await health.tap();
    await page.waitForFunction(() => !window.HNCVectorV6.V6.healthOpen);
    await report.waitFor({state:'hidden'});
    assert.equal(await health.getAttribute('aria-expanded'),'false');
    assert.equal(gets[vector].length,2);
    assert.equal(gets[glass].length,3);
    for (const attempts of Object.values(gets)) {
      assert.match(attempts[0],/^\?v=[a-f0-9]{64}$/);
      attempts.slice(1).forEach((value,i) => assert.equal(value,attempts[0] + '&retry=' + (i + 1)));
    }
    // 恢复到设备页，恰在首次触摸隐私入口时完成预热。不能留下空白页或跳到默认子页。
    await go('devices');
    await page.evaluate(() => localStorage.removeItem('hnc6.v6_subtab'));
    await page.reload({waitUntil:'domcontentloaded'});
    await warm();
    await privacy.tap();
    resumePreheat();
    await hero.waitFor();
    await page.waitForFunction(() => window.HNCVectorV6.V6.subtab === 'privacy');
    assert.equal(gets[vector].length,3);
    // 预热在离开之后完成，返回时必须替换旧占位，并且后点的本机守护优先。
    await go('devices');
    preheat = hold();
    await page.reload({waitUntil:'domcontentloaded'});
    await warm();
    await privacy.tap();
    await page.locator('#p-vector [data-vector-placeholder]').waitFor();
    await go('apps');
    resumePreheat();
    await page.waitForFunction(() => !!window.HNCVectorV6);
    await page.locator('#p-apps [data-apps-host-jump="live"]:visible').first().tap();
    await hero.waitFor();
    await page.locator('#p-vector #v6-host-list-card').waitFor();
    assert(await page.evaluate(() => !window.__pendingV6Subtab && window.HNCVectorV6.V6.subtab === 'host'));
    assert.equal(gets[vector].length,4);
    assert.deepEqual(errors,[]);
    console.log('通过 · 断开重连、动效 503、护航和动效挂起、真实超时、手动重试、旧脚本迟到、触控入口');
  } finally { release(); resumePreheat(); }
}

// 从设备页触发设置代码下载。脚本来自真实 Go 静态路由，业务只返回两项已有的不同状态。
async function hotspotShortcut(page, root, call) {
  const origin = 'http://shortcut.invalid', scripts = [], reads = [], issues = [];
  let release, releaseVector, delayVector = false;
  const delayed = new Promise(resolve => { release = resolve; });
  const vectorGate = new Promise(resolve => { releaseVector = resolve; });
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(e.message));
  await page.route('**/*', async route => {
    const req = route.request(), url = new URL(req.url()), f = url.pathname;
    if (url.origin !== origin) { issues.push(url.origin); return route.abort(); }
    if (f === '/api/hotspot_features') {
      reads.push(req.method());
      return route.fulfill({json:{ok:true, local:true, revision:'hotspot-1',
        usb:{enabled:true, active:false, available:true, state:'armed', detail:'等待插线'},
        perf:{enabled:false, active:false, available:true, state:'disabled', detail:'系统调度'}}});
    }
    if (f.startsWith('/api/')) {
      if (f === '/api/selfcheck') issues.push('快捷操作不应加载设置自检');
      if (req.resourceType() === 'eventsource') return eventFixture(route);
      return route.fulfill({json:apiFixture(f)});
    }
    if (f !== '/' && !/^\/(css\/|js\/|hyalite\.js)/.test(f)) return route.abort();
    if (delayVector && f === '/js/vector_v6.js') await vectorGate;
    const asset = await call(f + url.search, {root});
    if (f === '/js/settings_panel.js') {
      const attempt = scripts.push(url.search);
      if (attempt === 2) return route.fulfill({status:503});
      if (attempt === 3) await delayed;
    }
    return route.fulfill({body:Buffer.from(asset.body, 'base64'), status:asset.code, contentType:asset.mime});
  });
  const globalActions = page.locator('#p-devices [data-act="fold"][data-key="gops"]');
  const entry = page.locator('#p-devices #gops [data-tool="hotspot"]');
  const close = async () => {
    await page.locator('#sheet.show [data-close]').tap();
    await page.locator('#sheet.show, #sheet.closing').waitFor({state:'detached'});
  };
  const checkPanel = async () => {
    await page.locator('#sheet.show #hf-panel[aria-busy="false"]').waitFor();
    for (const key of ['usb','perf']) {
      assert.equal(await page.locator('[data-hotspot-feature="' + key + '"]').getAttribute('aria-checked'), String(key === 'usb'));
    }
    assert.equal(await page.evaluate(() => window.__hnc6.S.page), 'devices');
  };
  try {
    await page.goto(origin + '/');
    await globalActions.waitFor();
    assert.equal(await globalActions.getAttribute('aria-expanded'),'false');
    assert.equal(await page.locator('#p-devices [data-tool="hotspot"]:visible').count(),0);
    await globalActions.tap();
    await entry.waitFor();
    assert.equal(await globalActions.getAttribute('aria-expanded'),'true');
    assert.deepEqual(reads,[]);
    assert.equal(scripts.length,0);
    await entry.tap();
    await checkPanel();
    assert.deepEqual(reads,['GET']);
    assert.equal(scripts.length,1);
    await close();
    delayVector = true;
    await page.reload();
    // 全局操作的展开状态会保留，重新打开页面不应自动下载设置或读取开关。
    await entry.waitFor();
    assert.equal(await globalActions.getAttribute('aria-expanded'),'true');
    assert.equal(scripts.length,1);
    assert.deepEqual(reads,['GET']);
    assert.equal(await page.evaluate(() => !!window.HNCSettingsPanel), false);
    await entry.tap();
    await page.locator('#sheet.show [role="status"]').filter({hasText:/加载失败/}).waitFor();
    await close();
    await page.locator('#q').fill('保留搜索');
    await entry.tap();
    await page.locator('#sheet.show[data-kind="hotspot-loading"]').waitFor();
    await page.waitForFunction(() => !!document.querySelector('script[src*="settings_panel.js?"][src*="retry="]'));
    await close();
    release();
    await page.waitForFunction(() => !!window.HNCSettingsPanel);
    assert.equal(await page.locator('#sheet.show').count(),0);
    assert.equal(await page.locator('#q').inputValue(),'保留搜索');
    assert.deepEqual(reads,['GET']);
    // 触屏选定落点后护航脚本才到达，原位置必须仍然指向热点入口。
    await page.waitForFunction(() => !!document.querySelector('script[src*="vector_v6.js?"]'));
    const before = await entry.boundingBox();
    releaseVector();
    await page.waitForFunction(() => !!window.HNCVectorV6 && !!document.querySelector('#v6-dev-strip-mount [data-v6-act]'));
    const after = await entry.boundingBox();
    assert(Math.abs(before.y - after.y) < 1, '预热导致热点入口移动 ' + (after.y - before.y) + ' px');
    assert(await entry.evaluate((el,box) => el.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2)), before));
    await entry.tap();
    await checkPanel();
    assert.deepEqual(reads,['GET','GET']);
    assert.deepEqual(scripts,[scripts[0], scripts[0], scripts[0] + '&retry=1']);
    assert.deepEqual(issues,[]);
    console.log('通过 · 设备页展开全局操作、热点性能冷启动、刷新保留展开、503 后重试、关闭后迟到不重开、保留搜索与已保存开关');
  } finally { release(); releaseVector(); }
}

// 护航与设置可按任意顺序到达。挂起真实脚本，再注入一次 503。
async function vectorInSettings(page, root, call) {
  const origin = 'http://settings.invalid', issues = [];
  const vector = '/js/vector_v6.js', attempts = [];
  let fail, resume;
  const first = new Promise(done => { fail = done; });
  const second = new Promise(done => { resume = done; });
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(e.message));
  await page.route('**/*', async route => {
    const u = new URL(route.request().url()), f = u.pathname;
    if (u.origin !== origin) { issues.push(u.origin); return route.abort(); }
    if (f.startsWith('/api/')) {
      if (route.request().resourceType() === 'eventsource') return route.fulfill({contentType:'text/event-stream',body:': fixture\n\n'});
      if (f === '/api/live') return route.fulfill({json:{hotspot_active:false,online:0,total:0,rx_bps:0,tx_bps:0}});
      if (f === '/api/devices') return route.fulfill({json:{devices:[],devices_available:true,rules_available:true,hotspot_active:false}});
      return route.fulfill({json:{}});
    }
    if (f !== '/' && !/^\/(css\/|js\/|hyalite\.js)/.test(f)) return route.abort();
    if (f === vector) {
      if (attempts.push(u.search) === 1) { await first; return route.fulfill({status:503}); }
      await second;
    }
    const asset = await call(f + u.search, {root});
    return route.fulfill({body:Buffer.from(asset.body, 'base64'), status:asset.code, contentType:asset.mime});
  });

  const card = page.locator('#p-settings [data-foldkey="scard-v6"]');
  const query = page.locator('#set-q');
  try {
    const loading = page.waitForRequest(req => new URL(req.url()).pathname === vector);
    await page.goto(origin + '/', {waitUntil:'domcontentloaded'});
    await loading;
    await page.locator('#tabs [data-tab="settings"]').tap();
    await page.locator('#p-settings [data-seg="set-lv"] [data-v="adv"]').tap();
    const other = page.locator('#p-settings [data-foldkey="scard-dpi"]');
    await other.locator('[data-key="scard-dpi"]').tap();
    assert.match(await other.locator('.scard-h small').innerText(), /加密 DNS（待确认）/);
    await card.locator('[data-key="scard-v6"]').tap();
    assert.match(await card.innerText(), /正在加载/, '护航脚本挂起时，已展开的设置卡必须有反馈');
    assert.match(await card.innerText(), /隐私安检（待确认）/, '尚未取得安检记录时不能显示零条');
    fail();
    const retry = card.getByRole('button', {name:/重新加载|重试/});
    await retry.waitFor();
    assert.match(await card.innerText(), /失败|错误/);
    await retry.tap();
    await card.getByText(/正在加载/).waitFor();
    // 搜索仅存在于脚本返回后的条目，加载成功后应重新匹配，并保留输入框本身。
    await query.fill('管理连接');
    await card.waitFor({state:'hidden'});
    const input = await query.elementHandle();
    resume();
    await card.getByRole('button', {name:'管理连接'}).waitFor();
    assert(await input.evaluate(el => el.isConnected && document.activeElement === el));
    assert.equal(await query.inputValue(), '管理连接');
    await query.fill('');
    await card.getByRole('button', {name:'恢复备份'}).waitFor();
    for (const panel of [card, other]) assert(await panel.evaluate(el => el.classList.contains('open')));
    assert.equal(await page.locator('#p-settings [data-lv-sec="basic"]').isVisible(), false);
    assert.equal(attempts.length, 2);
    assert.deepEqual(issues, []);
    console.log('通过 · 护航预热挂起、设置内重试、搜索重新匹配、输入焦点与进阶展开状态保留');
  } finally { fail(); resume(); }
}

async function localEntry(page, root) {
  // 直接使用未重写的索引及相对路径，检查管理器入口的脚本顺序，不模拟 file: 权限或 KSU。
  const origin = 'http://bundled.invalid';
  const issues = [];
  let active = null;
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(e.message));
  await page.route('**/*', r => {
    const url = new URL(r.request().url()), f = url.pathname;
    if (url.origin !== origin) { issues.push(url.origin); return r.abort(); }
    if (r.request().resourceType() === 'eventsource') return eventFixture(r);
    if (f === '/api/config') return r.fulfill({json:{remote_enabled:false, hotspot_autostart:false,
      whitelist_mode:false, global_shaper_enabled:false}});
    if (f === '/api/live' || f === '/api/devices') {
      const data = {...apiFixture(f), hotspot_active:active};
      if (f === '/api/live' && active === true) data.thermo = {temp_c:36.5};
      return r.fulfill({json:data});
    }
    if (f.startsWith('/api/')) return r.fulfill({json:apiFixture(f)});
    if (!/^\/(index\.html|hyalite\.js|js\/[\w.-]+\.js|css\/[\w.-]+\.css)$/.test(f)) return r.abort();
    return r.fulfill({path:path.join(root,f)});
  });
  await page.addInitScript(() => {
    window.loadedScripts = [];
    document.addEventListener('load', e => {
      if (e.target.tagName === 'SCRIPT') window.loadedScripts.push(new URL(e.target.src).pathname);
      if (e.target.tagName === 'SCRIPT' && e.target.src.endsWith('/js/main.js')) {
        window.syncAssets = !!(window.HNCSettingsPanel && window.HNCVectorV6 && window.Hyalite);
      }
    }, true);
    document.addEventListener('DOMContentLoaded', () => { window.syncAtReady = window.syncAssets; }, {once:true});
  });
  await page.goto(origin + '/index.html', {waitUntil:'domcontentloaded'});
  const loaded = await page.evaluate(() => ({main:window.syncAssets,ready:window.syncAtReady,
    scripts:window.loadedScripts, state:document.readyState, path:location.pathname}));
  assert.equal(loaded.main,true,JSON.stringify({loaded,issues}));
  assert.equal(loaded.ready,true,JSON.stringify({loaded,issues}));
  assert.equal(await page.locator('script[data-hnc-src]').count(),0);
  await page.waitForFunction(() => window.__hnc6.S.booted);
  await page.evaluate(() => window.__hnc6.go('settings'));
  // 配置可读不等于已有热点和温控回读，重连后须展示实际状态。
  const summary = () => page.evaluate(() => {
    const badge = document.querySelector('#p-settings [data-key="scard-hs"] .badge');
    const sub = document.querySelector('#p-settings [data-key="scard-v6"] small').textContent;
    return [badge.textContent, badge.classList.contains('b-ok'), sub.match(/温控保护（([^）]+)）/)[1]];
  });
  assert.deepEqual(await summary(), ['待确认', false, '待采样']);
  active = true;
  await page.evaluate(() => window.__hnc6.boot(true));
  assert.deepEqual(await summary(), ['运行中', true, '36.5°C']);
  active = false;
  await page.evaluate(() => window.__hnc6.boot(true));
  assert.deepEqual(await summary(), ['未开启', false, '待采样']);
  console.log('通过 · 设置摘要区分热点未知、开启与关闭，温度缺测和恢复均按回读显示');
  await page.locator('#p-settings [data-seg="set-lv"] [data-v="diag"]').tap();
  await page.locator('#v6-nav-btn').tap();
  await page.waitForFunction(() => window.HNCVectorV6.V6.subtab === 'privacy');
  await page.locator('#p-vector #v6-hero-mount').waitFor();
  assert.deepEqual(issues,[]);
  console.log('通过 · 原始索引同步加载设置、护航、动效和切页（受控响应，未验证 file: 权限）');
}

const verify = async (page, _html, call, newMobilePage, finishGo) => {
  const origin = 'http://hnc.invalid', root = path.resolve(process.env.HNC_TEST_WEBROOT || path.join(__dirname, '../../webroot'));
  const issues = [], external = [], calls = [];
  let count = 0, initialBytes = 0, initial = true, index = '', slow, late;
  const ready = new Promise(resolve => { slow = resolve; });
  const release = new Promise(resolve => { late = resolve; });
  let finishLogout;
  const logoutReply = new Promise(resolve => { finishLogout = resolve; });
  const registered = [], lengths = {}, revisions = new Set(), attempts = [];
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(e.message));
  await page.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== origin) { external.push(url.origin); return route.abort(); }
    const f = url.pathname;
    if (f === '/pair') {
      return route.fulfill({contentType:'text/html', body:'<input id="lab-pair-pin">'});
    }
    if (f.startsWith('/api/')) {
      calls.push(f);
      if (route.request().resourceType() === 'eventsource') return eventFixture(route);
      if (f === '/api/logout') {
        assert.equal(route.request().method(), 'POST');
        await logoutReply;
        return route.fulfill({status:503, json:{ok:false,error:'revoke_persist_failed',detail:'撤销记录未能持久保存'}});
      }
      return route.fulfill({json:apiFixture(f)});
    }
    if (f !== '/' && !/^\/(css\/|js\/|hyalite\.js)/.test(f)) return route.abort();
    const asset = await call(f + url.search,{root});
    const body = Buffer.from(asset.body || '', 'base64');
    if (asset.code !== 200) issues.push(f + ' HTTP ' + asset.code);
    if (f === '/') index = body.toString();
    if (f.endsWith('.js') && initial) {
      registered.push(f);
      lengths[f] = body.length;
      initialBytes += body.length;
    }
    if (f === '/js/settings_panel.js') {
      if (!/^\?v=[0-9a-f]{64}(?:&retry=[1-9]\d*)?$/.test(url.search) || !asset.cache.includes('immutable')) issues.push('设置资源缺少内容版本');
      revisions.add(url.searchParams.get('v'));
      attempts.push(url.search);
      count++;
      if (count === 1) return route.abort('failed');
      if (count === 2) { slow(); await release; }
    }
    return route.fulfill({body, status:asset.code, contentType:asset.mime});
  });
  const boot = () => page.waitForFunction(() => window.__hnc6 && window.__hnc6.S.booted);
  const go = name => page.evaluate(name => window.__hnc6.go(name), name);
  const selector = '[data-seg="set-lv"] [data-v="diag"]';
  const retry = page.locator('#settings-script-retry');
  try {
    await page.goto(origin + '/');
    await boot();
    // 等预渲染结束，以实际标注的 script src 与传输记录交叉核验。
    await page.waitForFunction(() => document.querySelector('#p-stats').firstElementChild);
    await page.waitForTimeout(620);
    initial = false;
    assert.match(index, /data-hnc-src="js\/settings_panel\.js\?v=[0-9a-f]{64}"/);
    assert.doesNotMatch(index, /<script src="js\/settings_panel/);
    assert.match(index, /<script src="js\/observations\.js\?v=[0-9a-f]{64}"/);
    for (const name of ['apps', 'stats']) {
      assert(index.includes('data-hnc-src="js/' + name + '.js?v='));
      assert(!registered.includes('/js/' + name + '.js'), '设备页预渲染不应请求 ' + name);
    }
    assert.equal(count,0);
    const actions = ['setQos','setLeafAqm','saveRMACChange','saveAlertSetting','retrySettingsRead',
      'saveWebUIAccess','setToggleCfg','hsStart','saveStaleTTL','hsSave','hsSaveIface','hsSaveSchedule',
      'applyBandwidth','gsApply','exportRulesJson','debugBundle'];
    const unloaded = () => page.evaluate(keys => !window.HNCSettingsPanel &&
      keys.every(k => typeof window[k] === 'undefined'), actions);
    assert.equal(await unloaded(), true);
    assert.equal(calls.includes('/api/selfcheck'), false);
    const expected = Array.from(index.matchAll(/<script src="([^"?]+\.js)\?v=[a-f0-9]{64}"/g), m => '/'+m[1]);
    assert(expected.includes('/js/core.js') && expected.includes('/js/settings.js'));
    assert.deepEqual(registered.filter(p => expected.includes(p)).sort(), expected.sort());
    const initialScriptBytes = expected.reduce((n,f) => n+lengths[f],0);
    console.log('首屏静态脚本', expected.join(' '), '字节', initialScriptBytes, '含同期按需请求', initialBytes);
    if (process.env.HNC_TEST_PACKAGED === '1') assert(initialScriptBytes <= 700000, '实际首屏超出构建预算');
    await go('settings');
    await retry.waitFor();
    assert.match(await page.locator('#p-settings').innerText(),/加载失败/);
    assert.equal(count,1);
    assert.equal(calls.includes('/api/selfcheck'),false);
    await retry.click();
    let timer;
    try {
      await Promise.race([ready, new Promise((_, fail) => {
        timer = setTimeout(() => fail(Error('重试没有发起资源请求')), 8000);
      })]);
    } finally { clearTimeout(timer); }
    await go('devices');
    await go('settings');
    await go('settings');
    await retry.waitFor({timeout:17000});
    assert.match(await page.locator('#p-settings').innerText(),/加载超时/);
    assert.equal(count,2, '切换及连点时只能保留一个在途请求');
    assert.equal(await unloaded(), true);
    assert.equal(calls.includes('/api/selfcheck'),false);
    // 第三次先完成。旧回包不应重复安装监听器或覆盖状态。
    await retry.click();
    await page.locator(selector).waitFor();
    assert.deepEqual(await page.evaluate(keys => keys.filter(k => typeof window.HNCSettingsPanel[k] !== 'function'), actions), []);
    await page.evaluate(() => { window.savedPanel = window.HNCSettingsPanel; });
    late();
    await page.waitForFunction(() => window.savedPanel && window.HNCDataPlaneVerify && typeof window.dpvLoadSilent === 'function');
    await page.locator(selector).click();
    await page.waitForFunction(() => document.querySelector('#p-settings [data-act="module-update"]'));
    assert.equal(count,3);
    assert.equal(await page.evaluate(() => window.savedPanel === window.HNCSettingsPanel),true);
    assert.equal(calls.filter(x => x === '/api/selfcheck').length,1);
    await page.locator('#p-settings [data-shid="ct_events_off"]').waitFor({state:'attached'});
    assert.equal(await retry.count(),0);
    await go('apps');
    await go('stats');
    await go('settings');
    await page.locator(selector).waitFor();
    assert.equal(count,3);
    await page.reload();
    await boot();
    await page.locator(selector).waitFor();
    assert.equal(await page.evaluate(() => window.__hnc6.S.page),'settings');
    assert.equal(count,4);
    assert.equal(revisions.size,1);
    assert.equal(new Set(attempts.slice(0,3)).size,3);
    assert.equal(attempts[3], attempts[0]);
    assert.deepEqual(external,[]);
    assert.deepEqual(issues,[]);
    console.log('通过 · HTTP 索引、按需加载、传输中断、真实 12 秒超时、快速切页、重试、刷新恢复');
    // 撤销失败回执来自夹具。通过真实按钮、弹窗历史记录和页面导航验证最终落点。
    await page.locator('#p-settings [data-seg="set-lv"] [data-v="all"]').tap();
    await page.locator('#p-settings [data-key="scard-dpi"]').tap();
    await page.getByRole('button',{name:/^DNS 解析接管/}).tap();
    // 只控制日志响应的交付顺序，模拟退出前发出的读取迟到。
    await page.evaluate(() => {
      const api = window.__hnc6.api, get = api.get;
      api.get = function (path, ...args) {
        const data = get.call(this, path, ...args);
        if (path !== '/api/dns/log') return data;
        api.get = get;
        const gate = new Promise(resolve => { window.deliverLog = resolve; });
        return window.pendingLog = data.then(result => gate.then(() => result));
      };
    });
    await page.locator('#p-settings [data-act="dns-log-open"]').tap();
    await page.locator('#p-settings [data-key="scard-about"]').tap();
    await page.locator('#p-settings [data-act="logout"]').tap();
    await page.evaluate(() => {
      window.backRequests = [];
      const go = history.go.bind(history);
      history.go = n => {
        window.backRequests.push(n);
        sessionStorage.setItem('test-go', String(n));
        go(n);
      };
    });
    await page.locator('#cf-ok').tap();
    await page.locator('#sheet[data-kind="logout-pending"]').waitFor();
    await page.locator('#scrim').tap({position:{x:30,y:30}});
    await page.locator('#sheet.show').waitFor({state:'detached'});
    finishLogout();
    await page.getByText('当前会话已停用', {exact:true}).waitFor();
    assert.equal(page.url(),origin+'/');
    assert.equal(calls.filter(x=>x==='/api/logout').length,1);
    assert.deepEqual(await page.evaluate(() => window.backRequests), [], '确认和告警复用同一层历史，避免迟到的回退事件关闭告警');
    assert.equal(calls.filter(x=>x==='/api/dns/log').length,1);
    assert.equal(await page.evaluate(async () => {
      window.deliverLog();
      await window.pendingLog;
      return document.querySelector('#sheet').dataset.kind;
    }), 'logout-warning', '迟到的日志不得覆盖退出告警或代替用户确认');
    await page.getByText('前往配对', {exact:true}).tap();
    await page.waitForURL(origin+'/pair');
    await page.locator('#lab-pair-pin').waitFor();
    assert.equal(await page.evaluate(() => sessionStorage.getItem('test-go')), null, '前往配对无需与程序回退竞争');
    assert.deepEqual(external,[]);
    assert.deepEqual(issues,[]);
    console.log('通过 · 退出告警关闭后进入配对页，弹窗回退不能取消跳转');
  } finally { finishLogout(); late(); }
  // 不在旧页面仍可能请求资源时撤下拦截器，各入口使用独立浏览器上下文。
  await page.close();
  const shortcut = await newMobilePage();
  try { await hotspotShortcut(shortcut, root, call); } finally { await shortcut.close(); }
  const optional = await newMobilePage();
  try { await optionalAssets(optional, root, call); } finally { await optional.close(); }
  const vector = await newMobilePage();
  try { await vectorInSettings(vector, root, call); } finally { await vector.close(); }
  // 依赖 Go 的页面已关闭。先验证测试进程正常退出，本地入口不再占用其 90 秒预算。
  await finishGo();
  const bundled = await newMobilePage();
  try { await localEntry(bundled, root); } finally { await bundled.close(); }
};
runContract('SettingsLazy', source, verify).catch(err => { console.error(err); process.exitCode = 1; });
