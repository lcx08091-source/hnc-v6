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

const verify = async (page, _html, call) => {
  const origin = 'http://hnc.invalid', root = path.resolve(process.env.HNC_TEST_WEBROOT || path.join(__dirname, '../../webroot'));
  const issues = [], external = [], calls = [];
  let count = 0, initialBytes = 0, initial = true, index = '', slow, late;
  const ready = new Promise(resolve => { slow = resolve; });
  const release = new Promise(resolve => { late = resolve; });
  const registered = [], lengths = {}, revisions = new Set(), attempts = [];
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => issues.push(e.message));
  await page.route('**/*', async route => {
    const url = new URL(route.request().url());
    if (url.origin !== origin) { external.push(url.origin); return route.abort(); }
    const f = url.pathname;
    if (f.startsWith('/api/')) {
      calls.push(f);
      if (f === '/api/devices') return route.fulfill({json:{devices:[],devices_available:true,rules_available:true,hotspot_active:false}});
      if (f === '/api/live') return route.fulfill({json:{hotspot_active:false,online:0,total:0,rx_bps:0,tx_bps:0}});
      return route.fulfill({json:{}});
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
    assert.equal(count,0);
    assert.equal(await page.evaluate(() => !!window.HNCSettingsPanel), false);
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
    assert.equal(calls.includes('/api/selfcheck'),false);
    // 第三次先完成。旧回包不应重复安装监听器或覆盖状态。
    await retry.click();
    await page.locator(selector).waitFor();
    await page.evaluate(() => { window.savedPanel = window.HNCSettingsPanel; });
    late();
    await page.waitForFunction(() => window.savedPanel && window.HNCDataPlaneVerify && typeof window.dpvLoadSilent === 'function');
    await page.locator(selector).click();
    await page.waitForFunction(() => document.querySelector('#p-settings [data-act="module-update"]'));
    assert.equal(count,3);
    assert.equal(await page.evaluate(() => window.savedPanel === window.HNCSettingsPanel),true);
    assert.equal(calls.filter(x => x === '/api/selfcheck').length,1);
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
  } finally { late(); }
};
runContract('SettingsLazy', source, verify).catch(err => { console.error(err); process.exitCode = 1; });
