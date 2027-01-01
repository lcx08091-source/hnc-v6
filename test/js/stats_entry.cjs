// node test/js/stats_entry.cjs
// 真实 WebUI 导航和预览响应，统计实际发给预览后端的请求。禁止对外访问。
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs'), path = require('node:path'), os = require('node:os');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');
const pausePreview = require('./preview_idle.cjs');

function preview(dir) {
  const file = path.join(dir, 'index.html');
  execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), file]);
  const html = fs.readFileSync(file, 'utf8');
  const mock = html.indexOf('/* tools/ui_mock/fake_api.js */');
  const pos = html.indexOf('</script>', mock);
  assert(mock > 0 && pos > mock);
  const trace = `
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('只能使用隔离预览');
    window.statsCalls = [];
    window.statsPending = 0;
    (function (send) {
      window.req = function (method, path) {
        const u = new URL(path, location);
        const key = u.pathname === '/api/stats' ? [u.searchParams.get('range'), u.searchParams.get('include')].filter(Boolean).join(',') : u.pathname.slice(5);
        if (u.pathname !== '/api/stats' && !['phone_usage', 'usage_month', 'dpi_history', 'dpi_eval', 'discover', 'app_usage', 'exports'].includes(key))
          return send.apply(this, arguments);
        statsCalls.push([key, S.page, S.aseg, document.hidden]);
        statsPending++;
        return send.apply(this, arguments).finally(function () { statsPending--; });
      };
    })(window.req);
  `;
  return html.slice(0, pos) + '\n' + trace + '\n' + html.slice(pos);
}

async function scenario(browser, html, saved) {
  const page = await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,
    locale:'zh-CN',reducedMotion:'reduce'});
  const url = 'http://stats-entry.invalid/', errors = [];
  page.on('pageerror', e => errors.push(e.message));
  page.setDefaultTimeout(9000);
  await page.route('**/*', r => r.request().url() === url
    ? r.fulfill({contentType:'text/html;charset=utf-8', body:html}) : r.abort());
  await page.addInitScript(value => localStorage.setItem('hnc6.page', value), saved);
  await page.goto(url);
  await pausePreview(page);
  async function collect(label, expected) {
    // 跨过 90 ms 的切页延迟，再等待实际请求释放和下一轮绘制，避免只检查首帧。
    await page.waitForTimeout(170);
    await page.waitForFunction(() => !statsPending);
    const events = await page.evaluate(() => statsCalls.splice(0));
    for (const [k,v] of Object.entries(expected)) {
      assert.equal(events.filter(e=>e[0].split(',').includes(k)).length, v, label+' '+k+' '+JSON.stringify(events));
    }
    const stats = events.filter(e=>/^(today|week|month)/.test(e[0])).map(e=>e[0]);
    if (expected.today != null) {
      const ranges = expected.month ? 'today,week,month' : 'today,week';
      assert.deepEqual(stats, expected.today ? [ranges] : [], label+' 只允许一个统计请求');
    }
    assert.deepEqual(errors, []);
    console.log('PASS',label,JSON.stringify(events));
  }
  const idle = {today:0,week:0,phone_usage:0,discover:0,dpi_eval:0,app_usage:0,exports:0};
  const billing = {today:1,week:1,phone_usage:1,usage_month:1,discover:0};
  const dpi = {today:0,week:0,discover:1,usage_month:0};
  await page.waitForFunction(() => document.querySelector('#p-stats').firstElementChild);
  await collect('启动于 '+saved, saved==='stats' ? billing : {...idle,usage_month:1});
  if (saved === 'stats') {
    await page.setViewportSize({width:1024,height:768});
    await page.waitForFunction(() => wide() && document.querySelector('#bars').firstElementChild);
    await collect('跨宽度重排账单', idle);
    await page.evaluate(() => { S.open.deval=true; S.open.dpiexp=true; S.eval=null; jumpQuickHealthTarget('dpi-studio'); });
    await page.waitForFunction(() => document.querySelector('#dpi-hero')?.textContent);
    await collect('同页直达 DPI', {...dpi,dpi_eval:1,exports:1});
    await page.evaluate(() => {
      document.querySelector('#exp-notes').value = '旋转前备注';
      document.querySelector('[data-act="export-build"]').click();
    });
    await page.waitForFunction(() => document.querySelector('#exp-result')?.textContent.includes('.zip'));
    await collect('导出后刷新列表', {...idle,exports:1});
    const exported = () => page.evaluate(() => ['exp-list','exp-result','exp-notes'].map(id => {
      const el = document.getElementById(id);
      return el.value || el.textContent;
    }));
    const before = await exported();
    assert.match(before[0], /\.zip/);
    assert.equal(before[2], '旋转前备注');
    await page.evaluate(() => { S.eval = null; });
    await page.setViewportSize({width:390,height:844});
    await page.waitForFunction(() => !wide() && document.querySelector('#dpi-hero')?.textContent);
    await collect('跨宽度重排 DPI', idle);
    assert.deepEqual(await exported(), before);
    // 两次刷新乱序返回。第二次展示成功后，第一次的迟到错误不能顶替现有列表。
    await page.evaluate(async () => {
      const send = window.req;
      let fail;
      window.req = function (method, path) {
        if (new URL(path, location).pathname !== '/api/exports') return send.apply(this, arguments);
        window.req = send;
        return new Promise((resolve,reject) => { fail = reject; });
      };
      const old = loadExports();
      await loadExports();
      fail(Error('旧列表读取失败'));
      await old;
    });
    await collect('导出列表乱序返回', {...idle,exports:1});
    assert.deepEqual(await exported(), before);
    // 打包结果晚于子页切换时仍要如实反馈，旧面板已从 DOM 移除。
    await page.evaluate(() => {
      const send = window.req;
      window.req = function (method, path) {
        const response = send.apply(this, arguments);
        if (new URL(path, location).pathname !== '/api/export') return response;
        window.req = send;
        return response.then(value => new Promise(done => { window.finishExport = () => done(value); }));
      };
      document.querySelector('[data-act="export-build"]').click();
    });
    await page.waitForFunction(() => typeof finishExport === 'function');
    await page.setViewportSize({width:1024,height:768});
    await page.waitForFunction(() => wide() && document.querySelector('[data-act="export-build"]')?.disabled);
    await page.evaluate(() => {
      document.querySelector('#p-stats [data-seg="aseg"] [data-v="stats"]').click();
      document.querySelector('#toast-t').textContent = '';
      finishExport();
    });
    await page.waitForFunction(() => !!document.querySelector('#toast-t').textContent);
    assert.match(await page.locator('#toast-t').textContent(), /导出完成/);
    await collect('旧面板关闭后收到打包结果', {exports:0,discover:0});
    await page.evaluate(() => {
      S.open.deval = false;
      document.querySelector('#p-stats [data-seg="aseg"] [data-v="dpi"]').click();
    });
    await collect('返回 DPI 时恢复导出按钮和列表', {...dpi,exports:1});
    assert.equal(await page.locator('[data-act="export-build"]').isEnabled(),true);
    await page.evaluate(() => {
      const send = window.req;
      window.req = function (method, path) {
        if (new URL(path, location).pathname !== '/api/export') return send.apply(this, arguments);
        window.req = send;
        return Promise.reject(Error('导出空间不足'));
      };
      document.querySelector('[data-act="export-build"]').click();
    });
    await page.waitForFunction(() => document.querySelector('#toast-t').textContent.includes('空间不足'));
    await collect('导出失败后可重试且不刷新列表', idle);
    assert.equal(await page.locator('[data-act="export-build"]').isEnabled(),true);
  } else {
    await page.evaluate(() => {
      document.querySelector('#p-stats').replaceChildren();
      go('stats'); go('devices');
    });
    await collect('切页延迟内离开', idle);
    await page.evaluate(() => {
      document.querySelector('#p-stats').replaceChildren();
      go('stats');
      document.querySelector('[data-seg="aseg"] [data-v="dpi"]').click();
    });
    await page.waitForFunction(() => document.querySelector('#dpi-hero')?.textContent);
    await collect('切页延迟内选择 DPI', dpi);
    await pausePreview(page);
    await page.evaluate(() => { go('devices'); tickN = 11; jumpQuickHealthTarget('self_studio'); });
    await page.waitForFunction(() => tickN >= 12 && !pollBusy);
    await collect('跨页直达 DPI 与第十二轮聚合刷新重合', dpi);
    await page.evaluate(() => { clearTimeout(pollT); tickN = 23; pollOnce(); });
    await page.waitForFunction(() => tickN >= 24 && !pollBusy);
    await collect('后续轮询仍可全量刷新', dpi);
    await page.evaluate(() => {
      go('devices'); S.aseg = 'stats';
      document.querySelector('#p-stats').replaceChildren();
      go('stats');
      Object.defineProperty(document, 'hidden', {value:true, configurable:true});
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await collect('切入时隐藏', idle);
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await page.waitForFunction(() => document.querySelector('#bars')?.firstElementChild);
    await collect('返回前台补读', billing);
    await page.evaluate(async () => {
      const response = refreshStats();
      Object.defineProperty(document, 'hidden', {value:true, configurable:true});
      document.dispatchEvent(new Event('visibilitychange'));
      await response;
    });
    await collect('响应到达时隐藏，不追加请求', {today:1,week:1,app_usage:0,usage_month:0});
    await page.evaluate(() => {
      delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    });
    await page.waitForFunction(() => document.querySelector('#bars')?.firstElementChild && !statsEntryPending);
    await collect('响应中途转后台后返回', {today:1,week:1,usage_month:1});
    await page.evaluate(() => {
      go('devices'); go('stats');
      document.querySelector('#p-stats [data-seg="range"] [data-v="month"]').click();
    });
    await page.waitForFunction(() => document.querySelector('#chart-title')?.textContent.includes('30'));
    await collect('切页延迟内选择三十天', {today:1,week:1,month:1,usage_month:1});
  }
  await page.close();
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-stats-entry-'));
  let browser;
  try {
    const html = preview(dir);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    for (const saved of ['devices','stats']) await scenario(browser,html,saved);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode=1;});
