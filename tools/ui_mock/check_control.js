#!/usr/bin/env node
// node tools/ui_mock/check_control.js [webroot]  需 Playwright Chromium。
// 只从本地读取 WebUI，无需 root、设备或真实 HTTP 服务。管理器命令永不交给 shell。
'use strict';
const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const path = require('node:path');
const fs = require('node:fs');
const root = path.resolve(process.argv[2] || path.join(__dirname, '../../webroot'));
const origin = 'http://localhost';
async function main() {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
  try {
    const page = await browser.newPage({ viewport: {width: 390, height: 844}, hasTouch: true, isMobile: true, reducedMotion: 'reduce' });
    const errors = [];
    let healthCode = 6049304;
    page.setDefaultTimeout(10000);
    page.on('pageerror', err => errors.push(err.message));
    await page.route('**/*', route => {
      const url = new URL(route.request().url());
      const file = path.resolve(root, '.' + url.pathname);
      if (url.origin === origin && file.startsWith(root + path.sep) && fs.existsSync(file)) return route.fulfill({path: file});
      if (url.origin === origin && url.pathname === '/api/module_update') {
        // 旧服务没有随手动检查返回回退记录，页面应再读一次运行版。
        return route.fulfill({json: {channel:url.searchParams.get('channel'), version:'v6.5.0-rc.4',
          version_code:6049304, current:'v6.5.0-rc.4', current_code:6049304, preview:true}});
      }
      if (url.origin === origin && url.pathname === '/api/health') {
        return route.fulfill({json:{version_code:healthCode, rollback:null}});
      }
      // 聚合接口保留空响应，校验普通接口降级。实时状态和设备列表需满足真实契约。
      if (url.origin === origin && url.pathname === '/api/live') return route.fulfill({json: {hotspot_active:false, online:0, total:0, rx_bps:0, tx_bps:0}});
      if (url.origin === origin && url.pathname === '/api/devices') return route.fulfill({json: {devices:[], devices_available:true, rules_available:true, hotspot_active:false}});
      if (url.origin === origin && url.pathname.startsWith('/api/')) return route.fulfill({json: {}});
      return route.abort();
    });
    await page.addInitScript(() => {
      window.commands = [];
      if (location.search === '?browser') return;
      window.ksu = { exec(cmd, callback) {
        window.commands.push(cmd);
        let out, code = 0;
        if (cmd.startsWith('printf ')) out = 'HNC_A\nHNC_B';
        else if (cmd.includes('/bin/hnc_control.sh')) {
          const action = cmd.split(' ').pop();
          if (action === 'pause') localStorage.state = localStorage.state === 'error' ? 'paused' : 'error';
          if (action === 'resume') localStorage.state = 'running';
          const state = localStorage.state || 'running';
          if (state === 'error') code = 1;
          out = JSON.stringify({state, ok: !code, paused: state !== 'running', error: code ? '暂停未完成' : ''});
        } else if (cmd.includes('/bin/hnc_update_channel.sh')) {
          const action = cmd.split(' ').pop();
          if (action !== 'status' && window.delayChannel) {
            window.completeChannel = () => {
              localStorage.managerChannel = action;
              window[callback](0, JSON.stringify({ok:true, available:true, channel:action}), '');
            };
            window.delayChannel = false;
            return;
          }
          if (action !== 'status' && window.lostChannelReply) {
            window.lostChannelReply = false;
            localStorage.managerChannel = action;
            window[callback](-1, '', 'timeout');
            return;
          }
          if (action !== 'status') localStorage.managerChannel = action;
          out = JSON.stringify({ok:true, available:true, channel:localStorage.managerChannel || 'stable'});
        } else if (cmd.includes('/api/module_update')) {
          const dev = cmd.includes('channel=dev');
          const tag = dev ? 'v6.5.0-rc.4' : 'v6.2.1';
          out = JSON.stringify({channel:dev?'dev':'stable', version:tag,
            version_code:dev?6049304:6020001, current:'v6.5.0-rc.3', current_code:6049303,
            preview:dev, rollback:null,
            download_url:'https://github.com/lcx08091-source/hnc-v6/releases/download/'+tag+'/HNC-'+tag.replace(/\./g,'_')+'-arm64.zip'}) + '\n__HNC_HTTP__200';
        } else if (cmd.startsWith('cat ')) out = 'a'.repeat(64);
        else if (cmd.includes('/api/live')) out = JSON.stringify({hotspot_active:false, online:0, total:0, rx_bps:0, tx_bps:0}) + '\n__HNC_HTTP__200';
        else if (cmd.includes('/api/devices')) out = JSON.stringify({devices:[], devices_available:true, rules_available:true, hotspot_active:false}) + '\n__HNC_HTTP__200';
        else out = '{}\n__HNC_HTTP__200';
        setTimeout(() => window[callback](code, out, ''), 1);
      } };
    });
    async function openSettings() {
      await page.waitForFunction(() => window.__hnc6 && window.__hnc6.S.booted);
      assert.deepEqual(await page.evaluate(() => {
        const s = window.__hnc6.S;
        return [s.connected, s.devLoaded, s.live.hotspot_active, s.devicesStale, s.rulesStale];
      }), [true, true, false, false, false]);
      await page.evaluate(() => window.__hnc6.go('settings'));
      // 恢复时可能已在设置页，直接改 S.open 不会展开现有 DOM。通过实际按钮打开卡片。
      await page.locator('[data-seg="set-lv"] [data-v="diag"]').click();
      for (const key of ['scard-maint', 'scard-about']) {
        const card = page.locator('[data-foldkey="' + key + '"]');
        if (!await card.evaluate(el => el.classList.contains('open'))) {
          const toggle = card.locator('[data-key="' + key + '"]');
          await toggle.evaluate(el => el.scrollIntoView({block: 'center', behavior: 'instant'}));
          await toggle.click();
        }
        await page.locator('[data-foldkey="' + key + '"].open').waitFor();
      }
    }
    async function checkStopped(title) {
      await page.getByRole('heading', {name: title, exact: true}).waitFor();
      await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange')));
      await page.waitForTimeout(450);
      const commands = await page.evaluate(() => window.commands);
      assert.equal(commands.length, 2);
      assert.match(commands[0], /^printf /);
      assert.match(commands[1], /hnc_control\.sh' status$/);
    }
    await page.goto(origin + '/index.html');
    await openSettings();
    const pause = page.locator('[data-act=svc-pause]').first();
    await pause.evaluate(el => el.scrollIntoView({block: 'center', behavior: 'instant'}));
    await pause.click();
    await page.locator('#cf-ok').click();
    await page.locator('[data-control=pause]').waitFor();
    assert.equal(await page.evaluate(() => window.commands.filter(c => c.endsWith(' pause')).length), 1);
    await page.reload();
    await checkStopped('暂停未完成');
    await page.locator('[data-control=pause]').click();
    await checkStopped('HNC 已暂停');
    await page.locator('[data-control=resume]').click();
    await openSettings();
    await pause.waitFor();
    const updates = page.locator('[data-act=module-update]').first();
    await updates.evaluate(el => el.scrollIntoView({block: 'center', behavior: 'instant'}));
    await updates.click();
    await page.locator('#upd-manager').filter({hasText:'稳定版'}).waitFor();
    assert.equal(await page.locator('#upd-stable').getAttribute('aria-pressed'), 'true');
    assert.equal(await page.evaluate(() => window.commands.some(c => c.includes('/api/module_update'))),false);
    await page.click('#upd-dev');
    await page.click('#upd-check');
    await page.locator('#upd-result').filter({hasText:/发现新版本.*v6\.5\.0-rc\.3.*预发布/}).waitFor();
    await page.locator('#upd-result button').filter({hasText:'安装包'}).waitFor();
    assert.equal(await page.evaluate(() => localStorage.managerChannel),undefined);
    await page.evaluate(() => { window.delayChannel = true; });
    await page.tap('#upd-apply');
    await page.waitForFunction(() => !!window.completeChannel);
    await page.locator('#sheet [data-close]').first().tap();
    await page.locator('#sheet.show').waitFor({state:'hidden'});
    await updates.tap();
    await page.locator('#upd-manager').filter({hasText:'正在更新'}).waitFor();
    assert.equal(await page.locator('#upd-apply').isVisible(),false);
    await page.evaluate(() => window.completeChannel());
    await page.locator('#upd-manager').filter({hasText:'Dev'}).waitFor();
    assert.equal(await page.locator('#upd-apply').isVisible(),false);
    assert.equal(await page.evaluate(() => localStorage.managerChannel),'dev');
    await page.tap('#upd-stable');
    await page.evaluate(() => { window.lostChannelReply = true; });
    await page.tap('#upd-apply');
    await page.locator('#upd-manager').filter({hasText:'未确认'}).waitFor();
    assert.match(await page.locator('#upd-apply').textContent(),/重新读取/);
    await page.tap('#upd-apply');
    await page.locator('#upd-manager').filter({hasText:'稳定版'}).waitFor();
    assert.deepEqual(await page.evaluate(()=>window.commands.filter(s => s.includes('/bin/hnc_update_channel.sh')).map(s => s.split(' ').pop())),
      ['status','dev','status','stable','status']);
    assert.equal(await page.evaluate(() => localStorage.managerChannel),'stable');
    await page.goto(origin + '/index.html?browser');
    await openSettings();
    assert.equal(await pause.count(), 0);
    await updates.evaluate(el => el.scrollIntoView({block: 'center', behavior: 'instant'}));
    await updates.click();
    await page.click('#upd-dev');
    await page.click('#upd-check');
    await page.locator('#upd-result').filter({hasText:/已是最新版本.*v6\.5\.0-rc\.3/}).waitFor();
    healthCode = 6049303;
    await page.click('#upd-check');
    await page.locator('#upd-result').filter({hasText:'运行版本已变化'}).waitFor();
    assert.equal(await page.locator('#upd-result button').count(),0);
    healthCode = 6049304;
    await page.click('#upd-check');
    await page.locator('#upd-result').filter({hasText:'已是最新版本'}).waitFor();
    assert.equal(await page.locator('#upd-apply').isVisible(),false);
    assert.equal(await page.evaluate(() => localStorage.managerChannel),'stable');
    assert.deepEqual(errors, []);
    console.log('OK 管理器暂停、清理失败重试、暂停冷启动、恢复、普通浏览器入口、Dev 检查与管理器订阅隔离');
  } finally {
    await browser.close();
  }
}
main().catch(err => { console.error(err); process.exitCode = 1; });
