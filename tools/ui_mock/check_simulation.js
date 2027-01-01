#!/usr/bin/env node
/* node tools/ui_mock/check_simulation.js path/to/preview.html
 * 使用 Chromium + Playwright，拦截唯一入口，所有二次网络请求和 Root 访问均为失败。
 * 只修改预览的内存模型。生产路径不执行本脚本。 */
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { chromium } = require('playwright');

const file = path.resolve(process.argv[2] || 'dist/hnc_webui_preview.html');
const pageUrl = 'http://preview.invalid/hnc.html';
const html = fs.readFileSync(file, 'utf8');
assert.match(html, /tools\/ui_mock\/fake_api\.js/);
assert.doesNotMatch(html, /window\.ksu\.exec\s*\(/);

// 只模拟部分旧 WebView CSS 能力，保留产品自己的层叠、回退声明和 @supports 分支。
async function checkLegacyLayout(page) {
  await page.setViewportSize({width: 360, height: 648});
  await page.evaluate(() => {
    HNCMock.pause();
    for (const sheet of document.querySelectorAll('head style')) {
      sheet.textContent = sheet.textContent
        .replace(/(?<![\w-])(inset|(?:-webkit-)?backdrop-filter)\s*:/g, 'unsupported-$1:')
        .replace(/:(is|has|where)\(/g, ':unsupported-$1(')
        .replace(/(?<![\w-])(min|max|clamp)\(/g, 'unsupported-$1(');
    }
    setStyle('default');
    go('devices');
    document.documentElement.style.webkitTextSizeAdjust = '150%';
  });
  await page.waitForSelector('html:not([data-style]) #p-devices.on .net-feedback .v6-dev-banner-r');
  const {violations, textWidth} = await page.evaluate(() => {
    const text = document.querySelector('.net-feedback .v6-dev-banner-l .txt');
    const action = document.querySelector('.net-feedback .v6-dev-banner-r').getBoundingClientRect();
    const range = document.createRange();
    range.selectNodeContents(text);
    const lines = [...range.getClientRects()].filter(r => r.width > 0);
    const box = text.getBoundingClientRect();
    const failures = [];
    if (!lines.length || lines.some(r => r.left < box.left - 1 || r.right > box.right + 1 ||
        r.top < box.top - 1 || r.bottom > box.bottom + 1)) failures.push('设备页带宽提示被裁切，宽度 ' + box.width);
    if (lines.some(r => r.left < action.right && r.right > action.left &&
        r.top < action.bottom && r.bottom > action.top)) failures.push('设备页带宽提示与隐私入口交叠');
    return {violations: failures, textWidth: box.width};
  });

  // 用黑白两种底色模拟页面内容从导航下方滚过。栏外作为对照，测各标签中心区域的实际透底量。
  const readings = {};
  for (const skin of ['default', 'liquid']) {
    if (skin === 'liquid') {
      await page.evaluate(() => {
        document.documentElement.style.webkitTextSizeAdjust = '100%';
        setStyle('liquid');
        go('vector');
      });
      await page.waitForSelector('html[data-glass="liquid"] #p-vector.on');
    }
    const probe = await page.evaluateHandle(() => {
      const bar = document.querySelector('#tabbar');
      const layer = document.createElement('div');
      layer.style.cssText = 'position:fixed;inset:0;pointer-events:none';
      layer.style.zIndex = Number(getComputedStyle(bar).zIndex) - 1;
      bar.before(layer);
      return layer;
    });
    const frames = [];
    for (const color of ['black', 'white']) {
      await probe.evaluate((el, color) => { el.style.background = color; }, color);
      frames.push((await page.screenshot({scale: 'css'})).toString('base64'));
    }
    await probe.evaluate(el => el.remove());
    const delta = await page.evaluate(async frames => {
      const [a, b] = await Promise.all(frames.map(async data => {
        const image = new Image();
        image.src = 'data:image/png;base64,' + data;
        await image.decode();
        const canvas = document.createElement('canvas');
        canvas.width = innerWidth;
        canvas.height = innerHeight;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(image, 0, 0);
        return ctx.getImageData(0, 0, innerWidth, innerHeight).data;
      }));
      const diff = (x, y) => Math.abs(a[4 * (y * innerWidth + x)] - b[4 * (y * innerWidth + x)]);
      const tabs = [...document.querySelectorAll('#tabs [data-tab]')].map(tab => {
        const box = tab.getBoundingClientRect();
        let sum = 0, count = 0;
        for (let y = Math.ceil(box.top + box.height * .15); y < box.bottom - box.height * .15; y++)
          for (let x = Math.ceil(box.left + box.width * .25); x < box.right - box.width * .25; x++) {
            sum += diff(x, y);
            count++;
          }
        return Math.round(sum / count);
      });
      const top = document.querySelector('#tabbar').getBoundingClientRect().top;
      return {control: diff(Math.floor(innerWidth / 2), Math.floor(top) - 12), tabs};
    }, frames);
    assert.ok(delta.control >= 240 && delta.tabs.length === 5, '底栏背景对照无效');
    readings[skin] = delta;
    // 失去模糊后，各标签下方至少隔掉八成底色反差。
    if (!delta.tabs.every(v => v <= delta.control * .2)) violations.push(skin + ' 底栏透出下层内容 ' + delta.tabs);
  }
  assert.deepEqual(violations, []);
  console.log('PASS 旧版 WebView 样式回退、放大文字和导航遮挡', JSON.stringify({textWidth, readings}));
}

async function run() {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
  try {
    const page = await browser.newPage({
      viewport: { width: 390, height: 844 }, isMobile: true, hasTouch: true, locale: 'zh-CN',
      timezoneId: 'Asia/Shanghai', reducedMotion: 'reduce'
    });
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    page.on('console', m => { if (m.type() === 'error') errors.push(m.text().slice(0, 300)); });
    await page.route('**/*', r => {
      if (r.request().url() === pageUrl && r.request().isNavigationRequest()) {
        return r.fulfill({ body: html, contentType: 'text/html; charset=utf-8' });
      }
      errors.push('意外请求 ' + r.request().url());
      return r.abort();
    });
    await page.addInitScript(() => {
      window.bridgeReads = 0;
      Object.defineProperty(window, 'ksu', { get() { window.bridgeReads++; throw Error('不应探测 Root'); } });
      const clock = Date.now.bind(Date);
      window.jump = 0;
      Date.now = () => clock() + window.jump;
    });
    await page.goto(pageUrl);
    const ready = () => page.waitForFunction(() => window.HNCMock && window.S && S.booted && S.connected && S.devLoaded);
    await ready();
    await page.locator('#mode-pill').tap();
    await page.locator('#lab-pause').tap();
    await page.waitForFunction(() => HNCMock.paused);
    await page.locator('#lab-close').tap();
    const report = await page.evaluate(async () => {
      const check = (v, m) => { if (!v) throw Error(m); };
      const get = (name, q) => api.get('/api/' + name, q);
      const add = (rows, key) => rows.reduce((t, row) => t + row[key], 0);
      const read = () => get('live', { devices: 1 });
      const find = (rows, key) => rows.find(d => d.hostname.includes(key));
      const pause = async () => {
        HNCMock.pause();
        const snapshot = await read();
        check(HNCMock.paused && snapshot.online < snapshot.total, '暂停与离线设备');
        return snapshot;
      };
      const a = await pause();
      check(window.bridgeReads === 0 && !KSU, 'Root 隔离');
      check(a.devices.length >= 18, '模型数量不足');
      const iphone = find(a.devices, 'iPhone 17 Pro Max');
      check(iphone && iphone.online && a.devices.some(d => d.ip.includes(':')), '旗舰与 IPv6 设备');
      check(a.devices.some(d => d.delay_enabled) && a.devices.some(d => d.status === 'blocked'), '初始封锁及弱网');
      check(a.devices.some(d => d.quota?.state === 'warn') && a.devices.some(d => d.quota?.state === 'exceeded'), '配额预警及用尽');
      check(a.rx_bps === add(a.devices, 'rx_bps') && a.tx_bps === add(a.devices, 'tx_bps'), '上下行合计');
      const verification = await get('dataplane_verify');
      const xiaomi = verification.devices.find(d => d.name.includes('Xiaomi 15 Ultra'));
      check(verification.bpf_maps.bpf_map_readable && verification.bpf_maps.clsact_check_available, '演示 BPF 状态缺失');
      check(xiaomi && !xiaomi.down_limit_mbps && !xiaomi.up_limit_mbps &&
        xiaomi.status_label === '模拟队列命中' && !xiaomi.reason.includes('限速'), '应用优先误报设备限速');
      check(verification.devices.filter(d => d.blacklisted).every(d => d.status_label === '模拟规则就绪' &&
        d.evidence === 'rule_ready' && !d.down_observed_kbps && !d.up_observed_kbps), '模拟黑名单误报实际阻断');
      check(!JSON.stringify(verification).includes('真实生效'), '模拟结果不能宣称真机已生效');
      const diagnostic = await get('v6/scalpel/flows', { scope: 'hotspot' });
      check(diagnostic.total === a.hotspot_flows && add(diagnostic.flows, 'down_bps') === a.rx_bps &&
        add(diagnostic.flows, 'up_bps') === a.tx_bps, '护航排障与设备总量');
      const conns = await Promise.all(a.devices.map(d => get('connections', { mac: d.mac })));
      a.devices.forEach((d, i) => {
        check(d.rx_bps + d.tx_bps === add(d.live_apps, 'bps'), '应用合计 ' + d.hostname);
        check(d.rx_bps === add(conns[i].conns, 'down_bps') && d.tx_bps === add(conns[i].conns, 'up_bps'), '连接合计 ' + d.hostname);
        if (!d.online || d.status === 'blocked') check(!d.rx_bps && !d.tx_bps, '封锁与离线流量');
      });
      const [stats, usage, month, phone, dpi, daily] = await Promise.all([
        get('stats', { range: 'today' }), get('app_usage', { days: 1 }), get('usage_month'),
        get('phone_usage', { period: 'cycle' }), get('dpi_history', { days: 1 }), get('phone_usage', { period: 'today' })
      ]);
      check(usage.total_down === add(stats.buckets, 'rx') && usage.total_up === add(stats.buckets, 'tx'), '小时与当天总量');
      check(usage.total_down === add(usage.by_app, 'down') && usage.total_up === add(usage.by_app, 'up'), '应用当天总量');
      check(usage.total_down === add(a.devices, 'rx_bytes') && usage.total_up === add(a.devices, 'tx_bytes'), '各设备当天总量');
      check(usage.total_down === dpi.total_rx && usage.total_up === dpi.total_tx, 'DPI 样本总量');
      check(usage.total_down === daily.totals.hotspot.rx && usage.total_up === daily.totals.hotspot.tx, '今日汇总');
      for (const period of ['today','cycle','7d','30d']) {
        const [local, bill] = await Promise.all([
          get('local_apps/traffic', { period, include_system: 1 }), get('phone_usage', { period })
        ]);
        check(local.summary.total_bytes === bill.totals.local.total &&
          add(local.apps, 'fg_tx_bytes') + add(local.apps, 'bg_tx_bytes') === bill.totals.local.tx,
          '本机应用与双卡账单 ' + period);
        check(add(bill.by_day,'cell') === add(bill.by_sim,'total') &&
          add(bill.by_sim,'total') === bill.totals.cellular.total &&
          add(bill.by_day,'hotspot') === add(bill.by_sim, 'hotspot_total'), '每日流量与双卡合计 ' + period);
        if (period === 'today') {
          const host = await get('v6/scalpel/flows', { scope: 'host' });
          check(host.total === a.host_flows && add(host.flows, 'down_bps') === local.summary.total_rx_bps &&
            add(host.flows, 'up_bps') === local.summary.total_tx_bps, '本机应用与排障连接');
        }
      }
      const monthly = Object.values(month.devices);
      check(phone.totals.hotspot.rx === add(monthly,'rx') && phone.totals.hotspot.tx === add(monthly,'tx'), '计费周期汇总');
      a.devices.filter(d => d.quota).forEach(d => {
        const m = month.devices[d.mac];
        check(d.quota.used_month === m.rx + m.tx && d.quota.used_today === d.rx_bytes + d.tx_bytes, '配额与设备用量');
      });
      for (const [range, days] of [['week',7],['month',30]]) {
        const s = await get('stats', { range });
        const apps = await get('app_usage', { days });
        check(apps.total_down === add(s.buckets, 'rx') && apps.total_up === add(s.buckets, 'tx'), '周/月与应用总量');
      }
      const tipMatches = () => S.spark[S.spark.length-1] === S.live.rx_bps &&
        S.sparkTx[S.sparkTx.length-1] === S.live.tx_bps;
      check(tipMatches() && S.live.rx_bps === a.rx_bps, '暂停时曲线末点与模拟下行速率不同步');
      const spark = JSON.stringify([S.spark,S.sparkTx]);
      await new Promise(r => setTimeout(r,1500));
      const b = await read();
      check(JSON.stringify(a.devices) === JSON.stringify(b.devices), '暂停期间设备仍在变化');
      check(spark === JSON.stringify([S.spark,S.sparkTx]), '暂停期间曲线被重复读数冲掉');
      const savedLive = S.live;
      applyLive({...savedLive, rx_bps: 333, tx_bps: 111});
      check(tipMatches() && S.spark.length === 30, '同一模拟时刻变更规则后应替换曲线末点');
      applyLive(savedLive);
      check(spark === JSON.stringify([S.spark,S.sparkTx]), '同一模拟时刻的更改不能挤掉历史');
      const sync = await get('vector_sync');
      noteCoreSnap(sync, Date.now());
      window.jump += 125000;
      const refreshed = await get('vector_sync');
      check(refreshed.seq > sync.seq && refreshed.live.rx_bps === sync.live.rx_bps, '长时间暂停后的健康观测序号');
      check(v6BulkheadHumanHtml(true).fresh, '人工暂停导致健康观测失效');
      noteCoreSnap(refreshed, Date.now());
      const mac = iphone.mac, target = async () => (await read()).devices.find(d => d.mac === mac);
      const action = (name, params) => api.action(name, { mac, ...params });
      const device = devBy(mac);
      check((await doLimit(device, 1, .3)).complete, '限速回执');
      const capped = await target();
      check(capped.limit_enabled && capped.down_mbps === 1 && capped.rx_bps <= 125000 && capped.tx_bps <= 37500, '限速未生效');
      check((await doDelay(device, 180, 30, 3.4)).complete, '弱网回执');
      const weak = await target();
      check(weak.delay_enabled && weak.delay_ms === 180 && weak.jitter_ms === 30 && weak.loss_pct === 3.4, '弱网设置');
      await action('delay_clear');
      await action('rule_clear');
      await action('app_limit_set', { app_id: 'youtube', down_mbps: '.2' });
      const appConns = await get('connections', { mac });
      check(add(appConns.conns.filter(c => c.app_id === 'youtube'), 'down_bps') <= 25000, '应用限速');
      await action('app_limit_clear', { app_id: 'youtube' });
      await action('category_block_set', { category: 'video', enabled: '1' });
      check(!(await target()).live_apps.some(app => app.id === 'youtube'), '类别访问控制');
      await action('category_block_set', { category: 'video', enabled: '0' });
      await action('quota_set', { daily_gb: '0.000001', action: 'throttle', throttle_mbps: '.5', throttle_up_mbps: '.1' });
      const quota = await target();
      check(quota.quota.throttle_up_mbps === .1, '配额上行参数');
      if (quota.quota.used_today > 1074) check(quota.quota.state === 'exceeded' && quota.rx_bps <= 62500 && quota.tx_bps <= 12500, '用尽后限速');
      await action('quota_clear');
      await action('bl_add');
      const blocked = await target();
      check(!blocked.rx_bps && !blocked.tx_bps, '封锁');
      await action('bl_del');
      HNCMock.resume();
      window.jump += 47000;
      const c = await read();
      check(!HNCMock.paused && c.rx_bps !== a.rx_bps, '恢复采样');
      check(find(c.devices, 'iPhone 15 Pro Max').online, '自动接入');
      window.jump += 45000;
      const d = await read();
      check(!find(d.devices,'OnePlus 13').online, '自动离线');
      await action('device_rename', { name: '重置前的临时名称' });
      check((await target()).hostname === '重置前的临时名称', '改名');
      check(window.bridgeReads === 0, '写入触发 Root');
      return { mac, online: a.online, total: a.total, rxBps: a.rx_bps, txBps: a.tx_bps,
        apps: usage.by_app.length, today: usage.total_down + usage.total_up, cycle: phone.totals.hotspot.total };
    });
    await page.locator('#mode-pill').tap();
    await page.locator('#lab-clear').tap();
    await Promise.all([page.waitForEvent('load'), page.locator('#lab-confirm').tap()]);
    await ready();
    const reset = await page.evaluate(mac => [window.bridgeReads, HNCMock.paused, devBy(mac).name], report.mac);
    assert.deepEqual(reset.slice(0, 2), [0, false]);
    assert.match(reset[2], /iPhone 17 Pro Max/);
    // 再用完全断网且没有 localStorage 权限的沙箱验证手机文件查看器场景。
    const sandbox = await browser.newPage({ viewport: { width: 360, height: 800 }, isMobile: true });
    await sandbox.context().setOffline(true);
    sandbox.on('pageerror', error => errors.push(error.message));
    sandbox.on('request', req => { if (!/^(data|blob):/.test(req.url())) errors.push(req.url()); });
    await sandbox.setContent('<iframe sandbox="allow-scripts allow-downloads" width="360" height="800"></iframe>');
    await sandbox.evaluate(text => { document.querySelector('iframe').srcdoc = text; }, html);
    const frame = sandbox.frames()[1];
    await frame.waitForFunction(() => window.S?.booted && S.connected && S.devLoaded);
    assert.equal(await frame.evaluate(() => S.devices.length), report.total);
    await checkLegacyLayout(page);
    assert.deepEqual(errors, []);
    console.log('PASS 离线隔离、暂停恢复、动态上下线、限速、弱网、配额、分类、总量一致与重置', JSON.stringify(report));
  } finally {
    await browser.close();
  }
}
run().catch(error => { console.error(error); process.exitCode = 1; });
