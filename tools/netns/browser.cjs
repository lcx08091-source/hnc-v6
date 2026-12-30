'use strict';
// 真页面配对后只访问回环地址。报告不保存 PIN、会话、请求头和响应体。
const fs = require('node:fs');
const {execFileSync} = require('node:child_process');
const {chromium} = require('playwright');
const base = 'http://127.0.0.1:8444';
const steady = process.argv[2] === 'steady';
const tabs = ['apps', 'vector', 'stats', 'settings', 'devices'];
const report = {apiResponses: 0, errors: [], warnings: 0, readPixelsWarnings: 0, pages: []};

async function visit(page, tab) {
  await page.locator('#tabs [data-tab="' + tab + '"]').first().click();
  await page.waitForSelector('#p-' + tab + '.on');
}

async function snapshot(page, label) {
  await page.waitForTimeout(700);
  const observation = await page.evaluate(() => {
    const glass = new Set();
    let nested = 0;
    for (const el of document.querySelectorAll('body *')) {
      if (!el.getClientRects().length) continue;
      const blur = ['', '::before', '::after'].some(pseudo => {
        const s = getComputedStyle(el, pseudo);
        return s.backdropFilter !== 'none' && (!pseudo || s.content !== 'none');
      });
      if (!blur) continue;
      for (let p = el.parentElement; p; p = p.parentElement) {
        if (glass.has(p)) { nested++; break; }
      }
      glass.add(el);
    }
    const root = document.documentElement;
    return {width: root.scrollWidth, viewport: innerWidth, height: innerHeight,
      style: root.dataset.glass, lite: root.classList.contains('lowfx'), blur: glass.size, nested};
  });
  report.pages.push({label, ...observation});
  if (observation.width > observation.viewport + 1) report.errors.push('横向溢出 ' + label);
  await page.screenshot({path: '/out/' + label + '.png'});
}

async function inspect(page) {
  await snapshot(page, 'devices');
  await page.locator('#p-devices article.dev .dev-name').first().click();
  await snapshot(page, 'detail');
  const card = page.locator('#p-devices article.dev').first();
  const verify = async () => {
    const [response] = await Promise.all([
      page.waitForResponse(r => new URL(r.url()).pathname === '/api/dataplane_verify'),
      card.locator('[data-act="verify-limit"]').click()
    ]);
    const api = await response.json();
    if (!api.ok || !api.devices?.length) throw Error('没有取得限速核验结果');
    await card.locator('[data-limit-direction="down"]').waitFor();
    return api.devices[0];
  };
  await verify();
  const transferStart = Date.now();
  fs.writeFileSync('/tmp/start-transfer', '1');
  await page.waitForTimeout(4500);
  const row = await verify();
  const evidence = card.locator('[data-limit-evidence]');
  await evidence.scrollIntoViewIfNeeded();
  await page.waitForTimeout(450);
  report.limitEvidence = await evidence.innerText();
  if (row.verdict !== 'hit' || !(row.down_delta_bytes > 0) ||
      !report.limitEvidence.includes('命中')) throw Error('真实下行流量未能在详情中核实');
  const observation = card.locator('[data-traffic-evidence]');
  if (await observation.count()) {
    report.trafficEvidence = await observation.getAttribute('data-traffic-evidence');
    const note = await observation.innerText();
    if (report.trafficEvidence === 'likely' &&
        (!note.includes('用途待确认') || !note.includes('测速') || note.includes('封锁对它无效'))) {
      throw Error('普通测速的流量特征被误作确定结论');
    }
  }
  await snapshot(page, 'verified');
  await page.locator('#h-dn').scrollIntoViewIfNeeded();
  // 页面取样来自看门狗与速率循环，允许慢于内核即时核对。
  await page.waitForTimeout(Math.max(0, transferStart + 10100 - Date.now()));
  await page.waitForFunction(() => Number(document.querySelector('#h-dn').textContent) > .1 &&
    parseFloat(document.querySelector('#dev-list [data-rx]').innerText) > 0);
  await snapshot(page, 'traffic');
  report.liveDownMBps = Number(await page.locator('#h-dn').innerText());
  if (!(report.liveDownMBps > .1)) throw Error('下载时无实时读数');
  await card.locator('[data-seg="dev-tab"] [data-v="conn"]').click();
  await card.locator('[data-conn-mini]').waitFor();
  await card.locator('[data-act="rename"]').click();
  const alias = "林沐 - Robin's Pad";
  await page.locator('#rn').fill(alias);
  await page.locator('#rn-ok').click();
  const renamed = () => page.waitForFunction(text =>
    document.querySelector('#p-devices article.dev .dev-name')?.textContent.includes(text), alias);
  await renamed();
  await page.reload();
  await renamed();
  report.renameReadback = true;
  await inspectTabs(page, true);
}

// 使用已配对的页面走完整自检链路。只比对本次标识，不导出设备字段、令牌和原始报告。
async function inspectCapabilities(page) {
  const card = page.locator('#p-settings [data-foldkey="scard-caps"]');
  const heading = card.locator('[data-key=scard-caps]');
  await heading.waitFor();
  if (!await card.locator('[data-cap-read]').isVisible()) await heading.click();
  const record = async () => {
    const [response] = await Promise.all([
      page.waitForResponse(r => new URL(r.url()).pathname === '/api/capabilities'),
      card.locator('[data-cap-read]:enabled').click()
    ]);
    const {available,capabilities:c,qdisc_caps:q} = await response.json();
    if (!available || !c?.probe_complete || !c.probe_id || c.probe_iface !== 'wlan2' ||
        !(c.probe_ifindex > 0) || !c.tc_htb || !c.uplink_supported)
      throw Error('未确认当前接口的上下行能力');
    if (c.qdisc_probe !== 'done' || q?.probe_id !== c.probe_id || q.chosen !== c.qdisc_lowlat_chosen)
      throw Error('能力和队列记录不属于同一轮');
    await card.locator('[data-cap-read]:enabled').waitFor();
    return c;
  };
  const before = await record();
  const [action] = await Promise.all([
    page.waitForResponse(r => new URL(r.url()).pathname === '/api/action' &&
      r.request().postDataJSON()?.action === 'selfcheck_run', {timeout:45000}),
    card.locator('[data-cap-probe]:enabled').click()
  ]);
  const result = await action.json();
  if (action.request().postDataJSON().params?.reprobe !== '1' || !result.ok)
    throw Error('页面未完成主动探测');
  const details = typeof result.detail === 'string' ? JSON.parse(result.detail) : result.detail;
  const probe = details.sections.find(s => s.id === 'shaping')?.items.find(i => i.id === 'cap_probe');
  if (probe?.refresh !== 'fresh' || !probe.probe_id || probe.probe_id === before.probe_id)
    throw Error('自检没有生成新探测记录');
  const sheet = page.locator('#sheet.show #sc-body');
  await sheet.locator('[role=status]').filter({hasText:'已读回本轮设备能力'}).waitFor();
  await sheet.locator('[data-close]').click();
  const after = await record();
  if (probe.probe_id !== after.probe_id || before.probe_ifindex !== after.probe_ifindex)
    throw Error('本轮结果与活动接口读回不一致');
  for (const name of ['下行限速','上行限速','弱网模拟','低延迟队列','限速队列核验'])
    await card.getByText(name, {exact:false}).first().waitFor();
  report.capabilities = {iface:after.probe_iface, sameInterface:true, refreshed:true,
    matchedReadback:true, matchedQueues:true, htb:after.tc_htb, uplink:after.uplink_mode, netem:after.tc_netem};
  for (const width of [320, 390]) {
    await page.setViewportSize({width, height:844});
    await card.evaluate(el => el.scrollIntoView({block:'center',behavior:'instant'}));
    await snapshot(page, 'capabilities-' + width);
    if (!await card.evaluate(el => [el,...el.querySelectorAll('[data-cap-read],[data-cap-probe]')]
      .every(e => e.scrollWidth <= e.clientWidth + 1 && e.offsetHeight >= 44)))
      throw Error('设备能力卡片或按钮尺寸异常');
  }
}

async function inspectTabs(page, includeDpi) {
  for (const tab of tabs) {
    await visit(page, tab);
    await snapshot(page, 'tab-' + tab);
    if (includeDpi && tab === 'settings') await inspectCapabilities(page);
    if (includeDpi && tab === 'stats') {
      await page.locator('[data-seg="aseg"] [data-v="dpi"]').click();
      const count = page.locator('#dpi-hero #dpi-quic .num');
      await count.waitFor();
      report.quicHandshakes = await count.textContent();
      if (report.quicHandshakes !== '0') throw Error('纯 TCP 实验的 QUIC 读数异常');
      await snapshot(page, 'dpi');
    }
  }
  for (const [label,width,height] of [['narrow',320,740],['landscape',844,390],['desktop',1250,830]]) {
    await page.setViewportSize({width, height});
    await snapshot(page, label);
  }
  await page.setViewportSize({width: 360, height:780});
  await page.evaluate(() => {
    localStorage.setItem('hnc6.theme','dark');
    localStorage.setItem('hnc6.lowfx','1');
    localStorage.setItem('hnc6.lowfx_manual','1');
  });
  await page.reload();
  await page.waitForSelector('#p-devices article.dev');
  await snapshot(page, 'dark-lite');
  if (!report.pages.at(-1).lite) report.errors.push('轻量显示未启用');
  await visit(page, 'settings');
  await snapshot(page, 'dark-settings');
}

async function monitor(page) {
  fs.writeFileSync('/tmp/browser-ready', '1');
  await page.waitForFunction(() => document.visibilityState === 'visible');
  await page.evaluate(() => {
    window.labDelay = [];
    let last = performance.now();
    window.labTick = setInterval(() => {
      const now = performance.now();
      window.labDelay.push(Math.max(0, now - last - 100));
      last = now;
    }, 100);
  });
  const start = Date.now();
  for (let i = 0; i < 15; i++) {
    await visit(page, tabs[i % tabs.length]);
    report.pages.push(tabs[i % tabs.length]);
    await page.waitForTimeout(Math.max(0, start + 12000 * (i + 1) - Date.now()));
  }
  const samples = await page.evaluate(() => {
    clearInterval(window.labTick);
    return window.labDelay;
  });
  samples.sort((a,b) => a-b);
  report.timer = {period_ms:100, samples:samples.length, elapsed_ms:Date.now()-start,
    p95_delay_ms:+samples[Math.ceil(samples.length * .95)-1].toFixed(2),
    max_delay_ms:+samples.at(-1).toFixed(2), delays_over_250ms:samples.filter(v => v > 250).length};
  if (samples.length < 1500 || report.timer.p95_delay_ms > 50 ||
      report.timer.max_delay_ms > 1000) report.errors.push('前台主线程延时超出门槛');
}

(async () => {
  const browser = await chromium.launch({args:['--disable-dev-shm-usage','--disable-background-networking']});
  try {
    report.chromium = browser.version();
    const page = await browser.newPage({viewport:{width:390,height:844},deviceScaleFactor:1,
      isMobile:true,hasTouch:true,locale:'zh-CN'});
    page.setDefaultTimeout(8000);
    page.on('console', msg => {
      if (msg.type() === 'warning') {
        report.warnings++;
        if (msg.text().includes('ReadPixels')) report.readPixelsWarnings++;
      }
      if (msg.type() === 'error') report.errors.push('浏览器控制台错误');
    });
    page.on('pageerror', err => report.errors.push('脚本异常 ' + err.name));
    page.on('response', resp => {
      const url = new URL(resp.url());
      if (url.pathname.startsWith('/api/')) report.apiResponses++;
      if (resp.status() >= 400) report.errors.push('HTTP ' + resp.status() + ' ' + url.pathname);
    });
    const pin = JSON.parse(execFileSync('sh',['bin/pair_gen.sh'], {encoding:'utf8'})).pin;
    await page.goto(base + '/pair');
    await page.locator('#pin').fill(pin);
    await page.locator('#pin').press('Enter');
    await page.waitForURL(base + '/');
    await page.waitForSelector('#p-devices article.dev');
    await page.evaluate(() => {
      localStorage.setItem('hnc6.style','liquid');
      localStorage.setItem('hnc6.lg_scope','full');
      localStorage.setItem('hnc6.theme','light');
    });
    await page.reload();
    await page.waitForSelector('#p-devices article.dev');
    await page.waitForTimeout(1500);
    if (steady) await monitor(page);
    else if (process.argv[2] === 'layout') {
      await snapshot(page, 'devices');
      await inspectTabs(page, false);
    } else await inspect(page);
    if (report.errors.length || !report.apiResponses) throw new Error('浏览器验收未通过');
  } finally {
    fs.writeFileSync('/out/' + (steady ? 'live' : 'ui') + '.json', JSON.stringify(report, null, 2));
    await browser.close();
  }
})().catch(err => {
  console.error(err.name + ' ' + err.message.split('\n')[0]);
  process.exitCode = 1;
});
