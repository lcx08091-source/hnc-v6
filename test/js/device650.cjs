// node test/js/device650.cjs [隔离预览 HTML]
// 在离线预览里操作真实设备卡和侧栏。速率使用可控帧，连接请求逐一交付。
'use strict';
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const pausePreview = require('./preview_idle.cjs');

async function rates(page, mac) {
  await page.evaluate(mac => {
    const check = (ok, message) => { if (!ok) throw Error(message); };
    const d = devBy(mac), card = $('[data-dev="' + mac + '"]'), rx = $('[data-rx]', card);
    const frames = new Map(), raf = window.requestAnimationFrame, cancel = window.cancelAnimationFrame;
    let next = 0;
    window.requestAnimationFrame = fn => { frames.set(++next, fn); return next; };
    window.cancelAnimationFrame = id => frames.delete(id);
    function finish(el, delay = 3000) {
      const id = el._twRaf, step = frames.get(id);
      check(step, '应有一帧在等待绘制');
      frames.delete(id);
      step(performance.now() + delay);
    }
    try {
      S.motion = FX.num = true;
      PERF.low = calm = false;
      document.documentElement.classList.remove('calm');
      _scrollBusyUntil = S.scrollBusyUntil = 0;
      card._rateVisible = true;
      const show = (n, visible = true) => rollNum(rx, bps(n), visible);
      show(100, false);
      show(500);
      const first = rx._twRaf;
      for (let i = 0; i < 20; i++) show(500);
      check(first && rx._twRaf === first && next === 1, '同一设备、单位和目标只能启动一次');
      finish(rx);
      check(!rx._twRaf && rx.textContent === '500', '动画应准确结束');
      show(800);
      const old = rx._twRaf;
      show(500);
      check(!frames.has(old) && !rx._twRaf && rx.textContent === '500', '改回起始值仍应撤掉旧目标');
      show(800);
      show(800000);
      check(!rx._twRaf && rx.parentNode.textContent.includes('800 KB/s'), '换单位不能沿用旧动画');
      show(100000);
      show(100000, false);
      check(!rx._twRaf && rx.textContent === '100', '移出可视范围直接落值');
      for (const [key, change, restore] of [
        ['滚动', () => { S.scrollBusyUntil = performance.now() + 2000; }, () => { S.scrollBusyUntil = 0; }],
        ['关闭数字动画', () => { FX.num = false; }, () => { FX.num = true; }],
        ['减少动态效果', () => { calm = true; }, () => { calm = false; }],
        ['轻量模式', () => { PERF.low = true; }, () => { PERF.low = false; }]
      ]) {
        show(100000, false);
        show(500000);
        change();
        finish(rx, 1);
        check(!rx._twRaf && rx.textContent === '500', key + '应中断旧帧');
        show(100000);
        check(!rx._twRaf && rx.textContent === '100', key + '期间不得启动新帧');
        restore();
      }
      show(300000);
      d.rx = 450000;
      refreshCard(mac);
      check(!rx._twRaf && $('[data-rx]', card).textContent === '450', '卡片刷新不能再写入旧值');
      show(600000);
      const replacement = rx.cloneNode(true);
      rx.replaceWith(replacement);
      finish(rx, 1);
      check(!rx._twRaf && replacement.textContent === '450', '已替换节点必须停止续帧');
      const row = {mac, ip:d.ip, online:true, tx_bps:0};
      applyDevices({devices:[row]});
      renderDevList(false);
      const missing = () => $('[data-rx]').textContent === '—' && !$('[data-rx]')._twRaf &&
        !$('[data-rx]').parentNode.textContent.includes('/s') && $('[data-tx]').textContent === '0';
      check(missing(), '完整列表缺测和真零要分别显示');
      const brief = n => {
        check(patchVectorDevicesInPlace([{...row,rx_bps:n}]), '简版快照应更新原设备');
        patchRates();
      };
      brief(1234567);
      check($('[data-rx]').parentNode.textContent.includes('1.23 MB/s'), '缺测后应显示新单位和读数');
      $('[data-dev]')._rateVisible = true;
      brief(4000000);
      check($('[data-rx]')._twRaf, '有效同单位变化应有动画');
      brief(null);
      check(missing(), '简版缺测要取消动画和旧单位');
      brief(2000000);
      brief(4000000);
      S.devicesStale = true;
      patchRates();
      check(!$('[data-rx]')._twRaf && $('[data-rx]').textContent === '—' && $('[data-tx]').textContent === '—',
        '名册过期时两向读数都应撤下');
      S.devicesStale = false;
      S.live = {rx_bps:2000000,tx_bps:0};
      S.ratesStale = false;
      paintHero(false);
      S.live.rx_bps = 3500000;
      paintHero(true);
      const hero = $('#h-dn'), heroFrame = hero._twRaf;
      paintHero(true);
      check(heroFrame && hero._twRaf === heroFrame, '首页相同速率不重启动画');
      S.live.rx_bps = null;
      paintHero(true);
      check(!hero._twRaf && hero.textContent === '—' && !frames.has(heroFrame), '首页缺测立即取消动画');
    } finally {
      window.requestAnimationFrame = raf;
      window.cancelAnimationFrame = cancel;
    }
  }, mac);
}

async function deviceState(page, mac) {
  await page.evaluate(mac => {
    const check = (ok, message) => { if (!ok) throw Error(message); };
    const card = () => $('[data-dev="' + mac + '"]');
    const up = () => $('[data-f="up"]', card());
    S.motion = FX.list = true;
    calm = PERF.low = false;
    _scrollBusyUntil = S.scrollBusyUntil = 0;
    document.documentElement.classList.remove('calm');
    S.devices = S.devices.filter(d => !d.sim);
    S.cfg.sim_enabled = false;
    S.devicesStale = S.rulesStale = S.ratesStale = false;
    S.hotspot = {active:true, iface:'ap0'};
    S.live = {hotspot_state_available:true, rx_bps:1000000, tx_bps:0};
    S.caps = {probe_complete:true,tc_htb:true,tc_netem:true,uplink_supported:false,uplink_police_supported:false};
    renderDevices(false);
    check(S.renderedDeviceShape === shapeOf(true) && up().disabled, '上行明确不可用时禁用');
    const field = $('[data-f="down"]', card());
    field.value = '3.25';
    field.dispatchEvent(new Event('input',{bubbles:true}));
    const refresh = reason => {
      check(S.renderedDeviceShape !== shapeOf(true), reason+'应触发结构更新');
      renderDevList(false);
      check(S.renderedDeviceShape === shapeOf(true), reason+'应保存新签名');
      check(field.isConnected && field.value === '3.25', reason+'不应丢失下行草稿');
    };
    S.caps.uplink_police_supported = true;
    refresh('上行 police 兜底');
    check(!up().disabled && card().textContent.includes('police'), '上行兜底能操作并有说明');
    S.caps.tc_netem = false;
    refresh('弱网能力变化');
    check($('[data-f="delay"]', card()).disabled, '弱网不可用时禁用');
    S.caps = {tc_htb:true, uplink_supported:null};
    refresh('仅上行待确认');
    check(!up().disabled && card().textContent.includes('上行能力待确认'), '上行待确认时允许按回执核验');
    S.caps = {};
    refresh('能力未知');
    check(!up().disabled && card().textContent.includes('内核能力尚未确认'), '未知状态不阻止提交');
    S.caps.generated_at = 1;
    check(S.renderedDeviceShape === shapeOf(true), '无关的探测时间戳不得触发更新');
    S.hotspot.iface = 'ap1';
    refresh('热点接口切换');
    S.hotspot.active = false;
    refresh('热点开关');
    S.live.hotspot_state_available = false;
    refresh('热点状态不可读');
    paintHero(false);
    check($('#h-state').textContent === '待确认' && !$('[data-mkey="dev-host-standby"]'), '状态未知不能报热点关');
    for (const id of ['h-dn','h-up','h-total','h-on','list-hs-flows','list-on']) {
      check($('#'+id).textContent === '—',id+' 应显示缺测');
    }
    const row = card(), geometry = row.getBoundingClientRect.bind(row);
    let reads = 0;
    row.getBoundingClientRect = () => { reads++; return geometry(); };
    for (const low of [true,false]) {
      const move = row._moveRow = row.animate([{opacity:0.9},{opacity:1}], {duration:5000});
      PERF.low = low;
      FX.list = low;
      applyMotion();
      check(!row._moveRow && move.playState === 'idle', '降级时应立即取消进行中的位移');
      reads = 0;
      renderDevList(false);
      check(!reads && !row._moveRow, '轻量模式或关闭列表动画时不能读取 FLIP 几何位置');
    }
    FX.list = true;
    renderDevList(false);
    check(reads >= 2, '恢复列表动画后仍可使用 FLIP');
    delete row.getBoundingClientRect;
    S.devices = [];
    S.q = '';
    S.filter = S.qpill = 'all';
    renderDevices(false);
    check($('#dev-list').textContent.includes('热点状态待确认'), '未知状态空列表应提供刷新入口');
    delete S.live.hotspot_state_available;
    renderDevices(false);
    check($('#h-state').textContent === '热点关' && $('#list-on').textContent === '0' &&
      $('#list-hs-flows').textContent === '0' && $('#dev-list').textContent.includes('热点未开启'), '旧服务沿用热点关闭显示');
    S.cfg.sim_enabled = true;
    S.live.hotspot_state_available = false;
    renderDevices(false);
    check($('#h-state').textContent === '模拟在线', '模拟模式不与未知热点混淆');
  }, mac);
}

async function connections(page, mac) {
  await page.evaluate(async mac => {
    const check = (ok, message) => { if (!ok) throw Error(message); };
    check(wide() === (innerWidth > 800), '应分别覆盖设备卡片与宽屏侧栏');
    const requests = [], read = api.get;
    api.get = function (path, params) {
      if (path !== '/api/connections' || !params) return read.apply(this, arguments);
      check(params.mac === mac, '只能重试本设备');
      return new Promise((resolve, reject) => requests.push({resolve, reject}));
    };
    const answer = async result => {
      const pending = requests.shift();
      check(pending && !requests.length, '只应有一次读取');
      if (result instanceof Error) pending.reject(result);
      else pending.resolve({mac,ok:true,readable:true,total:0,conns:[],...result});
      await new Promise(resolve => setTimeout(resolve, 0));
    };
    const box = $(wide() ? '[data-side="' + mac + '"]' : '[data-dev="' + mac + '"]');
    const field = $('[data-f="down"]', box), mini = $('[data-conn-mini]', box);
    const retry = () => $('button[data-act="conn-retry"]', mini);
    const tab = key => $('[data-seg="dev-tab"] [data-v="' + key + '"]', box).click();
    field.value = '3.25';
    field.dispatchEvent(new Event('input',{bubbles:true}));
    tab('conn');
    check(/加载/.test(mini.textContent) && !retry(), '初次加载不显示重试');
    await answer(new Error('本次读取未完成'));
    check(mini.textContent.includes('本次读取未完成') && retry(), '读取失败原位提供重试');
    const button = retry();
    const bounds = mini.getBoundingClientRect(), rect = button.getBoundingClientRect();
    check(rect.height >= 32 && rect.width > 0 && rect.left >= bounds.left && rect.right <= bounds.right,
      '重试按钮应可点击且不被裁切');
    button.focus();
    button.click();
    button.click();
    refreshConnMini(mac);
    check(requests.length === 1 && /重试中|正在重试/.test(mini.textContent) &&
      retry() === button && document.activeElement === button, '连点与轮询合并，忙碌时保留焦点');
    await answer({readable:false});
    check(mini.textContent.includes('读不到') && retry() === button && document.activeElement === button,
      '读取失败仍可重试并保留焦点');
    button.click();
    await answer({count_partial:true});
    check(!mini.textContent.includes('当前没有连接') && retry(), '部分读取不能判断为空');
    retry().click();
    await answer({total:1});
    check(!mini.textContent.includes('当前没有连接') && retry(), '声明有连接却漏掉全部记录时应可重试');
    retry().click();
    await answer({});
    check(mini.textContent.includes('当前没有连接') && !retry() && box.contains(document.activeElement),
      '真空列表没有重试按钮，焦点留在当前设备');
    refreshConnMini(mac);
    await answer(new Error('重新读取失败'));
    retry().click();
    const old = requests.shift();
    tab('limit');
    field.focus();
    const dev = devBy(mac);
    patchVectorDevicesInPlace([{mac, ip:'192.0.2.101', online:true, sim:dev.sim}]);
    const fresh = refreshConnMini(mac);
    await answer({total:1,conns:[{dst:'192.0.2.1',proto:'tcp'}]});
    await fresh;
    old.reject(new Error('旧地址失效'));
    await new Promise(resolve => setTimeout(resolve, 0));
    check(!!$('.cn-sum', mini) && !retry() && !mini.textContent.includes('旧地址失效'), '旧地址回包不能覆盖新列表');
    check(field === $('[data-f="down"]', box) && field.value === '3.25' && document.activeElement === field,
      '切换分栏后完成的重试不得移走焦点或清空草稿');
  }, mac);
}

async function trafficEvidence(page, mac) {
  const states = await page.evaluate(mac => {
    const d = devBy(mac);
    function show(sample) {
      d.vpn = sample;
      renderDevices(false);
      const card = $('[data-dev="' + mac + '"]');
      return {text:card.innerText, tip:card.querySelector('.tun-i')?.closest('[title]')?.title || ''};
    }
    // 验证设备卡的三种展示状态。用途推测的回归来自真实 iperf3 联测。
    return [
      show({level:'likely', window_sec:300, share:1, bytes:349300000,
        dst:'198.51.100.2', reason:'非标准端口 TCP/TLS(5201), 单一目的承载 100% 流量'}),
      show({level:'certain', window_sec:300, share:0.8, bytes:8000000, reason:'已识别协议'}),
      show(null)
    ];
  }, mac);
  const [guess, confirmed, cleared] = states;
  assert.match(guess.text, /用途待确认/);
  assert.match(guess.text, /测速/);
  assert.match(guess.text, /198\.51\.100\.2/);
  assert.match(guess.tip, /5201/);
  assert.doesNotMatch(guess.text, /在用 VPN|封锁对它无效/);
  assert.match(confirmed.text, /在用 VPN\/代理/);
  assert.match(confirmed.text, /已识别协议/);
  assert.doesNotMatch(confirmed.text, /测速|用途待确认/);
  assert.doesNotMatch(cleared.text, /用途待确认|在用 VPN|已识别协议/);
}

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'hnc-device650-'));
  const html = process.argv[2] || path.join(dir, 'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath, [path.resolve(__dirname, '../../tools/ui_mock/build.js'), html]);
    browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const failures = [];
    for (const [name, check, width] of [
      ['流量判断依据', trafficEvidence, 390], ['速率更新', rates, 390], ['能力切换、热点待确认和轻量模式', deviceState, 390],
      ['卡片重试', connections, 320], ['侧栏重试', connections, 1152]
    ]) {
      const page = await browser.newPage({viewport:{width,height:844},reducedMotion:check === rates ? 'no-preference':'reduce',
        isMobile:width < 800,hasTouch:width < 800,locale:'zh-CN'});
      const base = 'http://hnc-device.invalid/', errors = [];
      page.setDefaultTimeout(8000);
      page.on('pageerror', e => errors.push(String(e)));
      await page.route('**/*', route => route.request().url() === base
        ? route.fulfill({path:html,contentType:'text/html; charset=utf-8'}) : route.abort());
      try {
        await page.goto(base);
        await pausePreview(page);
        const mac = await page.evaluate(() => {
          const mac = S.devices.find(d => d.online && !d.sim && !d.blocked).mac;
          S.open[mac] = true;
          S.sel = mac;
          S.devTab[mac] = 'limit';
          renderDevices(false);
          return mac;
        });
        await check(page, mac);
        assert.deepEqual(errors, []);
        console.log('PASS',name);
      } catch (e) {
        failures.push(name);
        console.error(name,e,errors);
      } finally { await page.close(); }
    }
    assert.deepEqual(failures, []);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir, {recursive:true,force:true});
  }
}
main().catch(e => { console.error(e); process.exitCode = 1; });
