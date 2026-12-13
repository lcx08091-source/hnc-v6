// node test/js/dpi_expiry.cjs [预览 HTML]
// 只允许离线预览。调用真实前台维护回调，用可控设备/浏览器时钟模拟过期，不等待墙钟。
'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {chromium} = require('playwright');
const pausePreview = require('./preview_idle.cjs');

async function verify(page, html) {
  const url = 'http://dpi-expiry.invalid/', errors = [];
  page.setDefaultTimeout(9000);
  page.on('pageerror', e => errors.push(e.stack || e.message));
  await page.route('**/*', route => route.request().url() === url
    ? route.fulfill({path:html,contentType:'text/html; charset=utf-8'}) : route.abort());
  await page.goto(url);
  await pausePreview(page);
  await page.evaluate(() => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离预览');
    // 仅隔离其它轮询。以下页面沿用真实的聚合轮询函数、渲染器和失联处理。
    window.schedulePoll = function () {};
    window.v6OnPollTick = window.v6OnVisibility = window.startSSE = function () {};
    S.vectorSyncState = 'supported'; S.vectorRetryAt = 0;
    const t = window.lab = {now:1700000000, calls:[], ticks:[], count:{}, error:null};
    Date.now = () => (t.now+86400)*1000;
    const intervals = window.setInterval;
    window.setInterval = function (f, ms) {
      if (ms !== 1000) return intervals(f,ms);
      t.ticks.push(f); return 0;
    };
    startFreshTick();
    t.advance = seconds => { t.now += seconds; t.ticks.at(-1)(); };
    const apiGet = api.get;
    api.get = function (path, ...args) {
      t.calls.push(path);
      if (path === '/api/dpi_state') return Promise.resolve(t.dpi);
      if (path === '/api/self/studio') return Promise.resolve(t.studio);
      return apiGet.call(this,path,...args);
    };
    t.update = (status, age=0) => {
      const now = t.now;
      const self = {enabled:true,observed_at:now,attribution_status:'active',last_attrib_tick:now-age,
        attribution_sources:4,attribution_expected:4,package_map_available:true,
        apps_by_uid:{10123:{display_name:'Test View',pkg:'local.sample',active_conns:1,rx_bytes:5200}}};
      t.dpi = {available:true,capture_status:status,capture_available:status==='active',state:{
        capture_checked_at:now,generated_at:now,mode:'ok',self,
        last_capture_event_at:now-42,stats_sampled_at:now-20,stats:{packets:27,dns_events:7},
        clients:{probe:{client_ip:'192.168.43.5',last_hostname:'expiry.example',last_seen:now-118}}}};
      t.studio = {ok:true,generated_at:now,capture:{mode:'smart_screen',enabled:true,capture_state_known:true,
        capture_requested:true,capturing_now:true,active_ifaces:[{name:'wlan0',capture_open:true}]}};
    };
    t.update('active'); S.dpiFilter = 'active';
    window.loadVectorSync = async () => {
      if (t.error!=null) throw Object.assign(Error('测试失联'), {status:t.error});
      return {live:S.live,got:{devices:true,fullDevices:true}};
    };
    for (const name of ['paintDpi','paintClients','appsSub','renderApps']) {
      const fn = window[name];
      window[name] = function (...args) { t.count[name]=(t.count[name] || 0)+1; return fn(...args); };
    }
    t.waitApps = trigger => new Promise(resolve => {
      const load = window.loadApps;
      window.loadApps = function () {
        window.loadApps = load;
        const p = load();
        p.then(() => queueMicrotask(resolve));
        return p;
      };
      trigger();
    });
    t.poll = () => t.waitApps(()=>{tickN=4; pollOnce();});
    goDpiStudio();
  });
  const failures = [];
  function check(label, ok, details) {
    console.log(ok ? 'PASS' : 'FAIL', label, JSON.stringify(details));
    if (!ok) failures.push(label);
  }
  const ui = await page.evaluate(() => new Promise(resolve => {
    function wait() {
      if (!document.querySelector('#dpi-clients')?.innerText.includes('expiry.example')) return requestAnimationFrame(wait);
      const t=lab, state = () => [document.querySelector('.dpihero-badge').textContent.trim(),
        document.querySelector('#dpi-hero [data-mkey="dpim:packets"] .num').textContent,
        document.querySelector('#dpi-clients').innerText.includes('expiry.example')];
      t.count={}; t.calls=[];
      const rows=[state()];
      for (const span of [1,1,1,1,22,1,1]) { t.advance(span); rows.push(state()); }
      resolve({rows,calls:t.calls,count:t.count,intervals:t.ticks.length});
    }
    wait();
  }));
  check('120 秒地址单独到期', ui.rows[0][2] && ui.rows[1][2] && !ui.rows[2][2],ui.rows.slice(0,3));
  check('事件满 45 秒仍可见，之后保留包数直到采样也到期',ui.rows[3][0]==='采集中' &&
    ui.rows[4][0]==='等待样本' && ui.rows[4][1]==='27' && ui.rows[5][0]==='快照已过期' && ui.rows[5][1]==='—',ui.rows.slice(3));
  check('维护不读接口、不每秒重绘',ui.intervals===1 && !ui.calls.length &&
    (ui.count.paintDpi||0)<=3 && (ui.count.paintClients||0)<=4,ui.count);
  const resumed=await page.evaluate(async()=>{
    lab.update('active');
    await loadDpi(false);
    let hide=true;
    Object.defineProperty(document,'hidden',{configurable:true,get:()=>hide});
    document.dispatchEvent(new Event('visibilitychange'));
    lab.advance(50);
    const badge=()=>document.querySelector('.dpihero-badge').textContent.trim();
    const hidden=badge();
    hide=false;
    document.dispatchEvent(new Event('visibilitychange'));
    const shown=badge();
    delete document.hidden;
    stopSlowPolls();
    return {hidden,shown};
  });
  check('隐藏期间不绘制，回前台同步刷新',resumed.hidden==='采集中' && resumed.shown==='快照已过期',resumed);
  const studio=await page.evaluate(async()=>{
    lab.update('disabled',11);
    await loadDpi(true);
    const record=()=>[studioStatus().cls,selfAttribution().status,appRows().length];
    const data=[record()];
    lab.advance(1); lab.update('waiting');
    lab.dpi.state.generated_at-=19;
    lab.dpi.state.self.observed_at-=19;
    lab.dpi.state.self.last_attrib_tick-=19;
    await loadDpi(true); data.push(record());
    lab.advance(1); lab.update('disabled');
    await loadDpi(true); data.push(record());
    lab.advance(91); data.push(record());
    lab.advance(1); lab.update('disabled'); lab.studio.capture.sync_error='write';
    await loadDpi(true); data.push(record());
    return data;
  });
  check('UID 按服务端核验时间过期，独立本机接口保留',studio[0][0]==='ok' && studio[0][2]===0 &&
    studio[1][1]==='stale' && studio[2][1]==='active' && studio[2][2]===1,studio.slice(0,3));
  check('自训过期与同步失败均不显示正常',studio[3][0]!=='ok' && studio[4][0]!=='ok',studio.slice(3));

  await page.evaluate(()=>{lab.advance(1);lab.update('active');return lab.waitApps(()=>go('apps'));});
  await page.locator('#p-apps .ahero .foot2').filter({hasText:'采集中'}).waitFor();
  const search = page.locator('#app-q');
  await search.fill('Test');
  await search.focus();
  const focused=await page.evaluate(async()=>{
    const q=document.querySelector('#app-q'), page=document.querySelector('#p-apps');
    q.setSelectionRange(1,3);
    page.scrollTop=18;
    const top=page.scrollTop;
    lab.advance(1); lab.update('disabled'); lab.studio.capture.active_ifaces=[];
    await lab.poll();
    const hero=page.querySelector('.ahero').innerText;
    const same=top>0 && q===document.activeElement && q.value==='Test' && q.selectionStart===1 && q.selectionEnd===3 && page.scrollTop===top;
    const had=page.querySelector('#apps-sub').textContent.includes('Test View');
    lab.count={}; lab.calls=[]; lab.advance(11);
    const after=page.querySelector('.ahero').innerText;
    const lost=!page.querySelector('#apps-sub').textContent.includes('Test View');
    for (let i=0;i<3;i++) lab.advance(1);
    return {hero,same,had,after,lost,top,focus:q===document.activeElement,calls:lab.calls,count:lab.count};
  });
  check('应用轮询单独刷新顶部并保留搜索输入、光标与滚动',focused.hero.includes('已关闭') &&
    focused.hero.includes('归属可用') && focused.same && focused.had,focused);
  check('UID 到期同步撤下列表，不触发额外读取或破坏输入',focused.lost && focused.focus &&
    focused.after.includes('已过期') && !focused.calls.length && focused.count.appsSub===1,focused.count);
  await page.locator('[data-seg="apps-sub"] [data-v="rules"]').tap();
  await page.locator('#rules [data-act="fold"]').tap();
  await page.locator('#rules-text').fill('{"draft":1}');
  const rule = await page.evaluate(async()=>{
    const editor=document.querySelector('#rules-text');
    lab.advance(1); lab.update('waiting'); await lab.poll();
    return {untouched:editor===document.activeElement&&editor.value==='{"draft":1}',head:document.querySelector('.ahero .foot2').textContent};
  });
  check('刷新规则页顶部不替换编辑器',rule.untouched && rule.head.includes('等待样本'),rule);
  const lost=await page.evaluate(async()=>{
    async function scenario(status) {
      lab.advance(1); lab.update('active'); S.connected=true; S.booted=true;
      await lab.poll();
      if (!document.querySelector('.ahero .foot2').textContent.includes('采集中')) throw Error('断线前应已显示活动状态');
      let a,b;
      lab.dpi=new Promise(resolve=>{a=resolve;});
      lab.studio=new Promise(resolve=>{b=resolve;});
      const inFlight=loadApps();
      S.lastOk=Date.now()-10000; lab.error=status; tickN=1; pollOnce();
      while (pollBusy) await new Promise(resolve=>requestAnimationFrame(resolve));
      const before=[S.connected,!!S.dpi,!!S.studio,document.querySelector('.ahero .foot2').textContent];
      lab.error=null; S.connected=true; lab.advance(1); lab.update('disabled'); const recovery=loadApps();
      lab.update('active'); a(lab.dpi); b(lab.studio); await Promise.all([inFlight,recovery]);
      return {before,restored:dpiObservation().status};
    }
    return [await scenario(401),await scenario(0)];
  });
  for(const x of lost) check('断线撤下状态、重连不被旧回包复活',!x.before[0]&&!x.before[1]&&!x.before[2]&&!x.before[3].includes('采集中')&&x.restored==='disabled',x);
  assert.deepEqual(errors,[]);
  assert.deepEqual(failures,[]);
}

(async () => {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-dpi-expiry-'));
  let browser;
  try {
    const html=process.argv[2] || path.join(dir,'preview.html');
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await verify(await browser.newPage({viewport:{width:390,height:650},isMobile:true,hasTouch:true,locale:'zh-CN',reducedMotion:'reduce'}),html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
