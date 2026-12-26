'use strict';
// Only an intercepted, offline UI fixture. No enumeration, client
// inspection, external fetches or real alert/configuration endpoints.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { chromium } = require('playwright');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const pausePreview = require('./preview_idle.cjs');

async function check(page, html, readOnlyStorage = false) {
  const errors = [], origin = 'http://localhost/';
  page.setDefaultTimeout(5000);
  page.on('pageerror', e => errors.push(e.message));
  await page.route('**/*', route => {
    if (route.request().url() === origin) return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    errors.push('unexpected request');
    return route.abort();
  });
  await page.goto(origin);
  await pausePreview(page);
  const checks = await page.evaluate(async () => {
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('offline fixture only');
    await api._q;
    const row = {mac:'02:00:00:00:00:01', hostname:'Private device', ip:'192.0.2.4', online:true,
      ident:{os:'iOS',manual:true,os_ver:'invalid private text'}};
    window.syntheticList = function (overrides) {
      applyDevices({hotspot_active:true, devices:[Object.assign({},row,overrides||{})]});
    };
    S.connected = true;
    S.alerts = {unread:0,list:[]};
    $('#bell-n').hidden = true;
    LS.del(updateNoticeKey);
    window.noticeCalls = [];
    window.req = function () { noticeCalls.push('api'); throw Error('unexpected operation'); };
    window.copyText = function (value) { noticeCalls.push(value); return Promise.resolve(true); };
    window.loadAlerts = () => Promise.resolve();
    const states = [];
    const check = () => states.push(showUpdateNotice());
    syntheticList();
    IS_LOCAL = true;
    check(); // Preview remains silent even with a local-looking origin.
    window.__HNC_MOCK_PREVIEW__ = false;
    IS_LOCAL = false;
    check();
    IS_LOCAL = true;
    for (const props of [{online:false},{sim:true},{vendor:'Apple',ident:null},
      {ident:{os:'iOS',confidence:48}},{ident:{os:'Android',brand:'Apple',confidence:100}},
      {ident:{os:'iOS <span>',manual:true}}]) {
      syntheticList(props);
      check();
    }
    syntheticList();
    check();
    S.logoutNotice = true; check(); S.logoutNotice = false;
    S.connected = false; check(); S.connected = true;
    deviceSnapshotError(null); check();
    syntheticList({ident:{os:'macOS',confidence:78}}); check();
    applyLive({hotspot_active:false}); check();
    syntheticList(); check();
    return states;
  });
  assert.deepEqual(checks,[false,false,false,false,false,false,false,false,true,false,false,false,true,false,true]);
  const patch = page.locator('#al-update'), dot = page.locator('#bell-update');
  if (readOnlyStorage) {
    await page.evaluate(() => {
      Storage.prototype.setItem = () => {throw new DOMException('Quota','QuotaExceededError');};
      window.copyToast = [];
      toast = msg => copyToast.push(msg);
    });
    await page.locator('#bell').tap();
    await page.locator('#al-hide-update').tap();
    const result = await page.evaluate(() => {
      syntheticList();
      return [showUpdateNotice(),localStorage.getItem(updateNoticeKey),copyToast.at(-1)];
    });
    assert.deepEqual(result,[false,null,'仅本次关闭，存储不可用']);
    assert(!await patch.count() && !await dot.isVisible());
    assert.deepEqual(errors,[]);
    return;
  }
  await dot.waitFor({state:'visible'});
  await page.locator('#bell').tap();
  await patch.waitFor({state:'visible'});
  assert.match(await patch.innerText(),/CVE-2026-114015/);
  assert.doesNotMatch(await patch.innerText(),/Private|private|192\.0\.2|02:00|已发现漏洞|已受影响/);
  assert(!await page.locator('#al-all').count() && !await page.locator('#al-clear').count());
  assert(!await page.locator('#sheet').getByText('一切正常').count());
  // A rule read can fail even when devices_available is true. The UI
  // keeps the old rows in that case, including the old "online" bit.
  await page.evaluate(() => {
    applyDevices({devices:[],hotspot_active:true,devices_available:true,rules_available:false});
  });
  assert(!await patch.count() && !await dot.isVisible(), 'partial snapshot retained an old update reminder');
  await page.evaluate(() => {syntheticList();});
  await patch.waitFor({state:'visible'});
  assert(await dot.isVisible());
  await page.evaluate(() => {deviceSnapshotError(null);});
  assert(!await patch.count());
  await page.evaluate(() => {syntheticList(); paintFresh();});
  await patch.waitFor({state:'visible'});
  // 规则缺失时仍缓存上次整表。简版快照确认下线后，已打开的弹窗也要与铃铛一起更新。
  const changes=await page.evaluate(()=>{
    const states=[], save=()=>states.push([!!$('#al-update'),!$('#bell-update').hidden]);
    deviceSnapshotError({devices_available:true,rules_available:false},true); save();
    syntheticList(); save();
    const device=S.devices[0], row={mac:device.mac,ip:device.ip,online:true};
    const other={mac:'02:00:00:00:00:02',ip:'192.0.2.5',online:true};
    applyDevices({devices:[{...row,ident:device.ident},other]});
    for (const rows of [[{...row,online:false},other],[row,other],[other],[row,other]]) {
      if (!patchVectorDevicesInPlace(rows)) throw Error('简版设备列表未生效');
      save();
    }
    return states;
  });
  assert.deepEqual(changes,[[false,false],[true,true],[false,false],[true,true],[false,false],[true,true]]);
  await page.addStyleTag({content: '#sheet,#sheet *{animation:none!important;transition:none!important}'});
  await page.evaluate(()=>new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>done()))));
  if (process.env.HNC_NOTICE_SCREEN) await page.screenshot({path:process.env.HNC_NOTICE_SCREEN});
  for (const style of ['liquid','frosted','default','alpha2','cyber']) {
    for (const dark of [false,true]) {
      const fits=await page.evaluate(({style,dark})=>{
        const root=document.documentElement;
        if (style==='default') delete root.dataset.style;
        else root.dataset.style=style==='liquid'||style==='frosted'?'apple':style;
        root.dataset.glass=style;
        root.dataset.theme=dark?'dark':'light';
        return $$('#al-update, #al-update button').map(el=>{
          const r=el.getBoundingClientRect();
          return {id:el.id, width:r.width, height:r.height, left:r.left,right:r.right, overflow:el.scrollWidth-el.clientWidth};
        });
      },{style,dark});
      assert(fits.length===3 && fits.every((r,i)=>r.width>0 && r.left>=-1 && r.right<=321 &&
        r.overflow<=1 && (i===0 || r.height>=44)),style+' dark='+dark+' '+JSON.stringify(fits));
    }
  }
  await page.locator('#al-copy-update').tap();
  await page.evaluate(()=>{
    S.alerts={unread:1,list:[{id:'alert-1',kind:'watchdog_stall',ts:1,detail:'另一个告警'}]};
    $('#bell-n').hidden=false;
    renderAlertsSheet(true);
  });
  assert(!await dot.isVisible());
  await page.locator('#al-hide-update').tap();
  const result=await page.evaluate(()=>{
    syntheticList();
    return [showUpdateNotice(),noticeCalls,LS.get(updateNoticeKey,''),S.alerts.unread,S.alerts.list.length];
  });
  assert.deepEqual(result,[false,['https://www.cve.org/CVERecord?id=CVE-2026-114015'],'seen',1,1]);
  assert(!await patch.count() && await page.locator('#al-all').count()===1);
  assert.deepEqual(errors,[]);
}

(async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-notice-'));
  let browser;
  try {
    const html=process.argv[2] || path.join(dir,'preview.html');
    if(!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH,headless:true,args:['--no-sandbox']});
    const page=await browser.newPage({viewport:{width:320,height:680},isMobile:true,hasTouch:true});
    await check(page,html);
    await check(await browser.newPage({viewport:{width:320,height:680},isMobile:true,hasTouch:true}),html,true);
    console.log('PASS 本机补丁提醒，远程、过期、模拟与品牌猜测不触发，未读数独立，复制和关闭没有请求，五种外观双色');
  } finally {
    if(browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
