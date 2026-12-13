// 离线 Chromium。实际打开移动卡片和桌面侧栏，网络响应和设备状态由夹具提供。
'use strict';
const assert = require('node:assert/strict');
const {execFileSync} = require('node:child_process');
const fs = require('node:fs'), os = require('node:os'), path = require('node:path');
const {chromium} = require('playwright');
const pausePreview = require('./preview_idle.cjs');

async function check(browser, html, desktop) {
  const page = await browser.newPage({viewport:{width:desktop ? 1152 : 390,height:844},
    reducedMotion:'reduce',locale:'zh-CN',isMobile:!desktop,hasTouch:!desktop});
  const url = 'http://hnc-device.invalid/', issues = [];
  page.setDefaultTimeout(12000);
  page.on('pageerror', e => issues.push(String(e)));
  await page.route('**/*', route => route.request().url() === url
    ? route.fulfill({path:html,contentType:'text/html; charset=utf-8'}) : route.abort());
  await page.goto(url);
  await pausePreview(page);
  const checks = await page.evaluate(async desktop => {
    if (!window.__HNC_MOCK_PREVIEW__ || wide() !== desktop) throw Error('需要指定尺寸的隔离预览');
    await api._q;
    const passed = {}, mac='02:00:01:23:45:67', ip='192.168.43.72', base={mac,ip,online:true,hostname:'测试终端'};
    const active={...base,
      live_apps:[{id:'video',name:'旧视频',bps:12345}],
      live_call:{label:'旧通话',since:Math.floor(Date.now()/1000)-120},
      traffic_type:{type:'gaming',label:'旧游戏'},
      fg:{app_id:'old',state:'active',screen_state:'active',label:'正在用旧应用',name:'旧应用',confidence:85,reasons:['旧依据']}};
    const lost={...base,traffic_type:{type:'unknown',label:'未知'}};
    const turn=()=>new Promise(resolve=>setTimeout(resolve,0));
    const body=()=>$(desktop ? '#dev-side [data-side]' : '#dev-list [data-dev]');
    const summary=()=>$('#dev-list [data-apps]').textContent;
    const current=()=>{const el=$('.fg-intent-box',body());return el?el.textContent:'';};
    const full=row=>applyDevices({devices:[row],hotspot_active:true,hotspot_iface:'wlan2'});
    const brief=row=>patchVectorDevicesInPlace([row]);
    const clear=()=>{const d=devBy(mac);return !d.fg&&!d.call&&!d.live.length&&!d.vpn&&(!d.ttype||d.ttype.type==='unknown');};
    S.page='devices'; S.open={[mac]:true}; S.sel=mac; S.devTab={}; S.appLimits=[];
    S.devicesStale=S.rulesStale=false; S.filter='all'; S.q=''; S.batch=false; S.connected=true;
    S.caps={tc_htb:true,tc_netem:true,uplink_supported:true}; S.picked={};
    full(active);
    renderDevices(false);
    const input=$('[data-f="down"]',body());
    input.focus(); input.value='0.38'; input.dispatchEvent(new Event('input',{bubbles:true}));
    const initial=shapeOf();
    passed.online=current().includes('旧应用')&&summary().includes('旧通话');
    full(lost);
    if (initial===shapeOf()) patchRates(); else renderDevList(false);
    passed.withdraw=!/旧应用|旧游戏|正在用/.test(current()) && !/旧应用|旧通话|旧视频/.test(summary());
    passed.draft=input===$('[data-f="down"]',body())&&input.value==='0.38'&&document.activeElement===input;
    full({...lost,fg:{state:'unknown',stale:true}});
    patchRates();
    passed.unknown=!/锁屏休眠|亮屏交互|正在用/.test(current());
    full(active); patchRates();
    passed.recovered=current().includes('旧应用')&&summary().includes('旧通话');
    brief({...base,online:false}); brief({...base,ip:'192.168.43.73'});
    passed.briefReconnect=clear()&&!/旧应用|旧视频|旧通话/.test(appsLine(devBy(mac)));
    full(active); brief({...base,ip:'192.168.43.74'});
    passed.ipChange=clear();
    full(active); deviceSnapshotError({devices_available:false}, true);
    passed.unavailable=clear()&&!/正在用/.test(fgNowHtml(devBy(mac)));
    full({...active,online:false});renderDevList(false);
    passed.history=clear() && !!$('[data-act="fg-tl"]',body()) && !current().includes('旧应用');
    const original=api.get, reads=[];
    api.get=function(endpoint,...args){
      if(endpoint==='/api/fg_timeline'||endpoint==='/api/devices'||endpoint==='/api/connections')return new Promise((resolve,reject)=>reads.push({endpoint,resolve,reject}));
      return original.call(this,endpoint,...args);
    };
    const answer=name=>({ok:true,current:null,sessions:[],by_app:[{app_id:'saved',name,fg_sec:83}]});
    const text=()=>$('#fgtl-body').textContent;
    const dev=full(active)[0];
    fgTimelineSheet(dev,1);
    reads.shift().resolve(answer('今天已记录'));
    await turn();
    passed.nullCurrent=text().includes('今天已记录')&&!text().includes('旧依据');
    const liveAnswer={...answer('保留的历史'),current:active.fg};
    loadFgTl(dev,1); reads.shift().resolve(liveAnswer);
    await turn();
    passed.liveReason=text().includes('旧依据');
    full(lost); patchRates();
    passed.withdrawReason=text().includes('保留的历史')&&!text().includes('旧依据');
    const back=full(active)[0];
    loadFgTl(back,1);
    brief({...base,ip:'192.168.43.78'});
    reads.shift().resolve(liveAnswer);
    await turn();
    passed.lateReason=text().includes('保留的历史')&&!text().includes('旧依据');
    full(active);
    loadFgTl(dev,3); loadFgTl(dev,7);
    const late=reads.shift();
    reads.shift().resolve(answer('七天已记录'));
    await turn();
    late.reject(Error('过时的异常'));
    await turn();
    passed.lateFailure=text().includes('七天已记录')&&!text().includes('过时的异常');
    loadFgTl(dev,3);
    reads.shift().reject(Error('最新请求失败'));
    await turn();
    passed.currentFailure=text().includes('最新请求失败')&&$('#fgtl-body').style.opacity!=='0.5';
    loadFgTl(dev,1);
    const oldFg=reads.shift(), oldDevices=loadDevices();
    const oldList=reads.shift();
    const oldConn=loadConns(mac), connReply=reads.shift();
    const connection=dst=>({mac,ok:true,readable:true,total:1,conns:[{dst}]});
    const getSafe=api.getSafe;
    api.getSafe=api.get;
    const oldCounts=loadConnCounts(), countsReply=reads.shift();
    api.getSafe=getSafe;
    S.connCounts={[mac]:{n:13}};
    applyLive({hotspot_active:true,hotspot_iface:'ap-br0',online:1,rx_bps:1});
    oldList.resolve({devices:[active],hotspot_active:true,hotspot_iface:'wlan2'});
    await oldDevices;
    passed.ifaceChange=clear()&&S.hotspot.iface==='ap-br0';
    passed.ifaceUnconfirmed=S.devicesStale && !S.connCounts[mac];
    applyDevices({devices:[active],hotspot_active:true,hotspot_iface:'ap-br0'});
    connReply.resolve(connection('before-switch'));
    countsReply.resolve({counts:{[mac]:{n:23}}});
    await Promise.all([oldConn,oldCounts]);
    passed.noOldConns=!S.conn[mac] && !S.connCounts[mac];
    const freshConn=loadConns(mac);
    reads.shift().resolve(connection('after-switch'));
    await freshConn;
    passed.refreshConns=S.conn[mac]?.r?.conns[0].dst==='after-switch';
    full(active);
    passed.fullSwitch=!S.conn[mac];
    const briefRead=loadConns(mac);
    brief({...base,online:false}); brief(base);
    reads.shift().resolve(connection('before-reconnect'));
    await briefRead;
    passed.rejoin=!S.conn[mac];
    const disconnected=loadConns(mac);
    invalidateDpiSession('连接已中断');
    reads.shift().resolve(connection('before-disconnect'));
    await disconnected;
    passed.sessionClosed=!S.conn[mac];
    oldFg.resolve(answer('旧连接的应答'));
    await turn();
    passed.disconnect=clear()&&!text().includes('旧连接的应答');
    const showing=d=>S.connMac===d.mac&&$('#sheet').classList.contains('show')&&
      !!$('#sheet [data-v6-act="open-scalpel"][data-ip="'+d.ip+'"]')&&!!connT;
    S.connected=true;
    const after=full(active)[0];
    connSheet(after);
    {
      passed.sheetActive=showing(after);
      const pending=reads.shift();
      full({...active,ip:'192.168.43.79'});
      pending.resolve(connection('before-renumber'));
      await turn();
      passed.sheetRelinquish=!S.connMac&&!connT&&!connVisFn&&!$('#sheet').classList.contains('show')&&!S.conn[mac];
      if (S.connMac) closeSheet();
    }
    const now=full(active)[0];
    connSheet(now);
    reads.shift().resolve({mac,ok:true,readable:true,total:0,conns:[]});
    await turn();
    full(active);
    passed.sheetStable=showing(now);
    S.connected=false;
    invalidateDpiSession('已断开');
    passed.sheetOffline=!S.connMac&&!connT&&!connVisFn&&!$('#sheet').classList.contains('show');
    if (S.connMac) closeSheet();
    passed.noExtraReads=reads.length===0;
    api.get=original;
    return passed;
  }, desktop);
  console.log(desktop?'desktop':'mobile',checks,issues);
  await page.close();
  assert.deepEqual(issues,[]);
  return Object.keys(checks).filter(k=>checks[k]!==true);
}

(async()=>{
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-device-observation-'));
  const html=process.argv[2]||path.join(dir,'preview.html');
  let browser;
  try{
    if(!process.argv[2])execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    const mobile=await check(browser,html,false), desktop=await check(browser,html,true);
    assert.deepEqual({mobile,desktop},{mobile:[],desktop:[]});
  } finally{
    if(browser)await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
})().catch(err=>{console.error(err);process.exitCode=1;});
