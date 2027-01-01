// ./tools/netns/unit.sh node test/js/workbench_contract.cjs
// 浏览器加载真实静态页。工作台、应用限速与写入回执交给 Go httptest，其余设备信息在本地提供。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const contract = require('./ui_contract.cjs');
const root = path.resolve(__dirname, '../../webroot');
const source = require('node:fs').readFileSync(path.join(__dirname,'fixtures/workbench_contract_test.go'),'utf8');
const mac='02:00:00:00:19:21', origin='https://workbench.invalid';
const device={mac,ip:'192.0.2.21',online:true,iface:'ap0',hostname:'测试机',hostname_src:'manual',
  live_apps:[{app_id:'video',id:'video',name:'播放器',category:'video',bytes:4096}],dpi_apps:[],effective:{reason:'manual'}};
const live={hotspot_active:true,hotspot_state_available:true,hotspot_iface:'ap0',hotspot_ip:'192.0.2.1',hotspot_ifindex:8,
  online:1,total:1,devices_available:true,rules_available:true,devices_sig:'a'};
const conn={app_id:'video',app:'播放器',proto:'tcp',dst:'192.0.2.12',name:'movie.test',dport:443,sport:9876,down_bps:1000};
async function verify(p,html,call,newMobilePage,finishGo) {
  const errors=[],posts=[];
  let failRead=false, delay=null;
  p.on('pageerror',e=>errors.push(e.message));
  p.setDefaultTimeout(7500);
  const seed=rate=>call('seed',{rate:String(rate)});
  const persisted=async rate=>assert.equal((await call('read')).rate,rate);
  await p.route('**/*',async route=>{
    const req=route.request(),u=new URL(req.url()),f=u.pathname;
    if(u.origin!==origin)return route.abort();
    if(f==='/')return route.fulfill({path:path.join(root,'index.html')});
    if(/^\/(?:js\/|css\/)?[\w.-]+\.(?:css|js)$/.test(f))return route.fulfill({path:path.join(root,f)});
    if(f==='/api/app_limits' && failRead) {
      failRead=false;
      return route.fulfill({status:500,json:{ok:false,error:'读取失败',items:[]}});
    }
    if(['/api/action','/api/app_limits','/api/self/studio'].includes(f)) {
      const headers=req.headers();
      if(f==='/api/action') posts.push(req.postDataJSON());
      if(f==='/api/action' && delay?.error) {
        await delay();
        return route.fulfill({status:500,json:{ok:false,error:'写入失败'}});
      }
      const r=await call('request',{method:req.method(),path:f,body:req.postData()||'',csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
      if(f==='/api/action' && delay) await delay();
      return route.fulfill({status:r.status,json:JSON.parse(r.body)});
    }
    const mock={
      '/api/live':live,'/api/vector_sync':{ok:true,live},'/api/devices':{...live,devices:[device]},
      '/api/config':{remote_enabled:false,hotspot_autostart:false,whitelist_mode:false,global_shaper_enabled:false},
      '/api/capabilities':{tc_htb:true,tc_netem:true,uplink_supported:true,probe_complete:true,probe_iface:'ap0',probe_ifindex:8},
      '/api/dpi_state':{ok:true,available:false},
      '/api/connections':u.searchParams.has('mac')?{ok:true,mac,readable:true,hotspot_readable:true,acct:true,blocks:[],conns:[conn],total:1}:
        {ok:true,readable:true,counts:{[mac]:{n:1}},hotspot_flows:1}
    };
    return route.fulfill({json:mock[f]||{}});
  });
  await p.addInitScript(()=>{window.EventSource=class extends EventTarget {
    constructor(){super();queueMicrotask(()=>this.onopen?.());}
    close(){}
  };});
  const hit=sel=>p.locator(sel).first().evaluate(n=>{if(n.disabled)throw Error('控件已禁用');n.click();});
  const tab=async name=>{
    await hit('#tabs [data-tab='+name+']');
    await p.waitForFunction(name=>S.page===name&&!enterT&&document.querySelector('#p-'+name+'.on'),name);
  };
  const pane=async key=>{
    if(!await p.locator('[data-seg=dev-tab]').first().isVisible())await hit('[data-act=toggle-dev]');
    await hit('[data-seg=dev-tab] [data-v='+key+']');
    await p.locator('[data-dev-pane='+key+']:visible').first().waitFor();
  };
  const openConn=async()=>{
    await pane('conn');
    await hit('[data-act=conns]');await hit('#cn-body [data-cnk]');await p.locator('#ca-lim').waitFor();
  };
  const close=async()=>{await p.keyboard.press('Escape');await p.locator('#sheet.show').waitFor({state:'hidden'});};
  const idle=()=>p.waitForFunction(mac=>!undoRunning&&!api.queuedActions&&!api.writeInFlight&&!S.busy[mac],mac);
  const reset=async (width,fail)=>{
    await call('reset');await seed(12);
    failRead=fail;posts.length=0;
    await p.setViewportSize({width,height:844});
    await p.goto(origin+'/');
    await p.waitForFunction(()=>window.S&&S.booted&&!booting&&S.connected);
    if(await p.evaluate(()=>S.page!=='devices')) await tab('devices');
  };
  const row='[data-app=video]',field=row+' input',save=row+' [data-act=applim-save]';
  for(const connection of [false,true]) {
    await reset(390,true);
    assert.equal(await p.evaluate(()=>S.appLimitsStale),true);
    for(const [initial,before,after] of [[12,12,0],[0,0,0],[0.0004,0.0004,0],[0.001,0.001,0],[1.2346,1.2346,0],[12,21,0],[12,12,21]]) {
      if(posts.length) { await seed(initial); await p.evaluate(()=>globalRefresh()); }
      if(connection)await openConn();else await pane('quota');
      if(before!==initial)await seed(before);
      await p.fill(connection?'#ca-lim':field,'1.75');
      const pos=posts.length;
      await hit(connection?'#ca-limit':save);
      await p.locator('#undo-pill.show').waitFor();
      if(connection)await close();
      await persisted(14);
      if(after)await seed(after);
      await hit('#undo-btn');await idle();
      await persisted(after||before);
      assert.equal(posts.length-pos,2);
      const undo=posts.at(-1);
      assert.equal(undo.action,'app_limit_set');
      assert(undo.params.undo_token&&!('down_mbps' in undo.params));
      if(after)assert.match(await p.locator('#toast-t').textContent(),/变化|失效|conflict/);
      console.log('PASS 限速撤销',{connection,initial,before,after,restored:after||before});
    }
  }
  await reset(390,false);
  await seed(0.0004);await p.evaluate(()=>globalRefresh());await pane('quota');
  await hit(row+' [data-act=applim-clear]');
  await p.locator('#undo-pill.show').waitFor();await persisted(0);
  await hit('#undo-btn');await idle();await persisted(0.0004);
  assert.deepEqual(posts.map(x=>x.action),['app_limit_clear','app_limit_set']);
  console.log('PASS 直接清除后撤销恢复微小正值');
  for(const width of [390,1024]) {
    await reset(width,true);
    await p.evaluate(()=>globalRefresh());
    assert.equal(await p.evaluate(()=>S.appLimitsStale),false);
    await pane('quota');
    const input=p.locator(field);
    for(const next of [48,0,12]) {
      const edited=next===12;
      if(edited)await input.fill('1.75');
      await seed(next);await tab('settings');
      await p.waitForFunction(n=>!S.appLimitsStale&&(S.appLimits[0]?.down_mbps||0)===n,next);
      await tab('devices');
      assert.equal(await input.inputValue(),edited?'1.75':next?String(next/8):'');
      await hit(save);await idle();assert.equal(posts.length,0);
      if(edited) {
        await hit(row+' [data-act=applim-reload]');
        assert.equal(await input.inputValue(),'1.5');
      }
      await persisted(next);
    }
    // 没有实时流量时，外部删除唯一规则仍要保留未提交的输入，供本人确认后丢弃。
    const liveApps=device.live_apps;
    device.live_apps=[];
    await p.evaluate(()=>globalRefresh());await input.fill('1.75');
    await seed(0);await tab('settings');
    await p.waitForFunction(()=>!S.appLimitsStale&&!S.appLimits.length);
    await tab('devices');await hit(save);await idle();
    assert.equal(await input.inputValue(),'1.75');
    assert.equal(posts.length,0);await persisted(0);
    await hit(row+' [data-act=applim-reload]');
    assert.equal(await input.count(),0);
    device.live_apps=liveApps;
    console.log('PASS 重读限速与草稿冲突',width);
  }
  await reset(390,false);
  for(const [reopened,error] of [[false,false],[true,false],[false,true]]){
    let release,seen;
    const wait=new Promise(r=>release=r), started=new Promise(r=>seen=r);
    delay=()=>{seen();return wait;};
    delay.error=error;
    await openConn();
    await p.fill('#ca-lim','1.25');const before=posts.length;
    await hit('#ca-limit');
    let timer;
    try {
      await Promise.race([started,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('未发出限速请求')),7500);})]);
    } finally { clearTimeout(timer); }
    assert(await p.locator('#ca-limit').isDisabled());
    await p.locator('#ca-limit').evaluate(n=>n.click());
    await close();
    if(reopened){await openConn();await p.fill('#ca-lim','3.25');}
    else{await hit('[data-act=rename]');await p.fill('#rn','编辑中');}
    delay=null;release();await idle();
    assert.equal(posts.length-before,1);
    assert.equal(await p.locator(reopened?'#ca-lim':'#rn').inputValue(),reopened?'3.25':'编辑中');
    await close();
    console.log('PASS 延迟回执保留新弹层',{reopened,error});
  }
  await call('reset');
  await p.evaluate(()=>setStyle('liquid'));
  await tab('stats');await hit('[data-seg=aseg] [data-v=dpi]');
  const mode=k=>hit('[data-seg=studio-mode] button[data-v='+k+']');
  const ready=k=>p.waitForFunction(k=>S.studio&&studioCurMode()===k&&!appsRead,k);
  await ready('off');
  await mode('lease_15m');await ready('lease_15m');
  await call('advance',{seconds:858});await p.evaluate(()=>loadApps());
  assert.equal(await p.evaluate(()=>S.studio.capture.lease_rem_sec),42);
  await mode('smart_screen');await ready('smart_screen');
  await call('advance',{seconds:1});await hit('#undo-btn');await ready('lease_15m');
  assert.equal(await p.evaluate(()=>S.studio.capture.lease_rem_sec),41);
  await call('advance',{seconds:42});await p.evaluate(()=>loadApps());await ready('off');
  assert.deepEqual(errors,[]);
  console.log('PASS 原快训剩 42 秒，1 秒后撤销剩 41 秒，原期限到后恢复关闭');
  await finishGo();
  await p.context().close();
  await verifyPreview(await newMobilePage(),html);
}

async function verifyPreview(page,html) {
  const errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.route('**/*',route=>route.request().url()===origin+'/'?
    route.fulfill({path:html,contentType:'text/html;charset=utf-8'}):route.abort());
  await page.goto(origin+'/');
  await page.waitForFunction(()=>S.booted&&!booting);
  const result=await page.evaluate(async()=>{
    const first=(await api.get('/api/app_limits')).items[0];
    const key={mac:first.mac,app_id:first.app_id};
    await api.action('app_limit_set',{...key,down_mbps:'0.0004'});
    const cleared=await api.action('app_limit_clear',key);
    await api.action('app_limit_set',{...key,undo_token:cleared.undo_token});
    const rate=(await api.get('/api/app_limits')).items.find(x=>x.mac===key.mac&&x.app_id===key.app_id).down_mbps;
    const change=options=>api.action('self_studio_start',options);
    await change({mode:'off'});
    await change({mode:'lease_15m',auto_stop_min:'2'});
    const saved=await change({mode:'smart_screen'});
    await change({mode:'undo',undo_token:saved.undo_token});
    const capture=(await api.get('/api/self/studio')).capture;
    const toggle=await api.post('/api/self/auto_expand/toggle',{enabled:!capture.auto_expand_enabled});
    await change({mode:'undo',undo_token:toggle.undo_token});
    const restored=(await api.get('/api/self/studio')).capture;
    return {rate,mode:restored.mode,rem:restored.lease_rem_sec,same:restored.auto_expand_enabled===capture.auto_expand_enabled};
  });
  assert.equal(result.rate,0.0004);
  assert.equal(result.mode,'lease_15m');
  assert(result.rem>0&&result.rem<=120);
  assert(result.same);
  assert.deepEqual(errors,[]);
  console.log('PASS 离线预览撤销限速、模式和自动扩展');
}
contract('Workbench',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
