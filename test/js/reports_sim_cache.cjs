'use strict';
const assert=require('node:assert/strict');
const {chromium}=require('playwright');
const panel=require('./reports_http.cjs');

(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
 try {
  let hold, arrived, closing;
  const delayed=new Promise(resolve=>{arrived=resolve;});
  const resume=new Promise(resolve=>{hold=resolve;});
  let enabled=true, usage=0, threeDays=0, stats=0, writes=0, failNext=false;
  const {page,origin,errors}=await panel(browser,'stats',async(url,req)=>{
   switch(url.pathname){
    case '/api/config': return {json:{sim_enabled:enabled,remote_enabled:false,hotspot_autostart:false,whitelist_mode:false,global_shaper_enabled:false}};
    case '/api/sim': return {json:{ok:true,enabled,devices:[]}};
    case '/api/action': {
     const a=req.postDataJSON();
     if (failNext) { failNext=false;return {json:{ok:false,error:"配置未保存"}}; }
     if (a.action==='sim_set' && closing) await closing;
     if(a.action==='sim_set'){enabled=a.params.enabled==='true';writes++;}
     return {json:{ok:true}};
    }
    case '/api/stats': if(!enabled)stats++; break;
    case '/api/vector_sync':return {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
    case '/api/dpi_unknown':
     return {json:{ok:true,history_status:'available',sim_included:enabled,total_unknown_bytes:1024,
       items:[{name_or_ip:enabled?'preview.invalid':'real.invalid',sim:enabled,bytes:1024}]}};
    case '/api/app_usage':{
     const preview=enabled, total=preview?8388608:2048;
     if (url.searchParams.get('days')==='3' && preview) {
       arrived();
       await resume;
     }
     if(url.searchParams.get('days')==='3') ++threeDays;
     ++usage;
     return {json:{ok:true,history_status:'available',sim_included:preview,sim:preview,sim_up:0,sim_down:preview?total:0,total_down:total,total_up:0,by_app:[{id:'sample',sim:preview,name:preview?'预览样本':'真实样本',down:total,up:0}]}};
    }
   }
  });
  page.setDefaultTimeout(6000);
  await page.goto(origin+'/');
  await page.waitForFunction(()=>S.booted && !booting && document.querySelector('#st-apps')?.textContent.includes('预览样本'));
  await page.locator('#tabs [data-tab="devices"]').tap();
  await page.locator('#sim-banner [data-act="sim-off"]').tap();
  await page.waitForFunction(()=>S.cfg.sim_enabled===false && api.writeInFlight===0 && !document.querySelector('#sim-banner'));
  const before=usage;
  await page.locator('#tabs [data-tab="stats"]').tap();
  await page.waitForFunction(()=>S.page==='stats' && !enterT && !statsReads.today && !statsReads.week && !usageWindowReads['/api/app_usage/1'] && document.querySelector('#st-apps')?.textContent.includes('样本'));
  const render=await page.locator('#st-apps').textContent();
  console.log('061 '+JSON.stringify({enabled,writes,before,usage,stats,render}));
  assert.equal(enabled,false);assert.equal(writes,1);assert.ok(stats>=1);assert.equal(usage,before+1);assert.match(render,/真实样本/);assert.doesNotMatch(render,/模拟/);
  // 控制缓存年龄，只在同步调用内锁定时间。
  async function loadAtAge(ms) {
   return page.evaluate(async age=>{
    const real=Date.now;
    const now=real();
    S.appUsage[1].at=now-age;
    let load;
    try {Date.now=()=>now; load=loadAppUsage(1,false);}
    finally {Date.now=real;}
    await load;
    paintStatsApps();
    return document.querySelector('#st-apps').textContent;
   },ms);
  }
  const under=await loadAtAge(59999);
  console.log('061 '+JSON.stringify({cache_age_ms:59999,usage,render:under}));
  assert.match(under,/真实样本/);assert.equal(usage,before+1);
  const at=await loadAtAge(60000);
  console.log('061 '+JSON.stringify({cache_age_ms:60000,usage,render:at}));
  assert.match(at,/真实样本/);assert.equal(usage,before+2);
  await page.evaluate(async()=>{await simSet(true);await loadAppUsage(1,false);paintStatsApps();});
  const reenabled=await page.locator('#st-apps').textContent();
  console.log('061 '+JSON.stringify({enabled,writes,usage,render:reenabled}));
  assert.equal(enabled,true);assert.equal(usage,before+3);assert.match(reenabled,/预览样本/);assert.match(reenabled,/全部为模拟流量/);
  await page.evaluate(async()=>{await loadAppUsage(1,true);paintStatsApps();});
  const forced=await page.locator('#st-apps').textContent();
  console.log('061 '+JSON.stringify({forced:true,usage,render:forced,errors}));
  assert.match(forced,/预览样本/);assert.equal(usage,before+4);assert.deepEqual(errors,[]);
  // 拦住上一模式的在途应答，先让新模式写入相同天数的缓存。
  await page.evaluate(()=>{window.oldUsage=loadAppUsage(3,true);});
  let timer;
  try {
    await Promise.race([delayed,new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(new Error("未收到待测的旧请求")),6000);
    })]);
  } finally {clearTimeout(timer);}
  const real=await page.evaluate(async()=>{await simSet(false);return loadAppUsage(3,false);});
  assert.equal(real.total_down,2048);
  hold();
  assert.equal(await page.evaluate(async()=>{await oldUsage;return S.appUsage[3].d.total_down;}),2048);
  for (const action of ['sim_preset','sim_device_add','sim_device_update','sim_device_del','sim_clear']) {
    // 页面同时刷新可见的 1 天窗口，单独核对 3 天缓存，避免响应先后顺序改变计数。
    const count=threeDays;
    const bytes=await page.evaluate(async name=>{
      await api.action(name,{});
      return (await loadAppUsage(3,false)).total_down;
    },action);
    assert.equal(bytes,2048);
    assert.equal(threeDays,count+1,action);
  }
  await page.waitForFunction(()=>S.appUsage[1]?.d?.total_down===2048 && !statsReads.today && !usageWindowReads['/api/app_usage/1']);
  const requests=usage, prevThreeDays=threeDays;
  failNext=true;
  const failed=await page.evaluate(async()=>{
    try {await api.action('sim_set',{enabled:'true'});return false;}
    catch {return (await loadAppUsage(3,false)).total_down===2048;}
  });
  assert.equal(failed,true);
  assert.equal(usage,requests);
  assert.equal(threeDays,prevThreeDays);
  assert.deepEqual(errors,[]);
  console.log('061 '+JSON.stringify({late_response_ignored:true,mutations_reloaded:5,failed_write_kept_cache:true,errors}));
  // 设备页关闭模拟，回执到达前用户已切回 DPI 子页。后台不读，回前台只读一次。
  for (const hidden of [false,true]) {
    await page.evaluate(()=>simSet(true));
    await page.locator('[data-seg="aseg"] [data-v="dpi"]').tap();
    await page.waitForFunction(()=>document.querySelector('#dpi-hist')?.textContent.includes('预览样本') &&
      document.querySelector('#dpi-unk2')?.textContent.includes('preview.invalid'));
    assert.match(await page.locator('#dpi-unk2').textContent(),/包含模拟预览.*preview\.invalid · 模拟/);
    await page.locator('#tabs [data-tab="devices"]').tap();
    let release;
    closing=new Promise(resolve=>{release=resolve;});
    try {
      const sent=page.waitForRequest(req=>new URL(req.url()).pathname==='/api/action');
      await page.locator('#sim-banner [data-act="sim-off"]').tap();
      await sent;
      await page.locator('#tabs [data-tab="stats"]').tap();
      await page.waitForFunction(()=>!enterT && S.page==='stats' && S.aseg==='dpi' &&
        document.querySelector('#dpi-hist')?.textContent.includes('预览样本'));
      if (hidden) await page.evaluate(()=>{
        Object.defineProperty(document,'hidden',{value:true,configurable:true});
        document.dispatchEvent(new Event('visibilitychange'));
      });
      const start=usage;
      release();
      await page.waitForFunction(()=>!api.writeInFlight && S.cfg.sim_enabled===false);
      if (hidden) {
        assert.equal(usage,start);
        await page.evaluate(()=>{delete document.hidden;document.dispatchEvent(new Event('visibilitychange'));});
      }
      await page.waitForFunction(()=>document.querySelector('#dpi-hist')?.textContent.includes('真实样本') &&
        document.querySelector('#dpi-unk2')?.textContent.includes('real.invalid'));
      assert.doesNotMatch(await page.locator('#dpi-hist').textContent(),/预览样本|模拟/);
      assert.doesNotMatch(await page.locator('#dpi-unk2').textContent(),/preview\.invalid|模拟/);
      assert.equal(usage,start+1);
      assert.deepEqual(errors,[]);
      console.log('DPI 子页切换后只显示真实记录',{hidden,reads:usage-start});
    } finally {release();closing=null;}
  }
  await page.context().close();
 } finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
