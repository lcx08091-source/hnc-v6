// ./tools/netns/unit.sh node test/js/report_state.cjs
// 使用真实界面、离线接口和页面虚拟时钟，让旧响应在新操作完成后才到达。
'use strict';
const assert = require('node:assert/strict');
const {chromium}=require('playwright');
const panel=require('./reports_http.cjs');
const Mi=2**20, Gi=2**30, mac='02:00:00:00:19:21';
const live={hotspot_active:false,hotspot_state_available:true,devices_available:true,rules_available:true,online:0,total:0};
async function click(p,selector) {
  await p.waitForFunction(selector=>!!document.querySelector(selector),selector);
  await p.evaluate(selector=>document.querySelector(selector).click(),selector);
}
function gate() {
  let open, ready;
  const promise=new Promise(r=>open=r), seen=new Promise(r=>ready=r);
  return {get seen(){
    let timer;
    return Promise.race([seen,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('未发出请求')),10000);})])
      .finally(()=>clearTimeout(timer));
  },open,wait(){ready();return promise;}};
}
async function setup(browser,first,route,layout) {
  const ui=await panel(browser,first,async(url,req)=>{
    const reply=await route(url.pathname.slice(5),req,url.searchParams);
    if(reply)return reply;
    if(url.pathname==='/api/live')return {json:live};
    if(url.pathname==='/api/vector_sync')return {json:{ok:true,live}};
    if(url.pathname==='/api/app_limits')return {json:{ok:true,items:[]}};
  },layout);
  await ui.page.addInitScript(()=>{
    window.EventSource=class extends EventTarget {
      constructor(){super();queueMicrotask(()=>this.onopen?.());}
      close(){}
    };
  });
  return ui;
}

function report(sim,period) {
  const amount=sim?1.5*Gi:0,used=80*Mi+amount;
  const row={date:'2026-12-31',h:12,cell:used,wifi:0,hotspot:40*Mi+amount,local:40*Mi,local_cell:40*Mi,local_wifi:0};
  return {period,config:{billing_day:1,warn_percent:80},by_day:[row],by_hour:[row],
    totals:{cellular:{total:used},wifi:{total:0},hotspot:{total:row.hotspot},local:{total:row.local}},
    by_sim:[{slot:1,plan_bytes:Gi,cycle_used:used,total:used,hotspot_total:row.hotspot}],
    ...(sim?{sim_included:true,sim_hotspot:{total:amount}}:{})};
}

async function clockReports(browser,layout) {
  let pending=true;
  const {page,origin,errors,calls}=await setup(browser,'stats',async(api,req,q)=>{
    const sample=pending?'上次':'恢复';
    if(api==='phone_usage')return {json:{...report(false,q.get('period')),sources:{clock_pending:pending}}};
    if(api==='app_usage')return {json:{ok:true,history_status:'available',clock_pending:pending,total_down:Mi,total_up:0,
      by_app:[{id:'sample',name:sample+'应用',down:Mi,up:0,active_sec:720}]}};
    if(api==='dpi_unknown')return {json:{ok:true,history_status:'available',clock_pending:pending,total_unknown_bytes:Mi,
      items:[{name_or_ip:pending?'before.invalid':'after.invalid',bytes:Mi}]}};
  },layout);
  const count=()=>['app_usage','dpi_unknown','phone_usage'].map(k=>calls.filter(p=>p==='/api/'+k).length);
  const read=()=>page.evaluate(async()=>{
    await Promise.all([loadAppUsage(1),loadDpiUnk(1),loadPhoneUsage('today')]);
    paintAppsObservation();
  });
  const hit=selector=>click(page,selector);
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(()=>S.booted&&!enterT&&document.querySelector('#st-apps .hbar'));
    await hit('[data-seg=pu-period] [data-v=today]');
    await page.waitForFunction(()=>S.pu.today?.r&&!puRead);
    const bill=await page.evaluate(()=>({
      phone:document.querySelector('[data-seg=pu-period] .on').textContent+$('#pu-body').textContent+($('#pu-body .fd-scrub')?.getAttribute('aria-label')||''),
      apps:$('#st-apps-t').textContent+$('#st-apps').textContent
    }));
    await hit('[data-seg=aseg] [data-v=dpi]');
    await page.waitForFunction(()=>document.querySelector('#dpi-unk2 .unk2')&&document.querySelector('#dpi-hist .hbar'));
    const dpi=await page.evaluate(()=>({
      history:($('#p-stats [data-foldkey=fd-history] .fd-summary')?.textContent||'')+$('[data-seg=hist] .on').textContent+$('#dpi-hist').textContent,
      unknown:$('#dpi-unk2').textContent
    }));
    await hit('#tabs [data-tab=apps]');
    await page.waitForFunction(()=>S.page==='apps'&&!enterT&&!appsRead&&document.querySelector('#apps-sub')?.textContent.includes('上次应用'));
    const apps=await page.locator('#p-apps').textContent();
    pending=false;
    const first=count();
    await read();
    const again=count();
    const restored=await page.locator('#p-apps').textContent();
    await read();
    console.log('校时前后',layout,{bill,dpi,apps,restored,first,again,errors});
    for(const text of [bill.phone,bill.apps,dpi.history,dpi.unknown,apps]) {
      assert.match(text,/系统时间待确认.*上次可信日期/);
      assert.doesNotMatch(text,/今天|今日/);
    }
    for(const text of [bill.apps,dpi.history,apps])assert.match(text,/上次应用.*12/);
    assert.match(dpi.unknown,/1(?:\.0+)? MB.*before\.invalid/);
    assert.deepEqual(again,first.map(n=>n+1),'校时恢复后立即重读');
    assert.deepEqual(count(),again,'可信响应仍复用缓存');
    assert.match(restored,/今日.*恢复应用/);
    assert.doesNotMatch(restored,/待确认，按上次可信日期|上次应用/);
    assert.deepEqual(errors,[]);
  } finally {await page.context().close();}
}

async function charts(page) {
  const result=await page.evaluate(()=>{
    const m=2**20;
    const rows=[
      [40,120,40],[80,80,40],[0,0,72],[0,0,72],[null,null,40]
    ].map(([cell,wifi,hotspot],i)=>({
      h:i,date:'2026-12-0'+(i+1),cell:(i===2?0:i===3?16:80)*m,wifi:i===2||i===3?0:120*m,
      hotspot:hotspot*m, local:i===2||i===3?0:160*m,
      ...(cell==null?{}:{local_cell:cell*m,local_wifi:wifi*m})
    }));
    const old=S.pu,period=S.puPeriod,layout=document.documentElement.dataset.layout,selection=focusChartPick;
    const out=[];
    S.pu={};
    try{
      for(const key of ['today','cycle']) {
        S.puPeriod=key;
        S.pu[key]={r:{by_day:rows,by_hour:rows}};
        const el=document.createElement('section');
        document.body.appendChild(el);
        document.documentElement.dataset.layout='fusion';
        el.innerHTML=puBodyParts().summary;
        const input=el.querySelector('.fd-scrub');
        const chart=rows.map((r,index)=>{
          input.value=String(index);
          input.dispatchEvent(new Event('input',{bubbles:true}));
          return {description:input.getAttribute('aria-valuetext'),legend:[...el.querySelectorAll('.fd-key span:not([hidden])')].map(n=>n.textContent),
            bars:[...el.querySelectorAll('.fd-col.on i')].map(n=>n.style.height)};
        });
        document.documentElement.dataset.layout='standard';
        el.innerHTML=puBodyParts().summary;
        const standard=[...el.querySelectorAll('.stk .c')].map(n=>({label:n.getAttribute('aria-label'),bars:[...n.querySelectorAll('i')].map(x=>x.style.height)}));
        el.remove();
        out.push({key,chart,standard});
      }
    } finally {
      S.pu=old;S.puPeriod=period;document.documentElement.dataset.layout=layout;focusChartPick=selection;
    }
    return out;
  });
  for(const {key,chart,standard} of result) {
    assert.deepEqual(chart.map(r=>r.bars),[['20%','60%','20%'],['40%','40%','20%'],['36%'],['36%'],['80%','20%']]);
    assert.match(chart[0].description,/蜂窝约 40.0 MB.*Wi-Fi 约 120.0 MB/);
    assert.match(chart[1].description,/蜂窝约 80.0 MB.*Wi-Fi 约 80.0 MB/);
    assert.match(chart[2].description,/热点 72.0 MB/);
    assert.match(chart[3].description,/热点 72.0 MB/);
    assert.deepEqual(chart[4].legend,['本机合计 160.0 MB','热点 40.0 MB']);
    assert.doesNotMatch(chart[4].description,/蜂窝|Wi-Fi/);
    assert.deepEqual(standard,chart.map(r=>({label:r.description,bars:r.bars})));
    console.log('PASS 分时读数、图例、读屏与柱高一致',key);
  }
}

async function billing(browser) {
  let sim=true,month=3,holds={};
  const {page,origin,calls,errors}=await setup(browser,'stats',async(api,req,q)=>{
    let json;
    if(api==='config')json={remote_enabled:false,hotspot_autostart:false,whitelist_mode:false,global_shaper_enabled:false,sim_enabled:sim};
    if(api==='sim')json={ok:true,enabled:sim,devices:[]};
    if(api==='action') {
      const body=req.postDataJSON();
      assert.equal(body.action,'sim_set');
      sim=body.params.enabled==='true';
      json={ok:true};
    }
    if(api==='phone_usage')json=report(sim,q.get('period'));
    if(api==='stats')json={ok:true,data_status:'ok',range:q.get('range'),buckets:[{label:'00',rx:month*Gi,tx:0,sampled:true}]};
    if(api==='usage_month')json={ok:true,data_status:'ok',devices:{[mac]:{rx:month*Gi,tx:0}}};
    if(api==='app_usage')json={ok:true,history_status:'available',readable:true,total_down:month*Gi,total_up:0,by_app:[{name:'节目'+month,id:'drama',category:'video',down:month*Gi,up:0}]};
    if(holds[api])await holds[api].wait();
    if(json)return {json};
  });
  const count=k=>calls.filter(p=>p==='/api/'+k).length;
  const tab=async name=>{
    await click(page,'#tabs [data-tab='+name+']');
    await page.waitForFunction(name=>S.page===name&&!enterT,name);
  };
  const ready=n=>page.waitForFunction(n=>document.querySelector('#day-rx')?.textContent.includes(n+'.00')&&
    document.querySelector('#pu-dev-rank .hbar .v')?.textContent.includes(n+'.00')&&
    document.querySelector('#st-apps .hbar .n')?.textContent.includes('节目'+n)&&S.pu.cycle?.r&&!puRead,n);
  const visible=hidden=>page.evaluate(hidden=>{
    Object.defineProperty(document,'hidden',{configurable:true,value:hidden});
    document.dispatchEvent(new Event('visibilitychange'));
  },hidden);
  try {
    await page.clock.install({time:new Date(2026,11,31,23,59,30)});
    await page.goto(origin+'/');
    await page.waitForFunction(()=>S.booted&&S.pu.cycle?.r&&!puRead&&!!document.querySelector('#pu-body .note.warn'));
    assert.match(await page.locator('#pu-body').textContent(),/模拟热点流量 1.50 GB/);
    assert.match(await page.locator('#pu-body .note.warn').textContent(),/模拟预览.*已达套餐上限/);
    await charts(page);
    const old=holds.phone_usage=gate();
    await page.evaluate(()=>{window.oldBill=refreshPU(true);});
    await old.seen;
    holds={};
    await tab('devices');await click(page,'[data-act=sim-off]');
    await page.waitForFunction(()=>S.cfg.sim_enabled===false&&!document.querySelector('#sim-banner'));
    const previous=count('phone_usage');
    await tab('stats');
    await page.waitForFunction(()=>S.pu.cycle?.r&&!S.pu.cycle.r.sim_included&&!puRead);
    assert.equal(count('phone_usage'),previous+1);
    old.open();await page.evaluate(()=>window.oldBill);
    assert.doesNotMatch(await page.locator('#pu-body').textContent(),/模拟预览|已达套餐上限/);
    assert.equal(await page.evaluate(()=>S.pu.cycle.r.totals.hotspot.total),40*Mi);
    console.log('PASS 关闭模拟后立即重读，旧模拟响应无效');
    await ready(3);
    await click(page,'[data-act=pu-sim-edit][data-slot="1"]');
    await click(page,'[data-pu-pre="30"][data-slot="1"]');
    assert.equal(await page.locator('#pu-in-plan-1').inputValue(),'30');
    const gates=holds={stats:gate(),phone_usage:gate(),usage_month:gate()};
    await page.evaluate(()=>{window.oldReads=Promise.all([refreshStats(),refreshPU(true),loadUsage()]);});
    await Promise.all(Object.values(gates).map(g=>g.seen));
    await visible(true);
    holds={};month=1;
    await page.clock.setFixedTime(new Date(2027,0,1,0,0,4));
    const before=count('usage_month');
    await visible(false);await ready(1);
    assert.equal(await page.locator('#pu-in-plan-1').inputValue(),'30');
    assert.equal(count('usage_month'),before+1);
    Object.values(gates).forEach(g=>g.open());
    await page.evaluate(()=>window.oldReads);await ready(1);
    const first=count('usage_month');
    await visible(true);
    // 前台恢复会立即刷新实时状态。先让这一轮完成，再拨快页面时钟，
    // 避免把正在传输的实时请求误设为超时，测到断线重连后的整页重读。
    const session=await page.evaluate(()=>S.dpiSession);
    const foreground=gate();
    holds={live:foreground,vector_sync:foreground};
    await visible(false);
    await foreground.seen;
    holds={};foreground.open();
    await page.waitForFunction(()=>!pollBusy&&S.connected);
    assert.equal(count('usage_month'),first,'数据仍新鲜，不重复读');
    month=2;
    await page.clock.setFixedTime(new Date(2027,0,1,0,5,6));
    await page.clock.fastForward(300100);await ready(2);
    assert.equal(await page.evaluate(()=>S.dpiSession),session,'定时刷新不应触发重连');
    assert.equal(count('usage_month'),first+1);
    month=4;
    await visible(true);await page.clock.setFixedTime(new Date(2027,0,2,0,0,5));await visible(false);await ready(4);
    assert.deepEqual(errors,[]);
    console.log('PASS 跨年、同月跨日、旧账期迟到响应及五分钟刷新');
  } finally {
    Object.values(holds).forEach(g=>g.open());
    await page.context().close();
  }
}

async function editor(browser) {
  const group={id:'one',hits:5,suffixes:['one.test']};
  const rule={id:'video',app:'甲',category:'video',confidence:'user',suffixes:['media.test']};
  const body=name=>JSON.stringify({rules_version:'user',rules:[{...rule,app:name}]});
  const disc={ok:true,groups:[group],ignored:[],user_rules:[]};
  const saved={ok:true,detail:'saved; reload_notification=sent; activation=pending'};
  let delayed,revision=0;
  const {page,origin,errors}=await setup(browser,'apps',async(api,req)=>{
    if(api==='discover')return {json:{...disc,revision:++revision}};
    if(api==='action') {
      const action=req.postDataJSON().action;
      if(action==='discover_ignore'){disc.groups=[];disc.ignored=[group];return {json:{ok:true}};}
      assert.equal(action,'dpi_rules_reset');
      return {json:saved};
    }
    if(api==='dpi_rules') {
      if(req.method()==='POST')return {json:saved};
      const wait=delayed;
      if(wait) {
        await wait.wait();
        if(wait.error)return {status:503,json:{ok:false,error:'过期错误'}};
      }
      return {json:{ok:true,rules:body(wait?'甲':'乙'),source:'test'}};
    }
  });
  const hit=selector=>click(page,selector);
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(()=>S.booted&&S.disc?.groups?.length);
    await hit('[data-seg=apps-sub] [data-v=rules]');
    await hit('#disc-entry [data-act=disc-open]');
    await page.waitForFunction(()=>S.discOpen&&S.disc.revision>=2);
    await hit('[data-disc=one]');await hit('[data-act=disc-ignore]');
    await page.waitForFunction(()=>S.disc.ignored?.length&&!!document.querySelector('[data-act=disc-manage]'));
    await hit('#sheet [data-close]');
    for(const [ignored,added] of [[1,0],[0,1],[1,1],[0,0]]) {
      disc.ignored=ignored?[group]:[];disc.user_rules=added?[rule]:[];
      await hit('#disc-entry [data-act=disc-open]');
      await page.waitForFunction(([n,m])=>S.disc.ignored.length===n&&S.disc.user_rules.length===m,[ignored,added]);
      const btn=page.locator('#disc-body [data-act=disc-manage]');
      assert.equal(await btn.count(),ignored+added?1:0);
      if(ignored+added){
        await hit('#disc-body [data-act=disc-manage]');
        assert.equal(await page.locator('#disc-body [data-unign]').count(),ignored);
        assert.equal(await page.locator('#disc-body [data-urdel]').count(),added);
      }
      await hit('#sheet [data-close]');
    }
    console.log('PASS 最后一项处理后重开管理，覆盖已忽略、已保存和全空');
    if(!await page.locator('[data-foldkey=rules].open').count())await hit('[data-key=rules]');
    const snapshot=()=>page.evaluate(()=>{
      const el=document.querySelector('#rules-text');
      return {draft:el.value,exported:el.dataset.exported,merge:el.dataset.needsMerge,append:el.dataset.mergeImport,
        status:document.querySelector('#rules-out').textContent};
    });
    for(const mode of ['edit','laterGET','save','reset','error','revert']){
      const hold=delayed=gate();
      hold.error=mode==='error';
      await page.evaluate(()=>{window.oldExport=rulesAct('rules-export');});
      await hold.seen;
      delayed=null;
      if(mode==='laterGET')await page.evaluate(()=>rulesAct('rules-export'));
      else {
        const before=await page.locator('#rules-text').inputValue();
        await page.fill('#rules-text',body('新草稿'));
        if(mode==='save'||mode==='reset'){
          await hit('[data-act=rules-'+(mode==='save'?'import':'reset')+']');
          await hit('#cf-ok');
          await page.waitForFunction(()=>/已保存|已删除/.test(document.querySelector('#rules-out').textContent));
        }else{
          if(mode==='revert')await page.fill('#rules-text',before);
          await page.evaluate(()=>{const el=document.querySelector('#rules-text');el.dataset.needsMerge='1';el.dataset.mergeImport='1';});
        }
      }
      const expected=await snapshot();
      hold.open();await page.evaluate(()=>window.oldExport);
      assert.deepEqual(await snapshot(),expected);
      console.log('PASS 旧导出不覆盖',mode);
    }
    assert.deepEqual(errors,[]);
  } catch(e) {
    console.error(errors,await page.evaluate(()=>({disc:S.disc,sel:S.discSel,sheet:document.querySelector('#sheet')?.innerText.slice(0,300)})));
    throw e;
  } finally {
    if(delayed)delayed.open();
    await page.context().close();
  }
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    for(const layout of ['fusion','standard'])await clockReports(browser,layout);
    await billing(browser);await editor(browser);
  }
  finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
