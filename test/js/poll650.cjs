// node test/js/poll650.cjs [webroot]
// 使用离线浏览器拦截读请求，在真实页面上控制响应次序和时钟。流量验收独立执行。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser) {
  let index = 3;
  const live = {hotspot_active:true,hotspot_iface:'ap0',hotspot_ip:'192.0.2.1',hotspot_state_available:true,
    rx_bps:120,tx_bps:0,online:1,devices_sig:'one'};
  const client = {mac:'02:00:00:00:00:01',ip:'192.0.2.11',online:true,hostname:'Tablet',tx_bps:0,rx_bps:120};
  const {page,origin,calls,errors} = await panel(browser,'devices',async url => {
    const reading = {...live,hotspot_ifindex:index};
    switch (url.pathname) {
      case '/api/vector_sync': return {json:{seq:1,healthy:true,live:reading}};
      case '/api/devices': return {json:{...reading,devices:[client]}};
      case '/api/capabilities': return {json:{available:true,capabilities:{schema:2,generated_at:Math.floor(Date.now()/1000),
        probe_iface:'ap0',probe_ifindex:index,probe_complete:true,tc_htb:true,qdisc_probe:'done',qdisc_lowlat_chosen:'fq'},
        qdisc_caps:{available:['fq'],chosen:'fq'}}};
      case '/api/offload_status': return {json:{active:false,detail:'IDLE',sample_available:true}};
      case '/api/dpi_state': {
        const now = Math.floor(Date.now()/1000);
        return {json:{available:true,capture_status:'idle',state:{generated_at:now,capture_checked_at:now,
          self:{enabled:true,last_attrib_tick:now,observed_at:now,attribution_status:'active',apps_by_uid:{}}}}};
      }
      case '/api/self/studio': return {json:{ok:true,capture:{capture_requested:true,enabled:true}}};
    }
  });
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(()=>{
      if (!S.booted || booting || !S.devLoaded || pollBusy || tickN < 1) return false;
      clearTimeout(pollT); stopSlowPolls(); stopSSE(); return true;
    });
    await page.evaluate(({live,client})=>{
      window.checkResult = (ok,msg)=>{if(!ok) throw Error(msg);};
      window.schedulePoll=window.startSSE=()=>{};
      window.setHidden = hide=>{
        if (hide) Object.defineProperty(document,'hidden',{value:true,configurable:true});
        else delete document.hidden;
        document.dispatchEvent(new Event('visibilitychange'));
      };
      checkResult(S.hotspot.ifindex===3 && qdChosen()==='fq','启动读取接口索引和旧版无编号队列');
      const q=S.qcaps;
      S.qcaps={...q,probe_id:'other'};
      checkResult(qdChosen()==='','队列文件单边编号不可混用');
      S.qcaps=q;
      const frame = (seq,up,time)=>({seq,core_uptime_sec:up,healthy:true,generated_at:time,live:{...live}});
      const n=S.spark.length;
      for(let i=0;i<10;i++) applyVectorSyncPayload(frame(2,200,100));
      checkResult(S.spark.length===n+1 && S.sparkTx.length===n+1,'同一序号只追加一次，零上行也是一次');
      applyVectorSyncPayload(frame(2,1,101));
      checkResult(S.spark.length===n+2,'重启后相同序号的新帧也要显示');
      applyLive({...live}); applyLive({...live,hotspot_ifindex:0});
      checkResult(S.spark.length===n+4 && S.hotspot.ifindex===3,'旧实时接口独立采样，缺字段不误判切网');
      S.open[client.mac]=true;renderDevList(false);
      const address = ip=>$('#dev-list').textContent.includes('192.0.2.'+ip);
      checkResult(address(11),'初始地址');
      setHidden(true);
      applyDevices({...live,devices:[{...client,ip:'192.0.2.12'}]});
      checkResult(address(11) && S.renderedDeviceShape!==shapeOf(true),'后台仅更新内存');
      setHidden(false);stopSlowPolls();
      checkResult(address(12) && !address(11) && !burstUntil,'回前台立即核对实际绘制地址');
      applyDevices({...live,devices:[{...client,mac:'02:00:00:00:00:02'}]});
      go('apps'); go('devices');
      checkResult(!$('#dev-list [data-dev="'+client.mac+'"]') && $('#dev-list [data-dev="02:00:00:00:00:02"]'),'离页前未绘制的 MAC 变化');
      clearTimeout(enterT);enterT=0;
    },{live,client});
    console.log('PASS 曲线采样去重、零值、旧接口、后台地址变化和快速切页');
    for (index of [4,5,6]) {
      const prior=calls.filter(p=>p==='/api/capabilities').length;
      await page.evaluate(async({index,live,client})=>{
        const cached={healthy:true,seq:index,generated_at:100+index,live:{...live,hotspot_ifindex:index-1}};
        applyVectorSyncPayload(cached,statusReader());
        const old={...S.caps}, reader=statusReader(), before=S.hotspotRev||0;
        const get=api.get;
        let release;
        api.get = path=>new Promise(resolve=>{release=()=>resolve({available:true,capabilities:old});});
        const pending=loadCaps();api.get=get;
        S.conn[client.mac]={ip:client.ip};
        const next={...live,hotspot_ifindex:index};
        if(index===4) applyLive(next);
        else if(index===5) applyDevices({...next,devices:[client]});
        else {
          applyVectorSyncPayload({healthy:true,seq:index+1,generated_at:101+index,live:next,capabilities:old,
            offload_status:{detail:'ACTIVE',active:true,offload_guard:{iface:'ap0',ifindex:index-1}}},statusReader());
          checkResult(!S.offload.active,'新汇总携带上个接口转发证据时不沿用');
        }
        checkResult(S.hotspotRev===before+1 && S.hotspot.ifindex===index && !S.conn[client.mac],'同名同地址刚重开应清理连接');
        checkResult(S.spark.length===(index===5?0:1) && cap('tc_htb')===undefined && !qdChosen(),'旧能力和速率必须失效');
        const stale=applyVectorSyncPayload({live:{...live,hotspot_ifindex:index-1},capabilities:old},reader);
        checkResult(stale.stale && S.hotspot.ifindex===index,'迟到的聚合响应不能切回旧接口');
        const replay=applyVectorSyncPayload(cached,statusReader());
        checkResult(replay.stale && S.hotspot.ifindex===index,'较晚发起的请求命中同一旧缓存，不切回旧接口');
        release();await pending;
        checkResult(S.caps.probe_ifindex!==index-1,'迟到的独立能力请求不能覆盖新代次');
      },{index,live,client});
      await page.waitForFunction(index=>cap('probe_ifindex')===index && qdChosen()==='fq',index);
      assert.equal(calls.filter(p=>p==='/api/capabilities').length,prior+1);
      await page.evaluate(async index=>{
        if(S.devicesStale) await loadDevices();
        checkResult(!S.devicesStale,'完整名册恢复后才允许核验在线设备');
        const c=S.caps;
        const previous={...c,probe_ifindex:index-1};
        applyVectorSyncPayload({capabilities:previous,offload_status:{detail:'ACTIVE',active:true,
          offload_guard:{iface:'ap0',ifindex:index-1}}},statusReader());
        checkResult(cap('tc_htb')===true && qdChosen()==='fq' && !S.offload.active,'缓存中旧接口的能力不能覆盖已补读的正确结果');
        S.caps={...c,probe_ifindex:index-1};
        checkResult(cap('tc_htb')===undefined && !qdChosen(),'旧接口编号不算当前能力');
        S.caps=c;
      },index);
    }
    console.log('PASS 汇总或完整列表先发现同名同 IP 重开，仅重读一次，迟到回包不复活旧能力');
    await page.evaluate(()=>go('apps'));
    await page.waitForFunction(()=>reportsReady && !enterT && S.self && !appsRead && !dpiRead);
    const before=calls.length;
    await page.evaluate(async()=>{
      const intervals=window.setInterval, clear=window.clearInterval;
      let tick;
      window.setInterval=(fn,ms)=>{if(ms===5000){tick=fn;return -1;}return intervals(fn,ms);};
      window.clearInterval=id=>{if(id===-1)tick=null;else clear(id);};
      startSlowPolls();
      checkResult(!!tick,'应注册 5 秒维护');
      S.refreshMode='powersave';await tick();
      S.refreshMode='balanced';S.self.enabled=false;S.studio.capture.capture_requested=false;await tick();
      S.studio.capture.capture_requested=true;
      api.writeInFlight++;await tick();api.writeInFlight--;
      S.page='devices';await tick();
      S.page='stats';S.aseg='stats';await tick();
      S.page='apps';
      const paint=window.paintAppsObservation;
      let paints=0;
      window.paintAppsObservation=()=>{paints++;paint();};
      await Promise.all([tick(),tick(),tick()]);
      checkResult(paints===1 && selfAttribution().status==='active','三次重叠回调只刷新一次应用观测');
      const pending=tick();
      S.page='stats';S.aseg='dpi';
      await pending;
      checkResult(paints===1,'切页后不再绘制旧页');
      const dpi=window.paintDpi, updates=[];
      window.paintDpi=only=>updates.push(only);
      await tick();
      checkResult(updates.length===1 && updates[0]===true,'只更新 DPI 观测');
      window.paintDpi=dpi;
      S.page='apps';
      const delayed=tick();
      stopSlowPolls();
      await delayed;
      checkResult(!tick && paints===1,'停表后旧回调不再绘制');
      window.setInterval=intervals;window.clearInterval=clear;
      const now=Math.floor(Date.now()/1000);
      S.studio=null;
      ingestDpiState({available:true,capture_status:'stale',state:{generated_at:now,capture_checked_at:now,self:{enabled:false}}});
      S.appsPainted=observationKey();S.dpiReadAt=Date.now()-91000;
      refreshObservationAge();refreshObservationAge();
      checkResult(paints===2 && !dpiObservation().usable,'状态字未变时，90 秒失效仍须刷新一次');
    });
    assert.deepEqual(calls.slice(before).filter(p=>p.startsWith('/api/')),Array(4).fill('/api/dpi_state'));
    console.log('PASS 前台采样只补轻量快照，避免重复、跨页、停表后重绘，90 秒过期单独生效');
    await page.evaluate(()=>go('vector'));
    await page.waitForFunction(()=>vectorReady && !enterT);
    await page.evaluate(()=>{
      const text=extra=>{
        v6ApplyThermoData({enabled:true,bat_available:true,temp_c:48,effective_stage:1,...extra},true);
        const div=document.createElement('div');
        div.innerHTML=v6RenderThermoCardHtml();
        return div.textContent;
      };
      const current=text({is_charging:true,vector_express_active:true});
      checkResult(current.includes('充电中') && current.includes('护航中') && !/不限速|本次免于/.test(current),'充电和护航不能承诺不限速');
      const exempt=text({raw_thermal_stage:2,stage2_exempt:true});
      checkResult(exempt.includes('本次免于二阶温控，其他限速仍生效') && !/充电中|护航中/.test(exempt),'按当次豁免回执说明范围');
      checkResult(!text({stage2_exempt:true}).includes('本次免于'),'缺原始二阶状态不沿用旧豁免');
      checkResult(!text({raw_thermal_stage:2,effective_stage:2,stage2_exempt:true}).includes('本次免于'),'相互矛盾的回执不显示豁免');
      const pending=text({enabled:false,effective_stage:0,thermo_apply_pending:true,thermo_release_pending:true});
      checkResult(/解除.*重试/.test(pending) && !pending.includes('已关闭'),'关闭已保存而根类未解除时明确提示重试');
      checkResult(text({thermo_suppressed:true}).includes('撤销期间'),'规则撤销期应说明暂停温控限速');
      checkResult(!/重试|撤销期间/.test(text({})),'恢复后撤下过期的重试与暂停说明');
    });
    console.log('PASS 二阶温控豁免范围与充电、护航状态分别显示');
    const thermal='**/api/v6/thermo';
    await page.route(thermal,route=>{
      const post=route.request().method()==='POST';
      return route.fulfill({status:post?503:200,json:{ok:!post,status:'partial',config_saved:true,
        enabled:false,thermo_apply_pending:true,thermo_release_pending:true,effective_stage:0,temp_c:48}});
    });
    await page.evaluate(async()=>{
      await v6PostThermo({enabled:false},null,'已关闭');
      checkResult(/配置已保存.*解除.*重试/.test($('#toast-t').textContent) && !V6._committed.thermo.enabled,
        '关闭配置已保存而解除失败时，提示部分生效并保留最新配置');
    });
    await page.unroute(thermal);
    console.log('PASS 温控保存与队列解除分别显示，撤销和重试状态可更新');
    await page.evaluate(()=>{
      V6.subtab='host';V6.host.mode='traffic';
      v6RefreshActiveSubviewDom();
      const sub=$('#v6-subview-mount');
      const thumbs=()=>$$('.seg .thumb',sub).map(el=>[el.style.width,el.style.transform,el._lx]);
      const saved=thumbs();
      checkResult(saved.length===3 && saved.every(([,tf])=>tf),'后台耗流的三个滑块应已定位');
      const prop=Object.getOwnPropertyDescriptor(HTMLElement.prototype,'offsetWidth');
      let layouts=0;
      Object.defineProperty(HTMLElement.prototype,'offsetWidth',{configurable:true,get(){
        if(this===sub || (sub.contains(this) && this.classList.contains('thumb'))) layouts++;
        return prop.get.call(this);
      }});
      try {v6RefreshActiveSubviewDom();}
      finally {Object.defineProperty(HTMLElement.prototype,'offsetWidth',prop);}
      checkResult(layouts===1 && JSON.stringify(thumbs())===JSON.stringify(saved),'三个滑块只提交一次布局，坐标不变');
      go('devices');
      const mac=S.devices[0].mac;
      Object.assign(V6.express,{enabled:true,active:true,configKnown:true,readAt:Date.now(),
        dataplane_status:'verified',dataplane_mode:'full',escorted_macs:[mac]});
      renderDevList(false);
      const verified=()=>$('#dev-list').textContent.includes('双向规则已核验');
      checkResult(verified(),'护航有效时有执行标识');
      setHidden(true);V6.express.readAt-=31000;
      checkResult(verified() && S.renderedDeviceShape!==shapeOf(true),'后台期间只让证据自然到期');
      setHidden(false);stopSlowPolls();
      checkResult(!verified() && S.renderedDeviceShape===shapeOf(true),'恢复时撤下旧护航标识');
      setHidden(true);
      V6.express.readAt=V6.leash.readAt=Date.now();
      applyLive({...S.live,hotspot_ifindex:S.hotspot.ifindex+1});
      checkResult(!V6.express.readAt && !V6.leash.readAt,'同名热点重开立即撤下上次护航和共享限速证据');
    });
    assert.deepEqual(errors,[]);
    console.log('PASS 护航分段滑块批量布局与 30 秒证据到期');
  } finally {await page.context().close();}
}
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {await check(browser);} finally {await browser.close();}
})().catch(e=>{console.error(e);process.exitCode=1;});
