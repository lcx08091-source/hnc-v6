// 真实触屏 WebUI + 可控 HTTP 回包。所有请求都在浏览器拦截，不监听端口，不执行网络命令。
// node test/js/offline_cleanup.cjs [webroot]。也可用 HNC_TEST_WEBROOT 指向压缩后的同版目录。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { chromium } = require('playwright');
const root = path.resolve(process.argv[2] || process.env.HNC_TEST_WEBROOT || path.join(__dirname,'../../webroot'));
const origin = 'http://offline.invalid';
const mac = i => '02:11:22:33:44:' + i.toString(16).padStart(2,'0');
const [plain, limited, blocked, outside, online, simulated] = [1,2,3,4,5,6].map(mac);
const rev = 'a'.repeat(64), changed = 'b'.repeat(64);
function row(id, extra) {
  return {mac:mac(id),hostname:'目标'+id,hostname_src:'manual',ip:'192.0.2.'+id,last_seen:Math.floor(Date.now()/1000)-20,
    online:false,status:'allowed',cleanup_has_entry:false,...extra};
}
function fixture() {
  return {devices_available:true,rules_available:true,hotspot_active:true,cleanup_revision:rev,devices:[
    row(1),row(2,{limit_enabled:true,down_mbps:5,cleanup_has_entry:true}),row(3,{status:'blocked'}),
    row(4,{hostname:'其他设备'}),row(5,{online:true})]};
}
function receipt(detail={}) {
  return {ok:true,status:'verified',steps:{cleanup:'verified'},detail:JSON.stringify({
    ok:true,hidden:[plain],removed:1,rules_removed:0,kept_with_rules:1,skipped_online:0,protected:1,...detail})};
}
async function test(page) {
  let data, submit, failRead=false;
  const errors=[],writes=[],reads=[];
  page.setDefaultTimeout(8000);
  page.on('pageerror',e=>errors.push(e.message));
  // 记录真实设置的请求定时器，故障用例主动触发回调，无需实等整个限时。
  await page.addInitScript(()=>{
    const schedule=window.setTimeout;
    window.cleanupTimers=[];
    window.setTimeout=function(fn,ms,...args){
      if (ms>=30000 && window.api?.syncBusy==='清理离线设备') {
        window.cleanupTimers.push(ms);
        window.expireCleanup=()=>fn(...args);
      }
      return schedule(fn,ms,...args);
    };
  });
  await page.route('**/*',async route=>{
    const request=route.request(), url=new URL(request.url()),p=url.pathname;
    if (url.origin!==origin) { errors.push(url.origin);return route.abort(); }
    if (request.method()!=='GET') {
      if (p!=='/api/action'||request.method()!=='POST') { errors.push(p);return route.abort(); }
      const body=request.postDataJSON();
      writes.push(body);
      return submit(route,body);
    }
    if (p==='/api/devices') {
      reads.push({write:writes.length,rev:data.cleanup_revision});
      if (failRead) return route.fulfill({status:503,json:{ok:false,error:'devices unavailable'}});
      return route.fulfill({json:data});
    }
    if (p==='/api/live') {
      const summary={hotspot_active:data.hotspot_active,online:data.devices.filter(x=>x.online).length,
        total:data.devices.length,rx_bps:0,tx_bps:0};
      if (url.searchParams.get('devices')==='1') {
        if (failRead) return route.fulfill({status:503,json:{ok:false,error:'devices unavailable'}});
        Object.assign(summary,{devices:data.devices,devices_available:data.devices_available,rules_available:data.rules_available});
      }
      return route.fulfill({json:summary});
    }
    if (p.startsWith('/api/')) return route.fulfill({json:{}});
    const file=path.resolve(root,p==='/'?'index.html':'.'+p);
    return file.startsWith(root+path.sep)&&fs.existsSync(file)&&fs.statSync(file).isFile()?route.fulfill({path:file}):route.abort();
  });
  async function tap(selector) {
    const el=page.locator(selector).first();
    await el.waitFor({state:'attached'});
    await el.evaluate(n=>n.scrollIntoView({block:'center',behavior:'instant'}));
    await el.tap();
  }
  const card = m=>page.locator('#dev-list [data-dev="'+m+'"]');
  async function start(next=fixture()) {
    data=next;failRead=false;submit=route=>route.fulfill({json:receipt()});
    await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
    await page.waitForFunction(()=>window.__hnc6&&window.__hnc6.S.booted&&window.__hnc6.S.devLoaded);
    await page.locator('#q').fill('目标');
    if (!await page.locator('#gops.open').count()) await tap('[data-key="gops"]');
    await page.locator('#gops.open').waitFor();
    await page.evaluate(()=>{
      window.offlineNotices=[];
      new MutationObserver(()=>window.offlineNotices.push(document.querySelector('#toast-t').textContent))
        .observe(document.querySelector('#toast-t'),{childList:true});
    });
  }
  const clean = ()=>tap('#gops [data-act="clean-offline"]');
  const ok = ()=>tap('#cf-ok');
  const notice = async re=>{
    const matched = await page.waitForFunction(r=>window.offlineNotices.find(t=>new RegExp(r).test(t)),re.source);
    return matched.jsonValue();
  };
  const opened = async ()=>{
    await clean();
    await page.locator('#sheet.show #cf-ok').waitFor({state:'visible'});
    await page.waitForFunction(()=>document.querySelector('#sheet.show h3')?.innerText.trim());
    return page.locator('#sheet').innerText();
  };
  await start();
  assert.equal(await card(outside).count(),0);
  const text=await opened();
  console.log('首次确认',text.replaceAll('\n','/'));
  assert.equal(await page.locator('#co-rules').isChecked(),false);
  const post=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/action');
  await ok();await post;
  console.log('首次提交',JSON.stringify(writes[0]));
  assert.deepEqual(writes[0],{action:'cleanup_offline_confirmed',params:{targets:[plain,limited,blocked].join(','),revision:rev,include_rules:'0'}});
  assert.match(text,/3 台/);assert.match(text,/永久删除/);assert.match(text,/备注/);
  console.log(await notice(/隐藏 1 台/));
  assert(reads.some(x=>x.write===1));
  assert.equal(await card(plain).count(),0);
  assert.equal(await card(limited).count(),1);
  assert.equal(await card(blocked).count(),1);
  assert.equal(await page.evaluate(()=>window.__hnc6.S.devices.length),5,'只隐藏本页条目，不改变统计数据');
  await page.locator('#q').fill('');
  assert.equal(await card(outside).count(),1);
  assert.equal(await card(plain).count(),0);
  const refresh=()=>page.evaluate(async()=>{
    // 注入新状态前可能已有一次读取拿走旧快照。先等它完成，再触发本轮读取。
    if (window.deviceRead) await window.deviceRead.promise;
    await window.loadDevices();
    window.renderDevList(false);
  });
  const httpBudget=await page.evaluate(()=>({
    budget:window.syncWriteBudget('cleanup_offline_confirmed',{}),timers:window.cleanupTimers
  }));
  console.log('浏览器预算',httpBudget);
  await refresh();
  assert.equal(await card(plain).count(),0,'无变化的下一次轮询维持隐藏');
  data.devices[0].online=true;
  await refresh();
  assert.deepEqual(await page.evaluate(mac=>{
    const state=window.__hnc6.S;
    return [state.devices.find(d=>d.mac===mac)?.online,!!state.hiddenOffline?.[mac]];
  },plain),[true,false],'采纳新的在线快照并撤销隐藏标记');
  assert.equal(await card(plain).count(),1,'重连后恢复');
  data.devices[0].online=false;
  await refresh();assert.equal(await card(plain).count(),1,'重连后再次离线不能复用标记');
  async function hide() {
    await start();assert.equal(await card(plain).count(),1,'页面重开后正常显示');
    await opened();await ok();await notice(/本页隐藏 1 台/);
    assert.equal(await card(plain).count(),0);
  }
  await hide();
  data.devices[0].app_time_limits=[{app_id:'test.app',minutes:1,used_sec:0}];
  await refresh();assert.equal(await card(plain).count(),1,'新应用控制应恢复显示');
  await hide();
  data.devices[0].cleanup_has_entry=true;
  await refresh();assert.equal(await card(plain).count(),1,'出现新的空规则也应恢复显示');
  await hide();
  console.log('PASS 只隐藏视图，刷新、重连、应用控制、新规则及重开');
  await start();assert.equal(await card(plain).count(),1);
  const doChecked=async()=>{
    await opened();
    await tap('#co-rules');
    assert(await page.locator('#co-rules').isChecked());
    await ok();
  };
  submit=route=>{
    data.cleanup_revision=changed;
    data.devices.splice(1,1);
    return route.fulfill({json:receipt({hidden:[plain,limited],removed:2,rules_removed:1,kept_with_rules:0})});
  };
  await doChecked();console.log(await notice(/删除 1 台的规则/));
  assert.equal(writes.at(-1).params.include_rules,'1');
  assert.equal(await card(plain).count(),0);
  assert.equal(await card(limited).count(),0);
  data.devices.push(row(2));
  await refresh();assert.equal(await card(limited).count(),1,'已消失的设备不能遗留隐藏标记');
  let empty=fixture();
  empty.devices[1]=row(2,{cleanup_has_entry:true});
  await start(empty);
  submit=route=>{
    data.cleanup_revision=changed;
    data.devices[1].cleanup_has_entry=false;
    return route.fulfill({json:receipt({hidden:[plain,limited],removed:2,rules_removed:1,kept_with_rules:0})});
  };
  await doChecked();await notice(/本页隐藏 2 台.*删除 1 台的规则/);
  assert.equal(await card(limited).count(),0,'空规则行按 cleanup_has_entry 判断');
  console.log('PASS 勾选、规则消失后重现、空白规则行');
  const noPost=async(reason,noticeRE,change,confirm=false)=>{
    const n=writes.length;
    await start();
    if (confirm) await opened();
    change();
    if (confirm) await ok();else await clean();
    console.log('PASS',reason,await notice(noticeRE));
    assert.equal(writes.length,n,reason+' 不得提交');
    assert.equal(await page.locator('#sheet.show #cf-ok').count(),0);
  };
  await noPost('旧版接口',/不支持安全清理/,()=>delete data.cleanup_revision);
  await noPost('回退至旧版',/不支持安全清理/,()=>delete data.cleanup_revision,true);
  await noPost('缺少设备记录标记',/快照不完整/,()=>delete data.devices[1].cleanup_has_entry);
  await noPost('确认期间版本变化',/已变化/,()=>data.cleanup_revision=changed,true);
  await noPost('确认期间上线',/已变化/,()=>data.devices[0].online=true,true);
  await noPost('过旧设备快照',/未提交/,()=>data.rules_available=false,true);
  await start();
  const once=writes.length;
  await opened();await tap('#sheet.show [data-close]');
  await page.locator('#sheet.show').waitFor({state:'hidden'});
  assert.equal(writes.length,once,'取消不会写入');
  let release;
  const gate=new Promise(resolve=>{release=resolve;});
  submit=async route=>{await gate;return route.fulfill({json:receipt()});};
  await opened();await ok();
  await page.waitForFunction(()=>window.api.syncBusy==='清理离线设备');
  try {
    await clean();await notice(/正在核对/);
    assert.equal(writes.length,once+1,'重复点击不可发送第二个动作');
  } finally { release(); }
  await notice(/本页隐藏 1 台/);
  assert.equal(writes.length,once+1);
  console.log('PASS 取消和正在提交时再次点击');
  const noRules=fixture();
  noRules.hotspot_active=false;
  noRules.devices[4].online=false;
  await start(noRules);
  assert.match(await opened(),/需开启热点/);
  assert(await page.locator('#co-rules').isDisabled());
  const sim=fixture();
  sim.sim_active=true;
  sim.devices.push(row(6,{sim:true}));
  await start(sim);
  assert.match(await opened(),/3 台非模拟/);
  assert(await page.locator('#co-rules').isDisabled());
  await ok();await notice(/本页隐藏 1 台/);
  assert.equal(writes.at(-1).params.include_rules,'0');
  assert(!writes.at(-1).params.targets.includes(simulated));
  assert.equal(await card(simulated).count(),1);
  console.log('PASS 热点关闭和模拟禁止删规则，模拟设备不参与');
  await start();
  await opened();await tap('#co-rules');
  const preOff=writes.length;
  data.hotspot_active=false;
  data.devices[4].online=false;
  await ok();await notice(/未提交/);
  assert.equal(writes.length,preOff,'确认期间禁用热点');
  const unexpected=async(label,post,{checked=false,pattern=/本页未隐藏/}={})=>{
    await start();submit=post;
    const n=writes.length;
    if (checked) await doChecked(); else {await opened();await ok();}
    const msg=await notice(pattern);
    assert.equal(writes.length,n+1,label+' 恰好一次写');
    assert(reads.some(x=>x.write===n+1),label+' 必须重新读取');
    assert.equal(await card(plain).count(),1,label+' 禁止误隐藏');
    assert(!await page.evaluate(()=>window.offlineNotices.some(x=>/本页隐藏 \d+ 台/.test(x))),label+' 不得报成功');
    console.log('PASS',label,msg);
  };
  await unexpected('部分完成',route=>{
    data.cleanup_revision=changed;data.devices[1]=row(2);
    return route.fulfill({status:500,json:{ok:false,status:'partial',error:'cleanup incomplete',detail:'已处理 4 台，请核对剩余规则'}});
  },{checked:true,pattern:/部分操作.*4 台/});
  assert.equal(await page.evaluate(()=>window.__hnc6.S.devices.find(d=>d.name==='目标2').limitOn),false,'部分完成后须刷新规则');
  await unexpected('提交时回退到旧后端',route=>route.fulfill({status:400,json:{ok:false,error:'unknown action'}}),{pattern:/本页未隐藏.*不支持安全清理/});
  assert.equal(writes.at(-1).action,'cleanup_offline_confirmed','禁止回退到会忽略目标的旧清理动作');
  await unexpected('网络断开',route=>route.abort('connectionreset'));
  await unexpected('浏览器等待超时',async route=>{
    await page.evaluate(()=>window.expireCleanup());
    await route.abort('timedout');
  },{checked:true,pattern:/清理结果未核实.*本页未隐藏.*请求超时/});
  await unexpected('读回不可用',route=>{failRead=true;return route.fulfill({json:receipt()});});
  await unexpected('确认后设备重新上线',route=>{data.devices[0].online=true;return route.fulfill({json:receipt()});});
  await unexpected('已添加保护策略',route=>{data.devices[0].status='blocked';return route.fulfill({json:receipt()});});
  await unexpected('删除规则但版本未刷新',route=>route.fulfill({json:receipt({hidden:[plain,limited],removed:2,rules_removed:1,kept_with_rules:0})}),{checked:true});
  await unexpected('版本已刷新但规则仍在',route=>{
    data.cleanup_revision=changed;return route.fulfill({json:receipt({hidden:[plain,limited],removed:2,rules_removed:1,kept_with_rules:0})});
  },{checked:true});
  for (const [label,json] of [
    ['旧回复',{ok:true,detail:receipt().detail}],
    ['动作未核验',{...receipt(),steps:{cleanup:'applied'}}],
    ['缺少内部成功',receipt({ok:false})],
    ['重复目标',receipt({hidden:[plain,plain],removed:2,protected:0})],
    ['非本次目标',receipt({hidden:[outside]})],
    ['条目数不等',receipt({removed:2,protected:0})],
    ['分类数不等',receipt({protected:0})],
    ['未授权删除规则',receipt({rules_removed:1,hidden:[limited]})],
    ['未授权隐藏规则设备',receipt({hidden:[limited]})]
  ]) await unexpected(label,route=>route.fulfill({json}));
  await unexpected('离开后返回旧页',async route=>{
    await page.evaluate(()=>{window.go('stats');window.go('devices');});
    await route.fulfill({json:receipt()});
  });
  const n=writes.length;
  const crowded=fixture();
  crowded.devices=Array.from({length:129},(_,i)=>row(i+1));
  await start(crowded);await clean();await notice(/最多清理 128 台/);
  assert.equal(writes.length,n,'超限不能静默截断');
  console.log('PASS 129 台拒绝截断');
  // 从同一确认页走真实管理器桥接代码，只替换 Android 注入的 exec，绝不运行命令。
  for(const timeout of [false,true]){
    await start();
    await opened();
    await tap('#co-rules');
    const count=writes.length;
    await page.evaluate(({before,after,timeout})=>{
      const trace=window.cleanupBridge={posts:[],readback:0};
      window.ksu={exec(cmd,cb){
        const done=(rc,out,err='')=>queueMicrotask(()=>window[cb](rc,out,err));
        const respond=(data,status=200)=>done(0,JSON.stringify(data)+'\n__HNC_HTTP__'+status);
        if (cmd.startsWith('printf ')) return done(0,'HNC_A\nHNC_B\n');
        if (cmd.startsWith('cat ')) return done(0,'a'.repeat(64));
        if (cmd.includes('/api/action')) {
          trace.posts.push({
            maxTime:Number(cmd.match(/--max-time (\d+)/)?.[1]),
            confirmed:cmd.includes('"action":"cleanup_offline_confirmed"')&&cmd.includes('"include_rules":"1"')
          });
          if (timeout) return done(28,'','timeout');
          return respond({ok:false,status:'partial',steps:{cleanup:'partial'},error:'cleanup incomplete',
            detail:'已核实撤销 1 条规则，本批处理超时，请刷新核对'},500);
        }
        if (cmd.includes('/api/devices')) {
          if (trace.posts.length) trace.readback++;
          return respond(trace.posts.length && !timeout ? after : before);
        }
        return respond({});
      }};
      window.KSU=true;
    },{before:data,after:{...data,cleanup_revision:changed,devices:data.devices.map((d,i)=>i===1?row(2):d)},timeout});
    await ok();
    const msg=await notice(timeout?/清理结果未核实.*本页未隐藏.*超时/:/部分操作.*本页未隐藏.*已核实撤销 1 条规则.*超时/);
    const bridge=await page.evaluate(()=>({...window.cleanupBridge,timers:window.cleanupTimers,
      limited:window.__hnc6.S.devices.find(d=>d.name==='目标2').limitOn}));
    console.log('管理器预算',msg,JSON.stringify(bridge));
    assert.equal(writes.length,count,'桥接不得回退重发 HTTP');
    assert.equal(bridge.posts.length,1,'超时和部分完成均不得重放删除');
    assert.ok(bridge.readback>0);
    assert.equal(bridge.limited,timeout,'按提交后重新读取的设备配置展示');
    assert.equal(await card(plain).count(),1);
    assert.equal(await card(limited).count(),1);
    assert.deepEqual(bridge.posts,[{maxTime:95,confirmed:true}]);
    assert.deepEqual(bridge.timers,[100000]);
  }
  assert.deepEqual(httpBudget,{budget:{label:'清理离线设备',maxTime:95,timeout:98000},timers:[98000]});
  assert.deepEqual(errors,[]);
  console.log('PASS cleanup device view');
}
(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH||undefined});
  try{ await test(await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,reducedMotion:'reduce',locale:'zh-CN'})); }
  finally{ await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
