// 用真实延迟加载脚本和受控回执，逐一验证当前页面仍然拥有操作结果。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

function gate() {
  let release, mark;
  const delay = new Promise(done => { release = done; });
  const started = new Promise(done => { mark = done; });
  return {
    get started() {
      const timeout = new Promise((_,reject) => {
        setTimeout(() => reject(new Error('预期请求没有发出')),10000).unref();
      });
      return Promise.race([started,timeout]);
    },
    release,
    hold() { mark(); return delay; }
  };
}

async function check(browser, first, intercept, verify) {
  const {page, errors, origin} = await panel(browser, first, intercept, 'standard');
  try {
    await page.addInitScript(() => {
      localStorage.setItem('hnc6.set_lv','all');
      Object.defineProperty(navigator, 'clipboard', {value:{writeText:async text => { window.lastCopy = text; }}});
    });
    await page.goto(origin + '/');
    await page.waitForFunction(() => S.booted && S.connected && !booting);
    await verify(page, selector => page.locator(selector).first().tap());
    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
}

async function deviceActions(browser, layout) {
  const writes=[], fusion=layout==='fusion';
  let reads=0;
  const {page:p,errors,origin}=await panel(browser,'devices',async (url,req)=>{
    if(url.pathname==='/api/health') return {json:{rollback:{rolled:true,record_id:'cold',action:'recorded_only'}}};
    if(url.pathname==='/api/config') return ++reads===1
      ? {status:503,json:{error:'暂不可读'}}
      : {json:{remote_enabled:false,hotspot_autostart:false,whitelist_mode:true,global_shaper_enabled:false}};
    if(url.pathname==='/api/action') {
      writes.push(req.postDataJSON().action);
      return fusion ? {status:503,json:{error:'暂不能生成诊断包'}}
        : {json:{ok:true,detail:JSON.stringify({name:'test.tar.gz'})}};
    }
    if(url.pathname==='/api/exports/test.tar.gz')return {body:'offline fixture',contentType:'application/octet-stream'};
  },layout);
  const tap=selector=>p.locator(selector).tap();
  try {
    await p.goto(origin+'/');
    await p.waitForFunction(()=>S.booted&&S.connected&&!booting&&S.cfgError);
    assert.equal(await p.evaluate(()=>!!window.HNCSettingsPanel),false);
    const download=fusion?null:p.waitForEvent('download');
    await tap('#rollback-banner [data-act=debug-bundle]');
    if(download)assert.equal((await download).suggestedFilename(),'test.tar.gz');
    else await p.waitForFunction(()=>$('#toast-t').textContent.includes('暂不能生成诊断包'));
    await tap('#rollback-banner button:last-child');
    await tap(fusion?'#roster-more':'#p-devices [data-key=gops]');
    await tap('[data-act=cfg-retry]');
    assert.deepEqual(errors,[]);
    await p.waitForFunction(()=>!S.cfgError&&S.cfg.whitelist_mode===true);
    if(fusion)await tap('#roster-more');
    assert.equal(await p.locator('[data-act=wl-mode]').getAttribute('aria-checked'),'true');
    assert.equal(reads,2);
    assert.deepEqual(writes,['debug_bundle']);
    assert.equal(await p.evaluate(()=>!!window.HNCSettingsPanel),false);
    assert.deepEqual(errors,[]);
    console.log('PASS 冷启动回滚诊断与白名单重读',layout);
  } finally {await p.context().close();}
}

async function addSimulation(browser) {
  const names=[], stored=[];
  let fail=false, wait=gate();
  await check(browser,'settings',async (url,req)=>{
    if(url.pathname==='/api/sim') return {json:{ok:true,enabled:false,
      devices:stored.map((name,i)=>({mac:'02:5e:00:00:00:0'+i,name,type:'phone'}))}};
    if(url.pathname==='/api/app_limits')return {json:{ok:true,items:[]}};
    if(url.pathname==='/api/action') {
      const {action,params}=req.postDataJSON();
      assert.equal(action,'sim_device_add');
      names.push(params.name);
      await wait.hold();
      if(fail)return {status:503,json:{error:'写入未完成'}};
      stored.push(params.name);
      return {json:{ok:true,detail:JSON.stringify({name:params.name})}};
    }
  },async(p,tap)=>{
    await p.waitForFunction(()=>window.HNCSettingsPanel&&S.sim);
    if(!await p.locator('[data-foldkey=scard-about].open').count())await tap('[data-key=scard-about]');
    const add='[data-act=sim-add]';
    await tap(add);
    await p.fill('#sd-name','第一台');
    await tap('#sd-ok');
    await wait.started;
    await p.locator('#sd-ok').evaluate(button=>button.click());
    await tap('#sheet [data-close]');
    await tap(add);
    await p.fill('#sd-name','下一台');
    wait.release();
    await p.evaluate(()=>api._q);
    await p.waitForFunction(()=>S.sim.devices.length>0);
    const snapshot=await p.evaluate(()=>({open:!!$('#sheet.show #sd-name'),draft:$('#sd-name')?.value}));
    assert.deepEqual({names,...snapshot},{names:['第一台'],open:true,draft:'下一台'});
    fail=true;
    await tap('#sd-ok');
    await p.waitForFunction(()=>$('#toast-t').textContent.includes('写入未完成')&&!$('#sd-ok').disabled);
    assert.equal(await p.inputValue('#sheet.show #sd-name'),'下一台');
    fail=false;
    wait=gate();
    await tap('#sd-ok');
    await wait.started;
    await p.fill('#sd-name','后来的草稿');
    wait.release();
    await p.waitForFunction(()=>S.sim.devices.length===2);
    assert.equal(await p.locator('#sheet.show #sd-name').isVisible(),true,'提交后再编辑的草稿不能丢');
    assert.equal(await p.inputValue('#sd-name'),'后来的草稿');
    await tap('#sd-ok');
    await p.waitForFunction(()=>!$('#sheet.show')&&S.sim.devices.length===3);
    assert.deepEqual(names,['第一台','下一台','下一台','后来的草稿']);
    assert.deepEqual(stored,['第一台','下一台','后来的草稿']);
    console.log('PASS 模拟设备连点只发一次，旧回执保留重开的草稿，失败可重试');
  });
}

async function legacyControls(browser) {
  const row={mac:'02:00:00:00:21:43',ip:'192.0.2.21',iface:'ap0',online:true};
  const live={hotspot_active:true,hotspot_state_available:true,hotspot_iface:'ap0',hotspot_ifindex:4,
    hotspot_ip:'192.0.2.1',online:1,total:1,devices_available:true,rules_available:true,devices_sig:'a'.repeat(40)};
  let available=false, pending=false, reads=0;
  await check(browser,'devices',async url=>{
    if(url.pathname==='/api/vector_sync')return {status:404,json:{error:'unsupported'}};
    if(url.pathname==='/api/live')return {json:url.searchParams.has('devices')?{...live,devices:[row]}:live};
    if(url.pathname==='/api/devices') {
      reads++;
      return {json:{...live,devices:[row],app_controls_available:available,app_controls_sync_pending:pending}};
    }
    if(url.pathname==='/api/app_limits')return {json:{ok:true,items:[]}};
  },async(p,tap)=>{
    await p.waitForFunction(()=>!pollBusy);
    await p.evaluate(()=>{clearTimeout(pollT);S.refreshMode='realtime';});
    const poll=async()=>{
      await p.evaluate(()=>{clearTimeout(pollT);pollOnce();});
      await p.waitForFunction(()=>!pollBusy);
      await p.evaluate(()=>clearTimeout(pollT));
    };
    const category=p.locator('[data-foldkey^="cb-"]').first();
    if(!await p.locator('[data-seg=dev-tab]').first().isVisible())await tap('[data-act=toggle-dev]');
    await tap('[data-seg=dev-tab] [data-v=quota]');
    let time=Date.now();
    await p.clock.setFixedTime(new Date(time));
    for(const status of ['未封锁','配置未确认','防火墙待同步']){
      available=status!=='配置未确认';
      pending=status==='防火墙待同步';
      await p.evaluate(()=>globalRefresh());
      assert.match(await category.innerText(),new RegExp(status));
      const before=reads;
      await p.clock.setFixedTime(new Date(time+=11000));
      await poll();
      assert.match(await category.innerText(),new RegExp(status));
      assert.equal(reads,before,'逐台速率刷新不能每轮补读完整名册');
      await p.clock.setFixedTime(new Date(time+=11000));
      await poll();
      assert.equal(reads,before+1,'逐台速率刷新不能推迟 20 秒的整表回读');
    }
    console.log('PASS 旧后端逐台速率刷新保留不可读、待同步和正常管控状态');
  });
}

async function candidates(browser, next, action) {
  const wait = gate();
  let accepted;
  await check(browser, 'apps', async (url, req) => {
    if (url.pathname === '/api/discover') return {json:{ok:true, available:true,
      groups:['a','b'].filter(id => id !== accepted).map(id => ({id, suffixes:[id+'.example.test'],hits:3}))}};
    if (url.pathname === '/api/action') {
      await wait.hold();
      accepted = req.postDataJSON().params.id;
      return {json:{ok:true}};
    }
  }, async (p,tap) => {
    await tap('[data-seg=apps-sub] [data-v=rules]');
    await tap('#disc-entry [data-act=disc-open]');
    await tap('[data-disc=a]');
    await p.fill('#dc-name', '首次提交');
    await tap('[data-act=disc-'+action+']');
    await wait.started;
    await tap('[data-act=disc-back]');
    await tap('[data-disc='+next+']');
    await p.fill('#dc-name','后来的草稿');
    await tap('[data-dcat=video]');
    wait.release();
    await p.waitForFunction(() => !S.disc.groups.some(g => g.id === 'a') && !api.writeInFlight);
    assert.equal(accepted,'a');
    assert.equal(await p.inputValue('#dc-name'),'后来的草稿');
    assert.equal(await p.evaluate(() => S.discForm.cat),'video');
  });
}

async function logs(browser) {
  let hold, fail = false, revision = 1;
  await check(browser,'settings',async url => {
    if (url.pathname !== '/api/logs') return;
    const file=url.searchParams.get('file'), content=file+'-'+revision;
    if (hold) { const wait=hold; hold=null; await wait.hold(); }
    return fail ? {status:503,json:{error:'样本读取失败'}} : {json:{file,content}};
  }, async (p,tap) => {
    await p.locator('#set-q').waitFor();
    for (const section of ['scard-diag','logs']) {
      if (!await p.locator('[data-foldkey="'+section+'"].open').count()) await tap('[data-key="'+section+'"]');
    }
    const contains = text => p.waitForFunction(s => document.querySelector('#logv').textContent.includes(s),text);
    await contains('combined-1');
    for (const file of ['watchdog','service']) {
      const wait=hold=gate();
      if (file==='watchdog') await p.selectOption('#log-file',file);
      else await tap('[data-act=log-refresh]');
      await wait.started;
      revision++;
      if (file==='watchdog') await p.selectOption('#log-file','service');
      else await tap('[data-act=log-refresh]');
      const expected='service.log-'+revision;
      await contains(expected);
      const done=p.waitForResponse(r => new URL(r.url()).pathname==='/api/logs');
      wait.release();
      await (await done).finished();
      await tap('[data-act=log-copy]');
      assert.equal(await p.textContent('#logv'),expected);
      assert.equal(await p.evaluate(() => window.lastCopy),expected);
    }
    fail=true;
    await p.selectOption('#log-file','httpd');
    await contains('样本读取失败');
    await p.evaluate(() => { window.lastCopy=null; });
    await tap('[data-act=log-copy]');
    assert.equal(await p.evaluate(() => window.lastCopy),null);
  });
}

async function keyboard(browser) {
  await check(browser, 'apps', () => {}, async (p,tap) => {
    for (const [n,key] of [[0,'Enter'],[1,'Space']]) {
      const entry=p.locator('.ahero [data-apps-host-jump]').nth(n);
      await entry.press(key);
      await p.waitForFunction(() => S.page==='vector' && vectorReady && !enterT);
      await tap('#tabs [data-tab=apps]');
      await p.waitForFunction(n => document.activeElement === document.querySelectorAll('.ahero [data-apps-host-jump]')[n],n);
    }
  });
}

async function connections(browser, leave) {
  const wait=gate(), mac='02:00:00:11:22:33', ip='192.0.2.33';
  const live={hotspot_active:true,hotspot_state_available:true,hotspot_iface:'ap0',hotspot_ifindex:4,
    hotspot_ip:'192.0.2.1',online:1,total:1,devices_available:true,rules_available:true};
  await check(browser,'devices',async url => {
    switch (url.pathname) {
      case '/js/vector_v6.js': await wait.hold(); break;
      case '/api/live': return {json:live};
      case '/api/devices': return {json:{...live,devices:[{mac,ip,iface:'ap0',online:true}]}};
      case '/api/connections': return {json:{ok:true,mac,readable:true,hotspot_readable:true,
        sampled_at:Math.trunc(Date.now()/1000),blocks:[],total:1,
        conns:[{proto:'tcp',dst:'198.51.100.5',dport:443,sport:10000,name:'test.example.test',up_bps:1}]}};
    }
  },async(p,tap)=>{
    if (!await p.locator('[data-seg=dev-tab]').first().isVisible()) await tap('[data-act=toggle-dev]');
    await tap('[data-seg=dev-tab] [data-v=conn]');
    if (!leave) {
      await tap('[data-act=conns]');
      const row=p.locator('#cn-body [data-cnk]').first();
      assert.equal(await row.evaluate(el=>el.tabIndex),0);
      await row.press('Space');
      await p.locator('#ca-back').press('Enter');
      await p.waitForFunction(()=>document.activeElement.hasAttribute('data-cnk'));
    }
    const selector=(leave?'[data-dev-pane=conn]':'#sheet')+' [data-v6-act=open-scalpel]';
    await tap(selector);
    await tap(selector);
    await wait.started;
    if (leave) await tap('#tabs [data-tab=apps]');
    wait.release();
    await p.waitForFunction(()=>vectorReady);
    if (!leave) await p.locator('#v6-scalpel-drawer.show').waitFor();
    assert.equal(await p.evaluate(()=>V6.scalpel.open ? V6.scalpel.scopeMac : ''),leave?'':mac);
  });
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {
    for (const layout of ['standard','fusion']) await deviceActions(browser, layout);
    await addSimulation(browser);
    await legacyControls(browser);
    await candidates(browser,'a','ignore');
    await candidates(browser,'b','confirm');
    await logs(browser);
    await keyboard(browser);
    await connections(browser,true);
    await connections(browser,false);
  } finally {
    await browser.close();
  }
})().catch(error=>{console.error(error);process.exitCode=1;});
