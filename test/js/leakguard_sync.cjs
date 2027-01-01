// node test/js/leakguard_sync.cjs [webroot]
// 真页面、离线响应和可控的流事件。慢读取在收到请求时就冻结数据，按指定次序返回。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

const detail = '/api/leakguard/events', stream = '/api/leakguard/stream';
const privacy = '[data-seg=v6-tab] [data-v=privacy]', escort = '[data-seg=v6-tab] [data-v=escort]';
const refresh = '[data-v6-act=lgd-refresh]';
const live = {hotspot_active:false,online:0,total:0,rx_bps:0,tx_bps:0};
const bulkheads = Object.fromEntries(['dataplane','dpi_shm','android_bridge','storage'].map(name => [name,{healthy:true,wired:true}]));
const event = (i,hits=1) => ({id:'row'+i,ts:1798502400+i,origin:'hotspot',src_ip:'192.0.2.1',
  mac:'02:00:00:11:22:33',dst_host:'sample.example.test',leak_type:'PLAINTEXT',hit_count:hits});
function gate() {
  let start,release;
  const started = new Promise(r => {start=r;}), done = new Promise(r => {release=r;});
  return {started,release,hold:() => { start(); return done; }};
}

async function check(browser,options,test) {
  const opts = {first:'vector',tab:'privacy',rows:[event(1)],revision:1,clear:0,seq:0,...options};
  function head() {
    const hits = opts.rows.reduce((n,row)=>n+row.hit_count,0);
    return {events_epoch:'test',events_revision:opts.revision,clear_seq:opts.clear,window_hits:hits,
      total_hits:opts.total || hits,buffered_events:opts.rows.length,capacity:300};
  }
  const {page,origin,calls,errors}=await panel(browser,opts.first,async (url,request)=>{
    if (url.pathname==='/js/vector_v6.js' && opts.scriptError) return {status:503,body:''};
    if (url.pathname==='/api/vector_sync') {
      if (opts.down) return {status:403,json:{error:'断线'}};
      if (!opts.frozen) opts.seq++;
      return {json:{ok:true,live,healthy:true,bulkheads,seq:opts.seq,generated_at:1798502400+opts.seq,
        extensions:{v6:{leakguard:opts.frozenHead||head(),express:{enabled:true,state:'idle',active:false,dataplane_status:'idle'}}}}};
    }
    if (url.pathname===detail) {
      const data = {ok:true,...head(),events:opts.rows};
      if (opts.block) {
        const b=opts.block;opts.block=null;await b.hold();
        if (b.failed) return {status:503,json:{error:'旧读取失败'}};
      }
      return opts.failed ? {status:503,json:{error:'读取失败'}} : {json:data};
    }
    if (url.pathname==='/api/leakguard/clear') {
      assert.equal(request.method(),'POST');
      opts.rows=[];opts.clear++;opts.revision++;
      return {json:{ok:true,...head()}};
    }
    if (url.pathname==='/api/v6/express') return {json:{enabled:true,state:'idle',active:false,dataplane_status:'idle'}};
  });
  try {
    await page.clock.install({time:new Date('2026-12-27T10:00:00Z')});
    await page.addInitScript(tab=>{
      localStorage.setItem('hnc6.v6_subtab',tab);
      localStorage.setItem('hnc6.style','default');
      localStorage.setItem('hnc6.lg_layout','standard');
      window.sources={};
      window.EventSource=class extends EventTarget {
        constructor(url) {
          super();
          this.path=new URL(url,location.href).pathname;
          window.sources[this.path]=this;
          queueMicrotask(()=>{
            if (window.sources[this.path]!==this) return;
            this.onopen?.();
            this.dispatchEvent(new MessageEvent('ready',{data:'{}'}));
          });
        }
        close(){if (window.sources[this.path]===this) delete window.sources[this.path];}
      };
    },opts.tab);
    const steady=()=>page.waitForFunction(()=>!pollBusy&&!booting&&!enterT&&(!vectorReady||(!v6LeakRead&&!v6CockpitRead)));
    const gets=()=>calls.filter(p=>p===detail).length;
    const rows=()=>page.locator('#lgd-stream-list [data-lgd-id]').evaluateAll(nodes=>nodes.map(n=>[
      n.getAttribute('data-lgd-id'),parseInt(n.querySelector('.lgd-cnt')?.textContent||'1',10)]));
    const badge=()=>page.locator('#lgd-badge').evaluate(n=>n.hidden?'0':n.textContent);
    const tap=sel=>page.locator(sel).first().tap();
    const visibility=hidden=>page.evaluate(v=>{
      if (v) Object.defineProperty(document,'hidden',{value:true,configurable:true});
      else delete document.hidden;
      document.dispatchEvent(new Event('visibilitychange'));
    },hidden);
    const push=(data,type='leak')=>page.evaluate(([url,type,data])=>{
      window.sources[url].dispatchEvent(new MessageEvent(type,{data:JSON.stringify(data)}));
    },[stream,type,data]);
    const tick=async()=>{
      await steady();
      await page.evaluate(()=>{clearTimeout(pollT);pollOnce();});
      await steady();
    };
    await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
    await page.waitForFunction(()=>S.booted&&S.connected&&!booting);
    if (opts.first==='vector') await page.waitForFunction(()=>vectorReady&&V6.lg.sseActive);
    if (!opts.pending) await steady();
    await test({page,opts,rows,badge,gets,steady,tap,push,visibility,tick,head});
    assert.deepEqual(errors,[]);
  } finally {
    if (opts.shared) await page.close();
    else await page.context().close();
  }
}

// 同一个浏览器上下文的两个真实页面共用本地存储。先确认新一页，再让旧页返回。
async function twoTabs(browser) {
  const context=await browser.newContext({offline:true,hasTouch:true,serviceWorkers:'block',reducedMotion:'reduce'});
  const shared={newPage:()=>context.newPage()},lock=gate();
  try {
    await check(shared,{shared:true,pending:true,block:lock},async first=>{
      await lock.started;
      await check(shared,{shared:true,rows:[event(2),event(1)],revision:2},async next=>{
        await next.tap(escort);
        assert.equal(await next.badge(),'0');
        lock.release();await first.steady();
        await next.tick();
        assert.equal(await next.badge(),'0');
        next.opts.rows=[event(2,2),event(1)];next.opts.revision++;
        await next.tick();
        assert.equal(await next.badge(),'1');
      });
    });
    console.log('PASS 两窗口旧明细不降低共享已读进度');
  } finally {lock.release();await context.close();}
}

async function run(browser) {
  const failures=[];
  async function scenario(name,options,fn) {
    try {await check(browser,options,fn);console.log('PASS',name);}
    catch(e) { failures.push(name);console.error('FAIL',name,e); }
  }
  await scenario('断线、同一帧重连、新健康帧及仅安检流降级',{},async({page,opts,tick,steady})=>{
    const health=()=>page.locator('.v6-health-pill').innerText();
    const mode=()=>page.locator('#lgd-stream-mode').innerText();
    assert.match(await health(),/系统正常/);
    await page.evaluate(()=>V6.sse.onerror());
    assert.match(await mode(),/定时巡检/);
    assert.match(await health(),/系统正常/);
    opts.down=true;
    await tick();
    assert.doesNotMatch(await health(),/系统正常/);
    assert.doesNotMatch(await mode(),/巡检中|监测中/);
    assert.doesNotMatch(await page.locator('[data-v6-tile=express] small').innerText(),/策略待命/);
    opts.down=false; opts.frozen=true;
    await page.clock.fastForward(4100); await steady();
    assert.doesNotMatch(await health(),/系统正常/);
    opts.frozen=false; await tick();
    assert.match(await health(),/系统正常/);
    opts.frozen=true; await page.clock.fastForward(62000); await steady();
    assert.doesNotMatch(await health(),/系统正常/);
  });
  for (const retry of [false,true]) {
    await scenario(retry?'重试脚本后首次明细':'冷启动盾牌首次明细',
      {first:'devices',tab:'escort',rows:[event(2),event(1)],scriptError:retry},
      async({page,opts,tap,steady,gets,rows,badge})=>{
        await tap('#v6-nav-btn');
        if (retry) {
          await page.locator('#vector-script-retry').waitFor();
          opts.scriptError=false;await tap('#vector-script-retry');
        }
        await page.waitForFunction(()=>vectorReady&&V6.lg.sseActive);
        await steady();
        assert.equal(gets(),1);assert.deepEqual(await rows(),[['row2',1],['row1',1]]);assert.equal(await badge(),'0');
      });
  }
  await scenario('预热后进入，退出时不补记已读',{first:'devices'},async({page,opts,tap,steady,badge,gets})=>{
    await page.clock.fastForward(1400);
    await page.waitForFunction(()=>vectorReady);
    const lock=opts.block=gate();
    await tap('#v6-nav-btn');await lock.started;
    assert.equal(await badge(),'1');
    await tap('#tabs [data-tab=devices]');lock.release();await steady();
    assert.equal(gets(),1);assert.equal(await badge(),'1');
    await tap('#v6-nav-btn');await steady();
    assert.equal(await badge(),'0');
  });
  await scenario('隐藏预绘保留角标',{first:'devices'},async({page,badge,gets})=>{
    await page.evaluate(async()=>{await ensureVectorScript();RENDER.vector(false);});
    assert.equal(gets(),0);assert.equal(await badge(),'1');
  });
  await scenario('失败后重试只确认筛选结果',{failed:true,tab:'escort'},async({opts,page,tap,push,badge,rows,steady})=>{
    await tap(privacy);
    await tap('[data-v6-act=lgd-origin-filter][data-origin=host]');
    opts.rows=[event(2),event(1)];opts.revision++;
    await push(event(2));
    assert.equal(await badge(),'2');
    opts.failed=false;
    await page.clock.fastForward(1500);await steady();
    assert.match(await page.locator('#lgd-stream-list').innerText(),/没有匹配/);
    assert.equal(await badge(),'2');
    await tap('[data-v6-act=lgd-origin-filter][data-origin=ALL]');
    assert.equal((await rows()).length,2);assert.equal(await badge(),'0');
  });
  await scenario('暂时失败有限重试，手动读取可恢复',{failed:true},async({opts,page,steady,gets,tap,rows})=>{
    for (const ms of [1100,4100,12100,20100]) {await page.clock.fastForward(ms);await steady();}
    assert.equal(gets(),4);
    opts.failed=false;await tap(refresh);await steady();
    assert.deepEqual(await rows(),[['row1',1]]);
  });
  await scenario('重试耗尽后新版本可再补读，旧版本不反复请求',{failed:true},async({opts,page,steady,gets,tick,rows,push,head})=>{
    for (const ms of [1100,4100,12100,20100]) {await page.clock.fastForward(ms);await steady();}
    opts.failed=false;await tick();assert.equal(gets(),4);
    opts.rows=[event(2),event(1)];opts.revision++;
    await tick();assert.equal(gets(),5);
    assert.deepEqual(await rows(),[['row2',1],['row1',1]]);
    opts.failed=true;opts.rows=[event(3),...opts.rows];opts.revision++;
    await tick();assert.equal(gets(),6);
    for (const ms of [1100,4100,12100,20100]) {await page.clock.fastForward(ms);await steady();}
    assert.equal(gets(),9);
    opts.failed=false;opts.rows=[event(4),...opts.rows];opts.revision++;
    await push({...event(4),...head()});
    await push({...head(),previous_revision:opts.revision-1,updates:1},'revision');await steady();
    assert.deepEqual(await rows(),[['row4',1],['row3',1],['row2',1],['row1',1]]);
    assert.equal(gets(),10);
  });
  await scenario('旧读取失败不撤下已显示的新推送',{},async({opts,tap,push,steady,rows})=>{
    const b=opts.block=gate();b.failed=true;
    await tap(refresh);await b.started;
    opts.rows=[event(2),event(1)];opts.revision++;
    await push(event(2));b.release();await steady();
    assert.deepEqual(await rows(),[['row2',1],['row1',1]]);
  });
  await scenario('显式清空后同 ID 重新触发',{},async({page,opts,tap,rows,badge,tick})=>{
    await tap('[data-v6-act=lgd-clear]');await tap('#cf-ok');
    await page.evaluate(()=>api._q);
    assert.equal(opts.clear,1);assert.deepEqual(await rows(),[]);assert.equal(await badge(),'0');
    await tap(escort);
    opts.rows=[event(1)];opts.revision++;
    await tick();assert.equal(await badge(),'1');
  });
  for (const mode of ['前台先推送','前台先回包','后台回包','恢复后回包']) {
    await scenario(mode,{},async({opts,page,tap,push,visibility,steady,rows})=>{
      const lock=opts.block=gate();
      await tap(refresh);await lock.started;
      opts.rows=[event(2),event(1)];opts.revision++;
      if (mode.startsWith('前台')) {
        if (mode==='前台先回包') {lock.release();await steady();}
        await push(event(2));
      } else {
        await visibility(true);
        if (mode==='后台回包') {lock.release();await steady();}
        await visibility(false);
        await page.waitForFunction(()=>V6.lg.sseActive);
      }
      lock.release();await steady();
      assert.deepEqual(await rows(),[['row2',1],['row1',1]]);
    });
  }
  for (const parity of [0,1]) {
    await scenario('断流后重连补读，原轮次余数 '+parity,{},async({page,opts,tick,steady,head,rows})=>{
      await page.waitForFunction(()=>tickN>0&&!pollBusy);await steady();
      if (await page.evaluate(()=>tickN%2)!==parity) await tick();
      opts.frozenHead=head();
      await page.evaluate(()=>V6.sse.onerror());
      opts.rows=[event(2),event(1)];opts.revision++;
      await page.clock.fastForward(15100);await steady();
      await page.clock.fastForward(5050);await page.waitForFunction(()=>V6.lg.sseActive);await steady();
      assert.deepEqual(await rows(),[['row2',1],['row1',1]]);
      await tick();
      assert.deepEqual(await rows(),[['row2',1],['row1',1]]);
    });
  }
  await scenario('连续版本一次提交，重复帧、旧摘要及缺帧均不回退',{},async({opts,push,head,gets,rows,steady,tick})=>{
    opts.frozenHead=head();
    opts.rows=[event(2,7),event(1,3)];opts.revision++;
    const batch={...head(),previous_revision:1,updates:2};
    await push({...event(1,3),...head()});
    assert.deepEqual(await rows(),[['row1',1]]);
    await push({...event(2,7),...head()});await push(batch,'revision');
    await push(batch,'revision');await tick();
    assert.deepEqual(await rows(),[['row2',7],['row1',3]]);
    assert.equal(gets(),1);
    opts.rows=[event(3),event(2,7),event(1,3)];opts.revision++;
    await push({...head(),previous_revision:2,updates:1},'revision');await steady();
    assert.deepEqual(await rows(),[['row3',1],['row2',7],['row1',3]]);
    assert.equal(gets(),2);
  });
  await scenario('同组逐行次数、同 ID 增量和重复帧',{rows:[event(3,2),event(2),event(1)]},async({tap,opts,tick,rows,badge,push})=>{
    assert.deepEqual(await rows(),[['row3',2],['row2',1],['row1',1]]);
    await tap(escort);
    opts.rows=[event(3,7),event(2),event(1)];opts.revision++;
    await tick();assert.equal(await badge(),'5');
    await push(event(3,7));await push(event(4,7));await push(event(4,7));
    assert.equal(await badge(),'12');
    await tap(privacy);assert.deepEqual(await rows(),[['row4',7],['row3',7],['row2',1],['row1',1]]);
    assert.equal(await badge(),'0');
  });
  await scenario('展开后确认、满窗换入与清空代次',
    {rows:Array.from({length:300},(_,i)=>event(300-i))},async({page,opts,tap,visibility,steady,badge,tick})=>{
      assert.equal(await badge(),'99+');
      while (await page.locator('[data-v6-act=lgd-show-more]').count()) await tap('[data-v6-act=lgd-show-more]');
      assert.equal(await badge(),'0');await tap(escort);
      await visibility(true);
      opts.rows=[event(301),...opts.rows.slice(0,299)];opts.total=301;opts.revision++;
      await visibility(false);await steady();
      assert.equal(await badge(),'1');
      opts.clear++;opts.revision++;opts.rows=[];opts.total=0;
      await tick();assert.equal(await badge(),'0');
      opts.rows=[event(300)];opts.revision++;
      await tick();assert.equal(await badge(),'1');
    });
  await scenario('流在线时摘要补读缺行',{rows:[]},async({page,opts,tick,push,badge,rows,gets,steady})=>{
    // 等待首次轮询结束，后续由 tick 明确控制摘要到达次序，避免发送到一半就提前补读。
    await page.waitForFunction(()=>tickN>0&&!pollBusy);await steady();
    await page.evaluate(()=>clearTimeout(pollT));
    opts.rows=Array.from({length:66},(_,i)=>event(66-i));opts.revision++;
    for (const ev of opts.rows.slice().reverse()) if (ev.id!=='row65') await push(ev);
    assert.equal(gets(),1);assert.equal(await badge(),'0');
    const lock=opts.block=gate();
    const reading=tick();
    await lock.started;
    assert.equal((await rows()).some(([id])=>id==='row65'),false);
    assert.equal(await badge(),'1');
    lock.release();await reading;await tick();
    assert.deepEqual((await rows()).slice(0,2),[['row66',1],['row65',1]]);
    assert.equal(gets(),2);
    assert.equal(await badge(),'0');
  });
  await twoTabs(browser);
  assert.deepEqual(failures,[]);
}

(async()=>{
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await run(browser); } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
