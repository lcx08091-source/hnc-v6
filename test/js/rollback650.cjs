// node test/js/rollback650.cjs [webroot]
// Chromium 离线运行真实页面，控制探活回执到达顺序。不会执行停机或操作手机。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function exercise(browser) {
  let mode='fast', nextHealth, block, restart=false, acknowledged=false, conflict=false;
  const confirmations=[];
  const receipt = {
    record_id:'first',rolled:true,from_name:'6.5.0-rc.2',from:'6049302',to_name:'6.2.1',to:'6020001',
    reason:'failstreak=6 restarts=0 config_restore=skipped',pinned:true,action:'rolled_back'
  };
  const health = rollback => ({status:'ok',version:'v6.2.1',version_code:'6020001',rollback});
  const snapshot = {version:'v6.2.1',version_code:'6020001',healthy:true,
    live:{hotspot_active:false,rx_bps:0,tx_bps:0}};
  function hold() {
    let release, enter;
    const done = new Promise(resolve => { release=resolve; });
    const entered = new Promise(resolve => { enter=resolve; });
    block = {done,enter};
    const wait = async () => {
      let timer;
      try {
        await Promise.race([entered,new Promise((_,reject)=>{
          timer=setTimeout(()=>reject(new Error('等待回滚探活超时')),6000);
        })]);
      } finally { clearTimeout(timer); }
    };
    return {release,wait};
  }
  const {page,calls,errors,origin} = await panel(browser,'settings', async (url,req) => {
    const path = url.pathname;
    if (path==='/api/vector_sync') {
      if (mode==='legacy') return {status:404,json:{error:'unsupported'}};
      if (mode==='down') return {status:503,json:{error:'恢复中'}};
      if (mode==='inline') return {json:{...snapshot,health:nextHealth.json}};
      if (mode==='top') return {json:{...snapshot,rollback:nextHealth.json.rollback}};
      return {json:snapshot};
    }
    if (path==='/api/health') {
      if (mode==='down') return {status:503,json:{error:'恢复中'}};
      const response = nextHealth;
      if (block) {
        const gate=block;
        block=undefined;
        gate.enter();
        await gate.done;
      }
      return response;
    }
    if (path==='/api/rollback_ack') {
      const body=req.postDataJSON();
      confirmations.push(body);
      if (conflict) return {status:409,json:{error:'回退记录已变化，请刷新后确认'}};
      return {json:{acknowledged,record_id:body.record_id}};
    }
    if (path==='/api/action' && req.postDataJSON().action==='restart_service') {
      restart=true;
      mode='down';
      return {json:{ok:true}};
    }
  });
  const banner=page.locator('#rollback-banner');
  const booted=()=>page.waitForFunction(()=>S.booted && S.connected && !booting);
  const boot=()=>page.evaluate(()=>boot(true));
  const count=()=>calls.filter(p=>p==='/api/health').length;
  const folded=async () => {
    const pairs = await page.locator('#p-settings [data-act="fold"][data-key]').evaluateAll(nodes =>
      nodes.map(n=>[n.dataset.key,n.getAttribute('aria-expanded'),String(n.closest('[data-foldkey]').classList.contains('open')),n.getAttribute('aria-label')]));
    assert.ok(pairs.length>5);
    for (const [key,aria,open,label] of pairs) {
      assert.equal(aria,open,key);
      if (label==='展开'||label==='收起') assert.equal(label,open==='true'?'收起':'展开',key);
    }
  };
  try {
    await page.setViewportSize({width:320,height:660});
    nextHealth={json:health(receipt)};
    const held=hold();
    await page.goto(origin+'/');
    await booted();
    await held.wait();
    assert.ok(calls.includes('/api/vector_sync'));
    assert.equal(count(),1,'普通启动也需读取回滚回执，且不能阻塞连接');
    assert.equal(await banner.count(),0);
    held.release();
    await banner.waitFor();
    const text=await banner.innerText();
    for (const phrase of ['6.5.0-rc.2','6.2.1','固定','管理器','保留了原有配置']) assert.ok(text.includes(phrase),text);
    assert.ok(await banner.evaluate(b=>b.scrollWidth<=b.clientWidth+1),'窄屏横幅横向越界');
    const states=await page.evaluate(rb=>{
      const name=(action,reason)=>rollbackBannerText({...rb,action,reason});
      return [name('rolled_back','interrupted config_restore=absent'), name('no_snapshot'), name('recorded_only'),
        name('unknown'),name(undefined),rollbackBannerText({...rb,to_name:'',to:'unknown'}),
        rollbackBannerText({...rb,to:rb.from}),rollbackBannerText({...rb,from:'unknown'}),
        rollbackBannerText(rb,rb.from),rollbackBannerText({...rb,to:'9999999999'})];
    },receipt);
    assert.match(states[0],/没有配置快照/);
    assert.match(states[1],/没有可用快照/);
    assert.match(states[2],/只记录|仅记录/);
    for (const msg of states.slice(3)) {
      assert.match(msg,/未确认/);
      assert.doesNotMatch(msg,/已自动退回|已固定运行|上一版/);
    }
    await banner.locator('button').last().click();
    await page.waitForFunction(()=>$('#toast-t').textContent.includes('未收到回滚确认'));
    assert.ok(await banner.isVisible(),'缺失确认回执时不能撤下横幅');
    assert.deepEqual(confirmations,[{record_id:'first'}]);
    conflict=true;
    nextHealth={json:health({...receipt,record_id:'second',from_name:'6.5.0-rc.3',from:'6049303'})};
    await banner.locator('button').last().click();
    await page.waitForFunction(()=>$('#rollback-banner').textContent.includes('6.5.0-rc.3'));
    assert.deepEqual(confirmations.at(-1),{record_id:'first'});
    conflict=false; acknowledged=true;
    await banner.locator('button').last().click();
    await banner.waitFor({state:'detached'});
    assert.deepEqual(confirmations.at(-1),{record_id:'second'});
    // 延迟的旧回执不能在重连后覆盖新记录。
    nextHealth={json:health(receipt)};
    const stale=hold();
    await boot();
    await stale.wait();
    nextHealth={json:health({...receipt,from_name:'6.5.0-rc.3',from:'6049303'})};
    await boot();
    await banner.waitFor();
    const settled=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/health');
    stale.release();
    await (await settled).finished();
    await page.evaluate(()=>new Promise(requestAnimationFrame));
    assert.match(await banner.innerText(),/6\.5\.0-rc\.3/);
    nextHealth={json:health(null)};
    const clear=hold();
    await boot();
    await clear.wait();
    await banner.waitFor({state:'detached'});
    clear.release();
    nextHealth={status:503,json:{error:'状态未就绪'}};
    const failed=page.waitForResponse(r=>new URL(r.url()).pathname==='/api/health' && r.status()===503);
    await boot();
    await (await failed).finished();
    await booted();
    assert.equal(await banner.count(),0);
    const inlineBefore=count();
    mode='inline';
    nextHealth={json:health({...receipt,reason:'interrupted config_restore=restored'})};
    await boot();
    await banner.waitFor();
    assert.match(await banner.innerText(),/已恢复配置快照/);
    mode='top';
    nextHealth={json:health({...receipt,acknowledged:true})};
    await boot();
    await banner.waitFor({state:'detached'});
    assert.equal(count(),inlineBefore,'快照已包含回执时不补读');
    mode='legacy';
    nextHealth={json:health({...receipt,action:'no_snapshot'})};
    const before=count();
    await boot();
    await banner.waitFor();
    assert.match(await banner.innerText(),/没有可用快照/);
    assert.equal(count(),before+1,'旧版启动已读过健康检查，不重复读取');
    await banner.locator('button').last().click();
    await banner.waitFor({state:'detached'});

    // 旧后端没有独立编号，只在当前页面收起，避免发出不带标识的确认。
    const countBefore=confirmations.length;
    nextHealth={json:health({...receipt,record_id:undefined})};
    await boot();
    await banner.waitFor();
    await banner.getByText('本次隐藏').click();
    await banner.waitFor({state:'detached'});
    assert.equal(confirmations.length,countBefore);

    await page.locator('#set-q').waitFor();
    const fold=page.locator('#p-settings [data-act="set-fold-toggle"]');
    await folded();
    await fold.click();
    await folded();
    await fold.click();
    await folded();
    await page.fill('#set-q','维护与备份');
    const maint=page.locator('#p-settings [data-key="scard-maint"]');
    assert.equal(await maint.getAttribute('aria-expanded'),'true');
    await folded();
    await page.fill('#set-q','');
    assert.equal(await maint.getAttribute('aria-expanded'),'false');
    await maint.click();
    await folded();
    await page.evaluate(()=>foldToggle(document.querySelector('#p-settings [data-foldkey="gs"]'),'gs'));
    await folded();
    // 服务未恢复时保留当前页面和重新连接机制。恢复只需一次提交。
    mode='fast';
    nextHealth={json:health(null)};
    await page.evaluate(()=>{window.preRestart=true;});
    await page.locator('#p-settings [data-act="svc-restart"]').click();
    await page.locator('#cf-ok').click();
    await page.waitForFunction(()=>!S.connected && !S.booted);
    assert.ok(restart);
    const prior=count();
    await page.waitForFunction(()=>S.bootErr && !booting && !S.connected);
    assert.ok(count()>prior,'停机期间应尝试重新连接');
    assert.equal(await page.evaluate(()=>window.preRestart),true,'不可盲刷到无法加载的页面');
    mode='fast';
    await booted();
    assert.equal(await page.evaluate(()=>window.preRestart),true);
    assert.equal(calls.filter(p=>p==='/api/action').length,1);
    assert.deepEqual(errors,[]);
    console.log('PASS 聚合/旧版启动、回退和配置提示、迟到回执、设置展开状态与慢重启恢复');
  } finally { await page.context().close(); }
}
(async () => {
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await exercise(browser); } finally { await browser.close(); }
})().catch(e=>{console.error(e);process.exitCode=1;});
