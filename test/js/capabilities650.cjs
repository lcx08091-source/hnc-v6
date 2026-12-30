// node test/js/capabilities650.cjs [webroot]
// 仅核对离线浏览器中接口响应与界面状态的对应关系。真实限速另在 netns 中验证。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

const now = Math.floor(Date.now() / 1000);
const live = {hotspot_active:true,hotspot_state_available:true,hotspot_iface:'ap0',rx_bps:0,tx_bps:0,
  devices_available:true,rules_available:true,eth_tether:['eth0'],usb_tether:['rndis0'],bt_tether:['bt-pan']};
function frame(id, extra = {}) {
  return {available:true, capabilities:{schema:2,generated_at:now,probe_complete:true,
    probe_iface:'ap0',probe_ifindex:3,probe_id:id,qdisc_probe:'done',qdisc_lowlat_chosen:'fq_codel',
    tc_htb:true,tc_netem:true,tc_ifb:true,uplink_supported:true,uplink_police_supported:true,
    tc_cake_autorate_ingress_error:'长字段'.repeat(20),...extra},
    qdisc_caps:{probe_id:id,available:['fq_codel','sfq'],chosen:'fq_codel'}};
}
function report(id, refresh) {
  return {generated_at:now,duration_ms:70,
    sections:[{id:'shaping',title:'限速能力',items:[{id:'cap_probe',status:'ok',label:'能力探测结果',probe_id:id,refresh}]},
      {id:'network',title:'网络',items:[]},
      {id:'system',title:'系统',items:[{id:'device',status:'info',label:'设备'}]}],
    summary:{ok:1,fail:0,info:1,warn:0}};
}
async function check(browser) {
  const writes = [];
  let caps = frame('base',{uplink_supported:false,tc_ifb:false}), fresh = report('missing','fresh');
  let device = live, hideOnAction = false, capReads = 0;
  const {page,origin,errors} = await panel(browser,'settings',async (url,req) => {
    switch (url.pathname) {
      case '/api/vector_sync': return {json:{live:device}};
      case '/api/live': return {json:device};
      case '/api/devices': return {json:{...device,devices:[]}};
      case '/api/config': return {json:{remote_enabled:false,hotspot_autostart:false,whitelist_mode:false,global_shaper_enabled:false}};
      case '/api/capabilities': capReads++; return {json:caps};
      case '/api/selfcheck': return {json:{available:false,running:false}};
      case '/api/offload_status': return {json:{active:false,detail:'IDLE',sample_available:true}};
      case '/api/action':
        writes.push(req.postDataJSON());
        if (hideOnAction) await page.evaluate(()=>Object.defineProperty(document,'hidden',{value:true,configurable:true}));
        return {json:{ok:true,detail:JSON.stringify(fresh)}};
    }
  });
  const card = page.locator('#p-settings [data-foldkey="scard-caps"]');
  const refresh = async () => {
    const button = card.locator('[data-cap-read]');
    await button.tap();
    await card.locator('[data-cap-read]:enabled').waitFor();
    return card.innerText();
  };
  const read = async data => { caps=data; return refresh(); };
  try {
    await page.setViewportSize({width:320,height:680});
    await page.goto(origin + '/');
    await page.waitForFunction(() => S.booted && !booting && !pollBusy && S.capsLoaded && S.sc && S.metrics);
    await page.evaluate(() => { clearTimeout(pollT); stopSlowPolls(); });
    const ids = await page.locator('#p-settings [data-lv-sec=basic] .scard').evaluateAll(cards=>cards.map(c=>c.dataset.foldkey));
    assert.ok(ids.indexOf('scard-caps') >= 0 && ids.indexOf('scard-caps') <= 1);
    assert.match(await card.innerText(),/设备能力.*部分受限/s);
    await card.locator('[data-key=scard-caps]').tap();
    const text = await card.innerText();
    for (const word of ['仅限速','仅下行','可限制单台上传，无法设置全局上行或排队','police','fq_codel','限速队列核验','原始探测字段']) assert.ok(text.includes(word),word);
    assert.match(await page.locator('[data-foldkey="gs"]').textContent(),/无法设置全局上行/);
    assert.doesNotMatch(text,/probe_id|全部生效|已核验/);
    assert.match(await page.locator('[data-foldkey=scard-hs]').textContent(),/USB 共享.*蓝牙共享.*以太网共享.*rndis0.*bt-pan.*eth0.*无法确认/);
    await card.locator('[data-key=caps]').first().tap();
    await card.locator('dl').waitFor();
    for (const width of [320,390,960,390]) {
      await page.setViewportSize({width,height:730});
      await page.waitForFunction(() => !!document.querySelector('.set-lv-sec > .cols') === wide());
      assert.equal(await card.evaluate(el=>[el,el.querySelector('dl'),...el.querySelectorAll('.row button')].every(x=>
        x.scrollWidth <= x.clientWidth + 1 && (x.tagName !== 'BUTTON' || x.offsetHeight >= 44))),true,'窄屏原始字段与按钮 '+width);
    }
    await card.locator('[data-key=caps]').first().tap();
    await page.fill('#set-q','设备能力');
    assert.equal(await card.isVisible(),true);
    await page.fill('#set-q','');
    assert.match(await read(frame('none',{tc_htb:false,tc_netem:false})),/不支持/);
    assert.match(await read(frame('down',{uplink_supported:false,uplink_police_supported:false})),/无法限制单台或全局上传/);
    assert.match(await read(frame('uncertain',{uplink_supported:null,uplink_mode:'police'})),/可限制单台上传（police），全局上行和排队待确认/);
    assert.match(await read(frame('police-pending',{uplink_supported:false,uplink_police_supported:null})),/单台上传待确认，无法设置全局上行或排队/);
    assert.match(await read(frame('unknown',{tc_netem:null,uplink_supported:null})),/弱网模拟.*待确认/s);
    assert.match(await read(frame('timeout',{qdisc_probe:'timeout'})),/队列探测超时/);
    assert.equal(await page.evaluate(()=>qdChosen()),'');
    for (const bad of [{...frame('new'),qdisc_caps:frame('old').qdisc_caps},
        {...frame('none'),qdisc_caps:null},frame('wrong',{qdisc_lowlat_chosen:'cake'})]) {
      assert.doesNotMatch(await read(bad),/fq_codel|CAKE/);
    }
    for (const bad of [frame('old',{generated_at:now-21605}),frame('iface',{probe_iface:'ap1'}),
        frame('pending',{qdisc_probe:'pending'}),{...frame('wrong'),available:false,reason:'stale'}]) {
      assert.doesNotMatch(await read(bad),/支持双向|仅下行|fq_codel|原始探测字段/);
      assert.equal(await page.evaluate(()=>cap('tc_htb')),undefined);
    }
    assert.deepEqual(writes,[],'打开、切换布局、搜索和刷新均不应触发探测');
    await read(frame('before-pending'));
    assert.match(await read({available:false,reason:'pending'}),/探测进行中/);
    const seq = await page.evaluate(() => {
      if (!(S.capsCheckAt > Date.now())) throw Error('探测未结束时没有安排补读');
      const seq=S.capsReadSeq;
      S.capsCheckAt=1; applyLive(S.live);
      return seq;
    });
    await page.waitForFunction(seq=>S.capsReadSeq>seq,seq);
    assert.equal(await page.evaluate(()=>S.capsCheckAt),0,'同一轮待确认只能自动补读一次');

    caps=frame('returned');
    const probe = async (btn,re) => {
      await btn.tap();
      await page.locator('#sheet.show #sc-body [role=status]').filter({hasText:re}).waitFor();
      assert.deepEqual(writes.at(-1),{action:'selfcheck_run',params:{reprobe:'1'}});
    };
    await probe(card.locator('[data-cap-probe]'),/本轮探测结果未确认/);
    const sheet=page.locator('#sheet.show #sc-body');
    assert.match(await sheet.locator('[data-foldkey=sc-network] .badge').innerText(),/无检查项/);
    assert.match(await sheet.locator('[data-foldkey=sc-system] .badge').innerText(),/信息/);
    fresh=report('returned','unconfirmed');
    await probe(sheet.locator('[data-cap-probe]'),/本轮探测结果未确认/);
    fresh=report('partial','partial');
    caps=frame('partial',{qdisc_probe:'timeout'});
    await probe(sheet.locator('[data-cap-probe]'),/仅确认部分探测结果/);
    fresh=report('final','fresh');
    caps=frame('final');
    await probe(sheet.locator('[data-cap-probe]'),/已读回本轮设备能力/);
    await sheet.locator('[data-close]').tap();
    await card.getByText('支持双向',{exact:true}).waitFor();
    assert.match(await card.innerText(),/可限制单台和全局上传.*IFB/);
    assert.equal(writes.length,4);
    assert.equal(await page.evaluate(()=>qdChosen()),'fq_codel');
    const replaced = await page.evaluate(() => {
      applyVectorSyncPayload({capabilities:{capabilities:S.caps}},statusReader());
      return S.qcaps;
    });
    assert.equal(replaced,null,'新聚合未附队列时不保留旧结果');
    const before = capReads;
    hideOnAction=true;
    await probe(card.locator('[data-cap-probe]'),/本轮探测结果未确认/);
    assert.equal(capReads,before,'隐藏期间不应追加读取');
    hideOnAction=false;
    await page.evaluate(()=>{ delete document.hidden; applyLive(S.live); });
    await page.waitForFunction(()=>S.caps.probe_id==='final');
    await sheet.locator('[data-close]').tap();
    assert.equal(capReads,before+1,'恢复前台后补读能力');
    console.log('PASS 设备能力入口、窄屏、降级、缺失、超时、重测标识和队列读回');

    const unknown={hotspot_active:false,hotspot_state_available:false,rx_bps:0,tx_bps:0};
    device=unknown;
    await page.evaluate(l=>applyLive(l),device);
    await card.locator('.row .s').filter({hasText:/热点状态待确认/}).waitFor();
    assert.equal(await page.evaluate(()=>offloadPresentation().idle),false);
    assert.match(await page.locator('[data-key=scard-hs] .badge').textContent(),/待确认/);
    assert.doesNotMatch(await card.innerText(),/重新探测|支持双向/);
    device={...unknown,hotspot_state_available:true};
    await refresh();
    await card.getByText('待开热点').waitFor();
    assert.equal(await page.evaluate(()=>offloadPresentation().idle),true);
    device=live;
    await refresh();
    await card.getByText('支持双向',{exact:true}).waitFor();
    await page.evaluate(async old => {
      const get=api.get;
      let release;
      const pending=new Promise(resolve=>{release=resolve;});
      api.get = async function (p) {
        if(p==='/api/capabilities'){await pending;return old;}
        if(p==='/api/offload_status'){await pending;return {detail:'ACTIVE',active:true};}
        return get.apply(this,arguments);
      };
      const stale = Promise.all([loadCaps(),loadOffload()]);
      const earlier=statusReader();
      api.get=get;
      const before=S.live;
      applyLive({hotspot_active:false,hotspot_state_available:true,rx_bps:0,tx_bps:0});
      applyLive(before);
      applyVectorSyncPayload({capabilities:old,offload_status:{detail:'ACTIVE',active:true}},earlier);
      release();
      await stale;
      if(S.caps.probe_id === 'old' || S.offload.active) throw Error('同名热点重开后恢复了旧证据');
    },frame('old',{tc_htb:false}));
    await page.waitForFunction(()=>S.caps.probe_id==='final' && S.offload.detail==='IDLE');
    assert.deepEqual(await page.evaluate(()=>{
      S.cfg.offload_guard={iface:'ap0',slowpath:'ok',policy_active:true};
      applyOffloadStatus({detail:'ACTIVE',active:true,offload_guard:{iface:'ap2',slowpath:'ok'}});
      return [S.offload.active,offloadGuardTakenOver(),offloadPresentation().taken,hasActiveControlPolicy()];
    }),[false,false,false,false],'跨热点的转发状态不可沿用旧配置');
    assert.deepEqual(errors,[]);
    console.log('PASS 热点待确认、待机和同名重开，迟到的独立读取和聚合响应均未覆盖当前证据');
  } finally { await page.context().close(); }
}
(async () => {
  const browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try {await check(browser);} finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
