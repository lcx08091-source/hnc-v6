// node test/js/settings_reconnect.cjs [webroot]
// 让进入设置页触发的整组旧读取在重连之后返回，检查模型和用户实际能看到的会话信息。
'use strict';
const assert = require('node:assert/strict');
const {chromium} = require('playwright');
const panel = require('./reports_http.cjs');

async function check(browser) {
  let offline = false;
  const {page,origin,errors} = await panel(browser,'settings',async url => {
    if (url.pathname === '/api/vector_sync') return offline ? {status:403,json:{error:'连接已中断'}} :
      {json:{live:{hotspot_active:false,rx_bps:0,tx_bps:0}}};
  });
  try {
    await page.goto(origin+'/');
    await page.waitForFunction(() => S.booted && !booting && !pollBusy && S.whoami && S.sc && S.metrics && S.fgcmp);
    await page.evaluate(() => {
      clearTimeout(pollT);
      stopSlowPolls();
      const get = api.get;
      let release;
      const gate = new Promise(resolve => { release = resolve; });
      window.releaseOld = release;
      window.held = [];
      window.delay = true;
      api.get = async function (path) {
        const old = window.delay, name = old ? '历史会话' : '当前会话', n = old ? 1 : 2;
        const reply = {
          '/api/capabilities':{capabilities:{qdisc:name},qdisc_caps:{mark:name}},
          '/api/offload_status':{active:old,detail:old?'ACTIVE':'IDLE'},
          '/api/app_limits':{items:[{mac:'0a:00:00:00:00:01',down_mbps:n}],include_shared_ips:old},
          '/api/templates':{[name]:{down_mbps:n}},
          '/api/sla':{uptime_sec:n},'/api/metrics':{snapshot_age_ms:n},'/api/iface_info':{iface:name},
          '/api/run_status':{watchdog:n},'/api/fg_compare':{engine:old?'classic':'hmm'},
          '/api/sim':{enabled:old,devices:[]},'/api/whoami':{authenticated:true,session_label:name},
          '/api/selfcheck':{available:false,running:false,version:name}
        }[path];
        if (!reply) return get.apply(this,arguments);
        if (old) { held.push(path); await gate; }
        return reply;
      };
      window.previousSettings = Promise.all([loadSettingsData(),loadTemplates(),loadOffload()]);
    });
    assert.equal((await page.evaluate(() => held)).length,12);
    offline = true;
    await page.evaluate(() => { window.delay = false; return boot(true); });
    assert.equal(await page.evaluate(() => S.connected),false);
    offline = false;
    await page.evaluate(async () => {
      await boot(false);
      await loadSettingsData();
      releaseOld();
      await previousSettings;
      renderSettings(false);
    });
    const result = await page.evaluate(() => ({
      caps:S.caps.qdisc,qdisc:S.qcaps.mark,offload:S.offload.detail,limit:S.appLimits[0].down_mbps,
      shared:S.appLimitShared,template:S.templates[0].name,uptime:S.sla.uptime_sec,age:S.metrics.snapshot_age_ms,
      iface:S.ifaceInfo.iface,watchdog:S.runStatus.watchdog,engine:S.fgcmp.engine,sim:S.sim.enabled,
      simulated:S.cfg.sim_enabled,user:S.whoami.session_label,check:S.sc.version
    }));
    console.log('设置重连后释放旧响应',result);
    assert.deepEqual(result,{caps:'当前会话',qdisc:'当前会话',offload:'IDLE',limit:2,shared:false,
      template:'当前会话',uptime:2,age:2,iface:'当前会话',watchdog:2,engine:'hmm',
      sim:false,simulated:false,user:'当前会话',check:'当前会话'});
    const text = await page.locator('#p-settings [data-act="logout"]').textContent();
    assert.match(text,/退出登录（当前会话）/);
    assert.doesNotMatch(text,/历史会话/);
    const order = await page.evaluate(async () => {
      clearTimeout(pollT);
      const direct = () => Promise.all([loadCaps(),loadTemplates(),loadAppLimits(),loadOffload()]);
      const snapshot = {
        capabilities:{capabilities:{qdisc:'聚合快照'}},templates:{聚合模板:{down_mbps:3}},
        app_limits:{items:[{mac:'0a:00:00:00:00:01',down_mbps:3}]},
        offload_status:{detail:'CAPABLE'}
      };
      const read = () => [S.caps.qdisc,S.templates[0].name,S.appLimits[0].down_mbps,S.offload.detail];
      const previous = statusReader();
      await direct();
      applyVectorSyncPayload(snapshot,previous);
      const first = read();
      const pending = direct();
      applyVectorSyncPayload(snapshot,statusReader());
      await pending;
      return [first,read()];
    });
    assert.deepEqual(order,[['当前会话','当前会话',2,'IDLE'],['聚合快照','聚合模板',3,'CAPABLE']]);
    console.log('通过 · 先后交换聚合与独立响应时，保留较新请求的能力、模板、限速和硬件转发状态');
    assert.deepEqual(errors,[]);
  } finally { await page.context().close(); }
}

(async () => {
  const browser = await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
  try { await check(browser); } finally { await browser.close(); }
})().catch(e => {console.error(e);process.exitCode=1;});
