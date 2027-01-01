// node test/js/filter_ui.cjs [预览 HTML]
// 设备卡、连接与应用设置的前端联动。所有请求截断在测试页面内，只改显式演示数据。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert=require('node:assert/strict'),{execFileSync}=require('node:child_process');
const {chromium}=require('playwright');
const path=require('node:path'),fs=require('node:fs'),os=require('node:os');

async function check(page,html) {
  const base='http://localhost/',errors=[];
  page.setDefaultTimeout(9000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',r=>r.request().url()===base ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  await page.goto(base);
  await pausePreview(page);
  const mac=await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离的预览页面');
    await api._q;
    const fake=req, show=toast, undo=undoToast;
    window.notices=[];window.writes=[];window.scenario='verified';
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.undoToast=function(text,fn,opt){notices.push([text,opt && opt.kind]);return undo(...arguments);};
    window.req=async function(method,url,body,opt){
      if(url==='/api/action'){
        writes.push(JSON.parse(JSON.stringify(body)));
        const mode=scenario;
        if(mode==='rejected') throw HttpError('写入拒绝',400,{ok:false,status:'failed',steps:{config:'failed'}});
        const response=await fake(...arguments);
        if(mode==='partial') throw HttpError('部署失败',500,{ok:false,status:'partial',steps:{config:'verified',firewall:'partial'}});
        if(mode==='pending') return {...response,ok:true,status:'pending_sync',steps:{config:'verified',firewall:'pending'}};
        if(mode==='drop') throw HttpError('断开',0);
        return response;
      }
      if(url==='/api/encdns' && scenario==='read-fail') throw HttpError('配置损坏',503,{ok:false});
      const v=await fake(...arguments);
      if(url==='/api/encdns' && scenario==='partial')return {...v,sync_pending:true};
      if(url.startsWith('/api/connections?') && scenario==='pending')return {...v,blocks_sync_pending:true};
      if(url.startsWith('/api/connections?') && scenario==='unavailable')return {...v,blocks_available:false};
      if(url==='/api/devices' && scenario==='app-fail')return {...v,app_controls_available:false};
      return v;
    };
    const d=S.devices.find(x=>x.online && !x.sim && !x.blocked && !x.wl);
    if(!d)throw Error('缺少设备样本');
    window.targetMac=d.mac;
    S.page='devices';S.filter='all';S.q='';S.open={[d.mac]:true};S.devTab={[d.mac]:'conn'};
    await loadEncdns();renderDevices(false);
    return d.mac;
  });
  const dev=page.locator('#dev-list [data-dev="'+mac+'"]');
  const tap=async el=>{
    await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));
    await el.tap();
  };
  const action=async (mode,el,expect,level,op)=>{
    const old=await page.evaluate(value=>{window.scenario=value;return [notices.length,writes.length];},mode);
    if(typeof el==='function')await el();else await tap(el);
    await page.waitForFunction(n=>notices.length>n && !api.syncBusy && !S.busy[targetMac],old[0]);
    const [msg,tone,count,last]=await page.evaluate(()=>[...notices.at(-1),writes.length,writes.at(-1)]);
    assert.equal(count,old[1]+1,msg);
    assert.equal(last.action,op);assert.match(msg,expect);assert.equal(tone,level,msg);
    if(last.params.mac)assert.equal(last.params.mac,mac);
    return last.params;
  };
  await tap(dev.locator('[data-seg="dev-tab"] [data-v="limit"]'));
  const wl=dev.locator('[data-cc-tog="wl"]');
  await action('partial',wl,/配置已保存.*仅部分/,'warn','device_whitelist_set');
  assert.equal(await page.evaluate(()=>devBy(targetMac).wl),true);
  assert(await wl.evaluate(e=>e.classList.contains('on')));
  await action('verified',page.locator('#undo-btn'),/规则已核验/,'ok','device_whitelist_set');
  assert.equal(await page.evaluate(()=>devBy(targetMac).wl),false);
  await action('rejected',wl,/配置未保存/,'err','device_whitelist_set');
  assert(!(await wl.evaluate(e=>e.classList.contains('on'))));
  console.log('PASS 设备白名单部分同步、撤销回读和保存拒绝');
  await tap(dev.locator('[data-seg="dev-tab"] [data-v="conn"]'));
  const enc=dev.locator('[data-seg="encdns-dev"]');
  await action('partial',enc.locator('[data-v="strict"]'),/配置已保存.*仅部分/,'warn','encdns_set');
  assert.match(await dev.innerText(),/防火墙待同步/);
  await action('drop',enc.locator('[data-v="dot"]'),/提交结果未确认/,'warn','encdns_set');
  assert.equal(await enc.locator('.on').getAttribute('data-v'),'dot');
  await action('read-fail',enc.locator('[data-v="off"]'),/状态未确认/,'warn','encdns_set');
  assert.equal(await enc.count(),0);
  assert.match(await dev.innerText(),/加密 DNS 配置不可读/);
  console.log('PASS 单设备加密 DNS 失败后读回、失联与配置损坏');
  const key=await page.evaluate(async()=>{
    scenario='verified';
    const r=await loadConns(targetMac);
    const conn=r.conns.find(c=>!c.local && !(r.blocks||[]).some(b=>b.value===c.dst));
    if(!conn)throw Error('缺少可测试连接');
    const key=connKey(conn);
    connActSheet(targetMac,key);return key;
  });
  await action('pending',page.locator('#ca-ip'),/防火墙待同步/,'warn','conn_block_add');
  await page.locator('#cn-body').getByText(/防火墙待同步/).waitFor();
  assert.match(await page.locator('#cn-body').innerText(),/防火墙待同步/);
  const removed = await action('verified',page.locator('#undo-btn'),/规则已核验/,'ok','conn_block_del');
  assert(removed.undo_token && !removed.label,'连接撤销需要回传变更凭据');
  await page.evaluate(async key=>{
    stopConnTimer();scenario='unavailable';
    const r=await loadConns(targetMac);
    if (!r || r.blocks_available!==false || !r.conns.some(c=>connKey(c)===key)) throw Error('测试连接或新快照不完整');
    connActSheet(targetMac,key);
  },key);
  assert.equal(await page.locator('#ca-ip').count(),0);
  assert.match(await page.locator('#sheet').innerText(),/封锁配置不可读/);
  console.log('PASS 连接封锁待同步、撤销核验与名单不可读时禁写');
  await page.evaluate(()=>appTimeSheet(devBy(targetMac),'douyin','抖音'));
  await page.locator('#atm').fill('2.5');
  const count=await page.evaluate(()=>writes.length);
  await tap(page.locator('#atm-ok'));
  assert.equal(await page.evaluate(()=>writes.length),count);
  await page.locator('#atm').fill('24');
  await action('verified',page.locator('#atm-ok'),/规则已核验/,'ok','app_time_limit_set');
  assert.equal(await page.evaluate(()=>devBy(targetMac).atl.find(x=>x.app_id==='douyin').minutes),24);
  await page.evaluate(async()=>{
    if(atBusy[targetMac])await atBusy[targetMac].promise;
    const d=devBy(targetMac), x=d.atl.find(x=>x.app_id==='douyin');
    Object.assign(x,{usage_available:false,used_sec:1830,exhausted:true});
    d.appControlsPending=true;
    S.appTime[targetMac]={at:Date.now(),day:new Date().toDateString(),r:{history_status:'unavailable',
      history_reason:'read_failed',app_controls_available:true,app_controls_sync_pending:true,app_time_limits:[x]}};
    appTimeSheet(d,'douyin','抖音');
  });
  await page.locator('#atm-del').waitFor({state:'visible'});
  const stale=await page.locator('#sheet').innerText();
  assert.match(stale,/时长待核实/);
  assert.doesNotMatch(stale,/今天已用|已用完/);
  const del=await action('verified',page.locator('#atm-del'),/规则已核验/,'ok','app_time_limit_del');
  assert.equal(del.app_id,'douyin');
  assert(!await page.evaluate(()=>devBy(targetMac).atl.some(x=>x.app_id==='douyin')));
  console.log('PASS 历史损坏时不误报限时耗尽，防火墙待同步仍可显式删除已保存的限时');
  await action('app-fail',()=>page.evaluate(()=>categoryBlock(devBy(targetMac),'game',true,null)),/状态未确认/,'warn','category_block_set');
  assert.match(await page.evaluate(()=>catBlockInner(devBy(targetMac))),/类别封锁配置不可读/);
  console.log('PASS 应用限时拒绝小数分钟，真实配置回读与类别封锁不可读');
  await page.evaluate(async()=>{
    scenario='verified';await loadEncdns();
    S.page='settings';S.setLv='all';S.open={'scard-dpi':true};
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-settings');pane.classList.add('on');pane.replaceChildren();
    renderSettings(false);
  });
  const global=page.locator('[data-seg="encdns"]');
  await action('partial',global.locator('[data-v="strict"]'),/配置已保存.*仅部分/,'warn','encdns_set');
  await action('read-fail',global.locator('[data-v="dot"]'),/状态未确认/,'warn','encdns_set');
  assert.equal(await global.count(),0);
  await page.evaluate(()=>{scenario='verified';});
  await tap(page.locator('[data-act="encdns-retry"]'));
  await global.waitFor();
  assert.equal(await global.locator('.on').getAttribute('data-v'),'dot');
  assert.deepEqual(errors,[]);
  console.log('PASS 全局加密 DNS 故障后重读，无自动重放');
}
async function main() {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-filter-ui-'));
  const html=process.argv[2] || path.join(dir,'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await check(await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,
      locale:'zh-CN',reducedMotion:'reduce'}),html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode=1;});
