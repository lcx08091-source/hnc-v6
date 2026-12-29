// node test/js/qos_calibration.cjs [预览 HTML]
// 隔离 Chromium 触控与故障注入。模拟配置回执，仅检验交互和请求，不证明内核限速。
'use strict';
const assert=require('node:assert/strict'), {execFileSync}=require('node:child_process');
const path=require('node:path'),fs=require('node:fs'),os=require('node:os');
const {chromium}=require('playwright');
const pausePreview=require('./preview_idle.cjs');

async function check(page,html) {
  const base='http://localhost/',errors=[];
  page.on('pageerror',e=>errors.push(String(e)));
  page.setDefaultTimeout(6000);
  await page.route('**/*',r=>r.request().url()===base ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  await page.goto(base);
  await pausePreview(page);
  await page.evaluate(async()=>{
    await api._q;
    const local=req,show=toast;
    window.writes=[];window.events=[];window.notes=[];
    window.toast=function(text,tone){notes.push([text,tone]);return show(...arguments);};
    S.hotspot.active=true;S.hotspot.iface='ap0';S.connected=true;
    S.caps={qos_fallback_required:true,downlink_mode:'root_htb',tc_htb:true};
    S.page='settings';S.setLv='all';S.open={'scard-qos':true};
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-settings');pane.classList.add('on');pane.replaceChildren();
    LS.set('hnc.qos-mode','precise');LS.set('hnc.qos-scale',85);
    const old={...S.cfg,qos_fallback:true,tc_qos_mode:'compat',tc_qos_scale:75,tc_qos_scale_explicit:true};
    window.reset=async(patch={})=>{
      window.cfg={...old,...patch};window.scenario='';
      await loadConfig();renderSettings(false);events=[];notes=[];
    };
    window.req=async function(method,url,body,opt){
      if(method==='GET' && url==='/api/config'){
        events.push('read');
        if(scenario==='blocked' || (scenario==='unreadable' && events.includes('write'))) throw HttpError('读取失败',503);
        return structuredClone(cfg);
      }
      if(method!=='POST')return local(...arguments);
      events.push('write');writes.push(structuredClone(body));window.budget=[opt.timeout,opt.maxTime];
      if(scenario==='wait')await new Promise(resolve=>{window.release=resolve;});
      if(scenario==='failed')return {ok:false,error:'保存失败'};
      if(scenario==='disk')return {ok:false,status:'failed',error:'write failed',steps:{config:'failed'}};
      if(scenario==='mismatch')return {ok:true};
      const p=body.params;
      if(body.action==='tc_leaf_aqm_set')cfg.tc_leaf_aqm=p.mode;
      else if(p.mode){
        cfg.tc_qos_mode=p.mode;
        if(!cfg.tc_qos_scale_explicit)cfg.tc_qos_scale=p.mode==='precise'?85:100;
      }else{ cfg.tc_qos_scale=+p.scale;cfg.tc_qos_scale_explicit=true; }
      if(scenario==='drop')throw HttpError('连接中断',0);
      if(scenario==='lost')cfg.qos_fallback=false;
      if(scenario==='implicit')cfg.tc_qos_scale_explicit=false;
      if(scenario==='partial')return {ok:false,status:'partial',steps:{config:'verified',cache:'failed'}};
      if(scenario==='unknown')return {ok:true,status:'pending_sync'};
      return {ok:true,status:'pending_sync',steps:{config:'verified',cache:'applied',runtime:'pending'}};
    };
    await reset();
  });
  const seg=k=>page.locator('[data-seg="qos-'+k+'"]'), button=(k,v)=>seg(k).locator('[data-v="'+v+'"]');
  const row=page.locator('[data-foldkey="qos-calibration"]');
  const active=async(k,v)=>assert.equal(await seg(k).locator('.on').getAttribute('data-v'),String(v));
  assert.equal(await row.count(),1,'root_htb 正在使用时缺少设备下行校准');
  await row.locator('button[data-act="fold"]').first().tap();
  await active('mode','compat');await active('scale',75);
  assert.match(await row.innerText(),/下次应用设备限速/);assert.match(await row.innerText(),/上行比例不变/);
  assert.match(await row.innerText(),/设备和全局整形的双向突发量/);
  for(const width of [320,360,390]){
    await page.setViewportSize({width,height:844});
    const rects=await row.locator('.seg button').evaluateAll(bs=>bs.map(b=>{
      const r=b.getBoundingClientRect();return [r.x,r.right,r.width,r.height,b.scrollWidth,b.clientWidth];
    }));
    assert.equal(rects.length,5);
    for(const [x,r,w,h,sw,cw] of rects)assert(x>=0&&r<=width&&w>0&&h>0&&sw<=cw+1,JSON.stringify(rects));
  }
  const reset=patch=>page.evaluate(p=>reset(p),patch);
  for(const bad of [{qos_fallback:false},{qos_fallback:1},{qos_fallback:undefined},{tc_qos_mode:'other'},
      {tc_qos_scale_explicit:undefined},{tc_qos_scale_explicit:1},...[49,121,85.4,'85',null].map(tc_qos_scale=>({tc_qos_scale}))]){
    await reset(bad);assert.equal(await row.count(),0);
  }
  for(const v of [50,93,120]){
    await reset({tc_qos_scale:v});assert((await row.innerText()).includes(v+'%'));
    assert.equal(await seg('scale').locator('.on').count(),0);
  }
  assert.equal(await page.evaluate(()=>writes.length),0);
  console.log('PASS 320/360/390 宽，旧字段、能力探测、旧本地偏好不越权，非预设比例只展示');
  const act=async(k,v,which='',expected='ok',pattern=/下次应用设备限速/)=>{
    await page.evaluate(s=>{scenario=s;events=[];notes=[];},which);
    await button(k,v).tap();
    if(which==='wait'){
      await page.waitForFunction(()=>!!window.release);
      await active('scale',75);
      await page.evaluate(()=>{
        renderSettings(false);
        document.querySelector('[data-seg="qos-mode"] [data-v="precise"]').click();
        document.querySelector('[data-seg="qos-scale"] [data-v="85"]').click();
        release();
      });
    }
    await page.waitForFunction(()=>notes.length && !qosSaving);
    const [ops,last,[text,tone]]=await page.evaluate(()=>[events,writes.at(-1),notes.at(-1)]);
    assert.deepEqual(ops,['read','write','read']);assert.deepEqual(last,{action:'qos_set',params:{[k]:String(v)}});
    assert.deepEqual(await page.evaluate(()=>budget),[23000,20]);
    assert.equal(tone,expected,text);assert.match(text,pattern);
    if(expected==='ok'){
      if(k==='mode')assert.match(text,/下次应用设备限速或全局整形/);
      else assert.doesNotMatch(text,/全局整形/);
    }
  };
  await page.setViewportSize({width:320,height:740});
  await reset();
  await act('scale',100,'wait');await active('scale',100);
  await act('mode','precise');await active('scale',100);
  await reset({tc_qos_scale:100,tc_qos_scale_explicit:false});
  await act('mode','precise');await active('scale',85);
  await act('mode','compat');await active('scale',100);
  await act('scale',75);await act('mode','precise');await active('scale',75);
  assert.deepEqual(await page.evaluate(()=>[LS.get('hnc.qos-mode'),LS.get('hnc.qos-scale')]),['precise','85']);
  console.log('PASS 75% 恢复 100%，双击与刷新只提交一次，显式比例保持，默认随模式更新');
  await act('scale',85,'disk','err',/保存失败/);await active('scale',75);
  await act('scale',85,'failed','warn',/保存失败/);await active('scale',75);
  await act('scale',85,'mismatch','warn',/不一致/);await active('scale',75);
  await act('scale',85,'drop','warn',/未确认/);await active('scale',85);
  await act('scale',75,'partial','warn',/已保存.*缓存更新失败/);await active('scale',75);
  await act('scale',85,'unknown','warn',/未确认/);await active('scale',85);
  await act('scale',75,'implicit','warn',/不一致/);await active('scale',75);
  await act('scale',100,'lost','warn',/未确认/);assert.equal(await row.count(),0);
  await reset();await act('scale',100,'unreadable','warn',/读取/);assert.equal(await row.count(),0);
  await reset();await page.evaluate(()=>{cfg.tc_qos_scale=85;});
  await button('scale',100).tap();await page.waitForFunction(()=>notes.length && !qosSaving);
  assert.deepEqual(await page.evaluate(()=>events),['read']);await active('scale',85);
  await page.evaluate(()=>{scenario='blocked';notes=[];events=[];});
  await button('mode','precise').tap();await page.waitForFunction(()=>notes.length && !qosSaving);
  assert.deepEqual(await page.evaluate(()=>events),['read']);assert.equal(await row.count(),0);
  assert.match(await page.evaluate(()=>notes.at(-1)[0]),/未提交/);
  const aqm=page.locator('[data-seg="aqm-mode"]');
  for(const [which,expect,tip] of [['wait','on',/已保存/],['failed','off',/未确认/],
      ['mismatch','off',/不一致/],['drop','on',/未确认/],['unreadable',null,/回读失败/]]){
    await reset({tc_leaf_aqm:'off'});
    await page.evaluate(w=>{scenario=w;window.release=null;},which);
    await aqm.locator('[data-v="on"]').tap();
    if(which==='wait'){
      await page.waitForFunction(()=>!!window.release);
      assert.equal(await aqm.locator('.on').getAttribute('data-v'),'off');
      await aqm.locator('[data-v="auto"]').evaluate(b=>b.click());
      await page.evaluate(()=>window.release());
    }
    await page.waitForFunction(()=>notes.length && !aqmSaving);
    const [ops,last,msg,tone]=await page.evaluate(()=>[events,writes.at(-1),...notes.at(-1)]);
    assert.deepEqual(ops,['write','read']);assert.deepEqual(last,{action:'tc_leaf_aqm_set',params:{mode:'on'}});
    assert.match(msg,tip);assert.equal(tone,which==='wait'?'ok':'warn');
    if(expect)assert.equal(await aqm.locator('.on').getAttribute('data-v'),expect);
    else assert.equal(await aqm.count(),0);
  }
  await reset({tc_leaf_aqm:'on'});
  for(const caps of [null,{available:['pfifo'],chosen:'pfifo'}]){
    await page.evaluate(q=>{S.qcaps=q;renderSettings(false);},caps);
    assert.doesNotMatch(await page.locator('#aqm-row').innerText(),/开 ·|sfq/);
  }
  assert.deepEqual(await page.evaluate(()=>{
    S.caps={schema:2,probe_iface:'ap0',tc_htb:false};
    const same=htbOk();S.hotspot.iface='ap1';
    return [same,htbOk()];
  }),[false,true]);
  console.log('PASS 默认叶子队列只按回读高亮，断链与冲突不重发，不用旧接口的探测结果阻断新请求');
  assert.deepEqual(errors,[]);
  console.log('PASS 保存失败、读回不符、断线、接口变化、配置不可读均无误报或重放，提交前外部变更受保护');
}
async function main() {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-qos-ui-'));
  const html=process.argv[2] || path.join(dir,'preview.html');
  let browser;
  try {
    if (!process.argv[2]) execFileSync(process.execPath,[path.resolve(__dirname,'../../tools/ui_mock/build.js'),html]);
    browser=await chromium.launch({executablePath:process.env.CHROMIUM_PATH});
    await check(await browser.newPage({viewport:{width:390,height:844},isMobile:true,hasTouch:true,locale:'zh-CN',reducedMotion:'reduce'}),html);
  } finally {
    if (browser) await browser.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
main().catch(e=>{console.error(e);process.exitCode=1;});
