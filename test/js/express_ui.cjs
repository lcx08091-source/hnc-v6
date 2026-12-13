// node test/js/express_ui.cjs [预览 HTML]
// 移动 Chromium 真实页面，仅使用拦截后的演示数据验证优先配置与规则核验契约。
'use strict';
const assert=require('node:assert/strict'),{execFileSync}=require('node:child_process');
const {chromium}=require('playwright');
const path=require('node:path'),fs=require('node:fs'),os=require('node:os');

async function check(page,html) {
  const base='http://localhost/',errors=[];
  page.setDefaultTimeout(9000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',r=>r.request().url()===base ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  await page.goto(base);
  await page.waitForFunction(()=>S.booted && !booting && !pollBusy && tickN>0);
  const mac=await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__) throw Error('需要隔离的预览页面');
    clearTimeout(pollT);stopSlowPolls();await api._q;
    if(v6CockpitRead) await v6CockpitRead.promise;
    const fake=req, show=toast, undo=undoToast;
    window.notices=[];window.writes=[];window.reads=0;window.scenario='verified';
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.undoToast=function(text,fn,opt){notices.push([text,opt && opt.kind]);return undo(...arguments);};
    const target=S.devices.find(d=>d.online && !d.blocked && !d.sim);
    if (!target)throw Error('缺少设备样本');
    window.selected=target.mac;
    window.exSnapshot={ok:true,enabled:false,auto_detect:true,forced_macs:[],escorted_macs:[],active:false,
      dataplane_status:'idle',dataplane_mode:'off',dataplane_detail:'',configured_bg_ceil_pct:87};
    window.req=async function(method,url,body){
      if(url!==V6_API.express)return fake(...arguments);
      const mode=scenario;
      if(method==='GET'){
        reads++;
        if(mode==='read-fail')throw HttpError('读取失败',503);
        if(mode==='read-delay') await new Promise(res=>{window.resumeRead=res;});
        if(mode==='settle' && exSnapshot.dataplane_status==='pending_sync'){
          exSnapshot.dataplane_status='verified';exSnapshot.dataplane_mode='down_only';
        }
        return {ok:true,snapshot:structuredClone(exSnapshot)};
      }
      writes.push(structuredClone(body));
      if(mode==='write-delay')await new Promise(res=>{window.resumeWrite=res;});
      if(mode==='reject')throw HttpError('优先配置保存失败',500);
      if(mode==='conflict'){
        exSnapshot.forced_macs=['02:00:00:00:00:dd'];
        throw HttpError('优先名单已变化',409,{error:'config_changed'});
      }
      for(const k of ['enabled','auto_detect','forced_macs']) if(k in body) exSnapshot[k]=body[k];
      exSnapshot.active=exSnapshot.enabled && exSnapshot.forced_macs.length>0;
      exSnapshot.escorted_macs=exSnapshot.active ? [selected] : [];
      exSnapshot.dataplane_status=mode==='settle'?'pending_sync':mode==='failure'?'failed':exSnapshot.active?'verified':'idle';
      exSnapshot.dataplane_mode=exSnapshot.active?'full':'off';
      if(mode==='drop')throw HttpError('断开',0);
      if(mode==='mismatch')return {...exSnapshot,auto_detect:!exSnapshot.auto_detect};
      if(mode==='legacy')delete exSnapshot.dataplane_status;
      return structuredClone(exSnapshot);
    };
    S.page='vector';S.connected=true;V6.subtab='escort';S.hotspot.active=true;
    document.querySelector('#p-devices').classList.remove('on');
    document.querySelector('#p-vector').classList.add('on');
    v6ApplyExpressData(exSnapshot,true);
    renderVectorPage(false);
    return target.mac;
  });
  const card=page.locator('#v6-card-express'),enable=card.locator('[data-v6-tog="express"]');
  const auto=card.locator('[data-v6-tog="express-auto"]');
  const target=card.locator('[data-mac="'+mac+'"]');
  const tap=async el=>{
    await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));
    await el.tap();
  };
  const start=async mode=>page.evaluate(v=>{window.scenario=v;notices=[];dismissUndo(true);return [reads,writes.length];},mode);
  const complete=async re=>{
    await page.waitForFunction(()=>notices.length && !V6.express.saving);
    const result=await page.evaluate(()=>({writes,reads,msg:notices.at(-1)[0],tone:notices.at(-1)[1]}));
    assert.match(result.msg,re);
    return result;
  };
  await start('settle');
  await tap(target);
  let r=await complete(/优先配置已保存.*待同步/);
  assert.deepEqual(r.writes,[{enabled:true,forced_macs:[mac],expected_forced_macs:[]}]);
  assert.equal(r.tone,'warn');
  await page.waitForFunction(()=>!V6.express.watching && V6.express.dataplane_status==='verified');
  assert.equal(await page.evaluate(()=>reads),2);
  assert.match(await card.innerText(),/仅下行已核验/);
  const tags=await page.evaluate(()=>{
    const d=devBy(selected);
    return [v6DeviceBadgesHtml(d),v6DeviceEscortStripHtml(d),v6RenderHeroCardHtml()];
  });
  for(const item of tags) {
    assert.match(item,/仅下行已核验/);
    assert.doesNotMatch(item,/低延迟优先转发生效中|护航生效中|双向规则已核验|自动加速中/);
  }
  const other='02:00:00:00:00:aa';
  await page.evaluate(m=>{exSnapshot.forced_macs.push(m);notices=[];scenario='verified';},other);
  await page.locator('#undo-btn').tap();
  r=await complete(/已撤销/);
  assert.deepEqual(r.writes.at(-1),{forced_macs:[other],expected_forced_macs:[mac,other].sort()});
  assert.equal(await enable.getAttribute('aria-checked'),'true');
  console.log('PASS 从关闭状态新增设备，后台待同步转为仅下行，撤销后保留其他设备并保持总开关');

  await start('write-delay');
  await tap(enable);
  await page.waitForFunction(()=>typeof window.resumeWrite==='function');
  assert.equal(await enable.getAttribute('aria-checked'),'true');
  await tap(auto);
  assert.match(await page.evaluate(()=>notices.at(-1)[0]),/正在核对/);
  await page.evaluate(()=>{notices=[];resumeWrite();});
  r=await complete(/优先配置已保存/);
  assert.equal(r.writes.length,3);
  assert.equal(await enable.getAttribute('aria-checked'),'false');
  let [n,m]=await start('reject');
  await tap(enable);
  r=await complete(/未确认.*保存失败/);
  assert.equal(r.writes.length,m+1);
  assert.equal(r.reads,n+2);
  assert.equal(await enable.getAttribute('aria-checked'),'false');
  [n,m]=await start('drop');
  await tap(enable);
  r=await complete(/未确认.*断开/);
  assert.equal(r.writes.length,m+1);
  assert.equal(r.reads,n+2);
  assert.equal(await enable.getAttribute('aria-checked'),'true');
  assert.equal(await page.locator('#undo-pill').isVisible(),false);
  console.log('PASS 保存进行时开关不抢先改变，重复点击不排队，失败和断线仅刷新一次且不提供虚假撤销');

  [n,m]=await start('conflict');
  await tap(target);
  r=await complete(/名单已变化/);
  assert.equal(r.writes.length,m+1);
  assert.equal(r.reads,n+2);
  assert.deepEqual(await page.evaluate(()=>V6.express.forced_macs),['02:00:00:00:00:dd']);
  [n,m]=await start('mismatch');
  await tap(auto);
  r=await complete(/未收到相符/);
  assert.equal(r.writes.length,m+1);assert.equal(r.reads,n+2);
  assert.equal(await auto.getAttribute('aria-checked'),'false');
  [n,m]=await start('read-delay');
  await tap(auto);
  await page.waitForFunction(()=>typeof window.resumeRead==='function');
  await page.evaluate(()=>{api.bumpWriteGen();resumeRead();});
  r=await complete(/状态已变化/);assert.equal(r.writes.length,m);
  console.log('PASS 并发名单 409、回执与目标冲突、代次变化均未覆盖新状态');

  [n,m]=await start('read-fail');
  await tap(auto);
  r=await complete(/未提交.*读取失败/);
  assert.equal(r.writes.length,m);
  assert.equal(await card.locator('[data-v6-tog]').count(),0);
  assert.match(await card.innerText(),/配置未读到/);
  await start('verified');
  await tap(card.locator('[data-v6-tile="express"]'));
  r=await complete(/已重新读取/);assert.equal(r.writes.length,m);
  await start('failure');
  await tap(auto);
  r=await complete(/已保存.*执行失败/);
  assert.equal(r.tone,'warn');
  assert.match(await card.innerText(),/执行失败/);
  await start('legacy');
  await page.evaluate(()=>{delete exSnapshot.dataplane_status;});
  await tap(target);
  r=await complete(/执行未核验/);assert.equal(r.tone,'warn');
  assert(!('expected_forced_macs' in r.writes.at(-1)));
  assert.doesNotMatch(await card.innerText(),/自动护航中|全速|已核验/);
  console.log('PASS 读取失败保留重读，旧接口不发送新字段，保存成功但规则失败有独立告警');
  assert.deepEqual(errors,[]);
}
async function main() {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-express-ui-'));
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
