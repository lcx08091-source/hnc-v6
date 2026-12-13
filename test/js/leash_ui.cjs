// node test/js/leash_ui.cjs [预览 HTML]
// 移动 Chromium 真实页面，仅使用拦截后的演示数据验证共享下载上限、更新会话归属、预检和回执。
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
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__) throw Error('只允许隔离预览');
    await api._q;
    if(v6CockpitRead) await v6CockpitRead.promise;
    const fake=req,show=toast,undo=undoToast;
    window.notices=[];window.writes=[];window.reads=0;window.scenario='ok';
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.undoToast=function(text,fn,opt){notices.push([text,opt&&opt.kind]);return undo(...arguments);};
    S.page='vector';S.connected=true;S.hotspot.active=true;S.devicesStale=false;
    V6.subtab='escort';V6.advOpen.leash=true;
    document.querySelector('#p-devices').classList.remove('on');
    document.querySelector('#p-vector').classList.add('on');
    window.both=S.devices.filter(d=>d.online&&!d.blocked&&!d.sim&&d.ip).slice(0,2);
    const session=(d,i)=>({session_key:d.mac+'|update'+i+'.example',mac:d.mac,src_ip:d.ip,
      dst_host:'update'+i+'.example',down_bps:16125,down_bytes:66666666,
      state:'leashed',applied_kbps:i===0?129:0,paused:false,bypass_once:false});
    window.original={ok:true,enabled:true,grace_mb:55,leash_kbps:129,sessions:both.map(session),
      leashed_count:2,applied_count:1,unapplied_count:1,dataplane_status:'partial',dataplane_error:'同一地址存在放行组'};
    window.reset=(patch={})=>{
      if(V6.leash.saving)throw Error('上次写入未完成');
      window.scenario='ok';window.snap=Object.assign(structuredClone(original),patch);notices=[];dismissUndo(true);
      S.hotspot.active=true;v6ApplyLeashData(snap,true);renderVectorPage(false);
    };
    window.req=async function(method,url,body){
      if(url!==V6_API.updateLeash)return fake(...arguments);
      const mode=scenario;
      if(method==='GET') {
        reads++;
        if(mode==='read-fail')throw HttpError('不可读',503);
        if(mode==='expire')snap.sessions=[];
        return structuredClone(snap);
      }
      writes.push(structuredClone(body));
      if(mode==='delay')await new Promise(res=>{window.release=res;});
      if(body.action==='config'){
        for(const key of ['enabled','grace_mb','leash_kbps'])if(key in body)snap[key]=body[key];
        if(mode==='mismatch')return {...snap,enabled:!snap.enabled};
        if(mode==='drop')throw HttpError('断开',0);
        return structuredClone(snap);
      }
      const row=snap.sessions.find(x=>x.session_key===body.session_key);
      if(!row || body.mac!==row.mac || body.dst_host!==row.dst_host) throw Error('请求超出原会话');
      row.paused=body.action==='pause_update';row.bypass_once=body.action==='bypass_once';
      row.state=row.paused?'paused':row.bypass_once?'bypassed':'grace_fullspeed';row.applied_kbps=0;
      snap.leashed_count=snap.sessions.filter(x=>x.state==='leashed').length;
      snap.applied_count=0;snap.unapplied_count=snap.leashed_count;
      snap.dataplane_status='pending_sync';snap.dataplane_error='';
      if(mode==='partial')throw HttpError('防火墙不完整',500,{ok:false,status:'partial',
        steps:{config:'verified',firewall:'partial'},detail:'缺少 IPv6'});
      return {...structuredClone(snap),status:'verified',steps:{config:'verified',firewall:'verified'},
        bypassed_sessions:mode==='miss'?0:1};
    };
    reset();
  });
  const card=page.locator('#v6-card-leash');
  await card.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));
  // Chromium 在慢帧可以先给出标题，下一帧才把已经挂载的会话写入 innerText。
  // 两个测试域名与各自的标签都已进入可见文本后再取同帧结果。等待条件不依赖标签的预期值。
  const firstFrame=await page.waitForFunction(()=>{
    const root=document.getElementById('v6-card-leash'),text=root&&root.innerText;
    if(!text||!text.includes('update0.example')||!text.includes('update1.example'))return false;
    const states=Array.from(root.querySelectorAll('.v6-flow-item .v6-mono-badge'),el=>el.innerText);
    if(states.length!==2||states.some(label=>!label||!text.includes(label)))return false;
    return {text,states};
  });
  const initial=await firstFrame.jsonValue();
  await firstFrame.dispose();
  assert.match(initial.text,/后台大下载/);
  assert.deepEqual(initial.states,['共享上限已核验','限幅待核验']);
  const badge=()=>page.evaluate(()=>both.map(d=>v6IsDeviceLeashed(d)));
  const selectors=act=>card.locator('[data-v6-act="leash-'+act+'"]');
  const toggle=card.locator('[data-v6-tog="leash"]');
  const tap=async el=>{await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await el.tap();};
  const begin=async mode=>page.evaluate(v=>{scenario=v;notices=[];dismissUndo(true);return writes.length;},mode);
  const end=async (total,match,tone)=>{
    await page.waitForFunction(()=>notices.length&&!V6.leash.saving&&!api.writeInFlight);
    const r=await page.evaluate(()=>({writes,text:notices.at(-1)[0],tone:notices.at(-1)[1]}));
    assert.equal(r.writes.length,total);assert.match(r.text,match);assert.equal(r.tone,tone);return r.writes.at(-1);
  };
  assert.deepEqual(await badge(),[true,false]);
  assert.equal(await page.evaluate(()=>v6ActiveLeashedCount()),1);
  assert.match(initial.text,/共享下载上限 0.129 Mbps/);
  assert.match(initial.text,/规则部分执行.*已核验 1\/2.*同一地址存在放行组/);
  assert.match(initial.text,/限幅待核验/);
  assert.doesNotMatch(initial.text,/全速|已限幅/);
  assert.equal(await page.evaluate(()=>v6IsDeviceLeashed({...both[1],ip:both[0].ip})),false);
  for (const condition of ['old','stale','off','ifchange','dup','key','mac']) {
    await page.evaluate(mode=>{
      reset();
      if(mode==='old') {
        delete snap.dataplane_status;delete snap.applied_count;delete snap.sessions[0].applied_kbps;
      }
      if(mode==='dup') snap.sessions.push({...snap.sessions[0]});
      if(mode==='key') snap.sessions[0].session_key=both[1].mac+'|update0.example';
      if(mode==='mac') snap.sessions[0].mac='';
      v6ApplyLeashData(snap,true);
      if(mode==='stale') V6.leash.readAt-=31000;
      if(mode==='off')S.hotspot.active=false;
      if(mode==='ifchange'){V6.leash.iface='ap0';S.hotspot.iface='ap1';}
      v6RefreshExpress();
    },condition);
    assert.deepEqual(await badge(),[false,false],condition);
    assert.equal(await page.evaluate(()=>v6ActiveLeashedCount()),0,condition);
    assert.doesNotMatch(await card.innerText(),/共享上限已核验/,condition);
    if(['key','mac','dup'].includes(condition))assert.equal(await card.locator('.v6-flow-item').first().locator('button').count(),0);
  }
  console.log('PASS 核验与目标分开，部分成功只标实际会话。旧端、同 IP 不同 MAC、过期、网卡切换、地址冲突和重复键不冒充已执行');
  await page.evaluate(()=>reset());
  let n=await begin('partial');
  await tap(selectors('pause-toggle').first());
  let body=await end(n+1,/暂停更新.*已保存.*防火墙仅部分/,'warn');
  assert.equal(body.session_key,body.mac+'|'+body.dst_host);
  assert.equal(body.action,'pause_update');
  n=await begin('ok');await tap(selectors('pause-toggle').first());
  body=await end(n+1,/解除暂停.*防火墙规则已核验.*待同步/,'warn');
  assert.equal(body.action,'resume_update');
  n=await begin('miss');await tap(selectors('release').first());
  body=await end(n+1,/回读与请求不一致/,'warn');assert.equal(body.action,'bypass_once');
  await page.evaluate(()=>reset());
  n=await begin('expire');await tap(selectors('release').first());
  await end(n,/会话已变化/,'warn');
  console.log('PASS 暂停与恢复对照防火墙及共享下载规则两份回执，放行未匹配会话警告，过期会话不会扩大范围');
  await page.evaluate(()=>reset());
  const mb=card.locator('#v6-ul-grace'),kb=card.locator('#v6-ul-kbps');
  for(const [field,value,restore] of [[mb,'9','55'],[mb,'10241','55'],[kb,'128.5','129'],[kb,'','129'],[kb,'1000001','129']]){
    n=await begin('ok');await field.fill(value);await tap(selectors('save'));await end(n,/均填整数/,'warn');await field.fill(restore);
  }
  n=await begin('delay');await kb.fill('257');await tap(selectors('save'));
  await page.waitForFunction(()=>!!window.release);
  await kb.fill('777');await tap(toggle);
  assert.match(await page.evaluate(()=>notices.at(-1)[0]),/正在核对/);
  await page.evaluate(()=>release());
  body=await end(n+1,/配置已保存.*部分执行/,'warn');
  assert.deepEqual(body,{action:'config',leash_kbps:257});
  assert.equal(await kb.inputValue(),'777');
  assert.equal(await toggle.getAttribute('aria-checked'),'true');
  n=await begin('ok');await tap(selectors('save'));
  body=await end(n+1,/配置已保存/,'warn');
  assert.deepEqual(body,{action:'config',leash_kbps:777});
  assert.equal(await kb.evaluate(el=>el.defaultValue),'777');
  await mb.fill('678');
  n=await begin('ok');await tap(selectors('preset-grace').first());
  body=await end(n+1,/配置已保存/,'warn');
  assert.deepEqual(body,{action:'config',grace_mb:100});
  assert.equal(await mb.inputValue(),'100');
  console.log('PASS 不合法额度和限幅未提交，在途数据不覆盖新草稿且可再次提交，预设只更改额度，按钮互斥且不乐观切换');
  await page.evaluate(()=>{clearDirtyInputs(document.getElementById('v6-card-leash'));reset();});
  n=await begin('mismatch');await tap(toggle);await end(n+1,/配置回执与请求不一致.*已重新读取/,'warn');
  assert.equal(await toggle.getAttribute('aria-checked'),'false');
  n=await begin('read-fail');await tap(toggle);await end(n,/未提交/,'warn');
  assert.deepEqual(await badge(),[false,false]);assert.match(await card.innerText(),/重新读取/);
  n=await begin('ok');await tap(card.locator('[data-v6-tile="leash"]'));await end(n,/重新读取/,'warn');
  assert.equal(await toggle.getAttribute('aria-checked'),'false');
  await page.evaluate(()=>reset({config_available:false,config_error:'限幅配置损坏，已停用'}));
  assert.match(await card.innerText(),/配置损坏/);assert.equal(await toggle.count(),0);
  n=await begin('ok');await tap(card.locator('[data-v6-tile="leash"]'));await end(n,/配置损坏/,'warn');
  assert.equal(await selectors('repair').count(),0);
  await page.evaluate(()=>{
    reset({config_available:false,config_error:'损坏',config_repairable:true,repair_sha256:'a'.repeat(64)});
    V6.leash.directAt-=15000;V6.mutUntil.leash=0;
    v6ApplyLeashData(original,false,true); renderVectorPage(false);
  });
  assert.equal(await toggle.count(),0);assert.equal(await selectors('repair').count(),1);
  await page.evaluate(()=>reset({config_available:false,config_repairable:true,repair_sha256:'错误'}));
  assert.equal(await selectors('repair').count(),0);
  assert.deepEqual(errors,[]);
  console.log('PASS 回执不符、读取失败和配置损坏如实提示，重读不会改写配置');
}
async function main() {
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'hnc-leash-ui-'));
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
