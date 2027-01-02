// node test/js/hotspot_contract.cjs [后端仓库根目录]
// 触控页面对接真实配置和动作处理函数，只操作临时目录，不启动热点。
'use strict';
const pausePreview = require('./preview_idle.cjs');
const assert=require('node:assert/strict');
const runContract=require('./ui_contract.cjs');
const source=String.raw`package main

import (
 "bufio"
 "encoding/json"
 "net/http"
 "net/http/httptest"
 "os"
 "path/filepath"
 "strings"
 "testing"
)

func TestWebUIHotspotContract(t *testing.T) {
 dir:=t.TempDir()
 defer os.Chmod(filepath.Join(dir,"data"),0700)
 for _,name:=range []string{"bin","etc","data","logs","run"}{
  if err:=os.Mkdir(filepath.Join(dir,name),0700);err!=nil{t.Fatal(err)}
 }
 t.Setenv("PATH",filepath.Join(dir,"bin"))
 seed:=map[string]any{"version":1,"devices":map[string]any{},"hotspot_auto":true,
  "hotspot_ssid":"测试热点","hotspot_delay":60,"hotspot_time_enable":false,
  "hotspot_time_start":"08:00","hotspot_time_end":"23:00","hotspot_charging_only":false}
 raw,err:=json.Marshal(seed)
 if err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"data/rules.json"),raw,0600);err!=nil{t.Fatal(err)}
 if err:=os.WriteFile(filepath.Join(dir,"run/native_dp.disabled"),nil,0600);err!=nil{t.Fatal(err)}
 restart:=func()*http.ServeMux{
  s:=newServer(dir);mux:=http.NewServeMux()
  mux.HandleFunc("/api/action",s.handleAction);mux.HandleFunc("/api/config",s.apiConfig)
  return mux
 }
 mux:=restart()
 scan:=bufio.NewScanner(os.Stdin)
 output:=json.NewEncoder(os.Stdout)
 for scan.Scan(){
  var in struct{Op,Method,Path,Body,CSRF,ContentType string}
  if err:=json.Unmarshal(scan.Bytes(),&in);err!=nil{t.Fatal(err)}
  out:=map[string]any{"contract":true}
  switch in.Op{
  case "restart":mux=restart()
  case "write-only","read-only","normal":
   mode:=map[string]os.FileMode{"write-only":0300,"read-only":0500,"normal":0700}[in.Op]
   data:=filepath.Join(dir,"data")
   if e:=os.Chmod(data,mode);e!=nil{t.Fatal(e)}
   if in.Op=="write-only"{
    if f,e:=os.Open(data);e==nil{f.Close();out["privileged"]=true}
   }
  case "external":
   if e:=rulesStore.Mutate(dir,func(m map[string]any)error{m["hotspot_auto"]=false;return nil});e!=nil{t.Fatal(e)}
  case "broken-marker":
   if e:=os.Symlink("other",filepath.Join(dir,"run/hotspot_schedule.last"));e!=nil{t.Fatal(e)}
  case "request":
   if in.Method=="POST" && in.Path=="/api/action"{
    var req actionReq
    if json.Unmarshal([]byte(in.Body),&req)!=nil{t.Fatal("invalid body")}
    switch req.Action{case "hotspot_save","hotspot_schedule_set","hotspot_iface_set":default:t.Fatal("unexpected action")}
   }else if in.Method!="GET"||in.Path!="/api/config"{t.Fatal("unexpected endpoint")}
   r:=httptest.NewRequest(in.Method,in.Path,strings.NewReader(in.Body))
   r.RemoteAddr="127.0.0.1:4200";r.Header.Set("X-HNC-CSRF",in.CSRF);r.Header.Set("Content-Type",in.ContentType)
   w:=httptest.NewRecorder();mux.ServeHTTP(w,r)
   if strings.Contains(w.Body.String(),"测试测试")||strings.Contains(w.Body.String(),"hotspot_pass"){t.Fatal("password exposed")}
   out["status"],out["body"]=w.Code,w.Body.String()
  default:t.Fatal("unexpected command")
  }
  state,e:=readControlRules(dir,nil)
  if e!=nil{t.Fatal(e)}
  out["credential_match"]=state["hotspot_pass"]=="测试测试"
  if e:=output.Encode(out);e!=nil{t.Fatal(e)}
 }
 if e:=scan.Err();e!=nil{t.Fatal(e)}
}
`;

async function verify(page,html,call) {
  const base='http://localhost', errors=[], writes=[];
  let reads=0, drop=false, duringSave;
  page.setDefaultTimeout(10000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(),url=req.url();
    if(url===base+'/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if(![base+'/api/config',base+'/api/action'].includes(url)){errors.push(url);return route.abort();}
    const method=req.method(),headers=req.headers();
    const answer=await call('request',{method,path:url.slice(base.length),body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    if(method==='GET')reads++;
    else {
      const body=req.postDataJSON();
      writes.push({action:body.action,keys:Object.keys(body.params).sort(),status:JSON.parse(answer.body).status,credential:answer.credential_match});
      if(duringSave){const edit=duringSave;duringSave=null;await edit();}
      if(drop){drop=false;return route.abort();}
    }
    return route.fulfill({status:answer.status,body:answer.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await pausePreview(page);
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__)throw Error('仅允许隔离预览');
    await api._q;
    const local=req, show=toast;
    window.fetch=window.testFetch;window.notices=[];
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.req=function(method,url,body,opt){
      if(url==='/api/config'||url==='/api/action') return fetchReq(method,url,body,opt);
      return local(...arguments);
    };
    S.page='settings';S.connected=true;S.setLv='all';S.open={'scard-hs':true,hs:true,hsched:true,iface:true};
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-settings');pane.classList.add('on');pane.replaceChildren();
    await loadConfig();renderSettings(false);
  });
  const pwd=page.locator('#hs-pass'),delay=page.locator('#hs-delay'),name=page.locator('#hs-ssid'),iface=page.locator('#iface-pref');
  const tap=async el=>{await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await el.tap();};
  const submit=async (key,re,kind='ok',count=1)=>{
    const n=writes.length;
    await page.evaluate(()=>{notices=[];});
    await tap(page.locator('[data-act="'+key+'"]'));
    await page.waitForFunction(()=>!hotspotSettingsBusy && notices.length);
    const [text,tone]=await page.evaluate(()=>notices.at(-1));
    assert.match(text,re);assert.equal(tone,kind);assert.equal(writes.length,n+count);
    return writes.at(-1);
  };
  await delay.fill('0.25');await submit('hs-save',/整数秒/,'err',0);
  await delay.fill('-1');await submit('hs-save',/整数秒/,'err',0);
  await delay.fill('0');await name.fill('热点'.repeat(6));
  await submit('hs-save',/UTF-8/,'err',0);
  await name.fill('测试热点');await pwd.fill('1'.repeat(7));
  await submit('hs-save',/8~63/,'err',0);
  await pwd.fill('');
  await call('external');
  let result=await submit('hs-save',/已保存/);
  assert.deepEqual(result.keys,['delay_sec']);
  assert.equal(await delay.inputValue(),'0');
  assert.equal(await page.locator('[data-set="hs-auto"]').getAttribute('aria-checked'),'false');
  for (const enabled of [true,false]) {
    const before=writes.length,sw=page.locator('[data-set="hs-auto"]');
    await page.evaluate(()=>{notices=[];});
    await tap(sw);
    await page.waitForFunction(v=>notices.length && S.cfg.hotspot_autostart===v,enabled);
    assert.equal(writes.length,before+1);assert.deepEqual(writes.at(-1).keys,['autostart']);
    assert.equal(await sw.getAttribute('aria-checked'),String(enabled));
    assert.equal(await delay.inputValue(),'0');
  }
  console.log('PASS 只发修改的延迟，0 秒与未修改严格区分，保留其他端更改的自启状态，非法字节长度和小数均未写入');

  await pwd.fill('测试测试');await name.fill(' 保留空格 ');
  result=await submit('hs-save',/已保存.*密码不回传/);
  assert.deepEqual(result.keys,['password','ssid']);
  assert.equal(result.credential,true);assert.equal(await pwd.inputValue(),'');
  await call('restart');
  await page.evaluate(async()=>{await loadConfig();renderSettings(false);});
  assert.equal(await name.inputValue(),' 保留空格 ');assert.equal(await delay.inputValue(),'0');
  console.log('PASS 12 字节中文密码与带首尾空格的 SSID 可保存，服务重建后保持，密码未出现在响应或页面');

  await delay.fill('21');await name.fill('临时热点');
  duringSave=async()=>{
    await name.fill(' 保留空格 ');await delay.fill('22');
    await page.evaluate(()=>renderSettings(false));
  };
  await submit('hs-save',/已保存/);
  assert.equal(await delay.inputValue(),'22');
  assert.equal(await name.inputValue(),' 保留空格 ');
  assert.equal(await page.evaluate(()=>S.cfg.hotspot_ssid),'临时热点');
  drop=true;
  result=await submit('hs-save',/未确认.*重新读取/,'warn');
  assert.deepEqual(result.keys,['delay_sec','ssid']);
  assert.equal(await page.evaluate(()=>S.cfg.hotspot_ssid),' 保留空格 ');
  assert.equal(result.credential,true);
  assert.equal(await page.evaluate(()=>S.cfg.hotspot_delay_sec),22);
  console.log('PASS 在途回执不抹掉新草稿，模拟保存后断开只回读，不会再次写入');

  if (!(await call('write-only')).privileged) {
    await delay.fill('177');
    result=await submit('hs-save',/已替换.*持久化未确认/,'warn');
    assert.equal(result.status,'partial');
    assert.equal(await page.evaluate(()=>S.cfg.hotspot_delay_sec),177);
    await call('read-only');
    await delay.fill('178');
    result=await submit('hs-save',/未写入.*已重新读取/,'warn');
    assert.equal(result.status,'failed');
    assert.equal(await page.evaluate(()=>S.cfg.hotspot_delay_sec),177);
    assert.equal(await delay.inputValue(),'178');
    console.log('PASS 目录同步失败会展示已替换且持久性未知，发布前失败保留旧值和待提交草稿');
  }
  await call('normal');
  await iface.fill('-ap0');await submit('iface-save',/不合法/,'err',0);
  for (const nic of ['rndis0','ncm0','bt-pan','bnep0','eth0']) {
    await iface.fill(nic); await submit('iface-save',/Wi-Fi 热点接口/,'err',0);
  }
  await iface.fill('ap_br_wlan2');result=await submit('iface-save',/已保存/);
  assert.equal(result.action,'hotspot_iface_set');assert.equal(await page.evaluate(()=>S.cfg.hotspot_iface),'ap_br_wlan2');
  await iface.fill('auto');await submit('iface-save',/已保存/);
  assert.equal(await page.evaluate(()=>S.cfg.hotspot_iface),'');
  const time=page.locator('[data-local="sched-time"]'),charge=page.locator('[data-local="sched-charge"]');
  const start=page.locator('#hs-t-start'),end=page.locator('#hs-t-end');
  const schedule=()=>page.evaluate(()=>[S.cfg.hotspot_time_enable,S.cfg.hotspot_charging_only,S.cfg.hotspot_time_start,S.cfg.hotspot_time_end]);
  for(const [enable,disconnect] of [[true,false],[false,true]]) {
    assert.deepEqual(await schedule(),[false,false,'08:00','23:00']);
    if(enable){await tap(time);await tap(charge);}
    await start.fill('09:30');await end.fill('22:15');
    duringSave=async()=>{
      if(enable){await tap(time);await tap(charge);}
      await start.fill('08:00');await end.fill('23:00');
      if(disconnect)await page.evaluate(()=>renderSettings(false));
    };
    drop=disconnect;
    await submit('sched-save',disconnect ? /未确认.*重新读取/ : /已保存/,disconnect ? 'warn' : 'ok');
    assert.deepEqual(await schedule(),[enable,enable,'09:30','22:15']);
    assert.deepEqual([await time.getAttribute('aria-checked'),await charge.getAttribute('aria-checked'),
      await start.inputValue(),await end.inputValue()],['false','false','08:00','23:00']);
    result=await submit('sched-save',/已保存/);
    assert.deepEqual(result.keys,['charging_only','end','start','time_enable']);
    assert.deepEqual(await schedule(),[false,false,'08:00','23:00']);
  }
  result=await submit('sched-save',/已保存/);
  assert.deepEqual(result.keys,['charging_only','time_enable']);
  console.log('PASS 保存时改回起止时间，正常回执及断线后回读均保留还原值，保存后不再重复提交时间');
  const peerSchedule=async active=>{
    const response=await call('request',{method:'POST',path:'/api/action',csrf:'1',contentType:'application/json',
      body:JSON.stringify({action:'hotspot_schedule_set',params:{time_enable:String(active),charging_only:String(active),start:'08:00',end:'23:00'}})});
    assert.equal(response.status,200);
    await page.evaluate(async()=>{await loadConfig();renderSettings(false);});
    assert.deepEqual([await time.getAttribute('aria-checked'),await charge.getAttribute('aria-checked')],
      [String(active),String(active)]);
  };
  await tap(time);await tap(time);
  await peerSchedule(true);
  await tap(time);await tap(charge);
  drop=true;
  await submit('sched-save',/未确认.*重新读取/,'warn');
  assert.deepEqual(await schedule(),[false,false,'08:00','23:00']);
  await peerSchedule(true);
  await peerSchedule(false);
  console.log('PASS 定时开关撤回编辑或写回执丢失但读回一致后，显示另一端的新配置');
  await tap(time);await tap(charge);await start.fill('09:30');
  await tap(page.locator('[data-set="hs-auto"]'));
  await page.waitForFunction(()=>S.cfg.hotspot_autostart && !document.querySelector('[data-set="hs-auto"][aria-busy]'));
  await submit('sched-save',/已保存/);
  assert.deepEqual(await page.evaluate(()=>[S.cfg.hotspot_time_enable,S.cfg.hotspot_charging_only,S.cfg.hotspot_time_start]),[true,true,'09:30']);
  console.log('PASS 保存自启开关后，定时、充电及时间草稿均能提交');
  await tap(charge);
  await start.fill('23:30');await end.fill('06:15');
  result=await submit('sched-save',/已保存/);
  assert.equal(result.action,'hotspot_schedule_set');assert.equal(result.status,'saved');
  await call('broken-marker');
  await tap(charge);
  result=await submit('sched-save',/已保存.*未重置/,'warn');assert.equal(result.status,'partial');
  await call('restart');
  assert.deepEqual(await page.evaluate(async()=>{
    const c=await loadConfig();
    return [c.hotspot_time_enable,c.hotspot_time_start,c.hotspot_time_end,c.hotspot_charging_only];
  }),[true,'23:30','06:15',true]);
  assert.deepEqual(errors,[]);
  console.log('PASS 自动与手动接口、跨午夜和定时标记失效部分保存，GET '+reads+'，POST '+writes.length);
}
runContract('Hotspot',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
