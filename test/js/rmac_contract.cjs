// node test/js/rmac_contract.cjs [后端仓库根目录]
// 移动 Chromium 和真实 Go API 配置、回读、重建服务联动。只有临时目录和固定脚本回执，
// 设备为空，不操作任何网络规则，不代表内核或真机的隔离效果。
'use strict';
const assert=require('node:assert/strict'),runContract=require('./ui_contract.cjs');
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

func TestWebUIRmacContract(t *testing.T) {
	dir:=t.TempDir()
	for _,sub:=range []string{"data","run","bin","etc","logs"} {
		if err:=os.MkdirAll(filepath.Join(dir,sub),0700);err!=nil{t.Fatal(err)}
	}
	if err:=os.Symlink("/bin/sh",filepath.Join(dir,"bin","sh"));err!=nil{t.Fatal(err)}
	t.Setenv("PATH",filepath.Join(dir,"bin"))
	t.Setenv("HNC_DIR",dir)
	write:=func(name,data string){filterWrite(t,filepath.Join(dir,name),data)}
	state:=func(active bool){
		if active {write("run/hnc_state","ACTIVE:wlan2")}else{write("run/hnc_state","OFF")}
	}
	state(false)
	write("data/rules.json","{\"version\":1,\"devices\":{},\"client_isolation_enabled\":false}")
	write("data/devices.json","{}")
	s:=newServer(dir)
	input:=bufio.NewScanner(os.Stdin)
	output:=json.NewEncoder(os.Stdout)
	for input.Scan(){
		var in struct{ Op,Method,Path,Body,CSRF,ContentType,Scenario string }
		if err:=json.Unmarshal(input.Bytes(),&in);err!=nil{t.Fatal(err)}
		out:=map[string]any{"contract":true}
		switch in.Op {
		case "restart":
			s=newServer(dir)
		case "corrupt":
			write("data/rmac_policy.json","{")
		case "request":
			req:=httptest.NewRequest(in.Method,in.Path,strings.NewReader(in.Body))
			req.Header.Set("X-HNC-CSRF",in.CSRF)
			req.Header.Set("Content-Type",in.ContentType)
			req.RemoteAddr="127.0.0.1:4100"
			w:=httptest.NewRecorder()
			switch {
			case in.Path=="/api/config" && in.Method==http.MethodGet:
				s.apiConfig(w,req)
			case in.Path=="/api/action" && in.Method==http.MethodPost:
				var a actionReq
				if json.Unmarshal([]byte(in.Body),&a)!=nil || a.Action!="client_isolation_set" && a.Action!="rmac_policy_set" {
					t.Fatal("unexpected action")
				}
				if a.Action=="client_isolation_set"{
					state(in.Scenario!="pending")
					script:="echo ISOLATION=off"
					if a.Params["enabled"]=="true"{script="echo ISOLATION=on iface=wlan2"}
					switch in.Scenario{
					case "failed":script="echo internal_failure;exit 14"
					case "partial":script="echo ISOLATION=partial ipv6_filter=unsupported;exit 8"
					case "wrong-iface":script="echo ISOLATION=on iface=wlan1"
					case "empty":script="exit 0"
					}
					write("bin/iptables_manager.sh",script+"\n")
				}
				s.handleAction(w,req)
				if in.Scenario=="changed"{state(false)}
			default:t.Fatal("unexpected API")
			}
			out["body"],out["status"]=w.Body.String(),w.Code
		default:t.Fatal("unexpected operation")
		}
		for _,name:=range []string{"rmac_policy","rules"}{
			b,err:=os.ReadFile(filepath.Join(dir,"data",name+".json"))
			if err==nil && json.Valid(b){out[name]=json.RawMessage(b)}
		}
		if err:=output.Encode(out);err!=nil{t.Fatal(err)}
	}
	if err:=input.Err();err!=nil{t.Fatal(err)}
}
`;

async function verify(page,html,call) {
  const base='http://localhost',errors=[],writes=[];
  let reads=0,scenario='ok',postGate;
  page.setDefaultTimeout(10000);
  page.on('pageerror',e=>errors.push(String(e)));
  const other=async params=>{
    const answer=await call('request',{path:'/api/action',method:'POST',csrf:'1',contentType:'application/json',
      body:JSON.stringify({action:'rmac_policy_set',params})});
    assert.equal(answer.status,200,answer.body);return answer;
  };
  await page.route('**/*',async route=>{
    const req=route.request(),url=req.url(),name=scenario;
    if(url===base+'/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if(![base+'/api/config',base+'/api/action'].includes(url)){errors.push('意外请求 '+url);return route.abort();}
    if(req.method()==='POST'&&name==='damaged')await call('corrupt');
    const method=req.method(),headers=req.headers(),answer=await call('request',{method,path:url.slice(base.length),body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type'],scenario:name});
    const r=JSON.parse(answer.body);
    if(method==='GET'){
      reads++;
      if(name==='legacy-conflict'){delete r.client_isolation_available;delete r.client_isolation_status;
        r.rmac_policy.client_isolation=!r.client_isolation_enabled;}
      if(name==='legacy') {delete r.client_isolation_available;delete r.client_isolation_status;delete r.rmac_policy_available;}
    } else {
      writes.push({name,status:answer.status,params:req.postDataJSON().params,r,rules:answer.rules,rp:answer.rmac_policy});
      if(name==='hold') await postGate;
      if(name==='drop')return route.abort('failed');
      if(name==='legacy') {delete r.steps;delete r.status;}
    }
    return route.fulfill({status:answer.status,json:r});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await page.waitForFunction(()=>S.booted&&!booting&&!pollBusy&&tickN>0);
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__)throw Error('只允许隔离预览');
    clearTimeout(pollT);stopSlowPolls();await api._q;
    const fake=req,show=toast;
    window.fetch=window.testFetch;window.notices=[];
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.req=function(method,url,body,opt){
      if(url==='/api/config'||url==='/api/action'&&['client_isolation_set','rmac_policy_set'].includes(body.action))return fetchReq(method,url,body,opt);
      return fake(...arguments);
    };
    S.page='settings';S.setLv='all';S.open={'scard-devm':true,rmacpol:true};S.cfgError='';
    document.querySelector('#p-devices').classList.remove('on');
    const p=document.querySelector('#p-settings');p.classList.add('on');p.replaceChildren();
    window.refresh=async()=>{await loadConfig();renderSettings(false);};
    await refresh();
  });
  const active=page.locator('#rmac-auto'),iso=page.locator('[data-set="client-iso"]'),save=page.locator('[data-act="rmac-save"]');
  const score=page.locator('#rmac-score'),gc=page.locator('#rmac-gc');
  const tap=async b=>{await b.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await b.tap();};
  const begin=async mode=>{scenario=mode;await page.evaluate(()=>{notices=[];});return writes.length;};
  const end=async (count,reason,tone)=>{
    await page.waitForFunction(()=>!api.syncBusy&&!api.writeInFlight&&notices.length&&
      !document.querySelector('[data-act="rmac-save"].busy,[data-set="client-iso"].pending'));
    const [msg,kind]=await page.evaluate(()=>notices.at(-1));
    assert.equal(writes.length,count,msg);assert.match(msg,reason);assert.equal(kind,tone);
    return writes.at(-1);
  };
  const send=async (el,mode,reason,tone,changes=1)=>{
    const n=await begin(mode);await tap(el);return end(n+changes,reason,tone);
  };
  let n=await begin('ok');
  await score.fill('85.5');await tap(save);
  await end(n,/整数/,'warn');
  await score.fill('91');await gc.fill('1441');
  await send(save,'ok',/整数/,'warn',0);
  await gc.fill('30');
  await other({auto_inherit:'false',ephemeral_gc_minutes:'99'});
  let r=await send(save,'ok',/随机 MAC.*已核验/,'ok');
  assert.deepEqual(r.params,{auto_inherit_score:'91'});assert.equal(r.rp.auto_inherit,false);
  assert.equal(r.rp.ephemeral_gc_minutes,99);assert.equal(await gc.inputValue(),'99');
  await tap(active);await page.evaluate(()=>renderSettings(false));
  assert.equal(await active.getAttribute('aria-checked'),'true');
  r=await send(save,'ok',/已核验/,'ok');assert.deepEqual(r.params,{auto_inherit:'true'});
  assert.equal(r.r.steps.firewall,'not_applicable');
  console.log('PASS 范围与整数校验、保存单个阈值保留另一端开关和回收时长、单独保存继承开关');
  await score.fill('94');await other({auto_inherit_score:'96'});
  await send(save,'ok',/已变化.*未覆盖/,'warn',0);
  assert.equal(await score.inputValue(),'94');
  r=await send(save,'ok',/已核验/,'ok');assert.equal(r.rp.auto_inherit_score,94);
  await gc.fill('101');n=await begin('hold');
  let release;postGate=new Promise(res=>{release=res;});
  await tap(save);await page.waitForFunction(()=>api.syncBusy);
  await gc.fill('123');await tap(iso);
  assert.match(await page.evaluate(()=>notices.at(-1)[0]),/正在|未提交/);
  release();r=await end(n+1,/已核验/,'ok');
  assert.equal(r.rp.ephemeral_gc_minutes,101);assert.equal(await gc.inputValue(),'123');
  r=await send(save,'drop',/回执未确认.*重读/,'warn');
  assert.equal(r.rp.ephemeral_gc_minutes,123);assert.equal(await gc.inputValue(),'123');
  console.log('PASS 同字段并发先显示变更，保留未保存草稿，读回时不覆盖新输入，断开不重放');
  for(const [mode,wanted,state,reason,tone] of [
    ['pending',true,'pending',/已保存.*待同步/,'warn'],
    ['failed',false,'failed',/已保存.*同步失败/,'warn'],
    ['partial',true,'partial',/已保存.*仅部分/,'warn'],
    ['empty',false,'unknown',/已保存.*未核验/,'warn'],
    ['wrong-iface',true,'unknown',/已保存.*未核验/,'warn'],
    ['ok',false,'verified',/规则已核验/,'ok'],
    ['drop',true,'verified',/未确认/,'warn'],
    ['legacy',false,'legacy',/未核验/,'warn'],
    ['changed',true,'pending',/待重新核验/,'warn']
  ]) {
    r=await send(iso,mode,reason,tone);
    assert.equal(r.rules.client_isolation_enabled,wanted,mode);
    assert.equal(r.rp.client_isolation,wanted,mode);
    assert.equal(await iso.getAttribute('aria-checked'),String(wanted));
    if(state!=='legacy')assert.equal(await page.evaluate(()=>S.cfg.client_isolation_status),state,mode);
    assert.doesNotMatch(await page.evaluate(()=>notices.at(-1)[0]),/internal_failure/);
  }
  console.log('PASS 真实隔离配置双文件一致，待热点、脚本失败、仅 IPv4、空输出、接口变化、已核验、丢包及旧接口均准确呈现');
  scenario='legacy-conflict';await page.evaluate(()=>refresh());
  assert.match(await page.locator('[data-foldkey="scard-devm"]').innerText(),/隔离.*不一致/);
  assert.equal(await iso.count(),0);
  await call('restart');scenario='ok';await page.evaluate(()=>refresh());
  assert.equal(await gc.inputValue(),'123');assert.equal(await score.inputValue(),'94');
  r=await send(iso,'damaged',/未保存/,'err');
  assert.equal(r.r.steps.config,'failed');assert.equal(r.rules.client_isolation_enabled,true);
  assert.equal(await save.count(),0);assert.equal(await active.count(),0);assert.equal(await iso.count(),0);
  assert.match(await page.locator('[data-foldkey="scard-devm"]').innerText(),/随机 MAC.*不可读/);
  assert.deepEqual(errors,[]);
  console.log('PASS 旧端双值冲突、损坏策略不可写，服务重建后配置保持，页面 GET '+reads+' / POST '+writes.length+'，另端 POST 2');
}
runContract('Rmac',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
