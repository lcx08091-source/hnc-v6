// node test/js/vector_contract.cjs [后端仓库根目录]
// 移动页面 + Go httptest，临时目录、热点关闭、后台循环停用；验证保存、CAS、回读和重启，不操作宿主网络。
'use strict';
const assert=require('node:assert/strict'),{createHash}=require('node:crypto'),runContract=require('./ui_contract.cjs');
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

func TestWebUIVectorContract(t *testing.T) {
	dir:=t.TempDir()
	t.Setenv("PATH",dir)
	for _,sub:=range []string{"data","run","etc/dpi_rules.d"} {
		if err:=os.MkdirAll(filepath.Join(dir,sub),0700);err!=nil{t.Fatal(err)}
	}
	write:=func(name,data string){
		if err:=os.WriteFile(filepath.Join(dir,name),[]byte(data),0600);err!=nil{t.Fatal(err)}
	}
	const ex="/api/v6/express"
	const ul="/api/v6/update_leash"
	write("run/hnc_state","OFF")
	write("data/vector_express.json","{\"enabled\":true,\"auto_detect\":true,\"forced_macs\":[\"02:ab:cd:ef:00:01\"]}")
	initServer:=func()*http.ServeMux{
		s:=newServer(dir)
		mux:=http.NewServeMux()
		v:=s.v6State()
		off:=func() (<-chan struct{},Activity){return nil,Activity{Known:true,HotspotActive:false}}
		v.express.activityHook,v.leash.activityHook=off,off
		if !v.express.isHotspotOffReadOnly()||!v.leash.isHotspotOffReadOnly(){ t.Fatal("hotspot not idle") }
		mux.HandleFunc(ex,s.apiVectorExpress)
		mux.HandleFunc(ul,s.apiUpdateLeash)
		return mux
	}
	mux:=initServer()
	input:=bufio.NewScanner(os.Stdin)
	output:=json.NewEncoder(os.Stdout)
	for input.Scan(){
		var in struct{ Op,Method,Path,Body,CSRF,ContentType string }
		if err:=json.Unmarshal(input.Bytes(),&in);err!=nil{t.Fatal(err)}
		out:=map[string]any{"contract":true}
		switch in.Op {
		case "restart":
			mux=initServer()
		case "damage":
			write("data/update_leash.json",in.Body)
			mux=initServer()
		case "unsafe":
			path:=filepath.Join(dir,"data","update_leash.json")
			if err:=os.Remove(path);err!=nil{t.Fatal(err)}
			if err:=os.Symlink("vector_express.json",path);err!=nil{t.Fatal(err)}
			mux=initServer()
		case "request":
			if in.Path!=ex && in.Path!=ul {t.Fatal("unexpected endpoint")}
			if in.Method==http.MethodPost && in.Path==ul {
				var cfg struct{Action string}
				if json.Unmarshal([]byte(in.Body),&cfg)!=nil || cfg.Action!="config" { t.Fatal("unexpected operation") }
			}
			req:=httptest.NewRequest(in.Method,in.Path,strings.NewReader(in.Body))
			req.RemoteAddr="127.0.0.1:4100"
			req.Header.Set("X-HNC-CSRF",in.CSRF)
			req.Header.Set("Content-Type",in.ContentType)
			w:=httptest.NewRecorder()
			mux.ServeHTTP(w,req)
			out["status"],out["body"]=w.Code,w.Body.String()
		default:t.Fatal("unexpected operation")
		}
		for _,name:=range []string{"vector_express_state.json","update_leash_active.json"} {
			if _,err:=os.Stat(filepath.Join(dir,"run",name));!os.IsNotExist(err){t.Fatal("hotspot idle state polluted",name)}
		}
		for _,name:=range []string{"vector_express","update_leash"} {
			data,err:=os.ReadFile(filepath.Join(dir,"data",name+".json"))
			if err==nil && json.Valid(data) {out[name]=json.RawMessage(data)} else if err!=nil&&!os.IsNotExist(err){t.Fatal(err)}
		}
		archives,_:=filepath.Glob(filepath.Join(dir,"data","update_leash.json.corrupt.*"))
		copies:=[]string{}
		for _,path:=range archives{
			st,err:=os.Stat(path);if err!=nil || st.Mode().Perm()!=0600{t.Fatal("bad backup permissions")}
			b,err:=os.ReadFile(path);if err!=nil{t.Fatal(err)}
			copies=append(copies,string(b))
		}
		out["archives"]=copies
		if err:=output.Encode(out);err!=nil{t.Fatal(err)}
	}
	if err:=input.Err();err!=nil{t.Fatal(err)}
}
`;

async function verify(page,html,call) {
  const base='http://localhost',errors=[],writes=[],reads=[];
  const ex='/api/v6/express',ul='/api/v6/update_leash',target='02:ab:cd:ef:00:01',other='02:ab:cd:ef:00:02';
  let conflict=false,drop=false,replaceDamage=false,changeAfter=false,dropRead=0;
  page.setDefaultTimeout(9000);
  page.on('pageerror',e=>errors.push(String(e)));
  const otherWrite=async(path,payload)=>{
    const r=await call('request',{path,method:'POST',body:JSON.stringify(payload),csrf:'1',contentType:'application/json'});
    assert.equal(r.status,200,r.body);return r;
  };
  await page.route('**/*',async route=>{
    const req=route.request(),path=req.url().slice(base.length),method=req.method();
    if(req.url()===base+'/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if(![ex,ul].includes(path)){ errors.push('未预期的地址 '+req.url());return route.abort(); }
    if(method==='POST'&&path===ex&&conflict) {
      conflict=false;
      await otherWrite(ex,{forced_macs:[target,other]});
    }
    if(method==='POST'&&path===ul&&replaceDamage) {
      replaceDamage=false;
      await call('damage',{body:'{second'});
    }
    const headers=req.headers(),result=await call('request',{method,path,body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    if(method==='POST') {
      writes.push({path,status:result.status,archives:result.archives,request:req.postDataJSON(),reply:JSON.parse(result.body),config:result[path===ex?'vector_express':'update_leash']});
      if(drop){drop=false;return route.abort('failed');}
      if(changeAfter){changeAfter=false;await otherWrite(ul,{action:'config',grace_mb:512});}
    } else {
      reads.push(path);
      if(path===ul && dropRead && --dropRead===0)return route.abort('failed');
    }
    return route.fulfill({status:result.status,body:result.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await page.waitForFunction(()=>S.booted&&!booting&&!pollBusy&&tickN>0);
  await page.evaluate(async()=>{
    if (!window.__HNC_MOCK_PREVIEW__)throw Error('仅允许隔离预览');
    clearTimeout(pollT);stopSlowPolls();await api._q;
    if(v6CockpitRead) await v6CockpitRead.promise;
    const fake=req,show=toast,undo=undoToast;
    window.fetch=window.testFetch;window.notices=[];
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.undoToast=function(text,fn,opt){notices.push([text,opt&&opt.kind]);return undo(...arguments);};
    window.req=function(method,url){
      if([V6_API.express,V6_API.updateLeash].includes(url))return fetchReq(...arguments);
      return fake(...arguments);
    };
    S.page='vector';S.connected=true;S.hotspot.active=false;V6.subtab='escort';V6.advOpen.leash=true;
    document.querySelector('#p-devices').classList.remove('on');
    document.querySelector('#p-vector').classList.add('on');
    window.readCurrent=async function(){
      v6ApplyExpressData(await api.get(V6_API.express),true);
      v6ApplyLeashData(await api.get(V6_API.updateLeash),true);
      renderVectorPage(false);
    };
    await readCurrent();
  });
  const tap=async selector=>{
    const el=page.locator(selector);
    await el.evaluate(e=>e.scrollIntoView({block:'center',behavior:'instant'}));await el.tap();
  };
  const act=async (selector,match)=>{
    const count=writes.length;
    await page.evaluate(()=>{notices=[];});
    await tap(selector);
    await page.waitForFunction(()=>notices.length&&!V6.express.saving&&!V6.leash.saving&&!api.writeInFlight);
    const [text,tone]=await page.evaluate(()=>notices.at(-1));
    assert.match(text,match);assert.equal(writes.length,count+1);
    return {...writes.at(-1),text,tone};
  };
  const chip='#v6-card-express [data-mac="'+target+'"]';
  conflict=true;
  let r=await act(chip,/名单已变化.*未覆盖/);
  assert.equal(r.status,409);assert.deepEqual(r.request.expected_forced_macs,[target]);
  assert.deepEqual(r.config.forced_macs,[target,other]);
  r=await act(chip,/优先配置已保存/);
  assert.deepEqual(r.request.expected_forced_macs,[target,other]);assert.deepEqual(r.config.forced_macs,[other]);
  r=await act('#undo-btn',/撤销优先配置变更/);
  assert.deepEqual(r.request.expected_forced_macs,[other]);assert.deepEqual(r.config.forced_macs,[target,other]);
  assert.equal(r.reply.active,false);
  console.log('PASS 真实优先名单并发变更被 409 拦截，重读后仅删除选定设备，撤销保留其他设备，热点关闭未触发队列');
  const grace=page.locator('#v6-ul-grace'),rate=page.locator('#v6-ul-kbps'),save='[data-v6-act="leash-save"]';
  await grace.fill('123');await rate.fill('129');
  r=await act(save,/配置已保存.*(待命|热点未开启|待热点)/);
  assert.deepEqual(r.config,{enabled:true,grace_mb:123,leash_kbps:129});
  assert.equal(r.reply.applied_count,0);
  assert.equal(r.reply.dataplane_status,'pending_sync');assert.match(r.text,/规则待同步/);
  await call('restart');await page.evaluate(()=>readCurrent());
  assert.equal(await grace.inputValue(),'123');assert.equal(await rate.inputValue(),'129');
  await otherWrite(ul,{action:'config',grace_mb:875});
  await rate.fill('305');
  r=await act(save,/配置已保存/);
  assert.deepEqual(r.request,{action:'config',leash_kbps:305});
  assert.deepEqual(r.config,{enabled:true,grace_mb:875,leash_kbps:305});
  assert.equal(await grace.inputValue(),'875');
  const old=reads.length;drop=true;
  r=await act('[data-v6-tog="leash"]',/回执未确认.*已重新读取/);
  assert.equal(r.tone,'warn');assert.equal(r.config.enabled,false);
  assert.equal(await page.locator('[data-v6-tog="leash"]').getAttribute('aria-checked'),'false');
  assert(reads.slice(old).every(value=>value===ul));assert(reads.length>old);
  const repair='[data-v6-act="leash-repair"]',state=page.locator('#v6-ul-repair-state');
  const amount=page.locator('#v6-ul-repair-grace'),speed=page.locator('#v6-ul-repair-rate'),next='#v6-ul-repair-review';
  const damaged=async body=>{
    await call('damage',{body});
    await page.evaluate(()=>readCurrent());
    assert.equal(await page.locator('[data-v6-tog="leash"]').count(),0);
    assert.equal(await page.locator(save).count(),0);
    assert.equal(await page.locator(repair).count(),1);
  };
  await damaged('{first');
  const noWrites=writes.length;
  const prepare=async (invalid=false)=>{
    await page.evaluate(()=>sheetSettled());
    await tap(repair);
    assert.equal(await state.inputValue(),'');
    assert.equal(await amount.inputValue(),'');assert.equal(await speed.inputValue(),'');
    if(invalid) {
      await tap(next);assert.equal(await page.locator('#cf-ok').count(),0);
      assert.match(await page.evaluate(()=>notices.at(-1)[0]),/请选择/);
    }
    await state.selectOption('off');await speed.fill('129');
    if(invalid) {
      await amount.fill('150.5');await tap(next);
      assert.match(await page.evaluate(()=>notices.at(-1)[0]),/整数/);
      assert.equal(await page.locator('#cf-ok').count(),0);
    }
    await amount.fill('150');await tap(next);
    assert.match(await page.locator('#sheet-body').textContent(),/关闭.*150 MiB.*129 kbps.*备份/);
  };
  await prepare(true);
  await tap('#sheet [data-close]');
  assert.equal(writes.length,noWrites);
  await prepare();replaceDamage=true;
  r=await act('#cf-ok',/已变化.*未覆盖/);
  assert.equal(r.status,409);assert.deepEqual(r.archives,[]);
  assert.equal(r.request.repair_sha256,createHash('sha256').update('{first').digest('hex'));
  assert.equal(await page.locator(repair).count(),1);
  await prepare();
  const count=reads.length;
  r=await act('#cf-ok',/重建.*回读/);
  assert.deepEqual(r.request,{action:'config',enabled:false,grace_mb:150,leash_kbps:129,
    repair_sha256:createHash('sha256').update('{second').digest('hex')});
  assert.deepEqual(r.config,{enabled:false,grace_mb:150,leash_kbps:129});
  assert.deepEqual(r.archives,['{second']);assert.deepEqual(reads.slice(count),[ul,ul]);
  assert.equal(await page.locator(repair).count(),0);assert.equal(await grace.inputValue(),'150');
  await damaged('{lost');await prepare();drop=true;
  r=await act('#cf-ok',/回执未确认.*已重新读取/);
  assert.equal(r.status,200);assert.deepEqual(r.archives,['{second','{lost']);
  assert.equal(await page.locator(repair).count(),0);
  await damaged('{concurrent');await prepare();changeAfter=true;
  r=await act('#cf-ok',/重建后.*已变化/);
  assert.equal(r.tone,'warn');assert.equal(await grace.inputValue(),'512');
  await damaged('{failedread');await prepare();dropRead=2;
  const beforeLoss=reads.length;
  r=await act('#cf-ok',/回读未确认/);
  assert.equal(r.tone,'warn');assert.deepEqual(reads.slice(beforeLoss),[ul,ul]);
  assert.equal(await page.locator('[data-v6-tog="leash"]').count(),0);
  await call('unsafe');await page.evaluate(()=>readCurrent());
  assert.equal(await page.locator(repair).count(),0);assert.equal(await page.locator(save).count(),0);
  assert.match(await page.locator('#v6-card-leash').textContent(),/不可读/);
  assert.deepEqual(errors,[]);
  console.log('PASS 常规损坏文件才提供重建，三字段显式核对与二次确认，取消未提交，409 保留他端原件，成功后回读和 0600 备份，丢包未重试');
  console.log('PASS 更新共享上限按整数落盘，重建服务保持，修改单项保留另一端值，丢弃一次回执后未重放，页面 GET '+reads.length+' / POST '+writes.length+'，另端 POST 3');
}
runContract('Vector',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
