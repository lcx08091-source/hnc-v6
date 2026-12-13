// node test/js/host_firewall_contract.cjs [后端仓库根目录]
// Chromium → Go httptest。写入临时规则文件，复用独立防火墙测试替身，禁止启动外部命令。
// 真实配置读取、写入、错误码和补偿，HTTP 403 与执行器权限失败由用例注入。没有真实网络规则操作。
'use strict';
const assert=require('node:assert/strict');
const pausePreview=require('./preview_idle.cjs');
const runContract=require('./ui_contract.cjs');

const source=String.raw`package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebUIHostFirewallContract(t *testing.T) {
	t.Setenv("PATH", filepath.Join(t.TempDir(), "empty"))
	sf, calls := firewallFixture620(t)
	s := sf.srv
	s.writeCounter = NewWriteCounter()
	s.limitCtl = newLimitCtl(s.hncDir, &s.actionMu)
	restore := sf.restoreExec
	var saved []byte
	input := bufio.NewScanner(os.Stdin)
	output := json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct{ Op, Method, Path, Body, CSRF, ContentType string }
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "request":
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.RemoteAddr = "127.0.0.1:4100"
			req.Header.Set("X-HNC-CSRF", in.CSRF)
			req.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			if in.Method == http.MethodGet && (in.Path == "/api/local_apps/firewall" || in.Path == "/api/v6/local_apps/firewall") {
				s.apiSelfFirewall(w, req)
			} else if in.Method == http.MethodPost && in.Path == "/api/action" {
				var act actionReq
				if err := json.Unmarshal([]byte(in.Body), &act); err != nil {
					t.Fatal(err)
				}
				isUID := act.Action == "self_firewall_set" && act.Params["uid"] == "10123"
				isDomain := act.Action == "self_dns_block" && strings.HasSuffix(act.Params["domain"], ".test.example")
				if !isUID && !isDomain {
					t.Fatal("unexpected action")
				}
				s.handleAction(w, req)
			} else {
				t.Fatal("unexpected path")
			}
			out["status"], out["body"] = w.Code, w.Body.String()
		case "fail-write":
			tmp := fmt.Sprintf("%s.tmp.%d.%d", sf.persistPath(), os.Getpid(), selfFirewallWriteSeq.Load()+1)
			if err := os.Mkdir(tmp, 0700); err != nil {
				t.Fatal(err)
			}
		case "deny":
			sf.restoreExec = func(bool, string) error { return errors.New("permission denied <mock>") }
		case "retry":
			sf.restoreExec = restore
			if err := sf.SyncIfDirty(); err != nil {
				t.Fatal(err)
			}
		case "damage":
			b, err := os.ReadFile(sf.persistPath())
			if err != nil {
				t.Fatal(err)
			}
			saved = b
			writeFileT(t, sf.persistPath(), "{")
		case "restore":
			if _, err := writeSelfFirewallAtomic0600(sf.persistPath(), saved); err != nil {
				t.Fatal(err)
			}
		case "state":
		default:
			t.Fatal("unexpected test operation")
		}
		b, err := os.ReadFile(sf.persistPath())
		if err != nil {
			t.Fatal(err)
		}
		out["rules"], out["calls"], out["summary"] = string(b), *calls, sf.summary()
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
`;
runContract('HostFirewall',source,verify).catch(e=>{console.error(e);process.exitCode=1;});

async function verify(page,html,call) {
  const base='http://localhost',endpoint='/api/local_apps/firewall',errors=[],writes=[],reads=[];
  let forbidden=false;
  page.on('pageerror',error=>errors.push(String(error)));
  page.setDefaultTimeout(9000);
  await page.route('**/*',async route=>{
    const req=route.request(),url=req.url();
    if(url===base+'/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if(![base+endpoint,base+'/api/action'].includes(url)){errors.push('未允许的请求 '+url);return route.abort();}
    const method=req.method(),headers=req.headers();
    if(forbidden && method==='GET')return route.fulfill({status:403,json:{ok:false,error:'permission denied'}});
    const out=await call('request',{method,path:url.slice(base.length),body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    if(method==='GET') reads.push(out.status);
    else {
      assert.equal(headers['x-hnc-csrf'],'1');
      writes.push({req:req.postDataJSON(),status:out.status,body:JSON.parse(out.body),disk:JSON.parse(out.rules),calls:out.calls});
    }
    return route.fulfill({status:out.status,body:out.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.rawFetch=window.fetch.bind(window);});
  await page.goto(base+'/');await pausePreview(page);
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__)throw Error('只允许隔离预览');
    await api._q;
    if(v6CockpitRead)await v6CockpitRead.promise;
    if(V6.host.fwRead)await V6.host.fwRead.promise;
    const local=req;
    window.notes=[];window.undo=[];
    window.toast=(m,t)=>notes.push([m,t]);
    window.undoToast=(m,fn)=>{notes.push([m,'undo']);undo.push(fn);};
    window.fetch=rawFetch;
    window.req=function(method,url,body,opt){
      if(url===V6_API.localFirewall||method==='POST')return fetchReq(method,url,body,opt);
      if(url.startsWith(V6_API.scalpelFlows+'?'))return Promise.resolve({readable:true,scope:'host',host_readable:true,
        host_uid_readable:true,sampled_at:Math.floor(Date.now()/1000),flows:[]});
      return local(...arguments);
    };
    S.page='vector';S.connected=true;V6.subtab='host';V6.host.mode='firewall';V6.mutUntil.hostFw=0;
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-vector');pane.classList.add('on');pane.replaceChildren();
    const app={uid:10123,package:'test.alpha',app_name:'Alpha',total_bytes:123,rx_bps:2,tx_bps:1};
    V6.host.traffic.apps=V6.host.power.apps=[app];
    V6.host.trafficLoadedAt=V6.host.powerLoadedAt=Date.now();
    V6.host.trafficErr=V6.host.powerErr=V6.host.q='';
    V6.lg.q=V6.lg.readErr='';V6.lg.originFilter=V6.lg.typeFilter='ALL';
    const ev={dst_host:'tracker.test.example',dst_port:80,proto:'tcp',leak_type:'token',url_path:'/',is_blocked:true};
    V6.lg.events=[{...ev,id:'host',origin:'host',uid:10123,pkg:'test.alpha',app_name:'Alpha'},
      {...ev,id:'client',origin:'hotspot',devName:'Device'}];
    await v6LoadHostFirewall(true);
    renderVectorPage(false);v6SyncHostPollTimer(true);
  });
  const card=page.locator('#v6-host-fw-card'),picker=page.locator('#v6-host-fw-picker'),detail=page.locator('#v6-host-sheet-ips');
  const button=mode=>picker.locator('[data-fw-mode="'+mode+'"]');
  const selected=async mode=>assert.equal(await picker.locator('.on').getAttribute('data-fw-mode'),mode);
  const summary=async data=>page.evaluate(async sf=>{
    v6IngestVectorSync({extensions:{v6:{self_firewall:sf}}});
    if(V6.host.fwRead)await V6.host.fwRead.promise;
  },data);
  const refresh=()=>page.evaluate(async()=>{await v6LoadHostFirewall(true);});
  const status=()=>page.evaluate(()=>{
    const row=document.createElement('div');row.innerHTML=v6LeakStreamHtml();
    return {nav:v6BuildMainSegLabel('host'),rule:V6.host.firewall.uid_map['10123'].mode,
      apps:[v6RenderHostLiveListHtml(),v6RenderHostTrafficRankHtml(),v6RenderHostPowerListHtml()],
      host:row.querySelector('[data-lgd-id="host"]').textContent,client:row.querySelector('[data-lgd-id="client"]').textContent};
  });
  const tap=async mode=>{
    const n=writes.length,readCount=reads.length;
    await page.evaluate(()=>{notes=[];});
    await button(mode).tap();
    await page.waitForFunction(()=>notes.length>0&&!V6.host.fwSaving);
    assert.equal(writes.length,n+1);assert.equal(reads.length,readCount+2);
    const msg=await page.evaluate(()=>notes.at(-1)),out=writes.at(-1);
    assert.equal(out.req.action,'self_firewall_set');assert.equal(out.req.params.mode,mode);
    assert(!('block_targets' in out.req.params));assert.deepEqual(out.disk.uid_rules[0].block_targets,['198.51.100.88:9443']);
    console.log(JSON.stringify({mode,status:out.status,steps:out.body.steps,msg}));
    return {...out,msg};
  };
  const initial=await status();
  assert(initial.apps.every(h=>h.includes('Alpha')&&h.includes('全局禁网')));
  assert.match(initial.host,/已封禁目标/);assert.match(initial.client,/已封禁目标/);
  await card.locator('[data-v6-act="host-app-open"]').first().tap();
  await page.evaluate(()=>v6PauseHostAppSheetTimer());await selected('block_all');
  let out=await tap('block_cleartext');
  assert.equal(out.status,200);assert.equal(out.msg[1],'undo');assert.equal(out.disk.uid_rules[0].mode,'block_cleartext');
  await selected('block_cleartext');
  const disk=await call('fail-write');
  out=await tap('allow');
  assert.equal(out.status,500);assert.equal(out.body.status,'failed');assert.equal(out.body.steps.config,'failed');
  assert.equal(out.calls,disk.calls);assert.equal(out.msg[1],'err');assert.match(out.msg[0],/未保存/);
  assert.equal(out.disk.uid_rules[0].mode,'block_cleartext');await selected('block_cleartext');
  console.log('PASS 成功写入后自动回读，落盘故障保持原模式和 IP，未额外调用执行器');
  await call('deny');
  out=await tap('block_all');
  assert.equal(out.status,500);assert.equal(out.body.status,'partial');assert.equal(out.body.steps.config,'applied');
  assert.equal(out.body.steps.firewall,'failed');assert.equal(out.msg[1],'warn');assert.match(out.msg[0],/已保存.*同步失败/);
  await selected('block_all');assert.match(await detail.innerText(),/待防火墙同步.*permission denied <mock>/);
  assert.equal(await detail.locator('mock').count(),0);
  const dirty=await status();
  assert(dirty.apps.every(h=>h.includes('规则待同步')&&!h.includes('全局禁网')));
  assert.match(dirty.host,/规则待同步/);assert.doesNotMatch(dirty.host,/已封禁目标|解除封禁/);
  assert.equal(dirty.client,initial.client);
  const ok=await call('retry');await summary(ok.summary);
  assert.doesNotMatch(await detail.innerText(),/待防火墙同步|permission denied/);
  assert.equal(writes.length,3);assert.equal(await page.evaluate(()=>undo.length),1);
  console.log('PASS 执行器拒绝时保留规则，待同步不冒充命中，后台补偿完成仅重读，热点记录不受影响');

  forbidden=true;await refresh();
  assert.equal(await picker.locator('.on').count(),0);assert.equal(await picker.locator('button:disabled').count(),4);
  assert.match(await detail.innerText(),/权限/);
  forbidden=false;await detail.locator('[data-v6-act="host-fw-refresh"]').tap();await button('block_all').and(picker.locator('.on')).waitFor();
  const before=await call('damage');
  const alias=await call('request',{path:'/api/v6/local_apps/firewall',method:'GET'});
  assert.equal(alias.status,503);assert.equal(alias.calls,before.calls);
  const raw=JSON.parse(alias.body);
  assert.equal(raw.snapshot_stale,true);assert.equal(raw.config_available,false);assert.equal(raw.sync_dirty,true);
  await summary(alias.summary);
  const lost=await status();
  assert.equal(lost.nav,'本机守护');assert.equal(lost.rule,'block_all');
  assert(lost.apps.every(h=>h.includes('Alpha')&&!h.includes('全局禁网')));
  assert.match(lost.host,/规则不可读.*查看规则/);assert.equal(lost.client,initial.client);
  assert.equal(await picker.locator('button:disabled').count(),4);
  await refresh();assert.equal(reads.at(-1),503);
  assert.match(await detail.innerText(),/配置不可读.*旧快照/);assert.doesNotMatch(await detail.innerText(),/198\.51\.100\.88/);
  assert.equal((await call('state')).rules,'{');assert.equal(writes.length,3);
  console.log('PASS 403 后主动重读，503 和聚合摘要撤下旧徽标，历史快照禁止写入');
  await call('restore');await detail.locator('[data-v6-act="host-fw-refresh"]').tap();
  await page.waitForFunction(()=>!V6.host.fwLoading&&!V6.host.fwErr);
  await selected('block_all');
  assert.match(await detail.innerText(),/待防火墙同步/);
  const repaired=await call('retry');
  await summary(repaired.summary);
  assert.doesNotMatch(await detail.innerText(),/待防火墙同步/);
  assert.equal((await status()).nav,initial.nav);assert.equal(writes.length,3);
  assert.deepEqual(errors,[]);
  console.log('PASS 恢复有效文件后读回、补偿和确认，未重放写入，GET',reads,'POST',writes.length);

  // 延迟发送域名请求。提交后已编辑的下一项不能被早先的回执或失效提示清空。
  await page.evaluate(async()=>{
    closeSheet();await sheetSettled();
    const original=req;
    window.req=function(method,url,body,opt){
      if(method==='POST'&&body.action==='self_dns_block'){
        return new Promise(resolve=>{window.resumeDomain=()=>{window.resumeDomain=null;resolve(original(method,url,body,opt));};});
      }
      return original(...arguments);
    };
  });
  const input=card.locator('#v6-host-dom-inp');
  const observed=[];
  for (const via of ['tap','enter']){
    const target=via+'.test.example',draft='next-'+target,before=writes.length;
    await input.fill(target);
    if(via==='enter')await input.press('Enter');else await card.locator('[data-v6-act="host-dns-add"]').tap();
    await page.waitForFunction(()=>!!window.resumeDomain);
    await input.fill(draft);await page.evaluate(()=>resumeDomain());
    await page.waitForFunction(()=>!V6.host.fwSaving);
    assert.equal(writes.length,before+1);
    assert.equal(writes.at(-1).status,200);assert.equal(writes.at(-1).req.params.domain,target);
    observed.push(await input.inputValue());
  }
  await input.fill('draft.test.example');
  await call('damage');const stale=await call('request',{path:endpoint,method:'GET'});
  await summary(stale.summary);
  const guarded=(await card.innerText()).includes('配置不可读') && !(await card.locator('[data-v6-act="host-dns-add"]:enabled').count());
  console.log('域名提交期间下一份输入与配置失效保护',JSON.stringify({observed,guarded}));
  assert.deepEqual(observed,['next-tap.test.example','next-enter.test.example']);assert(guarded);
  await call('restore');await call('request',{path:endpoint,method:'GET'});const restored=await call('retry');
  await summary(restored.summary);
  assert.equal(await input.inputValue(),'draft.test.example');
  assert(await input.isEnabled());
  console.log('PASS 按钮和回车保存都不会覆盖新输入，编辑时配置失效阻止写入，恢复后保留草稿');
  // 相同配置内容从备份重新写入，磁盘已可读但仍需执行器重新核验。
  await input.focus();await call('restore');
  const pending=await call('request',{path:endpoint,method:'GET'});
  assert.equal(pending.summary.sync_dirty,true);
  await summary(pending.summary);
  assert.match(await card.innerText(),/待防火墙同步/);
  assert(await input.evaluate(el=>el===document.activeElement));
  await summary((await call('retry')).summary);
  assert.doesNotMatch(await card.innerText(),/待防火墙同步/);
  assert(await input.evaluate(el=>el===document.activeElement));
  assert.equal(await input.inputValue(),'draft.test.example');
  assert.equal(writes.length,5);assert.deepEqual(errors,[]);
  console.log('PASS 编辑时仍显示补偿与同步结果，不打断输入焦点。页面请求',reads.length,'GET',writes.length,'POST');
}
