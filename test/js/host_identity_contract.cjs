// node test/js/host_identity_contract.cjs
// 用临时包表与真实页面、Go 处理函数核对详情、回读和撤销。浏览器请求仅经标准输入输出传送。
'use strict';
const assert = require('node:assert/strict');
const pause = require('./preview_idle.cjs');
const run = require('./ui_contract.cjs');
const source=String.raw`package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWebUIHostIdentityContract(t *testing.T) {
	e := selfIdentityFixture(t)
	s := e.srv
	s.limitCtl = newLimitCtl(s.hncDir, &s.actionMu)
	h := s.guardianEngine()
	t.Cleanup(func() { s.guardianClose(); guardianRegistry.Delete(s) })
	h.procNetDir = filepath.Join(s.hncDir, "proc")
	writeFileT(t, filepath.Join(h.procNetDir, "tcp"), "header\n")
	h.packagesListPath = e.packagesListPath
	h.bpfSamplerFactory = func() (guardianBPFSampler, error) { return nil, errors.New("无 BPF 替身") }
	h.vpnActiveFn = func() bool { return false }
	const packages = "test.alpha 10123 0\ntest.Capital 10124 0\ntest.sibling 10125 0\ntest.ab 10125 0\ntest.lower 10126 0\ntest.other 10127 0\ntest.unknown 10128 0\n"
	writeFileT(t, e.packagesListPath, packages)
	h.netstatsStreamFn = func(_ context.Context, _ bool) (io.ReadCloser, error) {
		data := "UID stats:\n  History since boot:\n"
		for _, uid := range []int{10123, 20123, 10124, 10125, 10126, 10127} {
			data += selfGuardianBucket(uid, 16000, time.Now().Unix()-1200)
		}
		return io.NopCloser(strings.NewReader(data)), nil
	}
	h.batterystatsStreamFn = func(context.Context) (io.ReadCloser, error) {
		const text = "Statistics since last charge:\n" +
			"  Estimated power use (mAh):\n" +
			"    UID u0a123: 2.0 fg: 1.0 bg: 1.0\n" +
			"    UID u0a126: 2.0 fg: 1.0 bg: 1.0\n" +
			"    UID u0a127: 2.0 fg: 1.0 bg: 1.0\n" +
			"    UID u0a128: 2.0 fg: 1.0 bg: 1.0\n" +
			"  u0a123:\n" +
			"    Wake lock Alpha: 2m 30s 0ms partial (1 times) background: 0s 0ms (0 times) realtime\n" +
			"  u0a126:\n" +
			"    Wake lock Beta: 40s 0ms partial (1 times) background: 35s 0ms (1 times) realtime\n" +
			"  u0a127:\n" +
			"    Wake lock Gamma: 30s 0ms partial (1 times) background: 30s 0ms (1 times) realtime\n" +
			"  u0a128:\n" +
			"    Wake lock Delta: 3m 0s 0ms partial (1 times) realtime\n"
		return io.NopCloser(strings.NewReader(text)), nil
	}
	if r := setSelfIdentity(t, e, 10123, "test.alpha", "block_all"); !r.OK {
		t.Fatal(r)
	}
	for _, ip := range []string{"203.0.113.188", "203.0.113.189"} {
		rule, saved, err := e.AddUIDBlockTarget(10125, ip, "test.sibling", "Sibling", "test.ab", "test.sibling")
		if err != nil || !saved || rule.Pkg != "test.sibling" {
			t.Fatalf("共享 UID 目标未保存 %v %v", rule, err)
		}
	}
	scan := bufio.NewScanner(os.Stdin)
	send := json.NewEncoder(os.Stdout)
	for scan.Scan() {
		var in struct{ Op, Path, Method, Body, CSRF, ContentType string }
		if err := json.Unmarshal(scan.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "request":
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.Header.Set("X-HNC-CSRF", in.CSRF)
			req.Header.Set("Content-Type", in.ContentType)
			req.RemoteAddr = "127.0.0.1:10101"
			w := httptest.NewRecorder()
			switch req.URL.Path {
			case "/api/local_apps/traffic":
				s.apiLocalAppsTraffic(w, req)
			case "/api/local_apps/firewall":
				s.apiSelfFirewall(w, req)
			case "/api/local_apps/power":
				s.apiLocalAppsPower(w, req)
			case "/api/action":
				var q actionReq
				if json.Unmarshal([]byte(in.Body), &q) != nil || q.Action != "self_firewall_set" {
					t.Fatal("unexpected action")
				}
				s.handleAction(w, req)
			default:
				t.Fatal("unexpected path")
			}
			out["status"] = w.Code
			out["body"] = w.Body.String()
		case "change-members":
			writeFileT(t, e.packagesListPath, packages+"test.extra 10125 0\n")
		case "reassign":
			writeFileT(t, e.packagesListPath, strings.Replace(packages, "test.lower 10126 0", "test.newowner 10126 0\ntest.lower 10199 0", 1))
		case "state":
		default:
			t.Fatal("unexpected operation")
		}
		idx, err := e.packages()
		if err != nil {
			t.Fatal(err)
		}
		out["owners"] = idx.byUID(10125)
		out["holder"] = idx.byUID(10126)
		out["rule"] = e.uidRules[10125].Mode
		out["targets"] = len(e.uidRules[10125].BlockTargets)
		out["case"] = e.uidRules[10124].Pkg
		out["explicitSandbox"] = e.uidRules[20123].Mode
		out["sandboxBlocked"] = e.IsHostEventBlocked(20123, "", "", 443, "tcp")
		out["reassignedBlocked"] = e.IsHostEventBlocked(10126, "", "", 443, "tcp")
		if err := send.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := scan.Err(); err != nil {
		t.Fatal(err)
	}
}
`;
run('HostIdentity',source,async (page,html,call)=>{
  const site='http://localhost';
  const failures=[], writes=[];
  let power;
  page.setDefaultTimeout(9000);
  page.on('pageerror',e=>failures.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(), url=new URL(req.url());
    if(req.url()===site+'/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    const allowed=['/api/action','/api/local_apps/firewall','/api/local_apps/traffic','/api/local_apps/power'];
    if(url.origin!==site||!allowed.includes(url.pathname)){failures.push(url.pathname); return route.abort()}
    const headers=req.headers(), method=req.method();
    const res=await call('request',{method,path:url.pathname+url.search,body:req.postData()||'',
      CSRF:headers['x-hnc-csrf'],ContentType:headers['content-type']});
    if(url.pathname==='/api/local_apps/power') power=JSON.parse(res.body);
    if(method==='POST') writes.push({mode:req.postDataJSON().params.mode,code:res.status,body:JSON.parse(res.body)});
    return route.fulfill({status:res.status,contentType:'application/json',body:res.body});
  });
  await page.addInitScript(()=>{window.savedBrowserFetch=window.fetch.bind(window)});
  await page.goto(site+'/'); await pause(page);
  await page.evaluate(async()=>{
    await api._q;
    if(v6CockpitRead) await v6CockpitRead.promise;
    if(V6.host.fwRead) await V6.host.fwRead.promise;
    window.savedNotes=[];
    window.toast=(message,tone)=>savedNotes.push([message,tone||'']);
    window.undoToast=(message,undo)=>{savedNotes.push([message,'undo']); window.savedUndo=undo};
    const local=req;
    window.fetch=savedBrowserFetch;
    window.req=function(method,url,body,opt){
      if(url===V6_API.localFirewall||url.startsWith(V6_API.localTraffic)||url.startsWith(V6_API.localPower)||method==='POST')
        return fetchReq(method,url,body,opt);
      if(url.startsWith(V6_API.scalpelFlows+'?'))
        return Promise.resolve({readable:true,scope:'host',host_readable:true,host_uid_readable:true,sampled_at:Math.floor(Date.now()/1000),flows:[]});
      return local(...arguments);
    };
    S.page='vector'; S.connected=true; V6.subtab='host';
    Object.assign(V6.host,{mode:'live',period:'boot',net:'all',q:''}); V6.mutUntil.hostFw=0;
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-vector');
    pane.classList.add('on'); pane.replaceChildren();
    await v6LoadHostFirewall(true); await v6LoadHostTraffic(true);
    renderVectorPage(false); v6SyncHostPollTimer(true);
  });
  const row=uid=>page.locator('#v6-host-dynamic-list [data-uid="'+uid+'"]');
  const grid=page.locator('#v6-host-fw-picker');
  async function open(uid){
    await row(uid).tap(); await grid.waitFor();
    await page.evaluate(()=>v6PauseHostAppSheetTimer());
  }
  async function close(){
    await page.locator('#v6-host-sheet-flows ~ [data-close]').tap();
    await grid.waitFor({state:'hidden'});
  }
  async function apply(id,mode){
    const offset=writes.length;
    await page.evaluate(()=>{window.savedNotes=[]});
    if(mode==='undo') await page.evaluate(()=>savedUndo());
    else await grid.locator('[data-fw-mode="'+mode+'"]').tap();
    await page.waitForFunction(()=>savedNotes.length && !V6.host.fwSaving);
    const note=await page.evaluate(()=>savedNotes.at(-1));
    const selected=await grid.locator('.on').getAttribute('data-fw-mode');
    const state=await call('state');
    const posts=writes.slice(offset);
    const button=grid.locator('[data-fw-mode="allow"]');
    const uid=await button.getAttribute('data-uid'),pkg=await button.getAttribute('data-pkg');
    console.log(id,JSON.stringify({uid,pkg,click:mode,selected,note,posts,...(id==='125'?{explicit:state.explicitSandbox,effectiveBlock443:state.sandboxBlocked}:id==='126'?{storedAt10124:state.case,blockedAt10126:state.reassignedBlocked}:id==='034'?{holder:state.holder,blocked:state.reassignedBlocked}:{members:state.owners,mode:state.rule})}));
    return {selected,note,posts,state};
  }
  await open(20123);
  assert.equal(await grid.locator('.on').getAttribute('data-fw-mode'),'block_all');
  const sandbox=await apply('125','allow');
  assert.equal(sandbox.posts[0].code,200);
  assert.equal(sandbox.state.explicitSandbox,''); assert.equal(sandbox.state.sandboxBlocked,true);
  assert.equal(sandbox.selected,'block_all'); assert.match(sandbox.note[0],/宿主.*10123.*全局禁网/);
  assert.doesNotMatch(sandbox.note[0],/正常放行/);
  assert.match(sandbox.posts[0].body.detail,/block_all.*10123/);
  const hostEntry=page.locator('#v6-host-sheet-owner [data-v6-act="host-app-open"]');
  assert.equal(await hostEntry.getAttribute('data-uid'),'10123');
  // 沙盒的显式档位独立生效。删除覆盖恢复继承，撤销则回到该显式档位。
  const restricted=await apply('125','block_cleartext');
  assert.equal(restricted.state.sandboxBlocked,false);
  const inherit=await apply('125','allow');
  assert.equal(inherit.state.sandboxBlocked,true);assert.match(inherit.note[0],/宿主.*10123.*全局禁网/);
  const restored=await apply('125','undo');
  assert.equal(restored.selected,'block_cleartext');
  await apply('125','allow');
  await hostEntry.tap();
  await page.waitForFunction(()=>V6.host.appSheet.uid===10123);
  await page.evaluate(()=>v6PauseHostAppSheetTimer());
  assert.equal(await grid.locator('.on').getAttribute('data-fw-mode'),'block_all');
  await close();
  await open(10124);
  assert.equal(await grid.locator('[data-fw-mode="allow"]').getAttribute('data-pkg'),'test.Capital');
  const initial=await apply('126','block_all');
  assert.equal(initial.state.case,'test.Capital');
  const undo=await apply('126','undo');
  await apply('126','block_cellular');
  const retry=await apply('126','allow');
  for(const r of [undo,retry]){assert.equal(r.posts.length,1);assert.equal(r.posts[0].code,200);assert.equal(r.selected,'allow')}
  await close();
  await open(10126);
  await apply('126','block_all');
  const normal=await apply('126','allow');
  assert.equal(normal.selected,'allow'); assert.equal(normal.posts.length,1);
  await close();
  const rowText=(await row(10125).innerText()).replace(/\s+/g,' ');
  assert.match(rowText,/test\.ab/); assert.match(rowText,/共享 UID.*合计/);
  await open(10125);
  const text=(await grid.locator('..').innerText()).replace(/\s+/g,' ');
  console.log('127',JSON.stringify({row:rowText,sheet:text.split('正常放行')[0].trim()}));
  assert.match(text,/test\.ab/); assert.match(text,/共享 UID/);assert.match(text,/test\.sibling/);
  assert.equal((await call('state')).targets,2);
  const beforeClear=writes.length;
  await page.evaluate(()=>{window.savedNotes=[]});
  await page.locator('#v6-host-sheet-ips [data-v6-act="host-uid-ip-clear"]').tap();
  await page.waitForFunction(()=>savedNotes.length && !V6.host.fwSaving);
  const clearNote=await page.evaluate(()=>savedNotes.at(-1)[0]);
  console.log('共享 UID 目标',clearNote);
  assert.equal(writes.length,beforeClear+1);
  assert.equal(writes.at(-1).code,200);
  assert.equal((await call('state')).targets,0);
  assert.match(clearNote,/已清除.*2 项 IP 规则/);
  const group=await apply('127','block_cellular');
  assert.deepEqual(group.state.owners,['test.ab','test.sibling']); assert.equal(group.state.rule,'block_cellular');
  const quick=await page.evaluate(()=>{
    const view=document.createElement('div');
    view.innerHTML=v6RenderHostFirewallModeHtml();
    const row=view.querySelector('[data-mkey="hfwu-10125"]');
    return [row.textContent,row.querySelector('[data-fw-mode="allow"]').dataset.members];
  });
  assert.match(quick[0],/共享 UID.*test\.ab.*test\.sibling.*恢复放行/);
  assert.equal(quick[1],'test.ab,test.sibling');
  await call('change-members');
  const changed=await apply('127','block_all');
  assert.equal(changed.state.rule,'');
  assert(changed.posts.length===0||changed.posts[0].code===409);
  await close();
  await page.locator('[data-seg="v6-host-mode"] [data-v="power"]').tap();
  await page.waitForFunction(()=>V6.host.power.available&&!V6.host.powerLoading);
  const sortButton=page.locator('[data-v6-act="host-psort"][data-sort="wakelock_ms"]');
  assert.match(await sortButton.innerText(),/后台持锁/);
  await sortButton.tap();
  await page.waitForFunction(()=>V6.host.powerSort==='wakelock_ms'&&!V6.host.powerLoading);
  const metrics=power.apps.map(a=>[a.uid,a.wakelock_partial_ms,a.wakelock_bg_ms]);
  const display=(await page.locator('#v6-host-dynamic-list').innerText()).replace(/\s+/g,' ');
  console.log('200',JSON.stringify({sort:power.sort,metrics,display}));
  assert.equal(power.sort,'wakelock_ms');
  assert.deepEqual(metrics,[[10126,40000,35000],[10127,30000,30000],[10123,150000,0],[10128,180000,0]]);
  assert.match(display,/后台持锁 35 秒.*后台持锁 30 秒.*后台持锁 0 秒/);
  assert.match(display,/总持锁 2 分 30 秒.*后台持锁 未提供.*总持锁 3 分/);
  await open(10126);
  assert.equal(await grid.locator('[data-fw-mode="block_all"]').getAttribute('data-pkg'),'test.lower');
  const before=await call('reassign');
  assert.deepEqual(before.holder,['test.newowner']);assert.equal(before.reassignedBlocked,false);
  const saved=await apply('034','block_all');
  assert.equal(saved.state.reassignedBlocked,false);assert.equal(saved.posts[0].code,409);
  assert.match(saved.note[0],/重新选择/);
  assert.deepEqual(failures,[]);
  console.log('PASS 本机身份与继承模式、共享包、后台持锁，未发生额外请求或页面错误');
}).catch(e=>{console.error(e);process.exitCode=1});
