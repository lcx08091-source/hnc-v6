// node test/js/bandwidth_contract.cjs [后端仓库根目录]
// 热点明确 OFF，临时目录不提供外部命令，所有网络规则均保持不动。
// 只验证静态和动态带宽的配置、回读、文件持久化和停机行为，不证明真机吞吐。
'use strict';
const assert = require('node:assert/strict');
const runContract = require('./ui_contract.cjs');

const source = String.raw`package main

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

func TestWebUIBandwidthContract(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", filepath.Join(dir, "empty"))
	write := func(path, data string) {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("run/hnc_state", "OFF")
	write("run/capabilities.json", "{\"tc_htb\":true}")
	write("data/rules.json", "{\"version\":1,\"devices\":{},\"global_shaper_enabled\":true,\"global_shaper_down\":\"1001kbit\",\"global_shaper_up\":\"2mbit\"}")
	initServer := func() *http.ServeMux {
		s := newServer(dir)
		mux := http.NewServeMux()
		mux.HandleFunc("/api/action", s.handleAction)
		mux.HandleFunc("/api/config", s.apiConfig)
		return mux
	}
	mux := initServer()
	file := filepath.Join(dir, "data", "autorate.json")
	input := bufio.NewScanner(os.Stdin)
	output := json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct{ Op, Method, Path, Body, CSRF, ContentType string }
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "restart":
			mux = initServer()
		case "read":
		case "request":
			if in.Path == "/api/action" && in.Method == http.MethodPost {
				var a actionReq
				if json.Unmarshal([]byte(in.Body), &a) != nil || (a.Action != "autorate_set" && a.Action != "global_shaper_set") || !hotspotExplicitlyInactive(dir) || globalShaperIface(dir) != "" {
					t.Fatal("unexpected action")
				}
			} else if in.Path != "/api/config" || in.Method != http.MethodGet {
				t.Fatal("unexpected path")
			}
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.RemoteAddr = "127.0.0.1:4100"
			req.Header.Set("X-HNC-CSRF", in.CSRF)
			req.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		if b, err := os.ReadFile(file); err == nil {
			out["raw"] = string(b)
			stat, err := os.Stat(file)
			if err != nil {
				t.Fatal(err)
			}
			out["mode"] = int(stat.Mode().Perm())
		}
		buf, err := os.ReadFile(filepath.Join(dir, "data", "rules.json"))
		if err != nil {
			t.Fatal(err)
		}
		out["rules"] = string(buf)
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
`;

async function verify(page,html,call) {
  const base='http://localhost',errors=[],writes=[]; let reads=0;
  page.setDefaultTimeout(10000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*', async route=>{
    const req=route.request(),url=req.url();
    if(url===base+'/')return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if(![base+'/api/config',base+'/api/action'].includes(url)){errors.push('未预期的请求 '+url);return route.abort();}
    const method=req.method(),headers=req.headers();
    const answer=await call('request',{method,path:url.slice(base.length),body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    if(method==='GET')reads++;
    else {
      assert.equal(headers['x-hnc-csrf'],'1');
      writes.push({params:req.postDataJSON().params,action:req.postDataJSON().action,status:answer.status,result:JSON.parse(answer.body)});
    }
    return route.fulfill({status:answer.status,body:answer.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await page.waitForFunction(()=>S.booted && !booting && !pollBusy && tickN>0);
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__)throw Error('仅允许隔离预览');
    clearTimeout(pollT); stopSlowPolls(); await api._q;
    const local=req,show=toast;
    window.fetch=window.testFetch; window.notices=[];
    window.toast=function(text,tone){ notices.push([text,tone]);return show(...arguments); };
    window.req=function(method,url,body,opt){
      if(url==='/api/config'||(url==='/api/action' && ['autorate_set','global_shaper_set'].includes(body.action)))return fetchReq(method,url,body,opt);
      return local(...arguments);
    };
    S.hotspot.active=false; S.hotspot.iface=''; S.caps={tc_htb:true,uplink_supported:true}; S.page='settings'; S.setLv='all';
    S.open={'scard-qos':true,gs:true,autorate:true};
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-settings');pane.classList.add('on');pane.replaceChildren();
    await loadConfig();renderSettings(false);
  });
  const ar=page.locator('[data-set="autorate"]'), gs=page.locator('[data-set="gs"]');
  const refresh=async()=>{await call('restart');await page.evaluate(async()=>{await loadConfig();renderSettings(false);});};
  const edit=async (k,n)=>{const el=page.locator('#ar-'+k);await el.fill(n);await el.blur();};
  const submit=async button=>{
    const before=writes.length,completed=page.waitForResponse(r=>r.url()===base+'/api/action');
    await button.tap();await completed;
    await page.waitForFunction(()=>!bandwidthBusy);
    assert.equal(writes.length,before+1);
    const disk=await call('read');
    const [msg,tone]=await page.evaluate(()=>notices.at(-1));
    console.log(JSON.stringify({...writes.at(-1),msg,tone}));
    return {disk,...writes.at(-1),msg,tone};
  };
  assert.equal(await ar.getAttribute('aria-checked'),'false');
  assert.equal(await gs.getAttribute('aria-checked'),'true');
  assert.equal(await page.locator('#gs-down').inputValue(),'1.001');
  await edit('dmin','1.001');await edit('dmax','5');await edit('umin','1');await edit('umax','2');await edit('delta','5.25');
  let out=await submit(ar);
  assert.equal(out.status,200);assert.equal(out.result.status,'pending_sync');assert.equal(out.tone,'warn');assert.match(out.msg,/待同步/);
  assert.doesNotMatch(out.msg,/不一致/);assert.equal(out.action,'autorate_set');
  assert.equal(JSON.parse(out.disk.raw).down_min_mbps,1.001);
  assert.equal(JSON.parse(out.disk.raw).rtt_delta_ms,5.25);assert.equal(JSON.parse(out.disk.rules).global_shaper_enabled,true);
  // 实际页面已拦截这两个值。再直接核对处理函数的边界，不能改变刚刚保存的目标。
  for (const change of [{down_max_mbps:'4.999'},{up_max_mbps:'1.999'}]) {
    const bad=await call('request',{method:'POST',path:'/api/action',csrf:'1',contentType:'application/json',
      body:JSON.stringify({action:'autorate_set',params:{...out.params,...change}})});
    assert(bad.status>=400);assert.equal(JSON.parse(bad.body).ok,false);
    assert.equal(bad.raw,out.disk.raw);
  }
  console.log('PASS 直接调用 Go 处理函数 2 次，低于峰值下限的请求均被拒绝且未改写保存值');
  await refresh();
  assert.equal(await ar.getAttribute('aria-checked'),'true');
  assert.equal(await gs.getAttribute('aria-checked'),'true');
  assert.equal(await page.locator('#ar-dmin').inputValue(),'1.001');
  console.log('PASS 真实动态配置 1.001..5、1..2、5.25 ms，停机保存待同步，重建后静态基准仍在');
  out=await submit(gs);assert.equal(out.status,200);assert.equal(out.result.status,'pending_sync');assert.equal(out.tone,'warn');
  assert.equal(JSON.parse(out.disk.raw).enabled,true);assert.equal(JSON.parse(out.disk.rules).global_shaper_enabled,false);
  await refresh();assert.equal(await gs.getAttribute('aria-checked'),'false');assert.equal(await ar.getAttribute('aria-checked'),'true');
  console.log('PASS 静态独立关闭，动态保持启用');
  out=await submit(page.locator('[data-act="gs-apply"]'));
  assert(out.status>=400);assert.equal(out.tone,'err');assert.match(out.msg,/热点/);
  assert.equal(JSON.parse(out.disk.rules).global_shaper_enabled,false);assert.equal(JSON.parse(out.disk.raw).enabled,true);
  await refresh();assert.equal(await gs.getAttribute('aria-checked'),'false');assert.equal(await ar.getAttribute('aria-checked'),'true');
  console.log('PASS 没有热点时拒绝启用静态，全程保持动态与原配置');
  out=await submit(ar);assert.equal(out.status,200);assert.equal(out.result.status,'pending_sync');assert.equal(out.tone,'warn');
  assert.deepEqual(out.params,{autorate_enabled:'false'});
  await refresh();assert.equal(await ar.getAttribute('aria-checked'),'false');
  assert.equal(await page.locator('#ar-dmax').inputValue(),'5');
  assert.equal(await page.locator('#ar-umax').inputValue(),'2');
  assert.deepEqual(errors,[]);
  console.log('PASS 独立关闭动态并保留峰值，页面 GET',reads,'POST',writes.length);
}
runContract('Bandwidth',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
