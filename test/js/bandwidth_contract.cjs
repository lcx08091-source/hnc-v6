// node test/js/bandwidth_contract.cjs [后端仓库根目录]
// 静态和动态带宽在热点 OFF 下核对；校准阶段只模拟接口名、索引及 HTB 降级标记。
// 真实读写临时配置，禁用外部命令。全程不执行 TC 操作，不证明真机吞吐。
'use strict';
const pausePreview = require('./preview_idle.cjs');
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
		case "qos-stale":
			withMockDPTierHooks(t, func(h *dpTierHooks) {
				h.ifaceIndex = func(name string) (int, error) {
					if name != "ap0" {
						t.Fatalf("unexpected interface: %s", name)
					}
					return 22, nil
				}
			})
			write("run/hnc_state", "ACTIVE:ap0\n")
			write("run/tc_qos_fallback", "root_htb ap0 11\n")
		case "qos":
			write("run/tc_qos_fallback", "root_htb ap0 22\n")
		case "aqm-override":
			write("run/tc_leaf_aqm", "off\n")
		case "qos-cache-fail":
			path := filepath.Join(dir, "run", "tc_qos_scale")
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
		case "read":
		case "request":
			if in.Path == "/api/action" && in.Method == http.MethodPost {
				var a actionReq
				if json.Unmarshal([]byte(in.Body), &a) != nil {
					t.Fatal("invalid action")
				}
				if a.Action == "qos_set" || a.Action == "tc_leaf_aqm_set" {
					if readHotspotIfaceName(dir) != "ap0" {
						t.Fatal("unexpected qos_set")
					}
				} else if (a.Action != "autorate_set" && a.Action != "global_shaper_set") || !hotspotExplicitlyInactive(dir) || globalShaperIface(dir) != "" {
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
  await pausePreview(page);
  await page.evaluate(async()=>{
    if(!window.__HNC_MOCK_PREVIEW__)throw Error('仅允许隔离预览');
    await api._q;
    const local=req,show=toast;
    window.fetch=window.testFetch; window.notices=[];
    window.toast=function(text,tone){ notices.push([text,tone]);return show(...arguments); };
    window.req=function(method,url,body,opt){
      if(url==='/api/config'||(url==='/api/action' && ['autorate_set','global_shaper_set','qos_set','tc_leaf_aqm_set'].includes(body.action)))return fetchReq(method,url,body,opt);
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
  console.log('PASS 独立关闭动态并保留峰值，页面 GET',reads,'POST',writes.length);

  const row=page.locator('[data-foldkey="qos-calibration"]'), beforeQos=writes.length;
  assert.equal(await row.count(),0);
  await call('qos-stale');await refresh();assert.equal(await row.count(),0);
  await call('qos');await refresh();assert.equal(await row.count(),1);
  assert.equal(writes.length,beforeQos);
  await row.locator('button[data-act="fold"]').first().tap();
  const current=async (mode,scale,explicit)=>{
    assert.equal(await row.locator('[data-seg="qos-mode"] .on').getAttribute('data-v'),mode);
    assert.equal(await row.locator('[data-seg="qos-scale"] .on').getAttribute('data-v'),String(scale));
    assert.equal(await page.evaluate(()=>S.cfg.tc_qos_scale_explicit),explicit);
  };
  const choose=async(k,v,partial=false)=>{
    const count=writes.length, readCount=reads;
    const completed=page.waitForResponse(r=>r.url()===base+'/api/action');
    await row.locator('[data-seg="qos-'+k+'"] [data-v="'+v+'"]').tap();
    await completed;await page.waitForFunction(()=>!qosSaving);
    assert.equal(writes.length,count+1);assert.equal(reads,readCount+2);
    const {action,params,result}=writes.at(-1),[msg,tone]=await page.evaluate(()=>notices.at(-1));
    assert.equal(action,'qos_set');assert.deepEqual(params,{[k]:String(v)});
    assert.equal(result.ok,!partial);assert.equal(result.steps.config,'verified');
    assert.equal(result.status,partial?'partial':'pending_sync');
    assert.equal(result.steps.cache,partial?'failed':'applied');
    assert.equal(result.steps.runtime,'pending');assert.equal(tone,partial?'warn':'ok',msg);
    assert.match(msg,partial?/已保存.*缓存更新失败/:/下次应用设备限速/);
    console.log(JSON.stringify({action,params,result,msg,tone}));
    const rules=JSON.parse((await call('read')).rules);
    assert.equal(rules['tc_qos_'+k],v);
    return rules;
  };
  await current('compat',100,false);
  assert.equal((await choose('mode','precise')).tc_qos_scale,undefined);await current('precise',85,false);
  await choose('mode','compat');await current('compat',100,false);
  await choose('scale',75);await choose('mode','precise');await refresh();await current('precise',75,true);
  await choose('scale',100);await refresh();await current('precise',100,true);
  await call('qos-cache-fail');await choose('scale',85,true);await refresh();await current('precise',85,true);
  const aqm=page.locator('[data-seg="aqm-mode"]');
  for(const mode of ['off','on']){
    if(mode==='on')await call('aqm-override');
    const n=writes.length,completed=page.waitForResponse(r=>r.url()===base+'/api/action');
    await aqm.locator('[data-v="'+mode+'"]').tap();
    await completed;await page.waitForFunction(()=>!aqmSaving);
    assert.equal(writes.length,n+1);assert.equal(writes.at(-1).action,'tc_leaf_aqm_set');
    assert.equal(JSON.parse((await call('read')).rules).tc_leaf_aqm,mode);
    assert.equal(await aqm.locator('.on').getAttribute('data-v'),mode);
    assert.match(await page.evaluate(()=>notices.at(-1)[0]),mode==='on'?/运行时覆盖仍为关/:/下次应用设备限速/);
    await refresh();assert.equal(await aqm.locator('.on').getAttribute('data-v'),mode);
    if(mode==='on')assert.match(await page.locator('#aqm-row').innerText(),/运行时覆盖为关/);
  }
  console.log('PASS 默认队列配置、重启后读回及运行时覆盖提示');
  assert.deepEqual(errors,[]);
  console.log('PASS HTB 标记代次、模式默认、手动比例保持、恢复 100%、缓存失败与重启回读，页面 GET',reads,'POST',writes.length);
}
runContract('Bandwidth',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
