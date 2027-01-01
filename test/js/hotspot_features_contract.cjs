// node test/js/hotspot_features_contract.cjs [后端仓库根目录]
// 触屏设置 → 实际 Go API → 临时目录内的真实开关文件。设备能力与运行效果由夹具提供。
// 无端口、无 USB 或内核操作，不验证外层鉴权。
'use strict';
const assert = require('node:assert/strict');
const pausePreview = require('./preview_idle.cjs');
const runContract = require('./ui_contract.cjs');

const source = String.raw`package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebUIHotspotFeaturesContract(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	load := func(k string) bool {
		v, err := loadFeatureFlag(dir, k)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	type request struct {
		Op, Method, Path, Body, CSRF, ContentType, Unavailable, Active string
		Remote, FailWrite                                              bool
	}
	var in request
	writes := 0
	start := func() *http.ServeMux {
		s := newServer(dir)
		s.featureStatusHook = func(k string) featureStatus {
			v := featureStatus{Enabled: load(k), Available: k != in.Unavailable, State: "disabled", Detail: "设备状态 <img>"}
			if v.Enabled {
				v.State = "waiting"
				if k == in.Active {
					v.Active, v.State = true, "verified"
				} else if k == "usb" && in.Active == "unconfirmed" {
					v.State = "unconfirmed"
				}
			}
			return v
		}
		s.featureSetHook = func(k string, enabled bool) error {
			writes++
			if in.FailWrite || (enabled && k == in.Unavailable) {
				return errors.New("设备不可用")
			}
			return saveFeatureFlag(dir, k, enabled)
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/hotspot_features", s.apiHotspotFeatures)
		return mux
	}
	mux := start()
	input, output := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for input.Scan() {
		in = request{}
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "restart":
			mux = start()
		case "request":
			r := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			r.RemoteAddr = "127.0.0.1:4100"
			if in.Remote {
				r.RemoteAddr = "192.0.2.9:4100"
			}
			r.Header.Set("X-HNC-CSRF", in.CSRF)
			r.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, r)
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		out["usb"], out["perf"], out["writes"] = load("usb"), load("perf"), writes
		if err := output.Encode(out); err != nil {
			t.Fatal(err)
		}
	}
	if err := input.Err(); err != nil {
		t.Fatal(err)
	}
}
`;

async function verify(page, html, call) {
  const base='http://localhost', path='/api/hotspot_features', errors=[], events=[];
  let remote=false, active='', unavailable='', failWrite=false, dropWrite=false, badRead='', hold;
  page.setDefaultTimeout(8000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(), url=req.url();
    if (url===base+'/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if (url!==base+path) {
      errors.push('unexpected request '+url);
      return route.abort();
    }
    const method=req.method(), headers=req.headers();
    const data=await call('request',{method,path,body:req.postData()||'',remote,active,unavailable,failWrite,
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    events.push({...data,method});
    if (method==='POST' && hold) await hold;
    if (method==='POST' && dropWrite) {
      dropWrite=false;
      return route.abort();
    }
    if (method==='GET' && badRead) {
      const fault=badRead;
      badRead='';
      if (fault==='disconnect') return route.abort();
      const body=JSON.parse(data.body);
      if (fault==='incomplete') delete body.usb.available;
      if (fault==='thermal' || fault==='restore_pending') body.perf.state=fault;
      if (fault==='different') body.perf.enabled=!body.perf.enabled;
      data.body=JSON.stringify(body);
    }
    return route.fulfill({status:data.status,body:data.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await pausePreview(page);
  await page.evaluate(async()=>{
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('仅允许隔离预览');
    await api._q;
    const mock=req;
    window.fetch=window.testFetch;
    window.req=function(method,url,body,opt) {
      if (url==='/api/hotspot_features') {
        if (opt.maxTime!==16 || opt.timeout!==20000) throw Error('检查共享能力需要等待系统回执');
        return fetchReq(method,url,body,opt);
      }
      return mock(...arguments);
    };
    S.open['scard-hs']=true;
    go('settings');
  });
  await page.waitForFunction(()=>S.cfg && S.alertCfg);
  const open=page.locator('#p-settings [data-act="hotspot-features-open"]');
  const panel=page.locator('#hf-panel'), status=page.locator('#hf-status'), refresh=page.locator('#hf-read');
  const usb=page.locator('[data-hotspot-feature="usb"]'), perf=page.locator('[data-hotspot-feature="perf"]');
  const idle=()=>page.locator('#hf-panel[aria-busy="false"]').waitFor();
  const tap=async button=>{await button.tap();await idle();};
  const methods=n=>events.slice(n).map(r=>r.method);
  const latest=()=>events[events.length-1];
  const checked=button=>button.getAttribute('aria-checked');
  assert.equal(events.length,0);
  await tap(open);
  assert.deepEqual(methods(0),['GET']);
  assert.equal(await checked(usb),'false');
  assert.equal(await checked(perf),'false');
  assert.match(await panel.textContent(),/文件传输.*不会中断/);
  assert.match(await panel.textContent(),/RPS.*高温.*耗电/);
  assert.match(await panel.textContent(),/设备状态 <img>/);
  assert.equal(await panel.locator('img').count(),0);
  await usb.tap();
  assert.equal(await perf.isDisabled(),true);
  assert.equal(await checked(usb),'false');
  await page.locator('#hf-cancel').tap();
  assert.equal(events.length,1);

  // 在保存回执到达前关闭、重新打开面板。不允许乐观翻转或重发请求。
  let release;
  hold=new Promise(resolve=>{release=resolve;});
  await usb.tap();
  await page.locator('#hf-enable').tap();
  assert.equal(await usb.isDisabled(),true);
  assert.equal(await checked(usb),'false');
  await usb.evaluate(el=>el.click());
  await panel.locator('[data-close]').tap();
  await open.tap();
  await page.locator('#hf-panel[aria-busy="true"]').waitFor();
  release(); hold=null;
  await idle();
  assert.deepEqual(methods(1),['POST','GET']);
  assert.equal(latest().writes,1);
  assert.equal(await checked(usb),'true');
  assert.doesNotMatch(await panel.textContent(),/已检测到共享/);
  assert.equal((await call('restart')).usb,true);
  active='usb';
  await tap(refresh);
  assert.match(await panel.textContent(),/已检测到共享/);
  active='unconfirmed';
  await tap(refresh);
  assert.match(await page.locator('#hf-usb-state').textContent(),/待确认/);
  assert.doesNotMatch(await panel.textContent(),/已检测到共享/);
  assert.equal(await checked(usb),'true');
  assert.equal(latest().writes,1);
  active=''; unavailable='usb';
  await tap(refresh);
  assert.equal(await usb.isDisabled(),false);
  await tap(usb);
  assert.equal(await usb.isDisabled(),true);
  assert.equal(latest().usb,false);
  assert.match(await status.innerText(),/已保存并核对/);
  console.log('PASS 插线提示、取消、并发互斥、保存重启、活动状态与不可用时关闭');

  // 即使开关关闭，队列尚未恢复时也不能显示正常关闭。
  badRead='restore_pending';
  await tap(refresh);
  assert.match(await page.locator('#hf-perf-state').textContent(),/等待恢复/);
  const revision=JSON.parse(latest().body).revision;
  const submit=remote=>call('request',{method:'POST',path,remote,csrf:'1',contentType:'application/json',
    body:JSON.stringify({revision,feature:'perf',enabled:true})});
  assert.equal((await submit(false)).status,200);
  let n=events.length;
  await tap(perf);
  assert.deepEqual(methods(n),['POST','GET']);
  assert.equal(events[n].status,409);
  assert.equal(latest().writes,3);
  assert.match(await status.innerText(),/设置已变化/);
  assert.equal(await checked(perf),'true');
  assert.doesNotMatch(await panel.textContent(),/已应用/);
  badRead='thermal';
  await tap(refresh);
  assert.equal(await checked(perf),'true');
  assert.match(await page.locator('#hf-perf-state').textContent(),/已暂停/);
  failWrite=true;
  n=events.length;
  await tap(perf);
  assert.equal(events[n].status,503);
  assert.equal(await checked(perf),'true');
  assert.doesNotMatch(await status.innerText(),/已保存/);
  failWrite=false; badRead='different';
  await tap(perf);
  assert.match(await status.innerText(),/不符/);
  assert.equal(latest().perf,false);
  await tap(refresh);
  assert.equal(await checked(perf),'false');
  dropWrite=true; badRead='disconnect';
  n=events.length;
  await tap(perf);
  assert.deepEqual(methods(n),['POST','GET']);
  assert.equal(latest().perf,true);
  assert.equal(await perf.count(),0);
  assert.match(await status.innerText(),/待确认/);
  badRead='incomplete';
  await tap(refresh);
  assert.equal(await usb.count(),0);
  active='perf';
  await tap(refresh);
  assert.equal(await checked(perf),'true');
  assert.match(await panel.textContent(),/已应用/);
  console.log('PASS 性能状态、过期冲突、写入失败、回读不符、断线与重连');

  await panel.locator('[data-close]').tap();
  await page.evaluate(()=>{S.cfgError='无法读取主配置'; renderSettings(false);});
  remote=true;
  await tap(open);
  assert.match(await panel.textContent(),/远程只读/);
  assert.equal(await usb.isDisabled(),true);
  assert.equal(await perf.isDisabled(),true);
  assert.equal((await submit(true)).status,403);
  await page.setViewportSize({width:320,height:640});
  assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth));
  assert.deepEqual(errors,[]);
  console.log('PASS 独立入口、远程只读、320px 窄屏。USB 和 RPS 设备层为替身');
}

runContract('HotspotFeatures',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
