// node test/js/access_contract.cjs [后端仓库根目录]
// 触控页面与 Go 的入口、磁盘配置、回执和回读联测。明确隔离临时目录，
// 防火墙脚本只输出预设的回执，不操作网络。不覆盖外层鉴权和真机防火墙效果。
'use strict';
const assert = require('node:assert/strict');
const runContract = require('./ui_contract.cjs');

const source = String.raw`package main

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebUIAccessContract(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"bin", "etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("/bin/sh", filepath.Join(dir, "bin", "sh")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Join(dir, "bin"))
	write := func(path, data string) {
		if err := os.WriteFile(filepath.Join(dir, path), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("run/hnc_state", "OFF")
	write("data/rules.json", "{\"version\":1,\"devices\":{}}")
	initServer := func() *http.ServeMux {
		s := newServer(dir)
		mux := http.NewServeMux()
		mux.HandleFunc("/api/action", s.handleAction)
		mux.HandleFunc("/api/config", s.apiConfig)
		return mux
	}
	mux := initServer()
	input := bufio.NewScanner(os.Stdin)
	output := json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct{ Op, Method, Path, Body, CSRF, ContentType, Scenario string }
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "corrupt":
			write("data/webui_access.json", "{\"mode\":")
		case "restart":
			mux = initServer()
		case "request":
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.RemoteAddr = "127.0.0.1:4100"
			if in.Path == "/api/action" && in.Method == http.MethodPost {
				var a actionReq
				if json.Unmarshal([]byte(in.Body), &a) != nil || a.Action != "webui_access_set" {
					t.Fatal("unexpected action")
				}
				const stub = "bin/webui_guard.sh"
				switch in.Scenario {
				case "allow":
					write(stub, "echo 'WEBUI_GUARD=applied mode=allowlist entries=3 v6=1'\n")
				case "local":
					write(stub, "echo 'WEBUI_GUARD=applied mode=local_only entries=0 v6=1'\n")
				case "partial":
					write(stub, "echo 'WEBUI_GUARD=partial mode=all entries=3 v6=0'\nexit 8\n")
				case "mismatch":
					write(stub, "echo 'WEBUI_GUARD=applied mode=all entries=0 v6=1'\n")
				case "remote":
					// 模拟已通过鉴权的异地请求，只测试 action 内的自锁判定。
					req.RemoteAddr = "192.0.2.88:4100"
					req = req.WithContext(context.WithValue(req.Context(), ctxKeyTokenID, "acl-test"))
				default:
					t.Fatal("unexpected scenario")
				}
			} else if in.Path != "/api/config" || in.Method != http.MethodGet {
				t.Fatal("unexpected path")
			}
			req.Header.Set("X-HNC-CSRF", in.CSRF)
			req.Header.Set("Content-Type", in.ContentType)
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)
			out["status"], out["body"] = w.Code, w.Body.String()
		default:
			t.Fatal("unexpected operation")
		}
		if b, err := os.ReadFile(webuiAccessPath(dir)); err == nil {
			out["raw"] = string(b)
			stat, err := os.Stat(webuiAccessPath(dir))
			if err != nil {
				t.Fatal(err)
			}
			out["mode"] = int(stat.Mode().Perm())
		}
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
  const base='http://localhost', errors=[], writes=[];
  let reads=0, scenario;
  page.setDefaultTimeout(10000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(),url=req.url();
    if (url===base+'/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if (![base+'/api/config',base+'/api/action'].includes(url)) { errors.push('未预期的请求 '+url); return route.abort(); }
    const method=req.method(),headers=req.headers();
    const answer=await call('request',{method,path:url.slice(base.length),body:req.postData()||'',
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type'],scenario});
    if (method==='GET') reads++;
    else writes.push({scenario,mode:answer.mode,raw:answer.raw,status:answer.status,result:JSON.parse(answer.body)});
    return route.fulfill({status:answer.status,body:answer.body,contentType:'application/json'});
  });
  await page.addInitScript(()=>{window.testFetch=window.fetch.bind(window);});
  await page.goto(base+'/');
  await page.waitForFunction(()=>S.booted && !booting && !pollBusy && tickN>0);
  await page.evaluate(async()=>{
    if (!window.__HNC_MOCK_PREVIEW__) throw Error('仅允许隔离预览');
    clearTimeout(pollT); stopSlowPolls(); await api._q;
    const local=req,show=toast;
    window.fetch=window.testFetch; window.notices=[];
    window.toast=function(text,tone){notices.push([text,tone]);return show(...arguments);};
    window.req=function(method,url,body,opt){
      if (url==='/api/config'||(url==='/api/action' && body.action==='webui_access_set')) return fetchReq(method,url,body,opt);
      return local(...arguments);
    };
    S.page='settings'; S.setLv='all'; S.open={'scard-rem':true,webacc:true};
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-settings');pane.classList.add('on');pane.replaceChildren();
    await loadConfig();renderSettings(false);
  });
  const input=page.locator('#webacc-macs'), access=page.locator('[data-foldkey="webacc"]');
  const refresh=async()=>{await call('restart');await page.evaluate(async()=>{await loadConfig();renderSettings(false);});};
  const current=()=>page.evaluate(()=>S.cfg.webui_access);
  const submit=async (name,mode,rebuild=false)=>{
    scenario=name;
    const before=writes.length, readCount=reads;
    await access.locator('[data-seg="webacc-mode"] [data-v="'+mode+'"]').tap();
    const completed=page.waitForResponse(r=>r.url()===base+'/api/action');
    await access.locator('[data-act="webacc-save"]').tap();
    if (rebuild) await page.locator('#cf-ok').tap();
    await completed;
    await page.waitForFunction(()=>!webAccessBusy);
    assert.equal(writes.length,before+1);
    assert.equal(reads,readCount+1);
    const [msg,tone]=await page.evaluate(()=>notices.at(-1));
    console.log(JSON.stringify({name,msg,tone,status:writes.at(-1).status}));
    return {...writes.at(-1),msg,tone};
  };
  assert.equal((await current()).mode,'all');
  await input.fill('AA-BB-CC-DD-EE-01，aa:bb:cc:dd:ee:01;2001:0db8::1 ::ffff:192.0.2.20');
  let r=await submit('allow','allowlist');
  assert.equal(r.status,200);assert.equal(r.result.status,'verified');assert.equal(r.tone,'ok');
  assert.equal(r.mode,0o600);assert.match(r.msg,/HTTP.*防火墙.*已核验/);
  const expected=['aa:bb:cc:dd:ee:01','2001:db8::1','192.0.2.20'];
  assert.deepEqual(JSON.parse(r.raw).macs,expected);
  await refresh();assert.deepEqual((await current()).macs,expected);
  const original=r.raw;
  r=await submit('remote','local_only');
  assert.equal(r.status,409);assert.equal(r.result.error,'self_lockout');assert.equal(r.tone,'err');
  assert.equal(r.raw,original);assert.match(r.msg,/锁在/);
  r=await submit('partial','all');
  assert.equal(r.status,200);assert.equal(r.result.status,'partial');assert.equal(r.result.steps.firewall,'partial');
  assert.equal((await current()).mode,'all');assert.equal(r.tone,'warn');assert.match(r.msg,/HTTP.*防火墙.*部分/);
  r=await submit('mismatch','local_only');
  assert.equal(r.status,200);assert.equal(r.result.steps.firewall,'failed');
  assert.equal((await current()).mode,'local_only');assert.equal(r.tone,'warn');assert.match(r.msg,/HTTP.*防火墙.*未/);
  await call('corrupt');await refresh();
  assert.equal((await current()).config_valid,false);
  assert.match(await access.innerText(),/配置不可读.*仅本机/);
  r=await submit('local','local_only',true);
  assert.equal(r.status,200);assert.equal(r.result.status,'verified');assert.equal(r.tone,'ok');
  await refresh();
  const a=await current();assert.equal(a.config_valid,true);assert.equal(a.mode,'local_only');assert.deepEqual(a.macs,[]);
  assert.deepEqual(errors,[]);
  console.log('PASS WebUI 访问设置 HTTP 联动，GET '+reads+'，POST '+writes.length+'，防火墙为隔离回执桩');
}

runContract('Access',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
