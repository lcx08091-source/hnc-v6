// node test/js/filter_contract.cjs [后端仓库根目录]
// 触控页面与 Go 的入口、磁盘配置、回执和回读联测。明确隔离临时目录，
// 防火墙脚本只输出预设的回执，不操作网络。不覆盖外层鉴权和真机防火墙效果。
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

func TestWebUIFilterContract(t *testing.T) {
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
	write("data/rules.json", "{\"version\":1,\"devices\":{\"02:10:20:30:40:50\":{\"whitelist\":true}},\"whitelist_mode\":false,\"quic_block\":false}")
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
		case "restart":
			mux = initServer()
		case "request":
			req := httptest.NewRequest(in.Method, in.Path, strings.NewReader(in.Body))
			req.RemoteAddr = "127.0.0.1:4100"
			if in.Path == "/api/action" && in.Method == http.MethodPost {
				var a actionReq
				if json.Unmarshal([]byte(in.Body), &a) != nil || (a.Action != "whitelist_set" && a.Action != "quic_block_set") {
					t.Fatal("unexpected action")
				}
				script := "bin/whitelist_sync.sh"
				tag, enabled, partial := "WHITELIST", "on count=1", "on count=1"
				if a.Action == "quic_block_set" {
					script = "bin/quic_block_sync.sh"
					tag, enabled, partial = "QUIC_BLOCK", "on iface=wlan2", "partial ipv6_filter=unsupported"
				}
				switch in.Scenario {
				case "verified", "drop":
					if a.Params["enabled"] == "false" {
						enabled = "off"
					}
					write(script, "echo '"+tag+"="+enabled+"'\n")
				case "partial":
					write(script, "echo '"+tag+"="+partial+"'\nexit 8\n")
				case "failed":
					write(script, "echo '"+tag+"=unverified'\nexit 14\n")
				case "pending":
					write(script, "echo '"+tag+"=pending'\n")
				case "mismatch":
					write(script, "echo '"+tag+"=on malformed'\n")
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
		if b, err := os.ReadFile(filepath.Join(dir, "data", "rules.json")); err == nil {
			out["raw"] = string(b)
			stat, err := os.Stat(filepath.Join(dir, "data", "rules.json"))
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
    if(method==='POST' && scenario==='drop') return route.abort('failed');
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
      if (url==='/api/config'||(url==='/api/action' && ['whitelist_set','quic_block_set'].includes(body.action))) return fetchReq(method,url,body,opt);
      return local(...arguments);
    };
    const undo=undoToast;
    window.undoToast=function(text,fn,opt){notices.push([text,opt && opt.kind]);return undo(...arguments);};
    S.page='devices'; S.open={gops:true,'scard-dpi':true};
    await loadConfig();renderDevices(false);
  });
  const wl=page.locator('[data-act="wl-mode"]'), quic=page.locator('[data-set="quic"]');
  const submit=async (name,button,confirm,key,wanted)=>{
    scenario=name;
    const before=writes.length, readCount=reads;
    const old=await page.evaluate(()=>notices.length);
    await button.evaluate(el=>el.scrollIntoView({block:'center',behavior:'instant'}));
    await button.tap();
    if (confirm) await page.locator('#cf-ok').tap();
    await page.waitForFunction(n=>!api.syncBusy && notices.length>n,old);
    assert.equal(writes.length,before+1,'只执行一次写入');
    assert.equal(reads,readCount+1,'无论成败均读回状态');
    const [msg,tone]=await page.evaluate(()=>notices.at(-1));
    const receipt=writes.at(-1), disk=JSON.parse(receipt.raw)[key];
    console.log(JSON.stringify({name,key,msg,tone,status:receipt.status,disk}));
    assert.equal(disk,wanted,'真实落盘');
    assert.equal(await page.evaluate(k=>S.cfg[k],key),wanted,'前端持久配置');
    assert.equal(await (key==='whitelist_mode'?wl:quic).getAttribute('aria-checked'),String(wanted),'开关可见状态');
    return {...receipt,msg,tone};
  };
  let r=await submit('pending',wl,true,'whitelist_mode',true);
  assert.equal(r.status,200);assert.equal(r.result.status,'pending_sync');assert.equal(r.tone,'warn');assert.match(r.msg,/待同步/);
  r=await submit('failed',page.locator('#undo-btn'),false,'whitelist_mode',false);
  assert(r.status>=400);assert.equal(r.result.steps.firewall,'failed');assert.equal(r.tone,'warn');assert.match(r.msg,/已保存.*同步失败/);
  r=await submit('partial',wl,true,'whitelist_mode',true);
  assert(r.status>=400);assert.equal(r.result.steps.firewall,'partial');assert.equal(r.tone,'warn');assert.match(r.msg,/仅部分/);
  r=await submit('verified',wl,false,'whitelist_mode',false);
  assert.equal(r.result.status,'verified');assert.equal(r.tone,'ok');assert.match(r.msg,/规则已核验/);
  await page.evaluate(()=>dismissUndo(true));
  r=await submit('drop',wl,true,'whitelist_mode',true);
  assert.equal(r.result.status,'verified');assert.equal(r.tone,'warn');assert.match(r.msg,/未确认/);
  r=await submit('mismatch',wl,false,'whitelist_mode',false);
  assert.equal(r.result.steps.firewall,'unknown');assert.equal(r.tone,'warn');assert.match(r.msg,/未核验/);
  await page.evaluate(()=>{
    dismissUndo(true);
    S.page='settings'; S.setLv='all'; S.open['scard-dpi']=true;
    document.querySelector('#p-devices').classList.remove('on');
    const pane=document.querySelector('#p-settings');pane.classList.add('on');pane.replaceChildren();
    renderSettings(false);
  });
  r=await submit('partial',quic,false,'quic_block',true);
  assert.equal(r.result.steps.firewall,'partial');assert.equal(r.tone,'warn');assert.match(r.msg,/仅部分/);
  r=await submit('verified',quic,false,'quic_block',false);
  assert.equal(r.result.status,'verified');assert.equal(r.tone,'ok');assert.match(r.msg,/已核验/);
  r=await submit('pending',quic,false,'quic_block',true);
  assert.equal(r.result.status,'pending_sync');assert.equal(r.tone,'warn');assert.match(r.msg,/待同步/);
  r=await submit('failed',quic,false,'quic_block',false);
  assert.equal(r.result.steps.firewall,'failed');assert.equal(r.tone,'warn');assert.match(r.msg,/已保存.*同步失败/);
  await call('restart');
  const cfg=await page.evaluate(()=>loadConfig());
  assert.equal(cfg.whitelist_mode,false);assert.equal(cfg.quic_block,false);
  assert.deepEqual(errors,[]);
  console.log('PASS 真实白名单和 QUIC 入口、配置、撤销、失联和回读，GET '+reads+'，POST '+writes.length+'，同步回执为隔离测试桩');
}
runContract('Filter',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
