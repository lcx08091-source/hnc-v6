// node test/js/notifications_contract.cjs [后端仓库根目录]
// 触控页面 → 实际 Go 处理函数及配置文件。只替换 Android 投递端。
// 请求通过 stdin 和 httptest 传递，不监听端口，不验证外层鉴权及真机可见性。
'use strict';
const assert = require('node:assert/strict');
const pausePreview = require('./preview_idle.cjs');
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

	"hnc.io/dpid/notify"
)

func TestWebUINotificationsContract(t *testing.T) {
	dir := t.TempDir()
	for _, sub := range []string{"etc", "data", "logs", "run"} {
		if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	sends := 0
	var mode, delivery string
	start := func() *http.ServeMux {
		s := newServer(dir)
		s.notificationTestSend = func(_ context.Context, m, tag, title, body string) notify.Result {
			if !strings.HasPrefix(tag, "hnc_test_") || !strings.HasPrefix(title, "HNC 通知测试 · ") || body == "" {
				t.Fatal("unexpected test payload")
			}
			sends++
			mode = m
			via := "shell"
			if mode == "root" {
				via = "root"
			}
			return notify.Result{Status: delivery, Via: via, Detail: "PRIVATE_DETAIL"}
		}
		mux := http.NewServeMux()
		mux.HandleFunc("/api/notifications", s.apiNotifications)
		mux.HandleFunc("/api/notifications/test", s.apiNotificationTest)
		return mux
	}
	mux := start()
	input, output := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for input.Scan() {
		var in struct {
			Op, Method, Path, Body, CSRF, ContentType, Delivery string
			Remote                                              bool
		}
		if err := json.Unmarshal(input.Bytes(), &in); err != nil {
			t.Fatal(err)
		}
		out := map[string]any{"contract": true}
		switch in.Op {
		case "restart":
			mux = start()
		case "request":
			delivery = in.Delivery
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
		config, rev, err := notify.Load(dir)
		if err != nil {
			t.Fatal(err)
		}
		out["config"], out["revision"] = config, rev
		out["sends"], out["mode"] = sends, mode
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
  const base='http://localhost', path='/api/notifications', errors=[], events=[];
  let remote=false, delivery='posted', dropWrite=false, badRead='', hold;
  const submit=(config,revision,remote=false)=>call('request',{
    method:'POST',path,csrf:'1',contentType:'application/json',remote,body:JSON.stringify({config,revision})
  });
  page.setDefaultTimeout(8000);
  page.on('pageerror',e=>errors.push(String(e)));
  await page.route('**/*',async route=>{
    const req=route.request(), url=req.url();
    if (url===base+'/') return route.fulfill({path:html,contentType:'text/html;charset=utf-8'});
    if (![base+path,base+path+'/test'].includes(url)) {
      errors.push('unexpected request '+url);
      return route.abort();
    }
    const method=req.method(), headers=req.headers(), endpoint=url.slice(base.length);
    const data=await call('request',{method,path:endpoint,body:req.postData()||'',remote,delivery,
      csrf:headers['x-hnc-csrf'],contentType:headers['content-type']});
    events.push({...data,method,path:endpoint});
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
      if (fault==='incomplete') delete body.config.offline;
      if (fault==='different') body.config.network=!body.config.network;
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
      if (url==='/api/notifications' || url==='/api/notifications/test') return fetchReq(method,url,body,opt);
      return mock(...arguments);
    };
    go('settings');
  });
  await page.waitForFunction(()=>S.alertCfg && S.cfg && !S.alertCfgError);
  await page.evaluate(()=>{
    S.live.usb_tether=['rndis0','ncm0','<img>'];
    S.live.bt_tether=['bt-pan'];
    S.alertCfgError='告警检测设置未读取';
    renderSettings(false);
  });
  const tether=page.locator('[data-foldkey="scard-hs"] .row').filter({hasText:'检测到USB 共享'});
  assert.match(await tether.textContent(),/rndis0.*ncm0.*<img>.*bt-pan.*无法确认.*当前共享由系统管理.*USB 共享与热点性能/);
  const open=page.locator('#p-settings [data-act="notifications-open"]');
  const card=page.locator('[data-foldkey="scard-alert"]');
  if (!await card.evaluate(el=>el.classList.contains('open'))) await card.locator('[data-key="scard-alert"]').tap();
  const panel=page.locator('#notify-panel'), save=page.locator('#notify-save'), test=page.locator('#notify-test');
  const status=page.locator('#notify-status'), last=page.locator('#notify-last');
  const idle=()=>page.locator('#notify-panel[aria-busy="false"]').waitFor();
  const close=()=>panel.locator('[data-close]').tap();
  const tap=async button=>{await button.tap();await idle();};
  const toggle=key=>page.locator('[data-local="notify-'+key+'"]');
  const mode=page.locator('#notify-mode'), retry=page.locator('#notify-read');
  const methods=n=>events.slice(n).map(r=>r.method);
  const latest=()=>events[events.length-1];
  assert.equal(events.length,0);
  await tap(open);
  assert.deepEqual(methods(0),['GET']);
  assert.match(await page.locator('#sheet').innerText(),/Shell.*横幅/);
  assert.equal(await mode.inputValue(),'auto');
  assert.equal(await toggle('network').getAttribute('aria-checked'),'false');
  const c={...latest().config,enabled:false,mode:'shell',network:true,online:true,quiet_start:0,quiet_end:0};
  await toggle('enabled').tap();
  await toggle('network').tap();
  await toggle('online').tap();
  await mode.selectOption('shell');
  await page.locator('#notify-start').selectOption('0');
  await page.locator('#notify-end').selectOption('0');
  await tap(test);
  assert.equal(events.length,1);
  assert.match(await status.innerText(),/先保存/);
  await tap(save);
  assert.deepEqual(methods(1),['POST','GET']);
  assert.deepEqual(latest().config,c);
  assert.match(await status.innerText(),/已保存并核对/);
  assert.deepEqual((await call('restart')).config,c);
  console.log('PASS 设置入口、全量落盘、重启读取与 0 点边界');

  // 试发时关闭弹层后重开，直到上一次回执返回才重新读，不能并发重投。
  let release;
  hold=new Promise(resolve=>{release=resolve;});
  let n=events.length;
  await test.tap();
  await page.locator('#notify-test:disabled').waitFor();
  await test.evaluate(el=>el.click());
  await close(); await open.tap();
  await page.locator('#notify-panel[aria-busy="true"]').waitFor();
  release(); hold=null;
  await idle();
  assert.deepEqual(methods(n),['POST','GET']);
  assert.equal(latest().mode,'shell');
  assert.equal(latest().sends,1);
  assert.match(await last.innerText(),/测试通知 [0-9]{4}.*Shell.*查到系统记录/);
  assert.doesNotMatch(await last.innerText(),/PRIVATE_DETAIL/);
  await tap(test);
  assert.equal(events[events.length-2].status,429);
  assert.equal(latest().sends,1);
  assert.match(await status.innerText(),/过于频繁/);
  for (const [kind,pattern] of [['unconfirmed',/未确认投递/],['failed',/发送失败/],['unavailable',/发送方式不可用/]]) {
    delivery=kind;
    await call('restart');
    await tap(test);
    assert.equal(latest().status,200);
    assert.match(await last.innerText(),pattern);
    assert.doesNotMatch(await last.innerText(),/查到系统记录|PRIVATE_DETAIL/);
  }
  console.log('PASS 关闭状态手动试发、跨面板互斥、冷却和四种回执，Android 投递为替身');

  const other=await submit({...c,mode:'root'},latest().revision);
  assert.equal(other.status,200);
  await toggle('offline').tap();
  n=events.length;
  await tap(save);
  assert.deepEqual(methods(n),['POST','GET']);
  assert.equal(events[n].status,409);
  assert.match(await status.innerText(),/设置已变更/);
  assert.equal(await mode.inputValue(),'root');
  assert.equal(await toggle('offline').getAttribute('aria-checked'),'false');
  await toggle('offline').tap();
  badRead='different';
  await tap(save);
  assert.doesNotMatch(await status.innerText(),/已保存并核对/);
  assert.match(await status.innerText(),/不符/);
  dropWrite=true; badRead='disconnect';
  await toggle('online').tap();
  n=events.length;
  await tap(save);
  assert.equal(events[n].status,200);
  assert.equal(await save.count(),0);
  assert.match(await status.innerText(),/待确认/);
  badRead='incomplete';
  await tap(retry);
  assert.equal(await test.count(),0);
  await tap(retry);
  assert.deepEqual(methods(n),['POST','GET','GET','GET']);
  assert.equal(await toggle('online').getAttribute('aria-checked'),'false');
  await call('restart');
  n=events.length;
  dropWrite=true;
  await tap(test);
  assert.deepEqual(methods(n),['POST','GET']);
  assert.equal(latest().mode,'root');
  assert.match(await status.innerText(),/试发结果待确认/);
  console.log('PASS 并发版本冲突、回读不符、断连后只重读、拒绝残缺配置');

  // 另一窗口切换了投递方式，旧面板不能按未展示的新方式直接发出通知。
  await call('restart');
  delivery='posted';
  assert.equal(await mode.inputValue(), 'root');
  const changed = await submit({...latest().config,mode:'shell'},latest().revision);
  assert.equal(changed.status,200);
  n=events.length;
  await tap(test);
  assert.equal(events[n].sends,changed.sends,'陈旧面板不应使用另一窗口设置的发送方式');
  assert.deepEqual(methods(n),['POST','GET']);
  assert.equal(events[n].status,409);
  assert.match(await status.innerText(),/设置已变更/);
  assert.equal(await mode.inputValue(),'shell');
  await tap(test);
  assert.equal(latest().status,200);
  assert.equal(latest().sends,changed.sends+1);
  assert.equal(latest().mode,'shell');
  assert.match(await last.innerText(),/测试通知 [0-9]{4}.*Shell.*查到系统记录/);
  console.log('PASS 试发前检查配置版本，过期面板不投递，刷新后可立即重试');

  // 暂存旧面板已经读到的本机结果，等新面板的远程结果先抵达。
  await close();
  await page.evaluate(()=>{
    const saved=req;
    window.req=function(method,url) {
      if (method!=='GET' || url!=='/api/notifications') return saved(...arguments);
      window.req=saved;
      window.oldRead=saved(...arguments).then(data=>new Promise(resolve=>{
        window.deliverOldRead=()=>resolve(data);
      }));
      return window.oldRead;
    };
  });
  await open.tap();
  await page.waitForFunction(()=>!!window.deliverOldRead);
  await close();
  remote=true;
  await page.locator('#bell').tap();
  await tap(page.locator('#sheet [data-act="notifications-open"]'));
  assert.match(await panel.innerText(),/远程只读/);
  await page.evaluate(()=>{window.deliverOldRead();return window.oldRead;});
  assert.match(await panel.innerText(),/远程只读/);
  assert.equal(await toggle('enabled').isDisabled(),true);
  assert.equal(await mode.isDisabled(),true);
  assert.equal(await save.count(),0);
  assert.equal(await test.count(),0);
  assert.equal((await submit(c,latest().revision,true)).status,403);
  await page.setViewportSize({width:320,height:640});
  assert(await panel.evaluate(el=>el.scrollWidth<=el.clientWidth));
  assert.deepEqual(errors,[]);
  console.log('PASS 铃铛入口、远程只读、旧请求晚到、窄屏和共享接口提示');
}

runContract('Notifications',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
