// 触屏输入、设备处理函数和 tc_manager.sh 共用一次操作。只有网络命令为临时目录中的有状态替身。
// node test/js/netem_contract.cjs [后端仓库根目录]
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const runContract = require('./ui_contract.cjs');
const backend = process.argv[2] && !process.argv[2].startsWith('--') ? process.argv[2] : path.join(__dirname,'../..');
process.env.HNC_NETEM_TEST_SCRIPTS = path.resolve(backend,'daemon/hnc_httpd');
const root = path.resolve(process.env.HNC_TEST_WEBROOT || path.join(__dirname,'../../webroot'));

const source = String.raw`package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWebUINetemContract(t *testing.T) {
	t.Chdir(os.Getenv("HNC_NETEM_TEST_SCRIPTS"))
	dir := delayHTTPEnv(t)
	s := newServer(dir)
	s.signalCtl = nil
	fail := filepath.Join(dir, "tc-wlan2.no-redirect")
	in, out := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for in.Scan() {
		var cmd struct {
			Op string
			Body json.RawMessage
		}
		if err := json.Unmarshal(in.Bytes(), &cmd); err != nil {
			t.Fatal(err)
		}
		res := map[string]any{"contract": true}
		switch cmd.Op {
		case "egress":
			writeFileT(t, fail, "")
		case "restore":
			if err := os.Remove(fail); err != nil {
				t.Fatal(err)
			}
		case "noaqm":
			disableDelayAQM630(t, dir)
		case "queues":
			for _, dev := range []string{"wlan2", "ifb0"} {
				res[dev] = delayRead(t, dir, "tc-"+dev+".leaf")
			}
		case "devices", "action":
			w := httptest.NewRecorder()
			if cmd.Op == "devices" {
				s.apiDevices(w, httptest.NewRequest("GET", "/api/devices", nil))
			} else {
				var a actionReq
				if json.Unmarshal(cmd.Body, &a) != nil || a.Params["mac"] != delayTestMAC ||
					(a.Action != "delay_set" && a.Action != "delay_clear" && a.Action != "rule_sqm") {
					t.Fatal("unexpected action")
				}
				req := httptest.NewRequest("POST", "/api/action", bytes.NewReader(cmd.Body))
				req.RemoteAddr = "127.0.0.1:20000"
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-HNC-CSRF", "1")
				s.handleAction(w, req)
			}
			res["status"], res["body"] = w.Code, json.RawMessage(w.Body.Bytes())
		default:
			t.Fatal("unexpected test operation")
		}
		if err := out.Encode(res); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.Err(); err != nil {
		t.Fatal(err)
	}
}
`;

async function verify(page, _preview, call) {
  const origin='http://netem.invalid', mac='aa:bb:cc:00:00:05';
  const errors=[], events=[];
  page.setDefaultTimeout(12000);
  page.on('pageerror',e=>errors.push(e.message));
  await page.addInitScript(()=>localStorage.setItem('hnc_device_filter','all'));
  await page.route('**/*', async route=>{
    const req=route.request(), url=new URL(req.url()), p=url.pathname;
    const post=p==='/api/action' && req.method()==='POST';
    if (url.origin!==origin || (req.method()!=='GET' && !post)) {
      errors.push(req.method()+' '+p);
      return route.abort();
    }
    if (post || p==='/api/devices') {
      const body=post?req.postDataJSON():undefined;
      const reply=await call(post?'action':'devices',{body});
      events.push({body,status:reply.status,result:reply.body});
      return route.fulfill({status:reply.status,json:reply.body});
    }
    if (p==='/api/live') return route.fulfill({json:{hotspot_active:true,online:1,total:1,rx_bps:0,tx_bps:0}});
    if (p.startsWith('/api/')) return route.fulfill({json:{}});
    const file=path.resolve(root,p==='/'?'index.html':'.'+p);
    return file.startsWith(root+path.sep) && fs.existsSync(file) && fs.statSync(file).isFile()
      ? route.fulfill({path:file}) : route.abort();
  });
  const card=page.locator('#dev-list [data-dev="'+mac+'"]');
  async function tap(sel) {
    const el=card.locator(sel);
    await el.evaluate(n=>n.scrollIntoView({block:'center',behavior:'instant'}));
    await el.tap();
  }
  await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
  await page.waitForFunction(()=>window.__hnc6?.S.booted && window.__hnc6.S.devLoaded);
  await tap('.dev-h');
  await tap('[data-key^="dly-"]');
  await page.evaluate(()=>{
    window.queueMessages=[];
    for (const el of document.querySelectorAll('#toast-t,#undo-msg')) {
      new MutationObserver(()=>window.queueMessages.push(el.textContent)).observe(el,{childList:true});
    }
  });
  async function submit(sel, action, status, banner) {
    await page.evaluate(()=>window.queueMessages.length=0);
    events.length=0;
    await tap(sel);
    await page.waitForFunction(()=>window.queueMessages.length && !Object.keys(window.__hnc6.S.busy).length)
      .catch(err=>{console.error('等待设备回执',events.filter(e=>e.body),errors);throw err;});
    const notices=await page.evaluate(()=>window.queueMessages);
    const writes=events.filter(e=>e.body);
    assert.equal(writes.length,1,'每次触控只写入一次');
    const write=writes[0], last=events.at(-1);
    assert.equal(write.body.action,action);
    assert.equal(write.status,200,JSON.stringify(write.result));
    assert.equal(write.result.status,status);
    assert.match(notices.join(' '),banner);
    assert.equal(last.body,undefined);
    assert.equal(last.result.rules_available,true);
    const row=last.result.devices.find(d=>d.mac===mac);
    assert(row && row.limit_enabled && row.down_mbps===3 && row.up_mbps===3,'限速应保持 3/3');
    const queues=await call('queues');
    console.log(action,write.result.status,row.delay_apply_mode,notices.at(-1),queues.wlan2,queues.ifb0);
    return {write,row,queues};
  }
  await call('egress');
  for (const [key,v] of [['delay','101'],['jitter','9'],['loss','12.5']]) {
    await card.locator('[data-f="'+key+'"]').fill(v);
  }
  const apply='[data-act="apply-delay"]';
  const down=await submit(apply,'delay_set','partial',/仅下行已下发.*上行未生效/);
  assert.deepEqual(down.write.body.params,{mac,delay_ms:'101',jitter_ms:'9',loss_pct:'12.5'});
  assert.equal(down.row.delay_apply_mode,'egress_only');
  assert.match(down.queues.wlan2,/delay 101ms 9ms .*loss 12\.5%/);
  assert.doesNotMatch(down.queues.ifb0,/9ms|loss/);
  await call('restore');
  const full=await submit(apply,'delay_set','verified',/弱网已核验/);
  assert.equal(full.row.delay_apply_mode,'full');
  assert.deepEqual([full.row.delay_ms,full.row.jitter_ms,full.row.loss_pct],[101,9,12.5]);
  assert.match(full.queues.wlan2,/delay 51ms 9ms .*loss 12\.5%/);
  assert.match(full.queues.ifb0,/delay 50ms 9ms .*loss 12\.5%/);
  const pending=await submit('[data-cc-tog="sqm"]','rule_sqm','pending_sync',/待同步/);
  assert.deepEqual(pending.queues,full.queues);
  await call('egress');
  const clear=await submit('[data-act="clear-delay"]','delay_clear','partial',/弱网已清除，低延迟仅恢复下行/);
  assert.equal(clear.row.delay_enabled,false);
  assert.equal(clear.row.delay_apply_mode,'none');
  assert.equal(clear.row.sqm_enabled,true);
  assert.equal(clear.write.result.steps.delay,'verified');
  assert.equal(clear.write.result.steps.sqm,'partial');
  assert.match(clear.queues.wlan2,/^cake/);
  assert.doesNotMatch(clear.queues.ifb0,/9ms|loss/);
  await call('restore');
  if (!await card.locator(apply).isVisible()) await tap('[data-key^="dly-"]');
  await card.locator('[data-f="loss"]').fill('100');
  await submit(apply,'delay_set','verified',/弱网已核验/);
  await call('noaqm');
  const unavailable=await submit('[data-act="clear-delay"]','delay_clear','partial',/弱网已清除，当前内核不支持低延迟队列，已保留设置/);
  assert.equal(unavailable.row.delay_enabled,false);
  assert.equal(unavailable.row.sqm_enabled,true);
  assert.deepEqual(unavailable.write.result.steps,{delay:'verified',sqm:'unsupported'});
  for (const dev of ['wlan2','ifb0']) assert.doesNotMatch(unavailable.queues[dev],/loss/);
  assert.deepEqual(errors,[]);
  console.log('PASS 触控弱网降级、恢复、保留双向限速、清除及低延迟单向恢复');
}
runContract('Netem',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
