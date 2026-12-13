// node test/js/offline_cleanup_contract.cjs [后端仓库根目录]
// 物理触控事件 → 实际 WebUI → Go HTTP 处理函数 → 临时目录中的清理脚本。
// 不启动网络监听。仅设备列表与指定动作走标准输入输出，其余接口使用受控占位响应。
// TC、邻居、设备索引、iptables 均由 newCleanupFixture 隔离，不验证真实内核与设备。
'use strict';
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const runContract = require('./ui_contract.cjs');
const backend = process.argv[2] && !process.argv[2].startsWith('--') ? process.argv[2] : path.join(__dirname,'../..');
process.env.HNC_CLEANUP_TEST_SCRIPTS = path.resolve(backend,'daemon/hnc_httpd');
const root = path.resolve(process.env.HNC_TEST_WEBROOT || path.join(__dirname,'../../webroot'));

const source = String.raw`package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestWebUIOfflineCleanupContract(t *testing.T) {
	// 与包内测试一致，夹具仅复制仓库脚本到临时目录，私有网络替身由夹具固定。
	t.Chdir(os.Getenv("HNC_CLEANUP_TEST_SCRIPTS"))
	in, out := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	var f cleanupFixture
	var names, devices, rules string
	for in.Scan() {
		var cmd struct {
			Op, Mode string
			Body     json.RawMessage
		}
		if err := json.Unmarshal(in.Bytes(), &cmd); err != nil {
			t.Fatal(err)
		}
		res := map[string]any{"contract": true}
		switch cmd.Op {
		case "reset":
			f = newCleanupFixture(t)
			if cmd.Mode == "partial" {
				f.write("fail", cleanE)
			}
			names, devices, rules = f.read("data/device_names.json"), f.read("data/devices.json"), f.read("data/rules.json")
		case "inspect":
			res["names"], res["devices"] = names == f.read("data/device_names.json"), devices == f.read("data/devices.json")
			res["rules"], res["calls"] = rules == f.read("data/rules.json"), f.read("calls")
			_, rows := f.get()
			res["rows"] = rows
		case "devices", "cleanup":
			w := httptest.NewRecorder()
			if cmd.Op == "devices" {
				f.s.apiDevices(w, httptest.NewRequest("GET", "/api/devices", nil))
			} else {
				var action actionReq
				if json.Unmarshal(cmd.Body, &action) != nil || action.Action != "cleanup_offline_confirmed" {
					t.Fatal("只允许预定的清理动作")
				}
				if cmd.Mode == "conflict" {
					f.write("data/rules.json", strings.Replace(rules, "\"down_mbps\":6", "\"down_mbps\":3", 1))
				}
				req := httptest.NewRequest("POST", "/api/action", bytes.NewReader(cmd.Body))
				req.RemoteAddr = "127.0.0.1:1234"
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("X-HNC-CSRF", "1")
				f.s.handleAction(w, req)
			}
			res["status"], res["body"] = w.Code, json.RawMessage(w.Body.Bytes())
		default:
			t.Fatal("未知测试操作")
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
  const origin = 'http://cleanup.invalid';
  const [online,blocked,limited,named,other] = [1,2,3,4,5].map(i=>'02:5a:00:00:00:0'+i);
  const errors=[], events=[];
  let mode;
  page.setDefaultTimeout(10000);
  page.on('pageerror',e=>errors.push(e.message));
  await page.addInitScript(()=>localStorage.setItem('hnc_device_filter','all'));
  await page.route('**/*', async route=>{
    const req=route.request(),url=new URL(req.url()),p=url.pathname;
    const get=req.method()==='GET';
    const cleanup=p==='/api/action' && req.method()==='POST' && req.postDataJSON().action==='cleanup_offline_confirmed';
    if (url.origin!==origin || (!get && !cleanup)) {
      errors.push(req.method()+' '+url.pathname);
      return route.abort();
    }
    if (cleanup || p==='/api/devices') {
      const body=cleanup?req.postDataJSON():undefined;
      const reply=await call(cleanup?'cleanup':'devices',{body,mode});
      events.push({body,status:reply.status,result:reply.body});
      return route.fulfill({status:reply.status,json:reply.body});
    }
    if (p==='/api/live') return route.fulfill({json:{hotspot_active:true,online:2,total:5,rx_bps:0,tx_bps:0}});
    if (p.startsWith('/api/')) return route.fulfill({json:{}});
    const file=path.resolve(root,p==='/'?'index.html':'.'+p);
    return file.startsWith(root+path.sep) && fs.existsSync(file) && fs.statSync(file).isFile()
      ? route.fulfill({path:file}) : route.abort();
  });
  const card=m=>page.locator('#dev-list [data-dev="'+m+'"]');
  async function tap(sel) {
    const el=page.locator(sel).first();
    await el.evaluate(n=>n.scrollIntoView({block:'center',behavior:'instant'}));
    await el.tap();
  }
  async function reset(next) {
    mode=next; await call('reset',{mode});events.length=0;
    await page.goto(origin+'/',{waitUntil:'domcontentloaded'});
    await page.waitForFunction(()=>window.__hnc6?.S.booted && window.__hnc6.S.devLoaded);
    assert.equal(await card(named).count(),1,'手动备注离线行');
    if (!await page.locator('#gops.open').count()) await tap('[data-key="gops"]');
    await page.locator('#gops.open').waitFor();
    await page.evaluate(()=>{
      window.cleanupMessages=[];
      new MutationObserver(()=>window.cleanupMessages.push(document.querySelector('#toast-t').textContent))
        .observe(document.querySelector('#toast-t'),{childList:true});
    });
  }
  async function run(include,ids,re) {
    events.length=0;
    await tap('#gops [data-act="clean-offline"]');
    await page.locator('#sheet.show #cf-ok').waitFor();
    assert.equal(await page.locator('#co-rules').isChecked(),false);
    if (include) await tap('#co-rules');
    await tap('#cf-ok');
    const msg=await page.waitForFunction(pattern=>window.cleanupMessages.find(x=>new RegExp(pattern).test(x)),re.source);
    const actions=events.filter(x=>x.body);
    assert.equal(actions.length,1,'只提交一次');
    const action=actions[0], pos=events.indexOf(action);
    const initial=events.slice(0,pos).at(-1).result, final=events.at(-1).result;
    assert.match(initial.cleanup_revision,/^[0-9a-f]{64}$/);
    assert.deepEqual(action.body.params,{targets:ids.join(','),include_rules:include?'1':'0',revision:initial.cleanup_revision});
    assert(pos>=2 && pos<events.length-1,'确认前、提交前和操作后的完整设备读取');
    assert.match(final.cleanup_revision,/^[0-9a-f]{64}$/);
    const state=await call('inspect');
    assert(state.names && state.devices,'备注与设备文件不可改变');
    assert.equal(state.rows[blocked].status,'blocked');
    assert.equal(state.rows[online].down_mbps,8);
    assert.equal(state.rows[other].up_mbps,4);
    console.log('PASS',mode,'HTTP',action.status,action.result.status,await msg.jsonValue());
    return {action,initial,final,state};
  }
  await reset('default');
  const first=await run(false,[limited,named,other],/本页隐藏 1 台/);
  assert(first.state.rules && first.state.calls==='');
  assert.equal(first.initial.cleanup_revision,first.final.cleanup_revision);
  assert.deepEqual(JSON.parse(first.action.result.detail).hidden,[named]);
  assert.equal(await card(named).count(),0);
  assert.equal(await card(limited).count(),1);
  await page.locator('#q').fill('保留');
  mode='delete';
  const second=await run(true,[limited],/删除 1 台的规则/);
  assert.notEqual(second.initial.cleanup_revision,second.final.cleanup_revision);
  assert.equal(second.state.rows[limited].cleanup_has_entry,false);
  assert.equal(second.state.calls,'tc '+limited+' remove lab620 7\nmarks unmark  '+limited+' 7\n');
  assert.equal(await card(limited).count(),0);
  await page.locator('#q').fill('');
  assert.equal(await card(named).count(),0);
  assert.equal(await card(other).count(),1);
  await reset('conflict');
  const conflict=await run(true,[limited,named,other],/本页未隐藏.*重新确认/);
  assert.equal(conflict.state.calls,'');
  assert.equal(conflict.action.result.status,'failed');
  assert.equal(conflict.state.rows[limited].down_mbps,3);
  assert.equal(await card(named).count(),1);
  await reset('partial');
  const partial=await run(true,[limited,named,other],/部分操作.*本页未隐藏.*撤销 1 条/);
  assert.equal(partial.action.result.status,'partial');
  assert.equal(partial.state.rows[limited].cleanup_has_entry,false);
  assert.equal(partial.state.rows[other].cleanup_has_entry,true);
  assert.equal(await card(limited).count(),1);
  assert.equal(await card(named).count(),1);
  assert.equal(await page.evaluate(m=>window.__hnc6.S.devices.find(d=>d.mac===m).limitOn,limited),false);
  assert.deepEqual(errors,[]);
}
runContract('OfflineCleanup',source,verify).catch(e=>{console.error(e);process.exitCode=1;});
