// node test/js/device_rename650_contract.cjs
// 真实 Chromium 输入、浏览器与本机桥接序列化、Go 保存与设备列表回读。
// 仅使用临时文件和 httptest。用 shell 内置函数接收 curl 参数，不执行网络命令。
'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs'), path = require('node:path'), vm = require('node:vm');
const pausePreview = require('./preview_idle.cjs');
const runContract = require('./ui_contract.cjs');
const source = String.raw`package main

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestWebUIDeviceRename650Contract(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	dir := t.TempDir()
	const mac = "02:11:22:33:44:55"
	s := newServer(dir)
	defer simStores.Delete(dir)
	mmWrite(t, dir, "data/devices.json", map[string]any{
		mac: map[string]any{"hostname": "Tablet", "hostname_src": "dhcp", "online": false},
	})
	mmWrite(t, dir, "data/rules.json", map[string]any{"devices": map[string]any{}, "blacklist": []string{}})
	in, out := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for in.Scan() {
		var r struct { Method, Path, Body, CSRF, ContentType string }
		if err := json.Unmarshal(in.Bytes(), &r); err != nil { t.Fatal(err) }
		req := httptest.NewRequest(r.Method, r.Path, strings.NewReader(r.Body))
		req.RemoteAddr = "127.0.0.1:4100"
		req.Header.Set("X-HNC-CSRF", r.CSRF)
		req.Header.Set("Content-Type", r.ContentType)
		w := httptest.NewRecorder()
		switch {
		case r.Method == http.MethodGet && r.Path == "/api/devices":
			s.apiDevices(w, req)
		case r.Method == http.MethodPost && r.Path == "/api/action":
			var a actionReq
			if json.Unmarshal([]byte(r.Body), &a) != nil || a.Action != "device_rename" || a.Params["mac"] != mac {
				t.Fatal("只允许保存当前设备备注")
			}
			s.handleAction(w, req)
			if w.Code == http.StatusOK {
				saved, exists := mmRead(t, dir, deviceNamesRelPath)[mac]
				if exists != (a.Params["name"] != "") || exists && saved != a.Params["name"] {
					t.Fatal("设备备注落盘与传入内容不一致")
				}
			}
		default:
			t.Fatal("未预期的请求")
		}
		if err := out.Encode(map[string]any{"contract": true, "status": w.Code, "body": w.Body.String()}); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.Err(); err != nil { t.Fatal(err) }
}
`;

async function verify(page, html, call) {
  const base = 'http://hnc-device.invalid/', mac = '02:11:22:33:44:55';
  const errors = [], writes = [], reads = [];
  page.setDefaultTimeout(8000);
  page.on('pageerror', e => errors.push(String(e)));
  await page.route('**/*', route => route.request().url() === base
    ? route.fulfill({path:html,contentType:'text/html; charset=utf-8'}) : route.abort());
  await page.goto(base);
  await pausePreview(page);

  async function request(bridge, method, path, body, headers) {
    if (method === 'POST') writes.push({bridge,body:JSON.parse(body)});
    else reads.push({bridge,path});
    return call('request',{method,path,body,csrf:headers['X-HNC-CSRF'],contentType:headers['Content-Type']});
  }
  const ctx = vm.createContext({window:{},setTimeout,clearTimeout,matchMedia:()=>({})});
  vm.runInContext(fs.readFileSync(path.resolve(__dirname,'../../webroot/js/core.js'),'utf8'),ctx);
  ctx.execRaw = async cmd => {
    const dir = path.dirname(html);
    const argv = execFileSync('/bin/sh', ['-c', 'curl() { printf "%s\\0" "$@"; }\n' + cmd],
      {cwd:dir,env:{PATH:dir},encoding:'utf8'}).split('\0');
    const url = argv.at(-2), headers = {};
    assert(url.startsWith(ctx.API_BASE + '/api/'));
    argv.forEach((v, i) => {
      if (v !== '-H') return;
      const [key,value] = argv[i + 1].split(': ');
      headers[key] = value;
    });
    const post = argv.includes('POST');
    assert.equal(argv.filter(v => v === '--data-raw').length, post ? 1 : 0);
    const body = post ? argv[argv.indexOf('--data-raw') + 1] : '';
    const reply = await request(true, post ? 'POST':'GET', url.slice(ctx.API_BASE.length), body, headers);
    return {code:0,out:reply.body + '\n__HNC_HTTP__' + reply.status};
  };
  await page.exposeFunction('browserRead', (url, init) => request(false, init.method, url, init.body, init.headers));
  await page.exposeFunction('bridgeRead', (method,url,body,opt) => ctx.bridgeReq(method,url,body,opt));
  await page.evaluate(async mac => {
    window.fetch = async (url, init) => {
      const reply = await browserRead(url, init);
      return {ok:reply.status < 400,status:reply.status,text:async()=>reply.body};
    };
    const preview = req;
    window.req = function (method,url,body,opt) {
      if (url === '/api/devices' || url === '/api/action') {
        return window.useBridge ? bridgeRead(method,url,body,opt) : fetchReq(method,url,body,opt);
      }
      return preview(method,url,body,opt);
    };
    S.filter = 'all';
    S.open[mac] = true;
    S.devTab[mac] = 'conn';
    await loadDevices();
    renderDevices(false);
  }, mac);
  const card = page.locator('[data-dev="' + mac + '"]');
  const open = () => card.locator('[data-act="rename"]').click();
  const field = page.locator('#rn');
  let previous = 'Tablet';
  for (const [i, name] of ["小王  O'Neil-客厅 & TV", "张三的 iPad-Li's 书房"].entries()) {
    await open();
    assert.equal(await field.inputValue(), previous);
    await field.fill(name);
    await field.evaluate((el, bridge) => {
      window.useBridge = bridge;
      el.dispatchEvent(new KeyboardEvent('keydown', {key:'Enter',isComposing:true,bubbles:true}));
      if (!document.querySelector('#sheet.show #rn')) throw Error('输入法选词时不应提交备注');
      const button = document.querySelector('#rn-ok');
      el.dispatchEvent(new KeyboardEvent('keydown', {key:'Enter',bubbles:true}));
      button.click();
    }, i > 0);
    await page.waitForFunction(({mac,name}) => !S.busy[mac] && devBy(mac).name === name, {mac,name});
    assert.equal(writes.length, i + 1, '回车与保存连点只写一次');
    assert.deepEqual(writes[i], {bridge:i > 0,body:{action:'device_rename',params:{mac,name}}});
    assert.equal(reads.length, i + 2, '每次保存后读取一次完整设备列表');
    assert.deepEqual(reads.at(-1), {bridge:i > 0,path:'/api/devices'});
    assert.equal(await card.locator('.nm').textContent(), name);
    assert.equal(await page.locator('#toast-t').textContent(), '已重命名为 ' + name);
    assert.equal(await page.locator('#toast-t > *').count(), 0);
    previous = name;
  }
  await open();
  assert.equal(await field.inputValue(), previous);
  await field.fill('8" 平板');
  await page.locator('#rn-ok').click();
  await page.waitForFunction(mac => !S.busy[mac] && $('#toast-t').textContent.includes('bad params'), mac);
  assert.equal(writes.length, 3, '保存拒绝不重发');
  assert.equal(await card.locator('.nm').textContent(), previous, '保存失败不覆盖原名称');
  await open();
  await field.fill('');
  await page.locator('#rn-ok').click();
  await page.waitForFunction(mac => !S.busy[mac] && devBy(mac).name === 'Tablet', mac);
  assert.equal(writes.length, 4);
  assert.equal(writes.at(-1).body.params.name, '');
  assert.equal(await card.locator('.nm').textContent(), 'Tablet');
  assert.deepEqual(errors, []);
  console.log('PASS 设备备注浏览器与本机桥接各提交一次，Go 落盘、回读和纯文本提示一致，拒绝与清空符合预期');
}

runContract('DeviceRename650',source,verify).catch(e => { console.error(e); process.exitCode = 1; });
