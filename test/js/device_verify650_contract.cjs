// node test/js/device_verify650_contract.cjs
// 用既有 Go 只读夹具生成同一设备的连续报告，再由隔离预览处理真实点击。全程不监听网络端口。
'use strict';
const assert = require('node:assert/strict');
const pausePreview = require('./preview_idle.cjs');
const runContract = require('./ui_contract.cjs');
const source = String.raw`package main

import (
	"bufio"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"
)

func TestWebUIDeviceVerify650Contract(t *testing.T) {
	stack := ipv6StackStateFn
	t.Cleanup(func() { ipv6StackStateFn = stack })
	ipv6StackStateFn = func() string { return fwStackDisabled }
	in, out := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for in.Scan() {
		f := newEvidenceFixture()
		f.rules = strings.Replace(f.rules, "\"down_mbps\":5", "\"down_mbps\":5,\"up_mbps\":1", 1)
		f.up["1:16"] = TCClassStats{ClassID: "1:16", ParentID: "1:1", CeilKbps: 1000, SentBytes: 7000}
		var rules struct{ Devices map[string]map[string]any }
		if err := json.Unmarshal([]byte(f.rules), &rules); err != nil { t.Fatal(err) }
		device := map[string]any{"mac": evidenceMAC, "ip":"192.168.43.5", "iface":"wlan2", "online":true}
		mergeDeviceRule(t.TempDir(), evidenceMAC, device, rules.Devices[evidenceMAC], false)
		result := map[string]any{"contract":true,"device":device}
		for _, step := range []string{"baseline","down","up","missing","reset"} {
			f.now = f.now.Add(2 * time.Second)
			switch step {
			case "down":
				q := f.down["1:16"]
				q.SentBytes += 65536
				f.down["1:16"] = q
				f.setBytes(1065536, 1000000)
			case "up":
				q := f.up["1:16"]
				q.SentBytes += 16384
				f.up["1:16"] = q
				f.setBytes(1065536, 1016384)
			case "missing":
				f.upFilters = ""
			case "reset":
				f.upFilters = f.downFilters
				f.idx++
			}
			result[step] = runDataplaneVerify(f.env, dpVerifyOptions{})
		}
		if err := out.Encode(result); err != nil { t.Fatal(err) }
	}
	if err := in.Err(); err != nil { t.Fatal(err) }
}
`;

async function check(page, html, frames, width) {
  const base = 'http://hnc-limit.invalid/', errors = [];
  page.on('pageerror', error => errors.push(String(error)));
  page.setDefaultTimeout(7000);
  await page.setViewportSize({width,height:800});
  await page.emulateMedia({colorScheme:width < 900 ? 'light' : 'dark'});
  await page.route('**/*', r => r.request().url() === base
    ? r.fulfill({path:html,contentType:'text/html;charset=utf-8'}) : r.abort());
  await page.goto(base);
  await pausePreview(page);
  const mac = frames.device.mac;
  await page.evaluate(frames => {
    const {device} = frames;
    window.probe = {frames, reads:[],at:frames.baseline.checked_at};
    Date.now = () => probe.at * 1000;
    const preview = req;
    window.req = function(method,url,body,options) {
      if (!url.startsWith('/api/dataplane_verify') && url !== '/api/action') return preview(...arguments);
      probe.reads.push([method,url,body]);
      return new Promise((resolve,reject) => {probe.resolve = resolve; probe.reject = reject;});
    };
    S.filter = 'all';
    S.sel = device.mac;
    S.open[device.mac] = true;
    S.devTab[device.mac] = 'limit';
    applyDevices({hotspot_active:true,hotspot_iface:device.iface,devices:[device]});
    renderDevices(false);
    paintFresh();
    patchRates();
  }, frames);
  const owner = page.locator((width < 900 ? '[data-dev="' : '[data-side="') + mac + '"]');
  const trigger = owner.locator('[data-act="verify-limit"]'), result = owner.locator('[data-limit-evidence]');
  const field = owner.locator('[data-f="down"]');
  assert.equal(await trigger.isVisible(),true);
  assert.equal(await result.getAttribute('role'),'status');
  assert.equal(await result.isVisible(),false);
  assert.equal(await page.evaluate(() => probe.reads.length),0,'打开和刷新详情不应自动读取核验');
  await field.fill('3.25');
  await trigger.click();
  await page.evaluate(() => {
    const b = probe.button = $('[data-act="verify-limit"]');
    b.focus();
    b.click();
    renderDevList(false);
  });
  assert.equal(await trigger.getAttribute('aria-busy'),'true');
  const reads = () => page.evaluate(() => probe.reads);
  const get = ['GET','/api/dataplane_verify',null];
  assert.deepEqual(await reads(),[get]);
  async function answer(step) {
    await page.evaluate(async step => {
      const snapshot = probe.frames[step];
      if (snapshot) {
        probe.at = snapshot.checked_at;
        probe.resolve(snapshot);
      } else probe.reject(Object.assign(new Error('本次失败'),{status:step}));
      await new Promise(resolve => setTimeout(resolve,0));
    },step);
    assert.equal(await trigger.getAttribute('aria-busy'),null);
  }
  await answer('baseline');
  assert.match(await result.innerText(),/尚无对照样本/);
  assert.doesNotMatch(await result.innerText(),/命中|增量 0 B/);
  assert.equal(await page.evaluate(() => probe.button === document.activeElement),true);
  await trigger.press('Enter');
  await field.focus();
  await answer('down');
  const direction = dir => result.locator('[data-limit-direction="' + dir + '"]').innerText();
  assert.match(await direction('down'),/配置 0\.625 MB\/s[\s\S]*命中 · 增量 \+64 KB/);
  assert.match(await direction('up'),/增量 0 B/);
  assert.equal(await field.inputValue(),'3.25');
  assert.ok(await field.evaluate(el => el === document.activeElement && el.dataset.dirty === '1'));
  assert.ok(await result.evaluate(el => el.scrollWidth <= el.clientWidth && el.getBoundingClientRect().right <= innerWidth),
    '结果需适合本栏宽度');
  await trigger.click();
  await answer('up');
  assert.match(await direction('up'),/配置 0\.125 MB\/s[\s\S]*命中 · 增量 \+16 KB/);
  assert.match(await direction('down'),/增量 0 B/);
  await page.evaluate(() => {
    renderDevList(false);
    for (let i = 0; i < 20; i++) {probe.at++;paintFresh();}
  });
  assert.match(await result.innerText(),/过期/);
  assert.doesNotMatch(await result.innerText(),/命中/);
  assert.deepEqual(await reads(),[get,get,get],'过期不能自行重采');
  await trigger.click();
  await answer('missing');
  assert.match(await result.innerText(),/分类规则/);
  assert.match(await direction('up'),/分类规则缺失/);
  assert.doesNotMatch(await direction('down'),/分类规则缺失/);
  assert.doesNotMatch(await result.innerText(),/命中/);
  await trigger.click();
  await answer('reset');
  assert.match(await result.innerText(),/尚无对照样本/);
  for (const error of [429,500]) {
    await trigger.click();
    await answer(error);
    assert.match(await result.innerText(),error === 429 ? /稍后重试/ : /读取队列失败/);
  }
  await trigger.click();
  await page.evaluate(() => { api.bumpWriteGen(); });
  await answer('up');
  assert.equal(await result.isVisible(),false,'写入前的报告应废弃');
  await trigger.click();
  await page.evaluate(mac => {
    patchVectorDevicesInPlace([{mac,ip:'192.168.43.6',online:true}]);
    patchVectorDevicesInPlace([{mac,ip:'192.168.43.5',online:true}]);
  },mac);
  await answer('down');
  assert.equal(await result.isVisible(),false,'换址后返回原地址也不能恢复旧测量');
  await trigger.click();
  await answer('down');
  assert.match(await direction('down'),/命中/);
  await page.evaluate(() => {S.hotspotRev = (S.hotspotRev || 0) + 1; paintFresh();});
  assert.equal(await result.isVisible(),false,'同名热点换代应撤下旧结果');
  assert.equal(await field.inputValue(),'3.25');
  assert.deepEqual(await reads(),Array(10).fill(get));
  await trigger.click();
  await page.evaluate(() => {
    probe.late = probe.resolve;
    go('apps');
    go('devices');
  });
  await trigger.click();
  await answer('up');
  await page.evaluate(async () => {
    probe.late(probe.frames.down);
    await new Promise(resolve => setTimeout(resolve,0));
  });
  assert.match(await direction('up'),/命中/);
  assert.doesNotMatch(await direction('down'),/命中/);
  assert.deepEqual(await reads(),Array(12).fill(get),'跨页后重新核验，迟到的报告不得占用新请求');
  if (width < 900) {
    const other = 'aa:bb:cc:dd:ee:02';
    await page.evaluate(other => {
      const {device} = probe.frames;
      S.open[other] = true;
      applyDevices({devices:[device,{...device,mac:other,ip:'192.168.43.6',mark_id:17}]});
      renderDevList(false);
    },other);
    const second = page.locator('[data-dev="' + other + '"]');
    await trigger.click();
    await second.locator('[data-act="verify-limit"]').click();
    await answer('down');
    assert.deepEqual(await reads(),Array(13).fill(get),'同一代次的全局核验应合并读取');
    assert.match(await direction('down'),/命中/);
    const unmatched = await second.locator('[data-limit-evidence]').innerText();
    assert.match(unmatched,/未找到/);
    assert.doesNotMatch(unmatched,/命中|增量/,'不得借用另一台设备的读数');
  }
  assert.deepEqual(errors,[]);
  console.log('PASS',width,'按需只读、双向独立采样、过期撤回、失败重试、焦点与草稿');
}
async function verify(page, html, call, newPage) {
  const frames = await call('frames');
  assert.equal(frames.baseline.devices[0].reason_code,'baseline');
  assert.equal(frames.down.devices[0].down_delta_bytes,65536);
  assert.equal(frames.up.devices[0].up_delta_bytes,16384);
  assert.equal(frames.missing.devices[0].reason_code,'tc_up_filter_missing');
  assert.equal(frames.reset.devices[0].reason_code,'baseline');
  await check(page,html,frames,320);
  await check(await newPage(),html,frames,1152);
}
runContract('DeviceVerify650', source, verify).catch(error => { console.error(error); process.exitCode = 1; });
