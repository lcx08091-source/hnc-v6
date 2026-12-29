// node test/js/dpi_quic650_contract.cjs
// 只使用临时目录和标准输入输出。真实状态写入器、Go 处理函数和移动端页面联测。
'use strict';
const assert = require('node:assert/strict');
const pausePreview = require('./preview_idle.cjs');
const runContract = require('./ui_contract.cjs');
const source = String.raw`package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestWebUIDPIQUIC650Contract(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	defer simStores.Delete(dir)
	set := holdDPISession620(t, dir)
	w := output.NewWriter(filepath.Join(dir, "run", "dpi_state.json"), "test")
	bind := func(stats output.Stats) int64 {
		epoch := w.SetMode("ok", "", "wlan2", false, false, true)
		id, err := strconv.ParseInt(w.BindFlowSession(output.NewFlowLog()), 10, 64)
		if err != nil { t.Fatal(err) }
		set("ready", id)
		now := time.Now()
		w.ObserveCaptureStats(epoch, stats, true, now.Add(-10*time.Second))
		stats.Packets++ // 包数仍在更新，最近可解析事件会先过期。
		w.ObserveCaptureStats(epoch, stats, true, now)
		if err := w.Flush(); err != nil { t.Fatal(err) }
		return id
	}
	in, out := bufio.NewScanner(os.Stdin), json.NewEncoder(os.Stdout)
	for in.Scan() {
		id := bind(output.Stats{Packets: 9, TLSEvents: 3, QUICHandshakes: 2})
		active := captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state")
		set("reset", id)
		reset := captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state")
		bind(output.Stats{Packets: 1, DNSEvents: 1})
		next := captureGETHandlerJSON(s.apiAppsOverview, "/api/apps_overview")
		if err := out.Encode(map[string]any{"contract": true, "active": active, "reset": reset, "next": next}); err != nil {
			t.Fatal(err)
		}
	}
	if err := in.Err(); err != nil { t.Fatal(err) }
}
`;

async function verify(page, html, call) {
  const url = 'http://dpi-quic.invalid/', errors = [];
  page.setDefaultTimeout(9000);
  page.on('pageerror', e => errors.push(e.message));
  await page.setViewportSize({width:320, height:720});
  await page.route('**/*', r => r.request().url() === url
    ? r.fulfill({path:html, contentType:'text/html; charset=utf-8'}) : r.abort());
  await page.goto(url);
  await pausePreview(page);
  const samples = await call('samples');
  assert.notEqual(samples.active.state.hotspot_session_ns, samples.next.dpi_state.hotspot_session_ns);
  await page.evaluate(data => {
    window.samples = data;
    const read = api.get;
    api.get = function (path, ...args) {
      return path === '/api/dpi_state' ? Promise.resolve(samples.active) : read.call(this, path, ...args);
    };
    goDpiStudio();
  }, samples);
  const note = page.locator('#dpi-hero #dpi-quic');
  await note.locator('.num').waitFor();
  await pausePreview(page);
  assert.match(await note.innerText(), /TLS 事件中.*QUIC 握手 2 次.*UDP 443.*部分/);
  assert.equal(await page.locator('#dpi-hero [data-mkey="dpim:tls_events"] .num').innerText(), '3');
  assert.ok(await note.evaluate(el => el.scrollWidth <= el.clientWidth + 1 && el.getBoundingClientRect().right <= innerWidth));
  console.log('PASS 窄屏显示已识别的握手，TLS 事件不重复累加');

  const rows = await page.evaluate(() => {
    const original = $('#dpi-quic'), result = [];
    function record() {
      const el = $('#dpi-quic');
      result.push([el === original, dpiObservation().status, el.querySelector('.num')?.textContent || null,
        el.textContent.includes('计数暂不可用'), $('#dpi-hero [data-mkey="dpim:packets"] .num').textContent]);
    }
    const st = samples.active.state, readAt = S.dpiReadAt;
    // 两次响应可能在同一秒生成，只在本次维护回调中模拟事件过期。
    S.dpiReadAt = Date.now() - (46 - (st.capture_checked_at - st.last_capture_event_at))*1000;
    refreshObservationAge();
    record();
    S.dpiReadAt = readAt;
    for (const reply of [samples.reset, samples.next]) {
      ingestDpiState(reply);
      paintDpi(true);
      record();
    }
    const old = structuredClone(samples.next);
    delete old.dpi_state.stats.quic_handshakes;
    old.dpi_state.evidence_summary = {total:7, by_source:{quic:7}};
    ingestDpiState(old);
    paintDpi(true);
    record();
    if (!$('#dpi-status').textContent.includes('QUIC 线索 7')) throw Error('需区分识别线索和握手事件');
    ingestDpiState(null, '读取失败');
    paintDpi(true);
    record();
    return result;
  });
  assert.deepEqual(rows, [
    [true, 'waiting', null, true, '10'],
    [true, 'blind', null, true, '—'],
    [true, 'active', '0', false, '2'],
    [true, 'active', null, true, '2'],
    [true, 'unknown', null, true, '—']
  ]);
  assert.deepEqual(errors, []);
  console.log('PASS 事件过期、换代、聚合响应真零、缺字段和读取失败均在原位更新');
}

runContract('DPIQUIC650', source, verify).catch(e => { console.error(e); process.exitCode=1; });
