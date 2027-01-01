package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func panelRead(t *testing.T, handle http.HandlerFunc, path string, code int) map[string]any {
	t.Helper()
	w := httptest.NewRecorder()
	handle(w, httptest.NewRequest("GET", path, nil))
	var got map[string]any
	if w.Code != code || json.Unmarshal(w.Body.Bytes(), &got) != nil {
		t.Fatalf("%s 返回 %d，期望 %d，正文 %.250s", path, w.Code, code, w.Body.String())
	}
	return got
}

func TestPanelLiveSnapshot(t *testing.T) {
	now := time.Now()
	s := listingServer620(t, fmt.Sprintf(`{"%s":{"online":true,"last_seen":%d,"ip":"192.0.2.3"}}`, listingMAC620, now.Unix()), now)
	defer simStores.Delete(s.hncDir)
	live := func(query string) map[string]any {
		return panelRead(t, s.apiLive, "/api/live"+query, 200)
	}
	check := func(frame map[string]any) {
		t.Helper()
		for key, want := range panelRead(t, s.apiDevices, "/api/devices", 200) {
			got, present := frame[key]
			if !present || !reflect.DeepEqual(got, want) {
				t.Errorf("合并响应 %q 缺失或不一致，得到 %v，期望 %v", key, got, want)
			}
		}
	}
	summary := live("")
	if _, ok := summary["devices"]; ok {
		t.Fatal("普通摘要不应下发完整名册")
	}
	full := live("?devices=1")
	check(full)
	sig := summary["devices_sig"].(string)
	query := "?devices_if_changed=" + sig
	s.rates = map[string]rateOut{listingMAC620: {rxBps: 31, txBps: 17}}
	if got := live(query); got["devices"] != nil || got["devices_sig"] != sig || got["online"] != float64(1) ||
		got["rx_bps"] != float64(31) || got["tx_bps"] != float64(17) {
		t.Fatal("签名相同时仍应返回新的实时摘要，不附带名册")
	}
	writeFileT(t, filepath.Join(s.hncDir, "data/rules.json"), fmt.Sprintf(`{"devices":{"%s":{"mark_id":16,"limit_enabled":true,"down_mbps":17}},"whitelist_mode":true}`, listingMAC620))
	edited := live(query)
	check(edited)
	if edited["devices_sig"] == sig || edited["whitelist_mode"] != true {
		t.Fatal("修改规则后必须看到新签名和开关")
	}
	writeFileT(t, filepath.Join(s.hncDir, "run/hnc_state"), "OFF")
	off := live("?devices_if_changed=" + edited["devices_sig"].(string))
	check(off)
	if off["hotspot_active"] != false || off["online"] != float64(0) || off["rx_bps"] != float64(0) {
		t.Fatal("关闭热点不能保留旧的在线状态或速率")
	}
	writeFileT(t, filepath.Join(s.hncDir, "data/rules.json"), "{")
	unavailable := live("?devices=1")
	check(unavailable)
	if unavailable["rules_available"] != false {
		t.Fatal("规则损坏未传递")
	}
}

// 以独立读取为对照，另校验时间边界、缺测状态和流量，防止两个入口同时漏算。
func TestPanelStatsWindows(t *testing.T) {
	dir := t.TempDir()
	s := &server{hncDir: dir}
	defer simStores.Delete(dir)
	const a = "aa:bb:cc:dd:ee:01"
	const b = "aa:bb:cc:dd:ee:02"
	start := localDayStart(time.Now())
	sample := func(mac string, offset, rx int64) string {
		return fmt.Sprintf("{\"ts\":%d,\"mac\":%q,\"rx\":%d,\"tx\":1}\n", start.Unix()+offset, mac, rx)
	}
	row := func(offset int, rx int64, flags string) string {
		return fmt.Sprintf("{\"date\":%q,\"mac\":%q,\"rx\":%d,\"tx\":0%s}\n", start.AddDate(0, 0, -offset).Format(time.DateOnly), b, rx, flags)
	}
	writeFileT(t, filepath.Join(dir, "data/mac_aliases.json"), fmt.Sprintf(`{"%s":"%s"}`, b, a))
	raw := filepath.Join(dir, "data/stats_raw.jsonl")
	daily := filepath.Join(dir, "data/stats_daily.jsonl")
	real := sample(a, -1, 10) + sample(b, -1, 90) + sample(a, 0, 15) + sample(b, 0, 97)
	const query = "/api/stats?source=legacy&mac=" + a + "&range="
	check := func(today, week, month string, delta float64) {
		t.Helper()
		for _, include := range []string{"week", "week,month", "month", "month,week"} {
			got := panelRead(t, s.apiStats, query+"today&include="+include, 200)
			additional, ok := got["included"].(map[string]any)
			delete(got, "included")
			spans := strings.Split(include, ",")
			if !ok || len(additional) != len(spans) {
				t.Fatalf("缺少请求的附加窗口 %s，得到 %v", include, additional)
			}
			additional["today"] = got
			for _, span := range append(spans, "today") {
				result := additional[span]
				want := map[string]string{"today": today, "week": week, "month": month}[span]
				code := 200
				if want == "unavailable" {
					code = 503
				}
				standalone := panelRead(t, s.apiStats, query+span, code)
				if !reflect.DeepEqual(result, standalone) || standalone["data_status"] != want {
					t.Fatalf("%s 与单窗不一致或状态有误，期望 %s，得到 %+v，单窗 %+v", span, want, result, standalone)
				}
				if code != 200 || delta < 0 {
					continue
				}
				buckets := standalone["buckets"].([]any)
				i := len(buckets) - 1
				if span == "today" {
					i = start.Hour()
				}
				cur := buckets[i].(map[string]any)
				if cur["sampled"] != true || cur["rx"] != delta || cur["tx"] != float64(0) {
					t.Fatalf("%s 午夜基线或有效零值错误 %+v", span, cur)
				}
			}
		}
	}
	check("empty", "empty", "empty", -1)
	writeFileT(t, raw, real)
	writeFileT(t, daily, row(0, 888, "")+row(6, 102, "")+row(7, 0, `,"sampled":false,"partial":true`))
	check("ok", "ok", "partial", 12)
	writeFileT(t, daily, row(30, 0, `,"partial":true`)+row(29, 4, ""))
	check("ok", "ok", "ok", 12)
	writeFileT(t, daily, row(7, 1<<63-1, "")+row(7, 1, ""))
	check("ok", "ok", "unavailable", 12)
	writeFileT(t, daily, "{\n")
	check("ok", "unavailable", "unavailable", 12)
	if err := os.Remove(daily); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(daily, 0700); err != nil {
		t.Fatal(err)
	}
	check("ok", "unavailable", "unavailable", 12)
	if err := os.Remove(daily); err != nil {
		t.Fatal(err)
	}
	writeFileT(t, daily, row(1, 5, "")+"{\n")
	check("ok", "partial", "partial", 12)
	writeFileT(t, raw, real+"{\n")
	check("partial", "partial", "partial", 12)
	writeFileT(t, raw, "{\n")
	panelRead(t, s.apiStats, query+"today&include=week,month", 503)
	writeFileT(t, raw, sample(a, -1, 1)+sample(a, 0, 1))
	writeFileT(t, daily, row(0, 999, ""))
	lock := filepath.Join(dir, "run/stats_raw.lock.d")
	if err := os.MkdirAll(lock, 0700); err != nil {
		t.Fatal(err)
	}
	panelRead(t, s.apiStats, query+"today&include=week,month", 503)
	if err := os.Remove(lock); err != nil {
		t.Fatal(err)
	}
	check("ok", "ok", "ok", 0)
	for _, bad := range []string{"today&include=week,all", "today&include=week,week", "month&include=week", "today&include=week&include=month"} {
		panelRead(t, s.apiStats, query+bad, 400)
	}
}

func TestPanelStatsSimulation(t *testing.T) {
	s, marker := simTestEnv(t)
	defer simStores.Delete(s.hncDir)
	mustOK(t, dispatchAction(s, "sim_preset", map[string]string{"preset": "busy"}, false), "preset")
	got := panelRead(t, s.apiStats, "/api/stats?range=today&include=week,month", 200)
	var rx, tx float64
	for _, row := range got["buckets"].([]any) {
		b := row.(map[string]any)
		rx += b["rx"].(float64)
		tx += b["tx"].(float64)
	}
	for _, span := range []string{"week", "month"} {
		history := got["included"].(map[string]any)[span].(map[string]any)
		days := history["buckets"].([]any)
		last := days[len(days)-1].(map[string]any)
		if got["data_status"] != "ok" || history["data_status"] != "ok" || last["sampled"] != true ||
			last["rx"] != rx || last["tx"] != tx {
			t.Errorf("%s 模拟流量与同帧分时结果不一致 %+v，期望 %.0f/%.0f", span, last, rx, tx)
		}
	}
	if log := execLog(marker); log != "" {
		t.Errorf("模拟读取执行了真实命令 %s", log)
	}
}
