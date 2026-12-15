package main

import "testing"

// 同一份规则同时供设备页和控制器使用。目标、规则读回和手动值应互不覆盖。
func TestManualRateEditor620(t *testing.T) {
	f := policyNight(t, true)
	f.tickExpect(at(28, 22, 0), 1, "进入限速时段")
	read := func(down, up float64, ok bool) map[string]any {
		row := map[string]any{"mac": tMAC, "status": "allowed", "online": true, "limit_enabled": true, "down_mbps": down, "up_mbps": up}
		f.c.annotateDevices([]map[string]any{row}, ok)
		return row["effective"].(map[string]any)
	}
	check := func(e map[string]any, down, up float64) {
		t.Helper()
		m, ok := e["manual_limit"].(map[string]any)
		if !ok || m["down_mbps"] != down || m["up_mbps"] != up {
			t.Fatalf("manual rate should be %g/%g, got %+v", down, up, e)
		}
	}
	e := read(2, 1, true)
	check(e, 10, 5)
	if e["down_mbps"] != 2.0 || e["observed"].(map[string]any)["up_mbps"] != 1.0 {
		t.Fatalf("temporary limit hidden: %v", e)
	}
	for _, other := range []map[string]any{read(2, 1, false), read(9, 3, true)} {
		if other["manual_limit"] != nil {
			t.Fatalf("mixed snapshots: %v", other)
		}
	}
	check(read(2, 1, true), 10, 5)
	// 重启后时钟尚未可信，第一轮调度前不能把磁盘上的临时限速当成手动值。
	f.newCtl()
	cold := read(2, 1, true)
	check(cold, 10, 5)
	if cold["applied"] == true || cold["verified"] == true || read(9, 3, true)["manual_limit"] != nil {
		t.Fatalf("stale policy verdict after restart: %v", cold)
	}
	// 手动明确采纳与时段相同的值，规则没有变化，但旧基线应立即失效。
	if r := f.c.manualResult("rule_set", map[string]string{"mac": tMAC, "rate_down": "2mbit", "rate_up": "1mbit"}, actionResp{OK: true}); !r.OK {
		t.Fatal(r)
	}
	check(read(2, 1, true), 2, 1)
	check(e, 10, 5)
	f.newCtl()
	f.c.tick(at(28, 22, 2))
	check(read(2, 1, true), 2, 1)
}
