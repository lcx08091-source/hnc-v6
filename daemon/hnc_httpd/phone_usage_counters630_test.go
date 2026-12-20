package main

import (
	"testing"
	"time"
)

// 缺失计数与 0 流量含义不同。空表或一条被截断的行不能把已存在的
// 接口从差分基线清掉，否则下次读到整机累计会重复计费。
func TestPuUnreadableCounters630(t *testing.T) {
	for name, broken := range map[string]string{
		"headers":    "Inter-| Receive | Transmit\n face |bytes packets|bytes packets\n",
		"cut-name":   "lo: 1 0 0 0 0 0 0 0 1\nrmnet_data",
		"short":      "lo: 1 0 0 0 0 0 0 0 1\nrmnet_data0: 17 1 0\n",
		"bad-number": "lo: 1 0 0 0 0 0 0 0 1\nrmnet_data0: 7 1 0 0 0 0 0 0 N/A\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir, e, _, events := usageDual630(t)
			if r := actionPhoneUsageSetAt(dir, map[string]string{"plan_sim2_gb": "1", "use_netstats": "off"}, calNow.Add(-3*time.Minute)); !r.OK {
				t.Fatal(r)
			}
			raw := fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + 512*mib, 0}, "lo": {1, 1}})
			e.env.readNetDev = func() ([]byte, error) { return raw, nil }
			now := calNow.Add(-2 * time.Minute)
			e.tick(now)
			e.flush(now)
			raw = []byte(broken)
			now = calNow.Add(-time.Minute)
			if v := e.tick(now); v != nil {
				t.Errorf("invalid sample accepted %v", v)
			}
			e.flush(now)
			r := e.report("cycle", now)
			if r["sources"].(map[string]any)["error"] == nil || r["by_sim"].([]map[string]any)[1]["cycle_used"] != uint64(512*mib) {
				t.Errorf("incomplete counters should flag a stale but unchanged bill: %v", r)
			}
			raw = fakeNetDev(map[string][2]uint64{"rmnet_data0": {1 + 520*mib, 0}, "lo": {1, 1}})
			next := newPuEngine(dir, e.env)
			if got := next.tick(calNow)["cell"]; got != [2]uint64{8 * mib, 0} {
				t.Errorf("recovery delta=%v want 8 MiB", got)
			}
			next.flush(calNow)
			if d, ok := puLoadDay(dir, "20260930"); !ok || d.Cell["2|B"][0] != 520*mib {
				t.Errorf("got %v want 520 MiB", d)
			}
			if next.checkAlerts(calNow) != 0 || len(*events) > 0 {
				t.Error("false alarm after recovering counters")
			}
		})
	}
}
