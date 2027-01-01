//go:build linux

package main

import (
	"fmt"
	"testing"
	"time"
)

func TestQuotaFirstCounterCoverage(t *testing.T) {
	for _, tc := range []struct {
		name             string
		base, carry      int64
		age              time.Duration
		dayGap, monthGap bool
	}{
		{"empty", 0, 0, 0, false, false},
		{"already_moving", 2 * bytesPerGB, 0, 0, true, true},
		{"reset_before_first_read", 0, 200, 0, true, true},
		{"last_day_of_same_month", 1000, 0, time.Minute, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Date(2026, 11, 10, 0, 0, 15, 0, time.UTC)
			r := quotaLabStart(t, start)
			r.quota(tMAC, "daily_gb", "0.01")
			publish := func(added int64, age time.Duration) {
				val := tc.base + added
				data := fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","iface":"wlan2","last_seen":%d,"stats_at_ms":%d,"rx_bytes":0,"tx_bytes":%d,"stats_binding":"first","stats_families":[0,0,0,%d],"stats_carry":[0,0,0,%d]}}`, tMAC, r.now.Unix(), r.now.Add(-age).UnixMilli(), val, val, tc.carry)
				r.snapshot(data, true)
			}
			publish(0, tc.age)
			_, q := hnc04View(t, r.c, tMAC)
			if q["used_today"] != uint64(0) || r.rules[tMAC].Blocked || ((q["history_status"] == "unavailable") != tc.dayGap) {
				t.Errorf("首次读数不得计费，非零起点须标明缺口 %+v", q)
			}
			publish(600, 0)
			r.checkpoint()
			for _, cold := range []bool{false, true} {
				if cold {
					r.newCtl()
				}
				got, status := r.month(1)
				if got != (rxTxPair{TX: 600}) || (status == "partial") != tc.monthGap {
					t.Errorf("重启=%v 月账 %+v，状态 %q，预期部分=%v", cold, got, status, tc.monthGap)
				}
				publish(600, 0)
				_, q = hnc04View(t, r.c, tMAC)
				if q["used_today"] != uint64(600) || r.rules[tMAC].Blocked || (q["history_status"] == "partial") != tc.dayGap || tc.dayGap && (q["history_reason"] != "counter_unverified" || q["state"] != "unknown") {
					t.Errorf("重启=%v 只应扣 600，须按日标记缺口 %+v", cold, q)
				}
			}
			publish(11<<20, 0)
			_, q = hnc04View(t, r.c, tMAC)
			if q["used_today"] != uint64(11<<20) || !r.rules[tMAC].Blocked || q["triggered"] != true {
				t.Errorf("已核实用量超额应执行 %+v", q)
			}
			r.jump(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC).Sub(r.now))
			publish(11<<20, 0)
			publish(11<<20|123, 0)
			_, q = hnc04View(t, r.c, tMAC)
			got, status := r.month(1)
			if got != (rxTxPair{TX: 123}) || status != "ok" || q["history_status"] != "ok" || q["used_today"] != uint64(123) || r.rules[tMAC].Blocked {
				t.Errorf("新账期不得遗留旧缺口，月账 %+v %s，日账 %+v", got, status, q)
			}
		})
	}
}

func TestQuotaUnmeasuredCounter(t *testing.T) {
	for _, test := range []struct {
		name                     string
		startEmpty, invalidStamp bool
	}{
		{"first_sample_missing", true, false},
		{"cached_without_baseline", true, true},
		{"cached_after_sample", false, false},
		{"invalid_sample_time", false, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 11, 11, 12, 0, 1, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "1")
			feed := func(fields string) {
				r.snapshot(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","iface":"wlan2","stats_binding":"active1","last_seen":%d%s}}`, tMAC, r.now.Unix(), fields), true)
			}
			live := func(n int) { feed(fmt.Sprintf(`,"rx_bytes":%d,"tx_bytes":0,"stats_at_ms":%d`, n, r.now.UnixMilli())) }
			var charge uint64
			if !test.startEmpty {
				live(0)
				live(256)
				charge = 256
			}
			bad := `,"rx_bytes":9999999999,"tx_bytes":0,"stats_cached":true`
			if test.startEmpty && !test.invalidStamp {
				bad = ""
			}
			if !test.startEmpty && test.invalidStamp {
				bad = `,"rx_bytes":9999999999,"tx_bytes":0,"stats_at_ms":-1`
			}
			feed(bad)
			r.checkpoint()
			for _, restart := range []bool{false, true} {
				if restart {
					r.newCtl()
					feed(bad)
				}
				_, q := hnc04View(t, r.c, tMAC)
				m, status := r.month(1)
				want := "partial"
				if test.startEmpty {
					want = "unavailable"
				}
				if q["used_today"] != charge || q["history_status"] != want || r.rules[tMAC].Blocked || q["state"] != "unknown" || m.RX != charge || status != want {
					t.Errorf("无可用计数，重启=%v，月账 %+v %q，配额 %+v", restart, m, status, q)
				}
			}
			if test.startEmpty {
				live(0)
			}
			live(1024)
			_, q := hnc04View(t, r.c, tMAC)
			m, status := r.month(1)
			if m.RX != 1024 || q["used_today"] != uint64(1024) || r.rules[tMAC].Blocked {
				t.Fatalf("恢复时多扣或漏扣 %+v %+v", m, q)
			}
			if test.startEmpty && (status != "partial" || q["history_status"] != "partial") {
				t.Errorf("计数建立前的空缺不能恢复为完整记录 %q %+v", status, q)
			}
			if !test.startEmpty && (status != "ok" || q["history_status"] != "ok") {
				t.Errorf("已有有效基线且累计连续，应复原 %q %+v", status, q)
			}
		})
	}
}
