//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAppTimeClockPending(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset int
		stale  bool
	}{
		{"normal", 0, false},
		{"ahead", -1, false},
		{"behind", 1, false},
		{"stale_usage", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mono := fakeMono(t)
			dir, s := period620Setup(t)
			t.Cleanup(func() { clockForget(dir) })
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{}")
			now := time.Now()
			trusted := now.AddDate(0, 0, tc.offset)
			clockNote(dir, trusted)
			day := period620Day(trusted, period620Dev)
			if tc.stale {
				day = period620Day(now, period620Dev)
			}
			if err := saveAppUsageDay(dir, day); err != nil {
				t.Fatal(err)
			}
			period620Set(t, s)
			check := func(pending bool, seconds float64) {
				t.Helper()
				s.connBlockRefresh()
				a := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
				d := getJSON(t, s.apiDevices, "/api/devices")
				device := d["devices"].([]any)[0].(map[string]any)
				c := getJSON(t, s.apiConnections, "/api/connections?mac="+period620Dev)
				tk := s.dnsTK()
				tk.refreshBlocklist(time.Now())
				dns := tk.blk.match(period620Dev, "v.douyin.com")
				blocked := seconds >= 60
				t.Logf("待校正=%v 历史=%v 秒 连接待同步=%v IP与DNS文件=%t DNS命中=%t", a["clock_pending"], a["total_active_sec"], c["blocks_sync_pending"], period620Blocked(dir), dns)
				if (a["clock_pending"] == true) != pending || a["total_active_sec"] != seconds {
					t.Fatalf("时钟和日表不匹配，预期待校正=%t 用时=%.0f", pending, seconds)
				}
				for name, row := range map[string]map[string]any{"app_time": a, "devices": device} {
					lim := row["app_time_limits"].([]any)[0].(map[string]any)
					if lim["used_sec"] != seconds || lim["enforced"] != blocked || row["app_controls_sync_pending"] != false {
						t.Errorf("%s 限时与可信日期不符 %v", name, lim)
					}
				}
				if dns != blocked || period620Blocked(dir) != blocked || c["blocks_sync_pending"] != false {
					t.Error("同步结果和可信日期的限额不一致")
				}
			}
			if tc.stale {
				check(true, 0)
				return
			}
			check(tc.offset != 0, 120)
			if tc.offset == -1 {
				path := appUsagePath(dir, day.Date)
				if err := os.Rename(path, path+".held"); err != nil {
					t.Fatal(err)
				}
				s.connBlockRefresh()
				if !period620Blocked(dir) {
					t.Error("校时期间暂缺日表，同日达限回执丢失")
				}
				*mono += now.Sub(trusted) + time.Second
				check(false, 0)
			}
		})
	}
}
