package main

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/alert"
)

func TestDeviceQuotaBothPeriods(t *testing.T) {
	for _, day := range []int{30, 31} {
		for _, enabled := range []bool{true, false} {
			t.Run(fmt.Sprintf("%d/%t", day, enabled), func(t *testing.T) {
				mono := fakeMono(t)
				f := gqSetup(t, 2*bytesPerGB, 80)
				cfg := alert.NewConfig(f.dir)
				if !enabled {
					writeFileT(t, cfg.AlertsConfigPath, `{"enabled":false}`)
				}
				if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "monthly_gb": "2", "action": "block"}); !r.OK {
					t.Fatal(r)
				}
				signals := 0
				f.c.emitNotify = func(_ string, kind string) {
					if kind != "quota" {
						t.Error(kind)
					}
					signals++
				}
				now := time.Date(2026, 8, day, 23, 57, 0, 0, time.UTC)
				for i, rx := range []int64{0, 2 * bytesPerGB, 2 * bytesPerGB, 2 * bytesPerGB} {
					countAt630(t, f, now, rx, 0)
					f.c.tick(now)
					wantBlocked := i > 0 && (i < 3 || day != 31)
					if f.rules[tMAC].Blocked != wantBlocked {
						t.Fatalf("%s 封锁状态异常 %+v", now, f.rules[tMAC])
					}
					rows, err := alert.ListRecent(cfg, 10)
					if err != nil {
						t.Fatal(err)
					}
					if enabled && i > 0 {
						if signals != 1 || len(rows) != 2 {
							t.Fatalf("%s 应同时记录日月两条且只通知一次，记录 %+v，通知 %d", now, rows, signals)
						}
						periods := map[any]any{}
						for _, a := range rows {
							periods[a.Extra["period"]] = a.Extra["period_key"]
						}
						if periods["daily"] != fmt.Sprintf("2026-08-%d", day) || periods["monthly"] != "2026-08-01" {
							t.Fatalf("周期键 %v", periods)
						}
					} else if signals != 0 || len(rows) != 0 {
						t.Fatalf("未越线或关闭时误报 %+v，通知 %d", rows, signals)
					}
					now = now.Add(time.Minute)
					*mono += time.Minute
				}
				wantCalls := 1
				if day == 31 {
					wantCalls++
				}
				if len(f.calls) != wantCalls {
					t.Fatalf("规则执行次数 %d，预期 %d", len(f.calls), wantCalls)
				}
			})
		}
	}
}

func setupAppAlert(t *testing.T, now time.Time) (*server, alert.Config) {
	t.Helper()
	resetAppTimeGlobals(t)
	dir, s := setupAppCtlDir(t)
	err := saveAppControls(dir, appControlsFile{TimeLimits: []appTimeLimit{{MAC: tMAC, AppID: "douyin", Minutes: 60, Ts: now.Unix()}}})
	if err != nil {
		t.Fatal(err)
	}
	return s, alert.NewConfig(dir)
}

func reloadAppAlerts() {
	appTimeAlerts.mu.Lock()
	appTimeAlerts.loaded, appTimeAlerts.Sent = false, nil
	appTimeAlerts.mu.Unlock()
}

func TestAppTimeAlertConfigRecovery(t *testing.T) {
	for _, tc := range []struct {
		mode          string
		before, after uint32
		want          string
	}{
		{"unreadable", 56, 56, "app_time_warn"},
		{"malformed", 60, 60, "app_time_exhausted"},
		{"malformed", 56, 60, "app_time_exhausted"},
		{"off", 56, 56, ""},
		{"off", 60, 60, ""},
	} {
		t.Run(fmt.Sprintf("%s/%d/%d", tc.mode, tc.before, tc.after), func(t *testing.T) {
			now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.Local)
			s, cfg := setupAppAlert(t, now)
			switch tc.mode {
			case "unreadable":
				if err := os.Mkdir(cfg.AlertsConfigPath, 0700); err != nil {
					t.Fatal(err)
				}
			case "malformed":
				writeFileT(t, cfg.AlertsConfigPath, `{"enabled":true`)
			case "off":
				writeFileT(t, cfg.AlertsConfigPath, `{"enabled":false}`)
			}
			setTodayActive(now, tMAC+"|douyin", tc.before*60)
			s.appTimeEnforce(now)
			if rows, err := alert.ListRecent(cfg, 10); err != nil || len(rows) != 0 {
				t.Fatalf("配置不可读或关闭时出现记录 %+v %v", rows, err)
			}
			if tc.mode == "unreadable" {
				if err := os.Remove(cfg.AlertsConfigPath); err != nil {
					t.Fatal(err)
				}
			}
			writeFileT(t, cfg.AlertsConfigPath, `{"enabled":true}`)
			setTodayActive(now, tMAC+"|douyin", tc.after*60)
			for i := 1; i <= 3; i++ {
				if i == 2 {
					reloadAppAlerts()
				}
				s.appTimeEnforce(now.Add(time.Duration(i) * 10 * time.Second))
				rows, err := alert.ListRecent(cfg, 10)
				if err != nil || tc.want == "" && len(rows) != 0 || tc.want != "" && (len(rows) != 1 || rows[0].Kind != tc.want) {
					t.Fatalf("恢复第 %d 轮预期 %q，记录 %+v %v", i, tc.want, rows, err)
				}
			}
		})
	}
}

func TestAppTimeAlertStateRecovery(t *testing.T) {
	for _, minutes := range []uint32{56, 60} {
		for _, reload := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/%t", minutes, reload), func(t *testing.T) {
				now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.Local)
				s, cfg := setupAppAlert(t, now)
				setTodayActive(now, tMAC+"|douyin", 54*60)
				s.appTimeEnforce(now)
				path := appTimeAlertStatePath(cfg.HNCDir)
				// 已加载当日空表后阻止状态保存，不影响告警日志。
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				setTodayActive(now, tMAC+"|douyin", minutes*60)
				s.appTimeEnforce(now.Add(10 * time.Second))
				rows, err := alert.ListRecent(cfg, 10)
				if err != nil || len(rows) != 1 {
					t.Fatalf("首条记录 %+v %v", rows, err)
				}
				id := rows[0].ID
				if err := alert.MarkSeen(cfg, []string{id}); err != nil {
					t.Fatal(err)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if reload {
					reloadAppAlerts()
				}
				for i := 2; i <= 3; i++ {
					s.appTimeEnforce(now.Add(time.Duration(i) * 10 * time.Second))
					rows, err = alert.ListRecent(cfg, 10)
					if err != nil || len(rows) != 1 || rows[0].ID != id {
						t.Fatalf("恢复第 %d 轮同一提醒被重发 %+v %v", i, rows, err)
					}
					if _, seen := alert.LoadSeen(cfg)[id]; !seen {
						t.Fatal("原有记录丢失已读状态")
					}
					if state := readFileStr(path); !strings.Contains(state, tMAC+"|douyin|"+rows[0].Kind) {
						t.Fatalf("恢复后未补记当日去重状态 %s", state)
					}
					reloadAppAlerts()
				}
			})
		}
	}
}

func TestAppTimeAlertRecoveryAfterRotation(t *testing.T) {
	for _, minutes := range []uint32{56, 60} {
		t.Run(fmt.Sprint(minutes), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				now := time.Date(2026, 9, 20, 12, 0, 0, 0, time.Local)
				time.Sleep(time.Until(now))
				s, cfg := setupAppAlert(t, now)
				setTodayActive(now, tMAC+"|douyin", 54*60)
				s.appTimeEnforce(now)
				path := appTimeAlertStatePath(cfg.HNCDir)
				if err := os.Mkdir(path, 0700); err != nil {
					t.Fatal(err)
				}
				setTodayActive(now, tMAC+"|douyin", minutes*60)
				s.appTimeEnforce(now.Add(10 * time.Second))
				rows, err := alert.ListRecent(cfg, 10)
				if err != nil || len(rows) != 1 {
					t.Fatalf("首条记录数 %d，错误 %v", len(rows), err)
				}
				id := rows[0].ID
				if err := alert.MarkSeen(cfg, []string{id}); err != nil {
					t.Fatal(err)
				}
				// 另一写者触发轮转后再重载。重发会把旧提醒顶到列表第一行。
				for i := range 2 {
					if err := alert.Append(cfg.AlertsJSONLPath, alert.Alert{ID: fmt.Sprint(i), Kind: "test", Detail: strings.Repeat("x", 1<<20)}); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				reloadAppAlerts()
				s.appTimeEnforce(now.Add(20 * time.Second))
				rows, seen, err := alert.ReadRecentWithSeen(cfg, 10)
				if _, ok := seen[id]; err != nil || len(rows) != 2 || rows[0].ID != "1" || rows[1].ID != id || !ok {
					var ids []string
					for _, row := range rows {
						ids = append(ids, row.ID)
					}
					t.Fatalf("轮转后重载，记录 %v，原提醒已读 %t，错误 %v", ids, ok, err)
				}
				if !strings.Contains(readFileStr(path), tMAC+"|douyin|"+rows[1].Kind) {
					t.Fatal("未恢复当日去重状态")
				}
			})
		})
	}
}
