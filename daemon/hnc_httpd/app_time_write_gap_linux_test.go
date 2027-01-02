//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func checkAppTimeReadback(t *testing.T, s *server, seconds int, complete bool) {
	t.Helper()
	clock := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
	devices := getJSON(t, s.apiDevices, "/api/devices")
	if devices["app_controls_sync_pending"] != !complete {
		t.Errorf("设备列表待同步=%v，时长完整=%v", devices["app_controls_sync_pending"], complete)
	}
	var device map[string]any
	for _, v := range devices["devices"].([]any) {
		if row := v.(map[string]any); row["mac"] == period620Dev {
			device = row
		}
	}
	for src, row := range map[string]map[string]any{"app_time": clock, "devices": device} {
		limits, _ := row["app_time_limits"].([]any)
		if len(limits) != 1 {
			t.Fatalf("%s 缺少限时配置", src)
		}
		l := limits[0].(map[string]any)
		if row["app_controls_sync_pending"] != !complete || l["usage_available"] != complete ||
			l["used_sec"] != float64(seconds) || (l["usage_lower_bound"] == true) != (!complete && seconds > 0) ||
			l["exhausted"] != (seconds >= 60) || l["enforced"] != (seconds >= 60) {
			t.Errorf("%s 历史=%v/%v 待同步=%v，期望 %d 秒、完整=%v，实际 %v", src, clock["history_status"], clock["history_reason"], row["app_controls_sync_pending"], seconds, complete, l)
		}
	}
}

func TestAppTimeInterruptedWrite(t *testing.T) {
	for _, saved := range []int{0, 10, 50, 60} {
		t.Run(fmt.Sprintf("saved_%d", saved), func(t *testing.T) {
			dir, s := period620Setup(t)
			writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{}`)
			now := time.Now()
			const key = period620Dev + "|douyin"
			d := period620Day(now, period620Dev)
			if saved > 0 {
				d.Active["8"][key] = uint32(saved)
				if err := saveAppUsageDay(dir, d); err != nil {
					t.Fatal(err)
				}
			}
			period620Set(t, s)
			setTodayActive(now, key, uint32(saved+10))
			s.appTimeEnforce(now)
			s.connBlockRefresh()
			if err := commitAppDay(dir, d.Date, nil, os.ErrPermission); err == nil {
				t.Fatal("写入失败未报告")
			}
			checkAppTimeReadback(t, s, saved+10, true)

			resetAppTimeGlobals(t)
			s = newServer(dir)
			s.connBlockRefresh()
			checkAppTimeReadback(t, s, saved, false)
			if testFlowDNS(dir) != (saved+10 >= 60) {
				t.Error("达限回执未保留，或凭空增加封锁")
			}
			next, _, pending := s.appControlsView(nextLocalMidnight(now))
			limit := next[period620Dev]["app_time_limits"].([]map[string]any)[0]
			if limit["usage_available"] != true || limit["used_sec"] != 0 || saved < 50 && pending {
				t.Errorf("旧日的缺口沿用到新日 %v，待同步=%v", limit, pending)
			}
			if saved != 10 {
				return
			}

			// 新进程补记 50 秒即足以确认达限，成功写盘仍无法填补前一进程的缺口。
			d = loadAppUsageDay(dir, d.Date)
			d.Active["8"][key] += 50
			appUsage.mu.Lock()
			appUsage.day, appUsage.dirty = d, true
			appUsage.mu.Unlock()
			s.appTimeEnforce(now)
			s.connBlockRefresh()
			checkAppTimeReadback(t, s, 60, false)
			resetAppTimeGlobals(t)
			s = newServer(dir)
			s.appTimeEnforce(now)
			s.connBlockRefresh()
			checkAppTimeReadback(t, s, 60, false)
			if !testFlowDNS(dir) || strings.Count(readFileStr(filepath.Join(dir, "run", "alerts.jsonl")), `"app_time_exhausted"`) != 1 {
				t.Error("已核实的下界达到限额时应执行并只告警一次")
			}
		})
	}
}

func TestAppTimeInterruptedWriteSimulation(t *testing.T) {
	s, _ := simTestEnv(t)
	active, _, appID := simPresetAndWarm(t, s)
	mustOK(t, dispatchAction(s, "app_time_limit_set", map[string]string{"mac": active, "app_id": appID, "minutes": "1"}, false), "limit set")
	if err := markAppWriteGap(s.hncDir, time.Now().Format("20060102")); err != nil {
		t.Fatal(err)
	}
	view := period620Get(t, s, "app_time?mac="+active)
	limit := view["app_time_limits"].([]any)[0].(map[string]any)
	if view["app_controls_sync_pending"] != false || limit["usage_available"] != true || limit["sim"] != true ||
		limit["usage_lower_bound"] != nil || limit["used_sec"] != view["total_active_sec"] || limit["enforced"] != false {
		t.Errorf("真实日表缺口误伤模拟预览 %v，待同步=%v", limit, view["app_controls_sync_pending"])
	}
}

func TestAppTimeLossByOwner(t *testing.T) {
	const peer = "aa:bb:cc:00:00:02"
	for _, affected := range []string{period620Old, peer, "*", ""} {
		t.Run("time_mac="+affected, func(t *testing.T) {
			dir, s := period620Setup(t)
			if err := saveMACAliases(dir, map[string]string{period620Old: period620Dev}); err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			date := now.Format("20060102")
			writeFileT(t, appUsagePath(dir, date), fmt.Sprintf(`{"date":"%s",
				"hours":{"8":{"%s|douyin":[1,2],"%s|douyin":[3,4]}},
				"active":{"8":{"%s|douyin":60,"%s|douyin":10}},
				"event_loss":[{"reason":"invalid_event","count":1,"start":%d,"end":%d,"time_mac":"%s"}]}`,
				date, period620Old, peer, period620Old, peer, now.Unix(), now.Unix(), affected))
			period620Set(t, s)
			if r := actionAppTimeLimitSet(s, map[string]string{"mac": peer, "app_id": "douyin", "minutes": "1"}); !r.OK {
				t.Fatal(r)
			}
			s.appTimeEnforce(now)
			s.connBlockRefresh()
			for raw, mac := range map[string]string{period620Old: period620Dev, peer: peer} {
				gap := affected == raw || affected == "*"
				view := period620Get(t, s, "app_time?mac="+mac)
				l := view["app_time_limits"].([]any)[0].(map[string]any)
				seconds := float64(10)
				if mac == period620Dev {
					seconds = 60
				}
				if l["usage_available"] != !gap || (l["usage_lower_bound"] == true) != gap || l["used_sec"] != seconds ||
					l["exhausted"] != (seconds >= 60) || l["enforced"] != (seconds >= 60) {
					t.Errorf("设备 %s 预计缺口=%v，实际 %v", mac, gap, l)
				}
				status := "available"
				if gap || affected == "" {
					status = "partial"
				}
				if view["history_status"] != status || view["app_controls_sync_pending"] != false {
					t.Errorf("设备 %s 预计历史=%s，实际历史=%v，待同步=%v", mac, status, view["history_status"], view["app_controls_sync_pending"])
				}
			}
			if !testFlowDNS(dir) || strings.Contains(readFileStr(connBlocksDNS(dir)), peer+" douyin.com\n") {
				t.Error("已确认达限的设备没有独立执行")
			}
			alerts := readFileStr(filepath.Join(dir, "run", "alerts.jsonl"))
			if strings.Count(alerts, `"app_time_exhausted"`) != 1 ||
				strings.Contains(alerts, "今天至少已用") != (affected == period620Old || affected == "*") {
				t.Errorf("达限告警未区分已核实秒数和下界 %s", alerts)
			}
			if affected == peer {
				// 日表提交中断仍影响两台设备，不能被一台设备的计时歧义覆盖。
				if err := markAppWriteGap(dir, date); err != nil {
					t.Fatal(err)
				}
				checkAppTimeReadback(t, s, 60, false)
				if reason := period620Get(t, s, "app_time?mac="+peer)["history_reason"]; reason != "writer_failed" {
					t.Errorf("计时缺口覆盖了日表写入失败 %v", reason)
				}
			}
		})
	}
}
