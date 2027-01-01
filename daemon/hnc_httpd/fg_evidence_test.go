//go:build unix

package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fgEvidenceSetup(t *testing.T) (*server, time.Time) {
	t.Helper()
	_, s := period620Setup(t)
	saved := fgSt
	fgSt = newFgModel()
	t.Cleanup(func() { fgSt = saved })
	return s, time.Now()
}

func fgActiveSeconds(timeline map[string]any) float64 {
	var sec float64
	for _, row := range timeline["by_app"].([]any) {
		sec += row.(map[string]any)["active_sec"].(float64)
	}
	return sec
}

func TestFgTimelineConfirmedDay(t *testing.T) {
	s, now := fgEvidenceSetup(t)
	dir := s.hncDir
	d := period620Day(now, period620Dev)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Fatal("未产生同日达限回执")
	}
	writeFileT(t, fgDayPath(dir, d.Date), fgHistoryFile(now, period620Dev, 17))
	fgSt.load(dir, now)
	check := func(status, reason string, seconds float64) {
		t.Helper()
		clock := period620Get(t, s, "app_time?mac="+period620Dev)
		limit := clock["app_time_limits"].([]any)[0].(map[string]any)
		if clock["history_status"] != status || clock["history_reason"] != reason || clock["total_active_sec"] != seconds || limit["usage_available"] != (reason == "") {
			t.Fatalf("app_time=%v/%v 秒数=%v 可用=%v", clock["history_status"], clock["history_reason"], clock["total_active_sec"], limit["usage_available"])
		}
		timeline := getJSON(t, s.apiFgTimeline, "/api/fg_timeline?mac="+period620Dev)
		active := timeline["active_history"].(map[string]any)
		coverage := active["coverage"].(map[string]any)
		failed := coverage["error_dates"].([]any)
		t.Logf("app_time=%v/%v 可用=%v，时间线对照=%v/%v，错误日期=%v", status, reason, limit["usage_available"], active["history_status"], active["history_reason"], failed)
		if active["history_status"] != status || active["history_reason"] != reason || (reason != "" && (len(failed) != 1 || failed[0] != d.Date || coverage["covered_days"] != float64(0))) {
			t.Errorf("对照历史未按达限回执核验，实际 %v", active)
		}
		if timeline["history_status"] != "available" || timeline["total_fg_sec"] != float64(17) {
			t.Errorf("前台记录受影响 %v", timeline)
		}
		if got := fgActiveSeconds(timeline); got != seconds {
			t.Errorf("原有样本应保留 %.0f 秒，实际 %.0f", seconds, got)
		}
	}
	check("available", "", 120)
	if err := os.Remove(appUsagePath(dir, d.Date)); err != nil {
		t.Fatal(err)
	}
	check("unavailable", "read_failed", 0)
	yesterday := period620Day(now.AddDate(0, 0, -1), period620Dev)
	if err := saveAppUsageDay(dir, yesterday); err != nil {
		t.Fatal(err)
	}
	two := getJSON(t, s.apiFgTimeline, "/api/fg_timeline?days=2&mac="+period620Dev)
	active := two["active_history"].(map[string]any)
	coverage := active["coverage"].(map[string]any)
	recorded := coverage["recorded_dates"].([]any)
	if active["history_status"] != "partial" || active["history_reason"] != "read_failed" ||
		len(recorded) != 1 || recorded[0] != yesterday.Date || fgActiveSeconds(two) != 120 {
		t.Errorf("今日缺表时应保留昨日的 120 秒，实际 %v 秒，状态 %v", fgActiveSeconds(two), active)
	}
	d.Active["8"][period620Dev+"|douyin"] = 20
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	check("partial", "invalid_day", 20)
	setTodayActive(now, period620Dev+"|douyin", 120)
	check("available", "", 120)
}

func TestFgTimelineAliasEvidence(t *testing.T) {
	s, now := fgEvidenceSetup(t)
	dir := s.hncDir
	aliases := map[string]string{period620Old: period620Dev}
	if err := saveMACAliases(dir, aliases); err != nil {
		t.Fatal(err)
	}
	d := period620Day(now, period620Old)
	if err := saveAppUsageDay(dir, d); err != nil {
		t.Fatal(err)
	}
	period620Set(t, s)
	if !period620Blocked(dir) {
		t.Fatal("未合并旧地址的达限记录")
	}
	writeFileT(t, fgDayPath(dir, d.Date), fgHistoryFile(now, period620Old, 17))
	fgSt.load(dir, now)
	check := func(mac, status, reason string, fg, active float64) {
		t.Helper()
		view := getJSON(t, s.apiFgTimeline, "/api/fg_timeline?mac="+mac)
		if sec := fgActiveSeconds(view); view["total_fg_sec"] != fg || sec != active {
			t.Errorf("mac=%s 前台=%v 对照=%v", mac, view["total_fg_sec"], sec)
		}
		for name, h := range map[string]map[string]any{"前台": view, "对照": view["active_history"].(map[string]any)} {
			c := h["coverage"].(map[string]any)
			failed := c["error_dates"].([]any)
			if h["history_status"] != status || h["history_reason"] != reason || status == "unavailable" && (len(failed) != 1 || failed[0] != d.Date) {
				t.Errorf("mac=%s %s 应为 %s/%s，实际 %v/%v %v", mac, name, status, reason, h["history_status"], h["history_reason"], c)
			}
		}
	}
	check(period620Dev, "available", "", 17, 120)
	writeFileT(t, macAliasesPath(dir), "{")
	check(period620Dev, "unavailable", "aliases_unavailable", 0, 0)
	check(period620Old, "unavailable", "aliases_unavailable", 17, 120)
	check("", "partial", "aliases_unavailable", 17, 120)
	if err := os.Remove(macAliasesPath(dir)); err != nil {
		t.Fatal(err)
	}
	appUsage.mu.Lock()
	appUsage.aliasDir = ""
	appUsage.mu.Unlock()
	s = newServer(dir)
	check(period620Dev, "unavailable", "aliases_unavailable", 0, 0)
	if err := saveMACAliases(dir, aliases); err != nil {
		t.Fatal(err)
	}
	check(period620Old, "available", "", 17, 120)
	if err := saveMACAliases(dir, nil); err != nil {
		t.Fatal(err)
	}
	check(period620Dev, "empty", "no_samples", 0, 0)
}

func TestFgTimelineLegacySimulation(t *testing.T) {
	const sim = "02:5e:00:12:34:56"
	s, now := fgEvidenceSetup(t)
	yesterday := now.AddDate(0, 0, -1)
	path := filepath.Join(s.hncDir, "run", filepath.Base(fgDayPath(s.hncDir, now.Format("20060102"))))
	original := fgHistoryFile(now, sim, 840)
	writeFileT(t, path, original)
	day := &fgDay{Date: yesterday.Format("20060102"), Devices: map[string][]fgSession{
		period620Dev: {{App: "video", Start: yesterday.Unix(), End: yesterday.Unix() + 17}},
		sim:          {{App: "video", Start: yesterday.Unix(), End: yesterday.Unix() + 840}},
	}}
	if _, err := fgSaveDay(s.hncDir, day); err != nil {
		t.Fatal(err)
	}
	d := period620Day(now, period620Dev)
	if err := saveAppUsageDay(s.hncDir, d); err != nil {
		t.Fatal(err)
	}
	fgSt.load(s.hncDir, now)
	for _, mac := range []string{"", sim} {
		view := getJSON(t, s.apiFgTimeline, "/api/fg_timeline?mac="+mac)
		if view["history_status"] != "empty" || view["total_fg_sec"] != float64(0) || view["since"] != "" ||
			len(view["sessions"].([]any)) != 0 || view["coverage"].(map[string]any)["covered_days"] != float64(0) {
			t.Errorf("旧模拟会话进入时间线 mac=%s 秒数=%v 状态=%v 覆盖=%v", mac, view["total_fg_sec"], view["history_status"], view["coverage"])
		}
		if mac != "" && view["active_history"].(map[string]any)["history_status"] != "empty" {
			t.Error("其他设备的时长不能证明本设备有记录")
		}
	}
	both := getJSON(t, s.apiFgTimeline, "/api/fg_timeline?days=2")
	if both["history_status"] != "partial" || both["history_reason"] != "missing_days" || both["total_fg_sec"] != float64(17) ||
		len(both["sessions"].([]any)) != 1 || both["since"] != day.Date || fgActiveSeconds(both) != 120 {
		t.Errorf("真实历史应保留 17 秒，覆盖一天，实际 %v/%v %v 秒", both["history_status"], both["history_reason"], both["total_fg_sec"])
	}
	if readFileStr(path) != original {
		t.Fatal("查询改写了旧时间线")
	}
}
