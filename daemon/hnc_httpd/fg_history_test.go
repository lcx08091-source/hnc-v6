package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func fgHistoryFile(at time.Time, mac string, sec int) string {
	return fmt.Sprintf(`{"date":"%s","devices":{"%s":[{"app_id":"video","start":%d,"end":%d}]}}`,
		at.Format("20060102"), mac, at.Unix(), at.Unix()+int64(sec))
}

func TestFgTimelinePrimaryAndLegacy(t *testing.T) {
	now := fgStart()
	date := now.Format("20060102")
	for _, tc := range []struct{ name, raw, reason string }{
		{"missing", "", ""},
		{"unreadable", "directory", "read_failed"},
		{"wrong_date", fgHistoryFile(now.AddDate(0, 0, -1), fgMAC, 41), "invalid_day"},
		{"broken", "{", "invalid_day"},
		{"backwards", fgHistoryFile(now, fgMAC, -1), "invalid_day"},
		{"null_session", `{"devices":{"` + fgMAC + `":[null]}}`, "invalid_day"},
		{"duplicate", `{"devices":{},"devices":{}}`, "invalid_day"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := fgDayPath(dir, date)
			writeFileT(t, filepath.Join(dir, "run", filepath.Base(path)), fgHistoryFile(now, fgMAC, 23))
			if tc.raw == "directory" {
				if err := os.MkdirAll(path, 0700); err != nil {
					t.Fatal(err)
				}
			} else if tc.raw != "" {
				writeFileT(t, path, tc.raw)
			}
			m := newFgModel()
			m.load(dir, now)
			got := newServer(dir).fgTimelinePayload(m, fgMAC, 1, now.Add(time.Minute))
			if tc.reason == "" {
				if got["total_fg_sec"] != int64(23) || got["history_status"] != "available" {
					t.Errorf("缺主文件须保留旧表 23 秒，实际 %v 秒，状态 %v", got["total_fg_sec"], got["history_status"])
				}
				return
			}
			if got["history_status"] != "unavailable" || got["history_reason"] != tc.reason || len(got["sessions"].([]fgOutSess)) != 0 {
				t.Errorf("异常日表混入历史，状态 %v/%v，会话 %v", got["history_status"], got["history_reason"], got["sessions"])
			}
		})
	}
}

func TestFgTimelineProtectHistory(t *testing.T) {
	for _, when := range []string{"startup", "legacy", "before_flush"} {
		t.Run(when, func(t *testing.T) {
			dir := t.TempDir()
			b := newFgTB(t, fgStart())
			date := b.now.Format("20060102")
			main := fgDayPath(dir, date)
			path := main
			if when == "legacy" {
				path = filepath.Join(dir, "run", filepath.Base(main))
			}
			const broken = `{"date":"20260930","devices":`
			if when != "before_flush" {
				writeFileT(t, path, broken)
			}
			b.m.load(dir, b.now)
			for i := 0; i < 6; i++ {
				b.tick(tk, b.video(tk))
			}
			if when == "before_flush" {
				writeFileT(t, path, broken)
			}
			b.m.flush(b.now)
			b.m.flush(b.now)
			if raw, err := os.ReadFile(path); err != nil || string(raw) != broken {
				t.Errorf("刷新覆盖旧记录，原件变成 %s，读取错误 %v", raw, err)
			}
			if when == "legacy" {
				if _, err := os.Stat(main); !os.IsNotExist(err) {
					t.Error("新主文件遮住了未读出的旧记录")
				}
			}
			got := newServer(dir).fgTimelinePayload(b.m, fgMAC, 1, b.now)
			if dates, _ := got["save_pending_dates"].([]string); !slices.Equal(dates, []string{date}) || got["total_fg_sec"] != int64(60) {
				t.Errorf("仍应能查看新会话并提示待保存，日期 %v，时长 %v", dates, got["total_fg_sec"])
			}
			if when != "before_flush" && got["history_status"] != "partial" {
				t.Errorf("未读出旧记录，内存只有新会话，状态 %v", got["history_status"])
			}
		})
	}
}

func TestFgTimelineHistoryWindow(t *testing.T) {
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 9, 12, 0, 0, 0, loc)
	start := time.Date(2026, 3, 7, 5, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	s, m := newServer(dir), newFgModel()
	m.load(dir, now)
	empty := s.fgTimelinePayload(m, fgMAC, 1, now)
	if empty["history_status"] != "empty" || empty["history_reason"] != "no_samples" {
		t.Errorf("没有记录应提示暂无样本，状态 %v/%v", empty["history_status"], empty["history_reason"])
	}
	writeFileT(t, fgDayPath(dir, "20260307"), fgHistoryFile(start.In(loc), fgMAC, 36))
	writeFileT(t, fgDayPath(dir, "20260308"), fgHistoryFile(now.AddDate(0, 0, -1), "aa:bb:cc:00:00:32", 52))
	writeFileT(t, fgDayPath(dir, "20260309"), "{")
	writeFileT(t, appUsagePath(dir, "20260307"), "{")
	writeFileT(t, appUsagePath(dir, "20260308"), `{"hours":{}}`)
	writeFileT(t, appUsagePath(dir, "20260309"), `{"hours":{},"active":{"7":{"`+fgMAC+`|video":0}}}`)
	got := s.fgTimelinePayload(m, fgMAC, 3, now)
	if got["window_start"] != start.Unix() || got["now"] != now.Unix() || got["total_fg_sec"] != int64(36) {
		t.Errorf("跨夏令时三天应从手机当地 3 月 7 日零点起，起点 %v，应为 %v，时长 %v", got["window_start"], start.Unix(), got["total_fg_sec"])
	}
	check := func(name string, view map[string]any, recorded, zero, failed string) {
		t.Helper()
		c, _ := view["coverage"].(map[string]any)
		if view["history_status"] != "partial" || view["history_reason"] != "invalid_day" || c["covered_days"] != 1 {
			t.Errorf("%s 读错和缺样本需单独报告，状态 %v/%v，覆盖 %v", name, view["history_status"], view["history_reason"], c)
			return
		}
		for field, date := range map[string]string{"recorded_dates": recorded, "zero_dates": zero, "error_dates": failed, "missing_dates": "20260308"} {
			dates, _ := c[field].([]string)
			if !(date == "" && len(dates) == 0 || slices.Equal(dates, []string{date})) {
				t.Errorf("%s %s 实际 %v，期望 %s", name, field, dates, date)
			}
		}
	}
	check("前台", got, "20260307", "", "20260309")
	active, _ := got["active_history"].(map[string]any)
	check("有流量", active, "", "20260309", "20260307")
	var rows []struct {
		ActiveRecorded bool   `json:"active_recorded"`
		ActiveSec      uint64 `json:"active_sec"`
	}
	raw, err := json.Marshal(got["by_app"])
	if err != nil || json.Unmarshal(raw, &rows) != nil || len(rows) != 1 || !rows[0].ActiveRecorded || rows[0].ActiveSec != 0 {
		t.Errorf("真实零时长与读取失败必须可区分，应用明细 %s", raw)
	}
}

func TestFgTimelineRetryHistory(t *testing.T) {
	for _, when := range []string{"today", "across_midnight", "legacy", "conflict"} {
		t.Run(when, func(t *testing.T) {
			dir := t.TempDir()
			start := fgStart()
			if when == "across_midnight" {
				start = time.Date(2029, 1, 1, 23, 59, 0, 0, time.Local)
			}
			date := start.Format("20060102")
			main := fgDayPath(dir, date)
			path := main
			if when == "legacy" {
				path = filepath.Join(dir, "run", filepath.Base(main))
			}
			writeFileT(t, path, "{")
			b := newFgTB(t, start)
			b.m.load(dir, b.now)
			for i := 0; i < 6; i++ {
				b.tick(tk, b.video(tk))
			}
			b.m.flush(b.now)
			old := start.Add(-time.Hour)
			if when == "conflict" {
				old = start.Add(-time.Second)
			}
			repaired := fgHistoryFile(old, fgMAC, 17)
			writeFileT(t, path, repaired)
			b.m.flush(b.now)
			b.m.flush(b.now)
			got := newServer(dir).fgTimelinePayload(b.m, fgMAC, 2, b.now)
			if when == "conflict" {
				if readFileStr(path) != repaired || got["save_pending_dates"] == nil {
					t.Errorf("先前记录与新会话重叠，须保留两份并提示待保存")
				}
				return
			}
			d := fgLoadDay(dir, date)
			if d == nil || len(d.Devices[fgMAC]) != 2 || got["save_pending_dates"] != nil || got["total_fg_sec"] != int64(77) {
				t.Fatalf("恢复后应保存新旧两段，共 77 秒，实际 %+v，待保存 %v", d, got["save_pending_dates"])
			}
			if when == "legacy" && (readFileStr(path) != repaired || readFileStr(main) == "") {
				t.Fatal("恢复后只应写主文件，保留旧目录原件")
			}
		})
	}
}

// 载入后文件换代时，不允许用旧内存副本覆盖新主文件或遮住旧目录的新记录。
func TestFgTimelineReplacedSnapshot(t *testing.T) {
	for _, sub := range []string{"data", "run"} {
		t.Run(sub, func(t *testing.T) {
			dir := t.TempDir()
			b := newFgTB(t, fgStart())
			date := b.now.Format("20060102")
			main := fgDayPath(dir, date)
			path := filepath.Join(dir, sub, filepath.Base(main))
			writeFileT(t, path, fgHistoryFile(b.now.Add(-time.Hour), fgMAC, 14))
			b.m.load(dir, b.now)
			for i := 0; i < 6; i++ {
				b.tick(tk, b.video(tk))
			}
			replacement := fgHistoryFile(b.now.Add(-time.Hour), fgMAC, 19)
			writeFileT(t, path+".new", replacement)
			if err := os.Rename(path+".new", path); err != nil {
				t.Fatal(err)
			}
			b.m.flush(b.now)
			got := newServer(dir).fgTimelinePayload(b.m, fgMAC, 1, b.now)
			if readFileStr(path) != replacement || sub == "run" && readFileStr(main) != "" || got["save_pending_dates"] == nil {
				t.Errorf("新文件必须保留且可见，待保存 %v", got["save_pending_dates"])
			}
		})
	}
}
