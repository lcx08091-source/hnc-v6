package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStartupEventReference650(t *testing.T) {
	dir := stDir(t)
	now := time.Date(2026, 10, 4, 12, 0, 0, 0, time.Local)
	var record string
	for days := 0; days < 3; days++ {
		date := now.AddDate(0, 0, -days).Add(-2 * time.Hour)
		synthDay(t, dir, date)
		record = filepath.Join(dir, "run", "self_fg."+date.Format("20060102")+".jsonl")
		if days != 2 {
			if err := os.Remove(record); err != nil {
				t.Fatal(err)
			}
		}
	}
	// 仍保留全部识别事件。只有最后生成的那天有可判对照。
	r := evalStartup(dir, now)
	if r.Events != 12 || r.EventsJudged != 4 || r.EventsCorrect != 4 || r.EventAccuracy != 1 ||
		r.Switches != 4 || r.SwitchHit != 4 || r.SwitchRate != 1 {
		t.Fatalf("有对照和缺少对照的日期混在一起: %+v", r)
	}
	if err := os.Remove(record); err != nil {
		t.Fatal(err)
	}
	r = evalStartup(dir, now)
	if r.Events != 12 || r.EventsJudged != 0 || r.EventsCorrect != 0 || r.Switches != 0 {
		t.Fatalf("无对照却判定了准确率: %+v", r)
	}
	raw, err := json.Marshal(r)
	var m map[string]any
	if err != nil || json.Unmarshal(raw, &m) != nil || m["events_judged"] != float64(0) || m["events"] != float64(12) {
		t.Fatalf("旧接口与明确上报零对照要区分: %s", raw)
	}
}

func TestStartupForegroundWindow650(t *testing.T) {
	truth := []startupFGRec{{100, "app_a"}, {140, "pkg:unlisted"}, {180, "app_b"}}
	for _, tc := range []struct {
		from, to     int64
		app          string
		want, judged bool
	}{
		{10, 88, "app_a", false, false},
		{10, 100, "app_a", true, true},
		{100, 120, "app_a", true, true},
		{110, 120, "app_a", true, true},
		{110, 140, "app_b", false, true},
		{140, 170, "app_a", false, true},
		{140, 180, "app_b", true, true},
	} {
		ok, judged := startupFGMatch(truth, tc.app, tc.from, tc.to)
		if ok != tc.want || judged != tc.judged {
			t.Errorf("%+v got ok=%v judged=%v", tc, ok, judged)
		}
	}
}
