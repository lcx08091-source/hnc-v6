package main

import (
	"maps"
	"testing"
	"time"
)

func zone620(t *testing.T, name string) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation(name)
	if err != nil {
		t.Skipf("缺少时区 %s 的规则，%v", name, err)
	}
	return loc
}

func TestCreditSplitCalendar620(t *testing.T) {
	for _, tc := range []struct {
		zone             string
		at               string
		yesterday, today string
	}{
		{"America/Santiago", "2026-09-06T04:02:00Z", "20260905", "20260906"},
		{"America/Havana", "2026-03-08T05:02:00Z", "20260307", "20260308"},
		{"Africa/Cairo", "2026-04-23T22:02:00Z", "20260423", "20260424"},
		{"Asia/Shanghai", "2026-04-23T16:02:00Z", "20260423", "20260424"},
		{"Pacific/Apia", "2011-12-30T10:02:00Z", "20111229", "20111231"},
	} {
		now, e := time.Parse(time.RFC3339, tc.at)
		if e != nil {
			t.Fatal(e)
		}
		now = now.In(zone620(t, tc.zone))
		want := map[string]int{tc.yesterday: 3, tc.today: 2}
		if got := creditSplit(now, 5*time.Minute); !maps.Equal(got, want) {
			t.Errorf("%s 当地 %s，实际 %v，期望 %v", tc.zone, now, got, want)
		}
	}
}

func TestScheduleCivilTransitions620(t *testing.T) {
	for _, tc := range []struct {
		zone                string
		start, end          int
		nowUTC, expectedUTC string
	}{
		// 春季跳过 02:30，首个有效时刻进入开启区间。
		{"America/New_York", 150, 240, "2026-03-08T06:45:00Z", "2026-03-08T07:00:02Z"},
		{"America/New_York", 150, 240, "2026-03-08T07:00:01Z", "2026-03-08T07:00:02Z"},
		// 整段被跳过没有开关变化。
		{"America/New_York", 135, 165, "2026-03-08T06:00:00Z", "2026-03-09T06:15:02Z"},
		// 第二次回到 01:00 时先离开，第二个 01:30 时再进入。
		{"America/New_York", 90, 180, "2026-11-01T05:45:00Z", "2026-11-01T06:00:02Z"},
		{"America/New_York", 90, 180, "2026-11-01T06:00:03Z", "2026-11-01T06:30:02Z"},
		// 半小时跳变，开始与结束跨午夜。
		{"Australia/Lord_Howe", 1380, 135, "2026-10-03T15:15:00Z", "2026-10-03T15:30:02Z"},
		{"America/Havana", 30, 90, "2026-03-08T04:58:00Z", "2026-03-08T05:00:02Z"},
		{"Asia/Shanghai", 480, 540, "2026-11-01T00:00:02Z", "2026-11-01T01:00:02Z"},
	} {
		now, e := time.Parse(time.RFC3339, tc.nowUTC)
		if e != nil {
			t.Fatal(e)
		}
		now = now.In(zone620(t, tc.zone))
		event, e := time.Parse(time.RFC3339, tc.expectedUTC)
		if e != nil {
			t.Fatal(e)
		}
		c := scheduleCfg{TimeOn: true, Start: tc.start, End: tc.end}
		when := now.Add(c.nextBoundary(now))
		if !when.Equal(event) || !crossedBoundary(c, now, event) || crossedBoundary(c, now, event.Add(-time.Nanosecond)) {
			t.Errorf("%s %s 下次唤醒 %s，预期 %s", tc.zone, now, when.UTC(), event)
		}
	}
}
