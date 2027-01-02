package output

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHistoryBlockedAcrossMidnight(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		restart, denySync, restage bool
	}{
		{"same_writer", false, false, false},
		{"restart", true, false, false},
		{"directory_sync", true, true, false},
		{"restage", true, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h, w, start := historyFixture620(t)
			midnight := start.Add(25 * time.Minute)
			before, after := midnight.Add(-time.Minute), midnight.Add(time.Minute)
			held, err := openHistory(h.pathFor(before), true)
			if err != nil {
				t.Fatal(err)
			}
			feedHistory620(t, w, before, 41, 0)
			h.Tick(before)
			if err := held.Close(); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(h.dir, "stats.pending")
			good, err := os.ReadFile(path)
			if err != nil || len(good) < 2 {
				t.Fatal("未产生待补文件", err)
			}
			want := good
			if tc.denySync {
				t.Cleanup(func() { _ = os.Chmod(h.dir, 0700) })
				if err := os.Chmod(h.dir, 0300); err != nil {
					t.Fatal(err)
				}
				if f, err := os.Open(h.dir); err == nil {
					f.Close()
					t.Skip("进程能绕过目录权限")
				}
			} else {
				want = good[:len(good)-1]
				if err := os.WriteFile(path, want, 0600); err != nil {
					t.Fatal(err)
				}
			}
			h = NewHistorySampler(NewWriter("", "test"))
			h.Tick(midnight)
			feedHistory620(t, h.w, after, 311, 0)
			h.Tick(after.Add(time.Minute))
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
				t.Fatal("受阻时修改了原待补", err)
			}
			check := func(at time.Time, missing bool) {
				t.Helper()
				c, err := ReadHistoryCoverage(h.dir)
				if err != nil || c.Missing(at.Unix(), at.Unix(), false) != missing {
					t.Errorf("%s 缺口应为 %t, 实际 %+v, %v", at, missing, c, err)
				}
			}
			check(before, true)
			check(after, true)
			if tc.denySync {
				if err := os.Chmod(h.dir, 0700); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, good, 0600); err != nil {
				t.Fatal(err)
			}
			if tc.restage {
				held, err := openHistory(h.pathFor(before), true)
				if err != nil {
					t.Fatal(err)
				}
				h.Tick(after.Add(90 * time.Second))
				if err := held.Close(); err != nil {
					t.Fatal(err)
				}
			}
			if tc.restart {
				h = NewHistorySampler(NewWriter("", "test"))
			}
			h.Tick(after.Add(2 * time.Minute))
			later := after.Add(time.Hour)
			h = NewHistorySampler(NewWriter("", "test"))
			h.Tick(later)
			feedHistory620(t, h.w, later, 13, 0)
			h.Tick(later)
			NewHistorySampler(NewWriter("", "test")).Tick(later.Add(time.Minute))
			check(before, false)
			check(later, false)
			var yesterday, today uint64
			for _, r := range archivedHistory(t) {
				if r.Ts < midnight.Unix() {
					yesterday += r.TX
				} else {
					today += r.TX
				}
			}
			if yesterday != 41 || today != 324 && (!tc.restart || tc.restage || today != 13) {
				t.Fatalf("昨日 %d 今日 %d", yesterday, today)
			}
			check(after, today != 324)
		})
	}
}

func TestHistoryFullQueueMidnight(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart=", restart), func(t *testing.T) {
			h, w, start := historyFixture620(t)
			midnight := start.Add(25 * time.Minute)
			held, err := openHistory(h.pathFor(start), true)
			if err != nil {
				t.Fatal(err)
			}
			h.pendingAt, h.dirty = start, true
			h.pending = make([]historySample, historyRetryRows)
			for i := range h.pending {
				h.pending[i] = historySample{Ts: start.Unix(), MAC: "aa:bb:cc:dd:ee:02", TX: 1, EventTime: true}
			}
			before, after := midnight.Add(-time.Second), midnight.Add(time.Second)
			feedHistory620(t, w, before, 311, 0)
			feedHistory620(t, w, after, 0, 23)
			tick := midnight.Add(5 * time.Minute)
			h.Tick(tick)
			if len(h.pending) > historyRetryRows {
				t.Fatal("超过重试上限")
			}
			if err := held.Close(); err != nil {
				t.Fatal(err)
			}
			c, err := ReadHistoryCoverage(h.dir)
			if err != nil || !c.Missing(after.Unix(), after.Unix(), false) {
				t.Errorf("未标记今日未入队事件 %+v %v", c, err)
			}
			if restart {
				h = NewHistorySampler(NewWriter("", "test"))
			}
			h.Tick(tick.Add(15 * time.Minute))
			NewHistorySampler(NewWriter("", "test")).Tick(tick.Add(16 * time.Minute))
			c, err = ReadHistoryCoverage(h.dir)
			if err != nil {
				t.Fatal(err)
			}
			for _, at := range []time.Time{before, after} {
				if c.Missing(at.Unix(), at.Unix(), false) != restart {
					t.Errorf("重启=%t，窗口 %s 缺口 %+v", restart, at, c)
				}
			}
			if c.Missing(start.Unix(), start.Unix(), false) {
				t.Fatal("已入队部分没有缺失")
			}
			rows := archivedHistory(t)
			if restart && len(rows) != historyRetryRows {
				t.Fatalf("已入队部分行数 %d", len(rows))
			}
			if !restart {
				if len(rows) != historyRetryRows+2 {
					t.Fatalf("补写后行数 %d", len(rows))
				}
				for i, r := range rows[historyRetryRows:] {
					if r.TimeUncertain || !r.EventTime || r.Ts != []int64{before.Unix(), after.Unix()}[i] || r.TX != []uint64{311, 0}[i] || r.RX != []uint64{0, 23}[i] {
						t.Errorf("跨日事件归属错误 %+v", r)
					}
				}
			}
		})
	}
}

func TestHistoryLegacyGapWindows(t *testing.T) {
	for _, tc := range []struct {
		name   string
		hour   int
		offset time.Duration
		legacy bool
	}{
		{"inside", 14, -time.Second, true},
		{"end", 14, 0, true},
		{"midnight", 0, 0, true},
		{"event", 14, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, w, _ := historyFixture620(t)
			end := time.Date(2026, 12, 11, tc.hour, 0, 0, 0, time.UTC)
			at := end.Add(tc.offset)
			text := at.Format(time.RFC3339) + ": failed\n"
			if !tc.legacy {
				text = at.Format(time.RFC3339) + ": through=" + at.Format(time.RFC3339) + "\n"
			}
			if err := os.WriteFile(filepath.Join(HistoryDir, "stats.write_err"), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			check := func() {
				t.Helper()
				c, err := ReadHistoryCoverage(HistoryDir)
				if err != nil {
					t.Fatal(err)
				}
				if c.Missing(end.Add(-time.Hour).Unix()+1, end.Unix(), true) != tc.legacy ||
					c.Missing(end.Unix()+1, end.Add(time.Hour).Unix(), true) == tc.legacy ||
					!c.Missing(at.Unix(), at.Unix(), false) || c.Missing(at.Unix()-1, at.Unix()-1, false) {
					t.Errorf("小时结束点或自然日偏移 %+v", c)
				}
			}
			check()
			h := NewHistorySampler(w)
			later := end.Add(2 * time.Hour)
			h.Tick(later)
			check()
			held, err := openHistory(h.pathFor(later), true)
			if err != nil {
				t.Fatal(err)
			}
			feedHistory620(t, w, later, 39, 0)
			h.Tick(later)
			if err := held.Close(); err != nil {
				t.Fatal(err)
			}
			h.Tick(later.Add(time.Minute))
			NewHistorySampler(NewWriter("", "test")).Tick(later.Add(2 * time.Minute))
			check()
		})
	}
}

func TestHistoryBlockedClockBoundary(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		first, sample, second time.Duration
		firstUncertain        bool
	}{
		{"rollback", -time.Minute, time.Minute, -time.Second, false},
		{"same_second", -time.Second, time.Minute, -time.Second, false},
		{"future", 0, -time.Minute, time.Minute, true},
	} {
		for _, blocked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/blocked=%t", tc.name, blocked), func(t *testing.T) {
				h, w, start := historyFixture620(t)
				path := filepath.Join(h.dir, "stats.pending")
				if blocked {
					if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
						t.Fatal(err)
					}
					h = NewHistorySampler(w)
					h.Tick(start)
				}
				midnight := start.Add(25 * time.Minute)
				first, second := midnight.Add(tc.first), midnight.Add(tc.second)
				feedHistory620(t, w, first, 311, 0)
				h.Tick(midnight.Add(tc.sample))
				feedHistory620(t, w, second, 17, 0)
				if blocked {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				h.Tick(midnight.Add(2 * time.Minute))
				NewHistorySampler(NewWriter("", "test")).Tick(midnight.Add(3 * time.Minute))
				rows := archivedHistory(t)
				if len(rows) != 2 || rows[0].Ts != first.Unix() || rows[0].TX != 311 || rows[0].TimeUncertain != tc.firstUncertain ||
					rows[1].Ts != second.Unix() || rows[1].TX != 17 || rows[1].TimeUncertain == tc.firstUncertain {
					t.Fatalf("受阻采样改变了事件归属或可信度 %+v", rows)
				}
			})
		}
	}
}

func TestHistoryBlockedGapEndsAtLastEvent(t *testing.T) {
	_, w, start := historyFixture620(t)
	path := filepath.Join(HistoryDir, "stats.pending")
	if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
		t.Fatal(err)
	}
	h := NewHistorySampler(w)
	h.Tick(start)
	midnight := start.Add(25 * time.Minute)
	before := midnight.Add(-time.Second)
	feedHistory620(t, w, before, 311, 0)
	h.Tick(midnight.Add(time.Minute))
	h.Tick(midnight.Add(16 * time.Minute))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	NewHistorySampler(NewWriter("", "test")).Tick(midnight.Add(17 * time.Minute))
	c, err := ReadHistoryCoverage(HistoryDir)
	if err != nil || !c.Missing(before.Unix(), before.Unix(), false) ||
		c.Missing(midnight.Unix(), midnight.Add(time.Hour).Unix(), false) {
		t.Fatalf("昨日未入队的事件不应影响次日的空采样 %+v %v", c, err)
	}
}

func TestHistoryTruncatedPendingHeader(t *testing.T) {
	_, _, start := historyFixture620(t)
	day := start.Add(25 * time.Minute)
	path := filepath.Join(HistoryDir, "stats.pending")
	header := start.Format(time.RFC3339) + ": through=" + day.Format(time.RFC3339) + "\n"
	for _, n := range []int{len(start.Format(time.RFC3339)), len(start.Format(time.RFC3339)) + 5, len(header)} {
		if err := os.WriteFile(path, []byte(header[:n]), 0600); err != nil {
			t.Fatal(err)
		}
		c, err := ReadHistoryCoverage(HistoryDir)
		if err != nil || !c.Missing(start.Unix(), start.Unix(), false) || !c.Missing(day.Unix(), day.Unix(), false) {
			t.Errorf("待补首行剩余 %d 字节时丢失跨日缺口 %+v %v", n, c, err)
		}
	}
}
