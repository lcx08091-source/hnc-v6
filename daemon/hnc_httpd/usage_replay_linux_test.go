//go:build linux

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestUsageSampleOrder(t *testing.T) {
	for _, tc := range []struct {
		name    string
		times   []time.Duration
		counts  []int
		seconds uint32
	}{
		{"same_second", []time.Duration{10 * time.Second, 10 * time.Second, 10750 * time.Millisecond, 11 * time.Second}, []int{1, 2, 3, 4}, 11},
		{"jitter", []time.Duration{9600 * time.Millisecond, 19200 * time.Millisecond}, []int{1, 2}, 19},
		{"older", []time.Duration{10 * time.Second, 5 * time.Second, 20 * time.Second}, []int{1, 0, 2}, 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Date(2028, 2, 29, 13, 1, 0, 0, time.UTC)
			dir, s, _, _ := usageSessionFixtureAt(t, start)
			for i, elapsed := range tc.times {
				usageFeed620(t, dir, s, start.Add(elapsed), usageCT620(usageTarget, 1000, 1000+tc.counts[i]*8192))
			}
			s.appUsageFlush(start.Add(time.Minute))
			n, sec := testFlowHour(t, dir, start)
			want := uint64(tc.counts[len(tc.counts)-1]) * 8192
			if n != want || sec != tc.seconds {
				t.Fatalf("流量 %d B，活跃 %d 秒，期望 %d B 和 %d 秒", n, sec, want, tc.seconds)
			}
		})
	}
}

func TestUsageSnapshotReplay(t *testing.T) {
	for _, mode := range []string{"same_row", "reordered_rows", "cached", "older_snapshot"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			line := usageCT620(usageTarget, 1000, 9192)
			switch mode {
			case "same_row":
				usageFeed620(t, dir, s, start.Add(10*time.Second), line+line)
			case "reordered_rows":
				usageFeed620(t, dir, s, start.Add(10*time.Second), line+usageCT620(usageTarget, 1000, 5000))
				usageFeed620(t, dir, s, start.Add(20*time.Second), line)
			case "cached":
				currentCTFeed().pushDestroy(testFlowEvent(t, 1000, 9192))
				s.appUsageTick(start.Add(4 * time.Second))
				s.appUsageTick(start.Add(5 * time.Second))
				usageFeed620(t, dir, s, start.Add(10*time.Second), "")
			case "older_snapshot":
				old := conntrackSnapshot()
				usageFeed620(t, dir, s, start.Add(10*time.Second), line)
				ctState.mu.Lock()
				ctState.snap = old
				ctState.mu.Unlock()
				s.appUsageTick(start.Add(14 * time.Second))
				usageFeed620(t, dir, s, start.Add(20*time.Second), line)
			}
			s.appUsageFlush(start.Add(time.Minute))
			if n, sec := testFlowHour(t, dir, start); n != 8192 || sec != 10 {
				t.Fatalf("同一段只应记 8192 B 和 10 秒，实际 %d B 和 %d 秒", n, sec)
			}
		})
	}
}

func TestUsageDestroyReplay(t *testing.T) {
	for _, mode := range []string{"same_batch", "next_batch", "reused", "late_tail"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			ended := testFlowEvent(t, 1000, 9192)
			if mode != "late_tail" {
				feed.pushDestroy(ended)
			}
			if mode == "same_batch" {
				feed.pushDestroy(ended)
			}
			usageFeed620(t, dir, s, start.Add(10*time.Second), "")
			next := ""
			want := uint64(8192)
			if mode == "reused" {
				feed.pushNew(ended.Key, time.Now())
				next = usageCT620(usageTarget, 1000, 37)
				want += 46
			}
			if mode == "next_batch" || mode == "late_tail" {
				feed.pushDestroy(ended)
			}
			usageFeed620(t, dir, s, start.Add(20*time.Second), next)
			if mode == "reused" || mode == "late_tail" {
				feed.pushDestroy(ended)
				if mode == "reused" {
					next = usageCT620(usageTarget, 1000, 46)
				}
				usageFeed620(t, dir, s, start.Add(30*time.Second), next)
			}
			s.appUsageFlush(start.Add(time.Minute))
			if n, sec := testFlowHour(t, dir, start); n != want || sec != 10 {
				t.Fatalf("重放销毁事件后 %d B 和 %d 秒，期望 %d B 和 10 秒", n, sec, want)
			}
		})
	}
}

// 新日文件暂不可读。恢复后按最后成功采样的区间分摊，前一日也要落盘。
func TestUsageReadRetryAcrossMidnight(t *testing.T) {
	mono := fakeMono(t)
	edge := time.Date(2028, 3, 1, 0, 0, 0, 0, time.FixedZone("UTC+05:45", 20700))
	before := edge.Add(-5 * time.Second)
	dir, s, _, _ := usageSessionFixtureAt(t, before)
	path := appUsagePath(dir, edge.Format("20060102"))
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	line := usageCT620(usageTarget, 1000, 9192)
	*mono += 7 * time.Second
	if got := usageFeed620(t, dir, s, edge.Add(2*time.Second), line); got != 0 {
		t.Fatalf("读失败时提前结算了 %d B", got)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	*mono += 3 * time.Second
	end := edge.Add(5 * time.Second)
	usageFeed620(t, dir, s, end, line)
	s.appUsageFlush(end)
	s.appUsageFlush(end)
	prevN, prevSec := testFlowHour(t, dir, before)
	nextN, nextSec := testFlowHour(t, dir, end)
	if prevN != 0 || nextN != 8192 || prevSec != 5 || nextSec != 5 {
		t.Fatalf("恢复后前日 %d B 和 %d 秒，当日 %d B 和 %d 秒", prevN, prevSec, nextN, nextSec)
	}
}

func TestUsageHistorySelection(t *testing.T) {
	dir, s := period620Setup(t)
	if err := saveAppUsageDay(dir, period620Day(time.Now(), period620Dev)); err != nil {
		t.Fatal(err)
	}
	for _, api := range []string{"app_usage", "app_time"} {
		r := period620Get(t, s, api+"?mac="+period620Old)
		if r["history_status"] != "empty" || r["history_reason"] != "no_samples" || r["coverage"].(map[string]any)["covered_days"] != float64(0) {
			t.Errorf("%s 其他设备的样本使缺测设备显示为 %v", api, r["history_status"])
		}
	}
}

func TestUsagePartialSnapshotPrecision(t *testing.T) {
	dir, s, _, _ := usageSessionFixture(t)
	ctEvents.mu.Lock()
	active, lastErr := ctEvents.active, ctEvents.lastErr
	ctEvents.mu.Unlock()
	ctEventsSetState(true, "")
	t.Cleanup(func() { ctEventsSetState(active, lastErr) })
	writeFileT(t, filepath.Join(dir, "ct"), usageCT620(usageTarget, 1000, 9192)+"invalid\n")
	ctState.mu.Lock()
	ctState.snap = nil
	ctState.mu.Unlock()
	r := period620Get(t, s, "app_usage")
	if r["precise"] != false {
		t.Fatalf("残缺快照宣称精确，precise=%v", r["precise"])
	}
}

func TestUsageClockJumpNextInterval(t *testing.T) {
	dir, s, start, _ := usageSessionFixtureAt(t, time.Date(2029, 1, 1, 2, 0, 0, 0, time.UTC))
	jump := start.Add(time.Hour)
	usageFeed620(t, dir, s, jump, usageCT620(usageTarget, 1000, 90000))
	usageFeed620(t, dir, s, jump.Add(time.Second), usageCT620(usageTarget, 1000, 98192))
	s.appUsageFlush(jump.Add(time.Second))
	d, err := readAppUsageDay(dir, jump.Format("20060102"))
	if err != nil || d == nil {
		t.Fatalf("读回失败 %v", err)
	}
	key := period620Dev + "|douyin"
	if d.Active["2"][key] != 0 || d.Active["3"][key] != 1 || testFlowStoredBytes(t, dir, d.Date, period620Dev) != 8192 {
		t.Fatalf("跳变新基线后一秒只应计 8192 B 和一秒，实际记录 %v %v", d.Hours, d.Active)
	}
}

// 最终字节在连接消失的那轮已经发生。晚一次取队不能把同一窗口算成两轮活跃。
func TestUsageLateInterval(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		direct, tail, offset, delay int
	}{
		{"combined", 5000, 4000, -4, 1},
		{"once", 9000, 9000, -4, 1},
		{"cross_midnight", 5000, 4000, 3, 1},
		{"later", 5000, 4000, -14, 3},
		{"short", 5000, 4000, -4, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mono := fakeMono(t)
			edge := time.Date(2029, 1, 1, 0, 0, 0, 0, time.Local)
			at := edge.Add(time.Duration(tc.offset) * time.Second)
			dir, s, _, _ := usageSessionFixtureAt(t, at.Add(-20*time.Second))
			lines := usageCT620(usageTarget, 1000, 1000)
			base := 1000
			if tc.name == "short" {
				base = 0
			} else {
				lines += usageCT620(usageTarget, 1100, base)
			}
			*mono += 10 * time.Second
			usageFeed620(t, dir, s, at.Add(-10*time.Second), lines)
			ended := testFlowEvent(t, 1100, uint64(base+tc.tail))
			lines = usageCT620(usageTarget, 1000, 1000+tc.direct)
			for i := 0; i <= tc.delay; i++ {
				*mono += 10 * time.Second
				if i == tc.delay {
					currentCTFeed().pushDestroy(ended)
				}
				now := at.Add(time.Duration(10*i) * time.Second)
				usageFeed620(t, dir, s, now, lines)
				s.appUsageFlush(now)
			}
			beforeN, beforeSec := testFlowHour(t, dir, edge.Add(-time.Second))
			afterN, afterSec := testFlowHour(t, dir, edge)
			wantLeft, wantRight := uint64(base+tc.direct+tc.tail), uint64(0)
			if tc.offset > 0 {
				wantLeft, wantRight = uint64(base), uint64(tc.direct+tc.tail)
			}
			wantSec := uint32(max(0, tc.offset))
			if beforeN != wantLeft || afterN != wantRight || beforeSec != 10-wantSec || afterSec != wantSec {
				t.Fatalf("迟到后前日 %d B 和 %d 秒，当日 %d B 和 %d 秒，应为 %d/%d B 和 %d/%d 秒", beforeN, beforeSec, afterN, afterSec, wantLeft, wantRight, 10-wantSec, wantSec)
			}
		})
	}
}

func TestUsageIndependentDestroys(t *testing.T) {
	dir, s, start, _ := usageSessionFixture(t)
	feed := currentCTFeed()
	old := testFlowEvent(t, 1000, 1024)
	newer := testFlowEvent(t, 1000, 27)
	newer.At = old.At.Add(time.Nanosecond)
	feed.pushDestroy(newer)
	feed.pushDestroy(old)
	feed.pushDestroy(newer)
	other := newer
	other.UpB = 35
	feed.pushDestroy(other)
	if got := usageFeed620(t, dir, s, start.Add(10*time.Second), ""); got != 24+27+35 {
		t.Fatalf("乱序、重复和同批新连接应合计 86 B，实际 %d", got)
	}
}

func TestUsageContradictoryCounters(t *testing.T) {
	first := usageCT620(usageTarget, 1000, 7192)
	second := strings.Replace(usageCT620(usageTarget, 1000, 2000), "bytes=0 mark=", "bytes=2000 mark=", 1)
	both := strings.Replace(first, "bytes=0 mark=", "bytes=2000 mark=", 1)
	for _, tc := range []struct {
		name, lines string
		added       uint64
	}{
		{"conflict", first + second, 0},
		{"latest_first", both + first + second, 8192},
		{"latest_last", first + second + both, 8192},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			if got := usageFeed620(t, dir, s, start.Add(10*time.Second), tc.lines); got != tc.added {
				t.Errorf("同一元组首轮应计 %d B，实际 %d", tc.added, got)
			}
			if got := usageFeed620(t, dir, s, start.Add(20*time.Second), both); got != 8192-tc.added {
				t.Errorf("恢复后应补记 %d B，实际 %d", 8192-tc.added, got)
			}
		})
	}
}

func TestUsageExpiredTailAndRacingReplay(t *testing.T) {
	for _, mode := range []string{"expired", "racing"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			var want uint64
			if mode == "expired" {
				ended := testFlowEvent(t, 1000, 9192)
				usageFeed620(t, dir, s, start.Add(10*time.Second), "")
				feed.pushDestroy(ended)
				usageFeed620(t, dir, s, start.Add(150*time.Second), "")
			} else {
				// 接收在本轮快照之后、取队之前。空一轮再重放仍须识别。
				ctState.mu.Lock()
				ctState.snap = &ctSnapshot{at: time.Now(), readable: true}
				ctState.mu.Unlock()
				ended := testFlowEvent(t, 1000, 9192)
				feed.pushDestroy(ended)
				s.appUsageTick(start.Add(10 * time.Second))
				usageFeed620(t, dir, s, start.Add(20*time.Second), "")
				feed.pushDestroy(ended)
				usageFeed620(t, dir, s, start.Add(30*time.Second), "")
				want = 8192
			}
			s.appUsageFlush(start.Add(3 * time.Minute))
			if mode == "expired" {
				d, err := readAppUsageDay(dir, start.Format("20060102"))
				if err != nil || d == nil || len(d.EventLoss) != 1 || d.EventLoss[0].Reason != "invalid_event" || d.EventLoss[0].Count != 1 {
					t.Errorf("过期通知的计量缺口未保存 %v %v", d, err)
				}
			}
			if n := testFlowStoredBytes(t, dir, start.Format("20060102"), period620Dev); n != want {
				t.Fatalf("过期或重复的尾段被当成独立新流，实际 %d B，期望 %d B", n, want)
			}
		})
	}
}

func TestUsageDevicesAppsAndRestart(t *testing.T) {
	const otherIP = "192.168.43.14"
	const newIP = "192.168.43.18"
	n := time.Now()
	start := time.Date(n.Year(), n.Month(), n.Day(), 12, 0, 0, 0, n.Location())
	dir, s, _, _ := usageSessionFixtureAt(t, start)
	roster := func(ip string) {
		writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d},"%s":{"ip":"%s","online":true,"last_seen":%d}}`, period620Dev, ip, n.Unix(), period620Old, otherIP, n.Unix()))
	}
	roster(usageIP)
	m := output.NewIPAppMap()
	m.SetPath(filepath.Join(dir, "run/ip_app_map.json"))
	for _, mac := range []string{period620Dev, period620Old} {
		m.Record(usageTarget, "douyin", "抖音", "video", n.Unix(), "tls", mac)
	}
	m.Record(usageOther, "kuaishou", "快手", "video", n.Unix(), "tls", period620Dev)
	if err := m.Flush(n); err != nil {
		t.Fatal(err)
	}
	line := func(ip, dst string, port, up, down int) string {
		text := strings.Replace(usageCT620(dst, port, up), usageIP, ip, 1)
		return strings.Replace(text, "bytes=0 mark=", fmt.Sprintf("bytes=%d mark=", down), 1)
	}
	first := line(usageIP, usageTarget, 1000, 4000, 5192) + line(usageIP, usageOther, 1001, 8192, 0) + line(otherIP, usageTarget, 1000, 8191, 0)
	usageFeed620(t, dir, s, start.Add(10*time.Second), first)
	roster(newIP)
	second := line(newIP, usageTarget, 1000, 3000, 0) + line(newIP, usageTarget, 1001, 0, 6000) + line(otherIP, usageTarget, 1000, 16383, 0)
	usageFeed620(t, dir, s, start.Add(20*time.Second), second)
	check := func() {
		t.Helper()
		for _, tc := range []struct {
			mac                   string
			up, dn, total, douyin float64
		}{
			{period620Dev, 14192, 11192, 30, 20}, {period620Old, 16383, 0, 10, 10}, {"", 30575, 11192, 40, 30},
		} {
			u := period620Get(t, s, "app_usage?mac="+tc.mac)
			a := period620Get(t, s, "app_time?mac="+tc.mac)
			if u["total_up"] != tc.up || u["total_down"] != tc.dn || a["total_active_sec"] != tc.total || a["by_hour"].([]any)[12].(map[string]any)["active_sec"] != tc.total {
				t.Fatalf("%s 收发或时长合计错误，上行 %v，下行 %v，时长 %v，分应用 %v", tc.mac, u["total_up"], u["total_down"], a["total_active_sec"], u["by_app"])
			}
			for _, rows := range [][]any{u["by_app"].([]any), a["apps"].([]any)} {
				byID := map[string]any{}
				for _, r := range rows {
					item := r.(map[string]any)
					byID[item["id"].(string)] = item["active_sec"]
				}
				if byID["douyin"] != tc.douyin || tc.total > tc.douyin && byID["kuaishou"] != float64(10) {
					t.Fatalf("%s 应用时长相互影响 %v", tc.mac, byID)
				}
			}
		}
	}
	check()
	s.finishAppUsage(start.Add(21 * time.Second))
	appUsage.mu.Lock()
	appUsage.day, appUsage.sessionDir = nil, ""
	appUsage.mu.Unlock()
	clockForget(dir)
	s = newServer(dir)
	check()
	if got := usageFeed620(t, dir, s, start.Add(30*time.Second), second); got != 0 {
		t.Fatalf("重启基线重复计入 %d B", got)
	}
	check()
}

func TestUsageDPIResetRetainsInterval(t *testing.T) {
	dir, s, start, change := usageSessionFixtureAt(t, time.Date(2029, 1, 1, 2, 10, 0, 0, time.UTC))
	writeFileT(t, dpiUserRulesPath(dir), fmt.Sprintf(`{"schema":1,"rules":[{"kind":"ip","value":"%s","port":443,"app_id":"manual","category":"video"}]}`, usageTarget))
	change(usageSessionA, "")
	now := start.Add(time.Second)
	usageFeed620(t, dir, s, now, usageCT620(usageTarget, 1000, 9192))
	s.appUsageFlush(now)
	d, err := readAppUsageDay(dir, now.Format("20060102"))
	key := period620Dev + "|manual"
	if err != nil || d == nil || d.Hours["2"][key][0] != 8192 || d.Active["2"][key] != 1 {
		t.Fatalf("保留计数基线时应保留计时间隔，期望 8192 B 和一秒，实际 %v %v", d, err)
	}
}
