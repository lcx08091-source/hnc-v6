//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"strconv"
	"testing"
	"time"
)

// 只移动记账时间，租约和抓包证据使用本地时间。
func testFlowDayFixture(t *testing.T, begin time.Time) (string, *server) {
	t.Helper()
	dir, s := period620Setup(t)
	n := time.Now().Unix()
	id := usageSessionA
	identReset()
	t.Cleanup(identReset)
	t.Cleanup(dpiUserRulesReset)
	holdUsageLease(t, dir)("ready", id)
	writeFileT(t, filepath.Join(dir, "data/devices.json"), fmt.Sprintf(`{"%s":{"ip":"%s","last_seen":%d}}`, period620Dev, usageIP, n))
	writeFileT(t, filepath.Join(dir, "run/dpi_state.json"), usageState620(id, n, 0, 0))
	writeFileT(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[{"ip":"%s","app_id":"douyin","category":"video","client":"%s","last_seen":%d}]}`, n, usageTarget, period620Dev, n))
	if n := usageFeed620(t, dir, s, begin, usageCT620(usageTarget, 1000, 1000)); n != 0 {
		t.Fatal("baseline", n)
	}
	return dir, s
}

func testFlowHour(t *testing.T, dir string, at time.Time) (uint64, uint32) {
	t.Helper()
	d, err := readAppUsageDay(dir, at.Format("20060102"))
	if err != nil {
		t.Fatal(err)
	}
	if d == nil {
		return 0, 0
	}
	var n uint64
	hour := strconv.Itoa(at.Hour())
	for _, c := range d.Hours[hour] {
		n += c[0] + c[1]
	}
	return n, d.Active[hour][period620Dev+"|douyin"]
}

func TestFlowHeld(t *testing.T) {
	for _, mode := range []string{"advance", "rotate", "stop"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, set := usageSessionFixture(t)
			// 同时输入两条待判量和一条当轮即可归类的流量。
			lines := usageCT620(usageTarget, 1000, 1080) + usageCT620(usageOther, 1101, 10000) + usageCT620(usageOther, 1102, 23000)
			if n := usageFeed620(t, dir, s, at.Add(10*time.Second), lines); n != 80 || len(identSt.pending) != 2 {
				t.Fatalf("setup %d %d", n, len(identSt.pending))
			}
			if mode == "stop" {
				savedModel := fgSt
				fgSt = newFgModel()
				startupHMMDir.mu.Lock()
				savedDir := startupHMMDir.dir
				startupHMMDir.mu.Unlock()
				t.Cleanup(func() { fgSt = savedModel; setStartupHMMDir(savedDir) })
				stop := make(chan struct{})
				close(stop)
				s.AppUsageLoop(stop)
			} else {
				if mode == "rotate" {
					set(usageSessionB, "kuaishou")
				}
				usageFeed620(t, dir, s, at.Add(20*time.Second), lines)
			}
			s.flushCriticalStateOnShutdown(at.Add(22 * time.Second))
			s.flushCriticalStateOnShutdown(at.Add(23 * time.Second))
			got, _ := testFlowHour(t, dir, at)
			t.Logf("055 mode=%s expected=33080 stored=%d held=%d", mode, got, len(identSt.pending))
			if got != 33080 || len(identSt.pending) != 0 {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
	for _, hour := range []int{0, 12} {
		t.Run(fmt.Sprintf("release_%dh", hour), func(t *testing.T) {
			mono := fakeMono(t)
			edge := time.Date(2029, 1, 1, hour, 0, 0, 0, time.Local)
			obs := edge.Add(-4 * time.Second)
			dir, s := testFlowDayFixture(t, obs.Add(-10*time.Second))
			*mono += 10 * time.Second
			lines := usageCT620(usageTarget, 1000, 1080) + usageCT620(usageOther, 1101, 33000)
			if n := usageFeed620(t, dir, s, obs, lines); n != 80 || len(identSt.pending) != 1 {
				t.Fatal(n)
			}
			// 跨界后计数器保持不变。
			*mono += 10 * time.Second
			if n := usageFeed620(t, dir, s, obs.Add(10*time.Second), lines); n != 33000 {
				t.Fatal(n)
			}
			s.appUsageFlush(edge.Add(7 * time.Second))
			a, _ := testFlowHour(t, dir, obs)
			b, _ := testFlowHour(t, dir, edge)
			t.Logf("055 boundary=%02d:00 observed_before=33080 after_increment=0 before_hour=%d after_hour=%d", hour, a, b)
			if a != 33080 || b != 0 {
				t.Fatal("应用用量与预期不符")
			}
		})
	}
}

// 裁决时拿到应用证据，按最初的区间累计。多条暂缓连接与即时连接共享阈值。
func TestFlowHeldActive(t *testing.T) {
	for _, direct := range []int{3000, 9000} {
		t.Run(strconv.Itoa(direct), func(t *testing.T) {
			mono := fakeMono(t)
			edge := time.Date(2029, 1, 1, 0, 0, 0, 0, time.Local)
			obs := edge.Add(-4 * time.Second)
			dir, s := testFlowDayFixture(t, obs.Add(-10*time.Second))
			lines := usageCT620(usageTarget, 1000, 1000+direct) + usageCT620(usageOther, 1111, 3000) + usageCT620(usageOther, 1112, 4000)
			*mono += 10 * time.Second
			if n := usageFeed620(t, dir, s, obs, lines); n != uint64(direct) {
				t.Fatal(n)
			}
			now := time.Now().Unix()
			writeFileT(t, filepath.Join(dir, "run/ip_app_map.json"), fmt.Sprintf(`{"generated_ts":%d,"entries":[{"ip":"%s","app_id":"douyin","category":"video","client":"%s","last_seen":%d}]}`, now, usageOther, period620Dev, now))
			*mono += 10 * time.Second
			if n := usageFeed620(t, dir, s, obs.Add(10*time.Second), lines); n != 7000 {
				t.Fatal(n)
			}
			s.appUsageFlush(edge.Add(10 * time.Second))
			before, active := testFlowHour(t, dir, obs)
			after, next := testFlowHour(t, dir, edge)
			if before != uint64(direct+7000) || active != 10 || after != 0 || next != 0 {
				t.Errorf("原桶 %d B %d 秒，下一桶 %d B %d 秒", before, active, after, next)
			}
		})
	}
}

func TestFlowDropAcrossMidnight(t *testing.T) {
	mono := fakeMono(t)
	edge := localDayStart(time.Now())
	before := edge.Add(-5 * time.Second)
	dir, s := testFlowDayFixture(t, before)
	ctEvents.mu.Lock()
	savedLoss := ctEvents.lostN
	ctEvents.mu.Unlock()
	t.Cleanup(func() { ctEvents.mu.Lock(); ctEvents.lostN = savedLoss; ctEvents.mu.Unlock() })
	currentCTFeed().eventLost("enobufs")
	*mono += 10 * time.Second
	lines := usageCT620(usageTarget, 1000, 1250)
	usageFeed620(t, dir, s, edge.Add(5*time.Second), lines)
	*mono += 10 * time.Second
	usageFeed620(t, dir, s, edge.Add(15*time.Second), lines)
	s.appUsageFlush(edge.Add(16 * time.Second))
	for _, tt := range []time.Time{before, edge} {
		day, err := readAppUsageDay(dir, tt.Format("20060102"))
		if err != nil || day == nil || len(day.EventLoss) != 1 || day.EventLoss[0].Reason != "enobufs" {
			t.Fatalf("缺口未跨日记录 %v %v", tt, err)
		}
	}
	a := period620Get(t, s, "app_usage?days=2")
	if a["events_lost"] != true || a["history_status"] != "partial" || a["total_up"] != float64(250) {
		t.Errorf("跨日汇总掩盖丢事件或丢弃有效样本 %v", a)
	}
}

// 队列已报告缺口，下一张完整快照到达前就停止或换代，原日也要保留提示。
func TestFlowDropLifecycle(t *testing.T) {
	for _, mode := range []string{"stop", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, set := usageSessionFixture(t)
			if n := usageFeed620(t, dir, s, at.Add(10*time.Second), usageCT620(usageTarget, 1000, 1250)); n != 250 {
				t.Fatal(n)
			}
			ctEvents.mu.Lock()
			oldN := ctEvents.lostN
			ctEvents.mu.Unlock()
			t.Cleanup(func() { ctEvents.mu.Lock(); ctEvents.lostN = oldN; ctEvents.mu.Unlock() })
			feed := currentCTFeed()
			feed.eventLost("invalid_event")
			if mode == "rotate" {
				set(usageSessionB, "kuaishou")
				usageFeed620(t, dir, s, at.Add(20*time.Second), "")
				feed.eventLost("enobufs")
			}
			s.finishAppUsage(at.Add(21 * time.Second))
			s.finishAppUsage(at.Add(22 * time.Second))
			d, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || d == nil || len(d.EventLoss) != 1 || d.EventLoss[0].Reason != "invalid_event" || d.EventLoss[0].Count != 1 {
				t.Fatalf("原代次的缺口丢失或重复 %v %+v", err, d)
			}
		})
	}
}
