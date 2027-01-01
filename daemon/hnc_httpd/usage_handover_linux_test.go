//go:build linux

package main

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// A 已按快照收过费。B 的 NEW 和 A 的终值都在 B 首帧之后才读到。
// 两个方向各自按累计值结清，补回首帧时不能把一个采样窗口算成两个。
func TestUsageLateHandover(t *testing.T) {
	for _, tc := range []struct {
		name                 string
		au, ad, bu, bd, seed int
		seconds              uint32
	}{
		{"lower", 9000, 0, 512, 0, 4, 50},
		{"opposite", 9000, 256, 512, 9600, 3, 50},
		{"higher", 9000, 256, 19000, 640, 3, 50},
		{"threshold", 1024, 256, 9000, 256, 5, 60},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, tc.seed)
			f := currentCTFeed()
			end := func(u, d int) ctDestroy {
				ev := testFlowEvent(t, 1200, uint64(u))
				ev.DnB = uint64(d)
				return ev
			}
			tick := func(i, u, d int) {
				line := usageCT620(usageTarget, 1000, 1000+tc.seed*appActiveMinBytes)
				if u+d != 0 {
					line += strings.Replace(usageCT620(usageTarget, 1200, u), "bytes=0 mark=", "bytes="+strconv.Itoa(d)+" mark=", 1)
				}
				usageFeed620(t, dir, s, at.Add(time.Duration(tc.seed+i)*10*time.Second), line)
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
			}
			key := end(0, 0).Key
			f.pushNew(key, time.Now())
			tick(1, tc.au, tc.ad)
			tick(2, tc.bu, tc.bd)
			f.pushDestroy(end(tc.au+37, tc.ad))
			f.pushNew(key, time.Now())
			tick(3, tc.bu+1, tc.bd)
			premature := testFlowDNS(dir)
			f.pushDestroy(end(tc.bu+2, tc.bd))
			tick(4, 0, 0)
			s.finishAppUsage(at.Add(100 * time.Second))
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatal(err)
			}
			app, h := period620Dev+"|douyin", strconv.Itoa(at.Hour())
			want := [2]uint64{uint64(tc.seed*appActiveMinBytes + tc.au + 37 + tc.bu + 2), uint64(tc.ad + tc.bd)}
			got, sec := day.Hours[h][app], day.Active[h][app]
			block := tc.seconds == 60
			if got != want || sec != tc.seconds || premature != block || testFlowDNS(dir) != block || len(day.EventLoss) != 0 {
				t.Errorf("期望 %v B、%d 秒，实际 %v B、%d 秒，封锁 %v/%v，缺口 %v", want, tc.seconds, got, sec, premature, testFlowDNS(dir), day.EventLoss)
			}
		})
	}
}

// 会话开始时已有 1000 B 历史读数。跨日后才取出 NEW，旧终值可能再晚一轮。
// 9128 B 无法覆盖 19000 B，补记应与前日已计的 10000 B 差分共享阈值。
func TestUsageLateHandoverMidnight(t *testing.T) {
	for _, mode := range []string{"same", "split", "both_closed"} {
		t.Run(mode, func(t *testing.T) {
			mono := fakeMono(t)
			day := time.Date(2028, 3, 1, 0, 0, 0, 0, time.FixedZone("NPT", 20700))
			start := day.Add(-21 * time.Second)
			dir, s := testFlowDayFixture(t, start)
			f := currentCTFeed()
			tick := func(i, n int) {
				*mono += 10 * time.Second
				ts := start.Add(time.Duration(i) * 10 * time.Second)
				line := ""
				if n > 0 {
					line = usageCT620(usageTarget, 1000, n)
				}
				usageFeed620(t, dir, s, ts, line)
				s.appUsageFlush(ts)
			}
			tick(1, 9000)
			tick(2, 19000)
			f.pushNew(testFlowEvent(t, 1000, 0).Key, time.Now())
			if mode == "split" {
				tick(3, 19000)
			}
			f.pushDestroy(testFlowEvent(t, 1000, 9128))
			if mode != "both_closed" {
				tick(4, 19000)
			}
			f.pushDestroy(testFlowEvent(t, 1000, 19064))
			tick(5, 0)
			s.finishAppUsage(day.Add(31 * time.Second))
			a, x := testFlowHour(t, dir, start)
			b, y := testFlowHour(t, dir, day)
			if a != 27128 || b != 64 || x != 10 || y != 0 {
				t.Errorf("前日 %d B、%d 秒，次日 %d B、%d 秒", a, x, b, y)
			}
		})
	}
}

// 只有计数回落，缺少建连和终值时不补未证实的字节。重复停止只提示一次。
func TestUsageUnconfirmedHandover(t *testing.T) {
	dir, s, at, _ := usageSessionFixture(t)
	currentCTFeed().pushNew(testFlowEvent(t, 1200, 0).Key, time.Now())
	for i, up := range []int{9000, 512, 513} {
		usageFeed620(t, dir, s, at.Add(time.Duration(i+1)*10*time.Second), usageCT620(usageTarget, 1200, up))
	}
	s.finishAppUsage(at.Add(31 * time.Second))
	s.finishAppUsage(at.Add(32 * time.Second))
	n, sec := testFlowHour(t, dir, at)
	day, err := readAppUsageDay(dir, at.Format("20060102"))
	if err != nil || day == nil {
		t.Fatal(err)
	}
	if n != 9001 || sec != 10 || len(day.EventLoss) != 1 || day.EventLoss[0].Count != 1 || day.EventLoss[0].Reason != "invalid_event" {
		t.Errorf("应只计 9001 B、10 秒并报告一次缺口，实际 %d B、%d 秒，缺口 %v", n, sec, day.EventLoss)
	}
}
