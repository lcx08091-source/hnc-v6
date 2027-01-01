//go:build linux

package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// NEW 和 DESTROY 分别从两个 socket 读取。只调换接收先后与入队轮次，
// 已经记过的 41960 B 基线不能令未达限的设备多出十秒活跃。
func TestUsageSocketOrder(t *testing.T) {
	for _, tc := range []struct {
		name               string
		tail, fresh, delay int
	}{
		{"normal", 37, 27, 0},
		{"new_first", 37, 27, 0},
		{"same_time", 37, 27, 0},
		{"next_drain", 37, 27, 1},
		{"later_drain", 37, 27, 3},
		{"later_read", 37, 27, 1},
		{"larger_new", 37, 50000, 0},
		{"below", 8164, 27, 1},
		{"limit", 8165, 27, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 5)
			feed := currentCTFeed()
			initial := 5 * appActiveMinBytes
			old := testFlowEvent(t, 1000, uint64(1000+initial+tc.tail))
			started := time.Now()
			switch tc.name {
			case "normal":
			case "same_time":
				old.At = started
			default:
				old.At = time.Now()
			}
			feed.pushNew(old.Key, started)
			line := usageCT620(usageTarget, 1000, tc.fresh)
			var inc uint64
			for i := 0; i <= tc.delay+1; i++ {
				if i == tc.delay && tc.name == "later_read" {
					old.At = time.Now()
				}
				if i >= tc.delay {
					feed.pushDestroy(old)
				}
				ts := at.Add(time.Duration(60+i*10) * time.Second)
				inc += usageFeed620(t, dir, s, ts, line)
				s.appUsageFlush(ts)
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
				wantBlock := tc.fresh >= appActiveMinBytes || i >= tc.delay && tc.tail+tc.fresh >= appActiveMinBytes
				if testFlowDNS(dir) != wantBlock {
					t.Errorf("第 %d 轮，累计新增 %d B，应封锁 %v", i, inc, wantBlock)
				}
			}
			s.finishAppUsage(at.Add(120 * time.Second))
			v := testFlowLimit(t, s)
			n, sec := testFlowHour(t, dir, at)
			extra := tc.tail + tc.fresh
			wantSec := uint32(50)
			block := extra >= appActiveMinBytes
			if block {
				wantSec = 60
			}
			alert := strings.Contains(readFileStr(filepath.Join(dir, "run/alerts.jsonl")), "app_time_exhausted")
			if inc != uint64(extra) || n != uint64(initial+extra) || sec != wantSec || v["used_sec"] != float64(wantSec) || v["exhausted"] != block || alert != block {
				t.Errorf("应新增 %d B，活跃 %d 秒，实增 %d B，日表 %d B %d 秒，限制 %v，告警 %v", extra, wantSec, inc, n, sec, v, alert)
			}
			if block {
				if r := actionAppTimeLimitDel(s, map[string]string{"mac": period620Dev, "app_id": "douyin"}); !r.OK {
					t.Fatal(r)
				}
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
				if testFlowDNS(dir) {
					t.Fatal("撤销后仍被封锁")
				}
			}
		})
	}
}

func TestUsageSocketMidnight(t *testing.T) {
	mono := fakeMono(t)
	day := time.Date(2028, 3, 1, 0, 0, 0, 0, time.FixedZone("NPT", 20700))
	start := day.Add(-15 * time.Second)
	dir, s := testFlowDayFixture(t, start)
	feed := currentCTFeed()
	feed.pushNew(testFlowEvent(t, 1000, 0).Key, time.Now())
	old := testFlowEvent(t, 1000, 1000+8165)
	for i, up := range []int{27, 30, 30, 30} {
		*mono += 10 * time.Second
		if i >= 2 {
			feed.pushDestroy(old)
		}
		ts := start.Add(time.Duration(i+1) * 10 * time.Second)
		usageFeed620(t, dir, s, ts, usageCT620(usageTarget, 1000, up))
		s.appUsageFlush(ts)
	}
	s.finishAppUsage(day.Add(30 * time.Second))
	a, x := testFlowHour(t, dir, start)
	b, y := testFlowHour(t, dir, day)
	if a != 8192 || x != 10 || b != 3 || y != 0 {
		t.Errorf("前日 %d B %d 秒，次日 %d B %d 秒", a, x, b, y)
	}
}

func TestUsageSocketShort(t *testing.T) {
	for _, mode := range []string{"short", "two_ends", "ambiguous", "post_snapshot", "post_new_row", "post_handoff", "two_generations", "new_ended", "new_small", "both_large", "vanished", "opposite", "after_row"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			key := testFlowEvent(t, 1000, 0).Key
			row := func(n int) string { return usageCT620(usageTarget, 1000, n) }
			tick := func(i int, b string) { usageFeed620(t, dir, s, start.Add(time.Duration(i)*time.Second), b) }
			read := func(n int) {
				writeFileT(t, dir+"/ct", row(n))
				ctState.mu.Lock()
				ctState.snap = nil
				ctState.mu.Unlock()
				conntrackSnapshot()
			}
			switch mode {
			case "post_snapshot", "post_handoff":
				read(1010)
			case "post_new_row":
				read(9000)
			}
			feed.pushNew(key, time.Now())
			want := uint64(27)
			gap := false
			switch mode {
			case "short":
				feed.pushDestroy(testFlowEvent(t, 1000, 27))
				tick(10, "")
			case "two_ends":
				old := testFlowEvent(t, 1000, 1037)
				feed.pushDestroy(testFlowEvent(t, 1000, 27))
				feed.pushDestroy(old)
				tick(10, "")
				want = 37 + 27
			case "ambiguous":
				feed.pushDestroy(testFlowEvent(t, 1000, 1037))
				tick(10, "")
				want, gap = 37, true
			case "opposite":
				// 旧流上行较大，新流下行较大，两个方向都只能确认再增加 37 B。
				tick(10, strings.Replace(row(27), "bytes=0 mark=", "bytes=50000 mark=", 1))
				end := testFlowEvent(t, 1000, 1037)
				end.DnB = 50037
				feed.pushDestroy(end)
				tick(20, "")
				want, gap = 27+50000+37+37, true
			case "after_row":
				tick(10, row(50000))
				read(50010)
				feed.pushDestroy(testFlowEvent(t, 1000, 50027))
				s.appUsageTick(start.Add(20 * time.Second))
				tick(30, "")
				want, gap = 50027, true
			case "both_large":
				tick(10, row(1600))
				old := testFlowEvent(t, 1000, 1700)
				feed.pushDestroy(testFlowEvent(t, 1000, 1650))
				feed.pushDestroy(old)
				feed.pushDestroy(old)
				tick(20, "")
				want = 700 + 1650
			case "vanished":
				tick(10, row(27))
				tick(20, "")
				feed.pushDestroy(testFlowEvent(t, 1000, 1037))
				tick(30, "")
				want, gap = 37+27, true
			case "new_ended", "new_small":
				// 只收到一条终值且新流已不在表中。不能重收较大的新基线。
				size := 27
				if mode == "new_ended" {
					size, gap = 50000, true
				}
				tick(10, row(size))
				want = uint64(size + 27)
				feed.pushDestroy(testFlowEvent(t, 1000, want))
				tick(20, "")
			case "post_handoff":
				feed.pushDestroy(testFlowEvent(t, 1000, 1037))
				usageDeviceFile(t, dir, period620Old)
				s.appUsageTick(start.Add(10 * time.Second))
				want, gap = 0, true
			case "post_snapshot", "post_new_row":
				feed.pushDestroy(testFlowEvent(t, 1000, 1037))
				s.appUsageTick(start.Add(10 * time.Second))
				if mode == "post_snapshot" {
					tick(20, row(27))
					want = 37 + 27
				} else {
					tick(20, row(9005))
					want = 37 + 9005
				}
			case "two_generations":
				tick(10, row(100))
				feed.pushNew(key, time.Now())
				one := testFlowEvent(t, 1000, 1037)
				feed.pushDestroy(testFlowEvent(t, 1000, 111))
				feed.pushDestroy(one)
				tick(20, row(15))
				want = 37 + 111 + 15
			}
			s.finishAppUsage(start.Add(31 * time.Second))
			d, err := readAppUsageDay(dir, start.Format("20060102"))
			if err != nil || d == nil {
				t.Fatal(err)
			}
			n := testFlowStoredBytes(t, dir, d.Date, period620Dev)
			other := testFlowStoredBytes(t, dir, d.Date, period620Old)
			if n != want || other != 0 || gap != (len(d.EventLoss) != 0) {
				t.Errorf("应有 %d B，实际 %d B，另一台设备 %d B，缺口 %v", want, n, other, d.EventLoss)
			}
		})
	}
}
