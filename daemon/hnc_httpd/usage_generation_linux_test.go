//go:build linux

package main

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func generationRow(up, down int) string {
	if up+down == 0 {
		return ""
	}
	return strings.Replace(usageCT620(usageTarget, 1200, up), "bytes=0 mark=", "bytes="+strconv.Itoa(down)+" mark=", 1)
}

func TestUsageRepeatedGeneration(t *testing.T) {
	type sample struct{ up, down int }
	a, b, c := sample{9000, 1000}, sample{18000, 2000}, sample{27000, 3000}
	for _, tc := range []struct {
		name      string
		b, c      sample
		seed      int
		earlyRead bool
	}{
		{"late_read", b, c, 2, false},
		{"late_enqueue", b, c, 2, true},
		{"close_counters", sample{9020, 1010}, sample{12000, 2000}, 3, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, tc.seed)
			feed := currentCTFeed()
			next := at.Add(time.Duration(tc.seed) * 10 * time.Second)
			tick := func(r sample) {
				next = next.Add(10 * time.Second)
				usageFeed620(t, dir, s, next, generationRow(r.up, r.down))
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
			}
			end := func(r sample) ctDestroy {
				ev := testFlowEvent(t, 1200, uint64(r.up+80))
				ev.DnB = uint64(r.down + 64)
				return ev
			}
			seed := tc.seed * appActiveMinBytes
			feed.pushDestroy(testFlowEvent(t, 1000, uint64(1000+seed)))
			key := end(a).Key
			feed.pushNew(key, time.Now())
			tick(a)
			tick(tc.b)
			feed.pushDestroy(end(a))
			feed.pushNew(key, time.Now())
			pending := end(tc.b)
			feed.pushNew(key, time.Now())
			tick(tc.c)
			if !tc.earlyRead {
				pending.At = time.Now()
			}
			feed.pushDestroy(pending)
			feed.pushDestroy(end(tc.c))
			tick(sample{})
			tick(sample{})
			s.finishAppUsage(next.Add(time.Second))
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatal(err)
			}
			h, mk := strconv.Itoa(at.Hour()), period620Dev+"|douyin"
			got, sec := day.Hours[h][mk], day.Active[h][mk]
			want := [2]uint64{uint64(seed + a.up + tc.b.up + tc.c.up + 3*80), uint64(a.down + tc.b.down + tc.c.down + 3*64)}
			wantSec := uint32(10 * (tc.seed + 3))
			limit := testFlowLimit(t, s)
			block := wantSec >= 60
			alert := strings.Contains(readFileStr(filepath.Join(dir, "run/alerts.jsonl")), "app_time_exhausted")
			if got != want || sec != wantSec || len(day.EventLoss) > 0 ||
				limit["used_sec"] != float64(wantSec) || limit["exhausted"] != block || testFlowDNS(dir) != block || alert != block {
				t.Errorf("应计 %v B、%d 秒，实际 %v B、%d 秒，限制 %v，封锁 %v，告警 %v，缺口 %v", want, wantSec, got, sec, limit, testFlowDNS(dir), alert, day.EventLoss)
			}
		})
	}
}

func TestUsageUnmatchedGeneration(t *testing.T) {
	for _, mode := range []string{"no_new", "split", "after_blank", "missing", "crossed", "during_read", "captured", "short"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			next := at
			tick := func(up, down int) {
				next = next.Add(10 * time.Second)
				usageFeed620(t, dir, s, next, generationRow(up, down))
			}
			end := func(u, d uint64) ctDestroy {
				ev := testFlowEvent(t, 1200, u)
				ev.DnB = d
				return ev
			}
			key := end(0, 0).Key
			start := func() { feed.pushNew(key, time.Now()) }
			want, seconds := [2]uint64{9080 + 18080, 1064 + 2064}, uint32(20)
			switch mode {
			case "crossed":
				start()
				tick(9100, 11100)
				start()
				tick(9150, 9900)
				feed.pushDestroy(end(9180, 11164))
				tick(0, 0)
				feed.pushDestroy(end(9230, 9964))
				want = [2]uint64{18410, 21128}
			case "during_read":
				start()
				tick(8544, 9033)
				tick(8552, 9007)
				writeFileT(t, dir+"/ct", generationRow(8598, 9001))
				ctState.mu.Lock()
				ctState.snap = nil
				ctState.mu.Unlock()
				conntrackSnapshot()
				feed.pushDestroy(end(8647, 9050))
				start()
				next = next.Add(10 * time.Second)
				s.appUsageTick(next)
				feed.pushDestroy(end(8649, 9097))
				start()
				feed.pushDestroy(end(8709, 9010))
				want, seconds = [2]uint64{8647 + 8649 + 8709, 9050 + 9097 + 9010}, 30
			case "captured":
				start()
				tick(9000, 0)
				old, started := end(9019, 0), time.Now()
				tick(9001, 0)
				feed.pushDestroy(old)
				feed.pushNew(key, started)
				feed.pushDestroy(end(9020, 0))
				want = [2]uint64{18039, 0}
			case "short":
				start()
				tick(5000, 0)
				feed.pushDestroy(end(9500, 0))
				start()
				feed.pushDestroy(end(5010, 0))
				start()
				tick(9000, 0)
				feed.pushDestroy(end(9000, 0))
				want, seconds = [2]uint64{23510, 0}, 10
			default:
				tick(9000, 1000)
				tick(18000, 2000)
				if mode == "after_blank" {
					tick(0, 0)
				}
				feed.pushDestroy(end(9080, 1064))
				if mode != "no_new" {
					tick(0, 0)
				}
				if mode == "missing" {
					want = [2]uint64{18000, 2000}
				} else {
					feed.pushDestroy(end(18080, 2064))
				}
			}
			tick(0, 0)
			s.finishAppUsage(next.Add(time.Second))
			s.finishAppUsage(next.Add(2 * time.Second))
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatal(err)
			}
			h, mk := strconv.Itoa(at.Hour()), period620Dev+"|douyin"
			got, sec := day.Hours[h][mk], day.Active[h][mk]
			lossOK := len(day.EventLoss) == 0
			if mode == "missing" {
				lossOK = len(day.EventLoss) == 1 && day.EventLoss[0].Reason == "invalid_event" && day.EventLoss[0].Count == 1
			}
			if got != want || sec != seconds || !lossOK {
				t.Errorf("应计 %v B、%d 秒，实际 %v B、%d 秒，缺口 %v", want, seconds, got, sec, day.EventLoss)
			}
		})
	}
}
