//go:build linux

package main

import (
	"testing"
	"time"
)

// 先结清一到两条短流，再首次看到同一端口的长流。NEW 与终值各自只发一次，
// 即使跨取队轮次，也不能把短流的 NEW 当成长流已经收到过的凭据。
func TestUsageShortThenLive(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		shorts, early, middle int
		reuse                 bool
	}{
		{"late", 1, 1, 1, false},
		{"early", 1, 2, 0, false},
		{"two_short", 2, 2, 1, false},
		{"each_late", 2, 1, 1, false},
		{"all_late", 1, 0, 1, false},
		{"another_real", 1, 2, 1, true},
		{"late_and_real", 1, 1, 2, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 4)
			feed := currentCTFeed()
			key := testFlowEvent(t, 1200, 0).Key
			newFlows := func(n int) {
				for range n {
					feed.pushNew(key, time.Now())
				}
			}
			tick := func(sec, n int) bool {
				line := usageCT620(usageTarget, 1000, 1000+4*appActiveMinBytes)
				if n > 0 {
					line += usageCT620(usageTarget, 1200, n)
				}
				usageFeed620(t, dir, s, at.Add(time.Duration(sec)*time.Second), line)
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
				return testFlowDNS(dir)
			}
			newFlows(tc.early)
			want := uint64(4*appActiveMinBytes + 9002)
			for i := range tc.shorts {
				short := testFlowEvent(t, 1200, uint64(47+i))
				feed.pushDestroy(short)
				want += short.UpB
			}
			tick(50, 9000)
			old := testFlowEvent(t, 1200, 9037)
			newFlows(tc.middle)
			earlyBlock := tick(60, 9001)
			sec := uint32(50)
			if tc.reuse {
				feed.pushDestroy(old)
				want += old.UpB
				sec = 60
			} else {
				newFlows(tc.shorts + 1 - tc.early - tc.middle)
			}
			tick(70, 9001)
			feed.pushDestroy(testFlowEvent(t, 1200, 9002))
			blocked := tick(80, 0)
			s.finishAppUsage(at.Add(81 * time.Second))
			got, seconds := testFlowHour(t, dir, at)
			d, err := readAppUsageDay(dir, at.Format("20060102"))
			if d == nil || err != nil {
				t.Fatalf("读取日表失败 %v", err)
			}
			if got != want || seconds != sec || earlyBlock && !tc.reuse || blocked != tc.reuse || len(d.EventLoss) != 0 {
				t.Errorf("应计 %d B、%d 秒，实际 %d B、%d 秒，第二轮与最终封锁 %v/%v，缺口 %v", want, sec, got, seconds, earlyBlock, blocked, d.EventLoss)
			}
		})
	}
}

// 同一轮漏读的终值可以先于、同时或晚于下一代的 NEW 送达。
// 短流只有 47 B，不可能结清已记过 9000 B 的活动连接。
func TestUsageLateShortTerminal(t *testing.T) {
	for _, mode := range []string{"earlier", "together", "later", "two_starts", "missing", "expired"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			short := testFlowEvent(t, 1200, 47)
			start := func() { feed.pushNew(short.Key, time.Now()) }
			tick := func(sec, n int) {
				line := ""
				if n > 0 {
					line = usageCT620(usageTarget, 1200, n)
				}
				usageFeed620(t, dir, s, at.Add(time.Duration(sec)*time.Second), line)
			}
			start()
			short.At = time.Now()
			if mode == "two_starts" {
				start()
			}
			tick(10, 9000)
			gap := mode == "missing" || mode == "expired"
			if !gap && mode != "later" {
				if mode == "earlier" || mode == "two_starts" {
					short.At = time.Now()
				}
				feed.pushDestroy(short)
			}
			if mode != "earlier" && mode != "two_starts" {
				start()
			}
			tick(20, 9001)
			if mode == "earlier" {
				start()
			}
			if mode == "later" {
				feed.pushDestroy(short)
			}
			tick(30, 9002)
			want := uint64(9002)
			finish := at.Add(41 * time.Second)
			if !gap {
				feed.pushDestroy(testFlowEvent(t, 1200, 9002))
				tick(40, 0)
				want += 47
			}
			if mode == "expired" {
				tick(145, 9002)
				finish = at.Add(146 * time.Second)
			}
			s.finishAppUsage(finish)
			s.finishAppUsage(finish.Add(time.Second))
			n, secs := testFlowHour(t, dir, at)
			d, err := readAppUsageDay(dir, at.Format("20060102"))
			if d == nil || err != nil {
				t.Fatalf("读回日表失败 %v", err)
			}
			reported := len(d.EventLoss) == 1 && d.EventLoss[0].Count == 1 && d.EventLoss[0].Reason == "invalid_event"
			if n != want || secs != 10 || reported != gap || !gap && len(d.EventLoss) > 0 {
				t.Errorf("应计 %d B、10 秒，缺口 %v，实际 %d B、%d 秒，缺口 %v", want, gap, n, secs, d.EventLoss)
			}
		})
	}
}

// 两代都已离表，第一条终值 9037 B 无法覆盖最新的 9100 B。
// 既然首帧间只计了 100 B 差分，补足第一条时不能再减去 9000 B。
func TestUsageSplitTerminals(t *testing.T) {
	for _, mode := range []string{"separate", "after_blank", "together", "only_latest"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			for i, n := range []int{9000, 9100} {
				feed.pushNew(testFlowEvent(t, 1200, 0).Key, time.Now())
				usageFeed620(t, dir, s, at.Add(time.Duration((i+1)*10)*time.Second), usageCT620(usageTarget, 1200, n))
			}
			if mode == "after_blank" {
				usageFeed620(t, dir, s, at.Add(25*time.Second), "")
			}
			want, sec := uint64(18139), uint32(20)
			if mode == "only_latest" {
				want, sec = 9102, 10
			} else {
				feed.pushDestroy(testFlowEvent(t, 1200, 9037))
			}
			if mode != "together" {
				usageFeed620(t, dir, s, at.Add(30*time.Second), "")
			}
			feed.pushDestroy(testFlowEvent(t, 1200, 9102))
			usageFeed620(t, dir, s, at.Add(40*time.Second), "")
			s.finishAppUsage(at.Add(41 * time.Second))
			n, seconds := testFlowHour(t, dir, at)
			d, err := readAppUsageDay(dir, at.Format("20060102"))
			if d == nil || err != nil {
				t.Fatalf("读回日表失败 %v", err)
			}
			if n != want || seconds != sec || (len(d.EventLoss) > 0) != (mode == "only_latest") {
				t.Errorf("应计 %d B、%d 秒，实际 %d B、%d 秒，缺口 %v", want, sec, n, seconds, d.EventLoss)
			}
		})
	}
}

// 短流不一定小。两条 NEW 都发生在首个完整读数之前，较大的旧终值
// 迟入队或迟读取时，仍应与首帧共用同一活跃窗口。
func TestUsageLargerShortReceipt(t *testing.T) {
	for _, mode := range []string{"early", "late_enqueue", "late_read", "both_queued", "late_new"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			key := testFlowEvent(t, 1200, 0).Key
			feed.pushNew(key, time.Now())
			old := testFlowEvent(t, 1200, 9037)
			if mode == "early" {
				feed.pushDestroy(old)
			}
			started := time.Now()
			if mode != "both_queued" && mode != "late_new" {
				feed.pushNew(key, started)
			}
			usageFeed620(t, dir, s, at.Add(10*time.Second), usageCT620(usageTarget, 1200, 9000))
			if mode == "both_queued" {
				feed.pushNew(key, started)
			}
			if mode == "late_new" {
				feed.pushNew(key, time.Now())
			}
			if mode == "late_read" {
				old.At = time.Now()
			}
			if mode != "early" {
				feed.pushDestroy(old)
			}
			usageFeed620(t, dir, s, at.Add(20*time.Second), usageCT620(usageTarget, 1200, 9001))
			feed.pushDestroy(testFlowEvent(t, 1200, 9002))
			usageFeed620(t, dir, s, at.Add(30*time.Second), "")
			s.finishAppUsage(at.Add(31 * time.Second))
			n, sec := testFlowHour(t, dir, at)
			if n != 18039 || sec != 10 {
				t.Errorf("应计 18039 B、10 秒，实际 %d B、%d 秒", n, sec)
			}
		})
	}
}
