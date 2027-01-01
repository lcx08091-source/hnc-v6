//go:build linux

package main

import (
	"strings"
	"testing"
	"time"
)

// NEW 是订阅读取时间。单条连接的首帧、后续采样与终值合起来只应计一次。
func TestUsageNewReceipt(t *testing.T) {
	for _, mode := range []string{"early", "during_read", "later_read", "later_tick", "reused_port", "no_counts", "reset", "second_new"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 4)
			feed := currentCTFeed()
			port := uint16(1200)
			const baseline = 1000 + 4*appActiveMinBytes
			base := usageCT620(usageTarget, 1000, baseline)
			want := uint64(4*appActiveMinBytes + 9002)
			if mode == "reused_port" {
				feed.pushDestroy(testFlowEvent(t, 1000, baseline+37))
				port, base = 1000, ""
				want += 37
			}
			key := testFlowEvent(t, port, 0).Key
			tick := func(sec, value int) {
				usageFeed620(t, dir, s, at.Add(time.Duration(sec)*time.Second), base+usageCT620(usageTarget, int(port), value))
			}
			if mode == "early" || mode == "second_new" {
				feed.pushNew(key, time.Now())
			}
			tick(50, 9000)
			if mode == "later_tick" {
				tick(55, 9000)
			}
			if mode != "early" {
				received := time.Now()
				if mode == "during_read" {
					received = conntrackSnapshot().at.Add(time.Nanosecond)
				}
				feed.pushNew(key, received)
			}
			next := 9001
			if mode == "reset" {
				next = 7
				want = 4*appActiveMinBytes + 9000 + 8
			}
			if mode == "second_new" {
				// 两条独立 NEW，即使第二条首帧更大，也要分别入账。
				feed.pushDestroy(testFlowEvent(t, port, 9037))
				want += 9037
			}
			if mode == "no_counts" {
				gap := strings.ReplaceAll(usageCT620(usageTarget, int(port), 0), " bytes=0", "")
				usageFeed620(t, dir, s, at.Add(55*time.Second), base+gap)
			}
			tick(60, next)
			s.appTimeEnforce(time.Now())
			s.connBlockRefresh()
			block := mode == "second_new"
			if testFlowDNS(dir) != block {
				t.Errorf("收到 NEW 后，封锁应为 %v", block)
			}
			feed.pushDestroy(testFlowEvent(t, port, uint64(next+1)))
			usageFeed620(t, dir, s, at.Add(80*time.Second), base)
			s.appTimeEnforce(time.Now())
			s.connBlockRefresh()
			s.finishAppUsage(at.Add(81 * time.Second))
			n, sec := testFlowHour(t, dir, at)
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatalf("读日表失败 %v", err)
			}
			expected := uint32(50)
			if block {
				expected = 60
			}
			if n != want || sec != expected || testFlowDNS(dir) != block || len(day.EventLoss) != 0 {
				t.Errorf("期望 %d B、%d 秒，实际 %d B、%d 秒，封锁 %v，缺口 %v", want, expected, n, sec, testFlowDNS(dir), day.EventLoss)
			}
		})
	}
}

func TestUsageShortReceipt(t *testing.T) {
	for _, mode := range []string{"new_first", "end_first", "two_ends", "ambiguous_before", "ambiguous_after"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 5)
			feed := currentCTFeed()
			const paid = 5 * appActiveMinBytes
			old := testFlowEvent(t, 1000, 1000+paid+37)
			end := testFlowEvent(t, 1000, 8192)
			want := uint64(paid + 8192)
			gap := mode == "ambiguous_before" || mode == "ambiguous_after"
			if gap {
				end, want = old, paid+37
			}
			if mode == "two_ends" {
				feed.pushDestroy(old)
				want += 37
			}
			feed.pushNew(end.Key, time.Now())
			if mode == "new_first" || mode == "ambiguous_after" {
				end.At = time.Now()
			}
			for _, sec := range []int{60, 70} {
				feed.pushDestroy(end)
				usageFeed620(t, dir, s, at.Add(time.Duration(sec)*time.Second), "")
			}
			s.appTimeEnforce(time.Now())
			s.connBlockRefresh()
			s.finishAppUsage(at.Add(71 * time.Second))
			n, sec := testFlowHour(t, dir, at)
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatalf("读日表失败 %v", err)
			}
			expected := uint32(60)
			if gap {
				expected = 50
			}
			if n != want || sec != expected || testFlowDNS(dir) == gap || gap != (len(day.EventLoss) > 0) {
				t.Errorf("期望 %d B、缺口 %v，实际 %d B、%d 秒，封锁 %v，缺口 %v", want, gap, n, sec, testFlowDNS(dir), day.EventLoss)
			}
		})
	}
}
