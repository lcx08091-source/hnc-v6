//go:build linux

package main

import (
	"testing"
	"time"
)

// 周期刷新与达限同步无论谁先进入，读到已确认的回执后都不能再读回 50 秒旧表。
func TestAppTimeReceiptConcurrentFlush(t *testing.T) {
	now := time.Now()
	dir, s, at, _ := usageSessionFixtureAt(t, time.Date(now.Year(), now.Month(), now.Day(), now.Hour(), 0, 0, 0, now.Location()))
	period620Set(t, s)
	for i := 1; i <= 5; i++ {
		if n := usageFeed620(t, dir, s, at.Add(time.Duration(i)*tk), usageCT620(usageTarget, 1000, 1000+i*8192)); n != 8192 {
			t.Fatal(n)
		}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.appUsageFlush(at.Add(5 * tk))
	}()
	n := usageFeed620(t, dir, s, at.Add(6*tk), usageCT620(usageTarget, 1000, 1000+6*8192))
	s.connBlockRefresh()
	<-done
	if n != 8192 || !appTimeTestDNS(dir) || lastFilterSync(dir, connSyncFile).State != actionStepVerified {
		t.Fatal("未取得达限回执")
	}
	d, err := readAppUsageDay(dir, at.Format("20060102"))
	used := map[string]int{}
	if err != nil || !sumAppActive(d, used) || used[period620Dev+"|douyin"] != 60 {
		t.Fatalf("并发刷新后达限日表发生回退 %v %v", used, err)
	}
}

// 切日前的普通刷新可能与连续会话跨日同时发生。独立读盘核对两份最终文件。
func TestFgTimelineConcurrentFlush(t *testing.T) {
	dir := t.TempDir()
	edge := time.Date(2029, 1, 1, 0, 0, 0, 0, time.Local)
	b := newFgTB(t, edge.Add(-85*time.Second))
	b.m.load(dir, b.now)
	for i := 0; i < 8; i++ {
		b.tick(tk, b.video(tk))
	}
	before := b.now
	done := make(chan struct{})
	go func() {
		defer close(done)
		b.m.flush(before)
	}()
	b.tick(tk, b.video(tk))
	<-done
	b.m.flush(b.now)
	left, right := fgLoadDay(dir, before.Format("20060102")), fgLoadDay(dir, b.now.Format("20060102"))
	if left == nil || right == nil || len(left.Devices[fgMAC]) != 1 || len(right.Devices[fgMAC]) != 1 {
		t.Fatalf("时间线缺段或重复 %+v %+v", left, right)
	}
	a, z := left.Devices[fgMAC][0], right.Devices[fgMAC][0]
	if a.End != edge.Unix() || z.Start != edge.Unix() || z.End-a.Start != 90 {
		t.Fatalf("并发刷新后午夜前后没有相接 %+v %+v", a, z)
	}
}
