//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func usageDeviceFile(t *testing.T, dir, mac string) {
	t.Helper()
	cfg := "{}"
	if mac != "" {
		cfg = fmt.Sprintf(`{"%s":{"ip":"%s","online":true,"last_seen":%d}}`, mac, usageIP, time.Now().Unix())
	}
	writeFileT(t, filepath.Join(dir, "data/devices.json"), cfg)
}

func TestUsageRebuildFirstFrame620(t *testing.T) {
	for _, kind := range []string{"missing_owner", "missing_count", "missing_both", "owner_switched", "new_missing_owner", "new_missing_count"} {
		t.Run(kind, func(t *testing.T) {
			dir, s, now, set := usageSessionFixture(t)
			set(usageSessionB, "kuaishou")
			if strings.HasPrefix(kind, "new_") {
				usageFeed620(t, dir, s, now.Add(5*time.Second), "")
			}
			if !strings.HasSuffix(kind, "count") {
				usageDeviceFile(t, dir, "")
			}
			lines := usageCT620(usageTarget, 1000, 10000)
			if strings.HasSuffix(kind, "count") || kind == "missing_both" {
				lines = strings.ReplaceAll(usageCT620(usageTarget, 1000, 0), " bytes=0", "") + usageCT620(usageOther, 1001, 0)
			}
			for _, sec := range []int{10, 20} {
				if got := usageFeed620(t, dir, s, now.Add(time.Duration(sec)*time.Second), lines); got != 0 {
					t.Fatalf("空窗期间新增 %d", got)
				}
			}
			mac := period620Dev
			if kind == "owner_switched" {
				mac = period620Old
			}
			usageDeviceFile(t, dir, mac)
			// 同时出现一条真正的新局域网连接，不能因为其他连接缺证据而损失。
			first := usageFeed620(t, dir, s, now.Add(30*time.Second), usageCT620(usageTarget, 1000, 10028)+usageCT620("192.168.2.4", 1002, 13))
			next := usageFeed620(t, dir, s, now.Add(40*time.Second), usageCT620(usageTarget, 1000, 10048)+usageCT620("192.168.2.4", 1002, 18))
			if first != 13 || next != 25 {
				t.Errorf("恢复首样只计新流，次样计两条差分。实际 %d/%d，期望 13/25", first, next)
			}
		})
	}
}

func TestUsageJumpCached620(t *testing.T) {
	for _, same := range []bool{true, false} {
		t.Run(fmt.Sprint(same), func(t *testing.T) {
			// 同日跳变应重建基线。跨日还受日期可信度约束，单独验证。
			dir, s, now, set := usageSessionFixtureAt(t, time.Date(2028, 2, 29, 12, 0, 0, 0, time.UTC))
			if !same {
				set(usageSessionB, "")
			}
			jump := now.Add(3 * time.Hour)
			if got := s.appUsageTick(jump); got != 0 {
				t.Fatalf("跳变时不可计入缓存值 %d", got)
			}
			first := usageFeed620(t, dir, s, jump.Add(10*time.Second), usageCT620(usageTarget, 1000, 10028))
			next := usageFeed620(t, dir, s, jump.Add(20*time.Second), usageCT620(usageTarget, 1000, 10048))
			if first != 0 || next != 20 {
				t.Errorf("跨跳变缓存不可作新基线，实际 %d/%d，期望 0/20", first, next)
			}
		})
	}
}

func TestUsageJumpCachedAcrossUnconfirmedMidnight(t *testing.T) {
	mono := fakeMono(t)
	dir, s, now, _ := usageSessionFixtureAt(t, time.Date(2028, 2, 29, 21, 0, 0, 0, time.UTC))
	jump := now.Add(3 * time.Hour)
	if got := s.appUsageTick(jump); got != 0 {
		t.Fatalf("未确认跨日不能计入缓存 %d", got)
	}
	for i := 1; i <= 2; i++ {
		step := time.Duration(i) * 10 * time.Second
		*mono += 10 * time.Second
		if got := usageFeed620(t, dir, s, jump.Add(step), usageCT620(usageTarget, 1000, 10008+20*i)); got != 0 {
			t.Fatalf("日期未确认时提前计量 %d", got)
		}
	}
	// 开机时间已足以佐证新日。长间隔后只取新基线，再计新增字节。
	*mono += 3 * time.Hour
	baseline := jump.Add(20 * time.Second)
	if got := usageFeed620(t, dir, s, baseline, usageCT620(usageTarget, 1000, 10100)); got != 0 {
		t.Fatalf("跨日恢复错误地计入了存量 %d", got)
	}
	*mono += 10 * time.Second
	if got := usageFeed620(t, dir, s, baseline.Add(10*time.Second), usageCT620(usageTarget, 1000, 10120)); got != 20 {
		t.Fatalf("跨日恢复后实测 %d，期望 20", got)
	}
}

func TestUsageQueuedDestroy620(t *testing.T) {
	const k = "tcp|" + usageIP + "|1000|" + usageTarget + "|443"
	for _, kind := range []string{"missing", "reused", "unrelated", "current_new", "following"} {
		t.Run(kind, func(t *testing.T) {
			dir, s, now, set := usageSessionFixture(t)
			feed := currentCTFeed()
			set(usageSessionB, "kuaishou")
			before, after := "", ""
			key := k
			n, want := uint64(15000), uint64(0)
			switch kind {
			case "reused":
				before, after, want = usageCT620(usageTarget, 1000, 100), usageCT620(usageTarget, 1000, 128), 28
			case "unrelated":
				key, n, want = strings.Replace(k, "|1000|", "|1200|", 1), 17, 17
			case "current_new":
				n, want = 23, 23
			case "following":
				before, after, n, want = usageCT620(usageTarget, 1000, 100), "", 150, 50
			}
			usageFeed620(t, dir, s, now.Add(10*time.Second), before)
			if kind != "missing" && kind != "reused" {
				feed = currentCTFeed()
			}
			if kind == "current_new" {
				feed.pushNew(k, time.Now())
			}
			if kind == "following" {
				usageFeed620(t, dir, s, now.Add(15*time.Second), usageCT620(usageTarget, 1000, 120))
			}
			// 换代前的通知仍在旧订阅队列中，读返回时间已在换代之后。
			feed.pushDestroy(ctDestroy{Src: usageIP, Dst: usageTarget, Key: key, UpB: n, HasCnt: true, At: time.Now()})
			usageFeed620(t, dir, s, now.Add(20*time.Second), after)
			if got := usageSum620(t, "kuaishou"); got != want {
				t.Fatalf("迟到事件与本代短连接不能互相影响，实际 %d，期望 %d", got, want)
			}
		})
	}
}

func TestUsageShapeGap620(t *testing.T) {
	for _, mode := range []string{"owner", "counter"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, now, _ := usageSessionFixture(t)
			if mode == "owner" {
				usageDeviceFile(t, dir, "")
			}
			missing := usageCT620(usageTarget, 1000, 10000)
			if mode == "counter" {
				missing = strings.ReplaceAll(usageCT620(usageTarget, 1000, 0), " bytes=0", "") + usageCT620(usageOther, 2003, 1)
			}
			usageFeed620(t, dir, s, now.Add(10*time.Second), missing)
			if mode == "owner" {
				usageDeviceFile(t, dir, period620Dev)
			}
			usageFeed620(t, dir, s, now.Add(20*time.Second), usageCT620(usageTarget, 1000, 10028)+usageCT620(usageOther, 2004, 13))
			volume := func(sport string) uint64 {
				flow := fsSt.flows["tcp|"+usageIP+"|"+sport+"|"+map[string]string{"1000": usageTarget, "2004": usageOther}[sport]+"|443"]
				if flow == nil || flow.ended {
					t.Fatalf("恢复后缺连接 %s", sport)
				}
				var total uint64
				for _, v := range flow.samples {
					total += v.up
				}
				return total
			}
			if first, newFlow := volume("1000"), volume("2004"); first != 0 || newFlow != 13 {
				t.Errorf("流形态不得把累计流量当成瞬时上传，也不能遗漏新流，实际 %d/%d，期望 0/13", first, newFlow)
			}
			usageFeed620(t, dir, s, now.Add(30*time.Second), usageCT620(usageTarget, 1000, 10048)+usageCT620(usageOther, 2004, 18))
			if old, live := volume("1000"), volume("2004"); old != 20 || live != 18 {
				t.Errorf("恢复后形态差分 %d/%d，期望 20/18", old, live)
			}
		})
	}
}
