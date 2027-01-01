//go:build linux

package main

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// 单条缺计数与混合快照的基线规则相同。已有基线时追补差分，
// 从未见过可信计数时只建基线。恢复时新增的端口仍独立计量。
func TestUsageOnlyUncountedRows(t *testing.T) {
	for _, mode := range []string{"known", "unknown", "reused", "new_during_gap"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			row := func(v int) string { return usageCT620(usageTarget, 1000, v) }
			want := uint64(9000)
			if mode == "unknown" {
				usageFeed620(t, dir, s, start.Add(5*time.Second), "")
				want = 0
			}
			if mode == "new_during_gap" {
				currentCTFeed().pushNew(testFlowEvent(t, 1000, 0).Key, time.Now())
				want = 10000
			}
			gap := strings.ReplaceAll(row(0), " bytes=0", "")
			if n := usageFeed620(t, dir, s, start.Add(10*time.Second), gap); n != 0 {
				t.Fatalf("缺计数期间记入 %d B", n)
			}
			usageFeed620(t, dir, s, start.Add(15*time.Second), gap)
			if mode == "reused" {
				currentCTFeed().pushNew(testFlowEvent(t, 1000, 0).Key, time.Now())
				want = 10000
			}
			usageFeed620(t, dir, s, start.Add(20*time.Second), row(10000)+usageCT620(usageTarget, 1001, 5))
			usageFeed620(t, dir, s, start.Add(30*time.Second), row(10002)+usageCT620(usageTarget, 1001, 8))
			s.finishAppUsage(start.Add(31 * time.Second))
			if n := testFlowStoredBytes(t, dir, start.Format("20060102"), period620Dev); n != want+10 {
				t.Fatalf("恢复计数后应为 %d B，实际 %d B", want+10, n)
			}
		})
	}
}

// 连接表读完、事件队列还没取走时，端口已经复用。
// 旧流最后一次快照与新流首段都要记，旧流的终值只补一次。
func TestUsageReuseDuringRead(t *testing.T) {
	for _, tc := range []struct {
		name        string
		tail, short bool
	}{
		{"new", false, false}, {"short", false, true}, {"tail_new", true, false}, {"tail_short", true, true}, {"missing", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			body := usageCT620(usageTarget, 1000, 1010)
			if tc.name == "missing" {
				body = ""
			}
			writeFileT(t, dir+"/ct", body)
			ctState.mu.Lock()
			ctState.snap = nil
			ctState.mu.Unlock()
			conntrackSnapshot()
			feed := currentCTFeed()
			old := testFlowEvent(t, 1000, 1037)
			want := uint64(10 + 27)
			if tc.tail {
				feed.pushDestroy(old)
				want = 37 + 27
			}
			feed.pushNew(old.Key, time.Now())
			line := usageCT620(usageTarget, 1000, 27)
			if tc.short {
				feed.pushDestroy(testFlowEvent(t, 1000, 27))
				line = ""
			}
			s.appUsageTick(start.Add(10 * time.Second))
			if tc.name == "missing" {
				feed.pushDestroy(testFlowEvent(t, 1000, 27))
				line, want = "", 27
			}
			usageFeed620(t, dir, s, start.Add(20*time.Second), line)
			usageFeed620(t, dir, s, start.Add(30*time.Second), line)
			s.finishAppUsage(start.Add(31 * time.Second))
			if got := testFlowStoredBytes(t, dir, start.Format("20060102"), period620Dev); got != want {
				t.Fatalf("快照后复用应计 %d B，实际 %d B", want, got)
			}
		})
	}
}

// 两轮快照间的短连接与连续复用时的两条旧连接，销毁通知均晚于 NEW 入队。
// 重放通知不能再次结算或破坏现有连接的差分。
func TestUsageReuseDelayedDestroys(t *testing.T) {
	for _, mode := range []string{"short", "two_tails", "two_tails_reversed"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			port := 1000
			end := testFlowEvent(t, 1000, 1037)
			want := uint64(37 + 111 + 17)
			if mode == "short" {
				port = 1111
				end = testFlowEvent(t, 1111, 9000)
				want = 9000 + 17
			}
			row := func(n int) string { return usageCT620(usageTarget, port, n) }
			evs := []ctDestroy{end}
			if mode != "short" {
				feed.pushNew(end.Key, time.Now())
				usageFeed620(t, dir, s, start.Add(10*time.Second), row(100))
				evs = append(evs, testFlowEvent(t, 1000, 111))
				if mode == "two_tails_reversed" {
					evs[0], evs[1] = evs[1], evs[0]
				}
			}
			feed.pushNew(end.Key, time.Now())
			usageFeed620(t, dir, s, start.Add(20*time.Second), row(15))
			for _, sec := range []int{30, 40} {
				for _, e := range evs {
					feed.pushDestroy(e)
				}
				usageFeed620(t, dir, s, start.Add(time.Duration(sec)*time.Second), row(17))
			}
			s.finishAppUsage(start.Add(41 * time.Second))
			if n := testFlowStoredBytes(t, dir, start.Format("20060102"), period620Dev); n != want {
				t.Fatalf("复用后迟到的销毁应合计 %d B，实际 %d B", want, n)
			}
		})
	}
}

func TestUsageDestroyMissingCount(t *testing.T) {
	dir, s, start, _ := usageSessionFixture(t)
	end, ok := parseCtDestroy(ctDeleteType, synthDestroy(usageIP, usageTarget, 6, 1000, 443, 0, 0, false), time.Now())
	if !ok || end.HasCnt {
		t.Fatal("无效样本")
	}
	feed := currentCTFeed()
	feed.pushDestroy(end)
	usageFeed620(t, dir, s, start.Add(10*time.Second), usageCT620(usageTarget, 1000, 27))
	feed.pushDestroy(end)
	usageFeed620(t, dir, s, start.Add(20*time.Second), usageCT620(usageTarget, 1000, 30))
	s.finishAppUsage(start.Add(21 * time.Second))
	d, err := readAppUsageDay(dir, start.Format("20060102"))
	if err != nil || d == nil {
		t.Fatalf("读回日表失败 %v", err)
	}
	if n := testFlowStoredBytes(t, dir, d.Date, period620Dev); n != 30 || len(d.EventLoss) != 1 || d.EventLoss[0].Count != 1 || d.EventLoss[0].Reason != "invalid_event" {
		t.Fatalf("旧流缺计数只报一次缺口，新流应计 30 B，实际 %d B，缺口 %+v", n, d.EventLoss)
	}
}

// 入队时机不能替代设备归属证据。若消失那一轮 IP 已被接管或解绑，
// 不能把区间内无法分摊的字节归给任一设备。
func TestUsageUncertainTailOwner(t *testing.T) {
	for role, owner := range map[string]string{"offline": "", "handoff": period620Old} {
		for _, delivery := range []string{"before", "after"} {
			t.Run(role+"/"+delivery, func(t *testing.T) {
				dir, s, start, _ := usageSessionFixture(t)
				end := testFlowEvent(t, 1000, 1037)
				usageDeviceFile(t, dir, owner)
				feed := currentCTFeed()
				if delivery == "before" {
					feed.pushDestroy(end)
				}
				usageFeed620(t, dir, s, start.Add(10*time.Second), "")
				if delivery == "after" {
					feed.pushDestroy(end)
				}
				usageFeed620(t, dir, s, start.Add(20*time.Second), "")
				s.finishAppUsage(start.Add(21 * time.Second))
				d, err := readAppUsageDay(dir, start.Format("20060102"))
				if err != nil || d == nil {
					t.Fatalf("日表没有保留归属缺口 %v", err)
				}
				a := testFlowStoredBytes(t, dir, d.Date, period620Dev)
				b := testFlowStoredBytes(t, dir, d.Date, period620Old)
				if a+b != 0 || len(d.EventLoss) != 1 || d.EventLoss[0].Count != 1 {
					t.Errorf("应只报一次缺口，实际两台设备 %d/%d B，缺口 %v", a, b, d.EventLoss)
				}
			})
		}
	}
}

// 本机连接从未有客户端归属。它的迟到通知不影响客户端账本完整性。
func TestUsageUnrelatedTail(t *testing.T) {
	const host = "10.10.20.1"
	dir, s, start, _ := usageSessionFixture(t)
	row := strings.Replace(usageCT620(usageTarget, 1000, 794), usageIP, host, 1)
	usageFeed620(t, dir, s, start.Add(10*time.Second), row+usageCT620(usageTarget, 1000, 1010))
	end, ok := parseCtDestroy(ctDeleteType, synthDestroy(host, usageTarget, 6, 1000, 443, 799, 0, true), time.Now())
	if !ok {
		t.Fatal("无效样本")
	}
	usageFeed620(t, dir, s, start.Add(20*time.Second), "")
	currentCTFeed().pushDestroy(end)
	usageFeed620(t, dir, s, start.Add(30*time.Second), "")
	s.finishAppUsage(start.Add(31 * time.Second))
	d, err := readAppUsageDay(dir, start.Format("20060102"))
	if err != nil || d == nil {
		t.Fatalf("缺少日表 %v", err)
	}
	if n := testFlowStoredBytes(t, dir, d.Date, period620Dev); n != 10 || len(d.EventLoss) != 0 {
		t.Fatalf("无关通知影响了客户端账单，实际 %d B，缺口 %v", n, d.EventLoss)
	}
}

func TestUsageTailCapacity(t *testing.T) {
	dir, s, start, _ := usageSessionFixture(t)
	// 生成一张满表，然后整体替换，下一轮只剩一个有基线的活动端口。
	var rows strings.Builder
	for i := 0; i < ctMaxLines; i++ {
		rows.WriteString(usageCT620("192.168.43.1", i, 2))
	}
	usageFeed620(t, dir, s, start.Add(10*time.Second), rows.String())
	usageFeed620(t, dir, s, start.Add(20*time.Second), usageCT620(usageTarget, 1221, 1000))
	end := testFlowEvent(t, 1221, 1037)
	usageFeed620(t, dir, s, start.Add(30*time.Second), "")
	feed := currentCTFeed()
	feed.pushDestroy(end)
	// 另一个短连接有建连证据，应完整入账。
	feed.pushNew(testFlowEvent(t, 1234, 0).Key, time.Now())
	feed.pushDestroy(testFlowEvent(t, 1234, 9))
	usageFeed620(t, dir, s, start.Add(40*time.Second), "")
	s.finishAppUsage(start.Add(41 * time.Second))
	d, err := readAppUsageDay(dir, start.Format("20060102"))
	if d == nil || err != nil {
		t.Fatal(err)
	}
	sum := testFlowStoredBytes(t, dir, d.Date, period620Dev)
	base := uint64(2*ctMaxLines + 1000)
	if sum != base+9 || len(d.EventLoss) != 1 || d.EventLoss[0].Count != 1 {
		t.Fatalf("尾段缓存已满，原账 %d B，只应计入有建连证据的 9 B，结算后 %d B，缺口 %v", base, sum, d.EventLoss)
	}
}

// 快照时间是开始读表的时刻。读到具体行时可能仍是旧流，也可能已经复用。
// 两种情况下，延迟到达的旧终值加上新流累计都应当守恒。
func TestUsageReuseBeforeRowRead(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		sampled, reply, next, delay int
	}{
		{"reset", 27, 0, 30, 1},
		{"reply_grew", 27, 2000, 30, 1},
		{"old_row", 1020, 0, 2050, 1},
		{"new_row", 2000, 0, 2050, 1},
		{"later", 2000, 0, 2050, 3},
		{"active", 9000, 0, 9100, 3},
		{"no_end", 2000, 0, 2050, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, start, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			at := time.Now()
			end := testFlowEvent(t, 1000, 1037)
			feed.pushNew(end.Key, time.Now())
			line := func(up, down int) string {
				return strings.Replace(usageCT620(usageTarget, 1000, up), "bytes=0 mark=", "bytes="+strconv.Itoa(down)+" mark=", 1)
			}
			writeFileT(t, dir+"/ct", line(tc.sampled, tc.reply))
			ctState.mu.Lock()
			ctState.snap = nil
			ctState.mu.Unlock()
			snapshot := *conntrackSnapshot()
			snapshot.at = at
			ctState.mu.Lock()
			ctState.snap = &snapshot
			ctState.mu.Unlock()
			s.appUsageTick(start.Add(10 * time.Second))
			for i := 1; i <= max(1, tc.delay); i++ {
				if i == tc.delay {
					feed.pushDestroy(end)
				}
				usageFeed620(t, dir, s, start.Add(time.Duration(i+1)*10*time.Second), line(tc.next, tc.reply+5))
			}
			s.finishAppUsage(start.Add(41 * time.Second))
			fresh := uint64(tc.next + tc.reply + 5)
			if tc.delay == 0 {
				s.finishAppUsage(start.Add(42 * time.Second))
				d, err := readAppUsageDay(dir, start.Format("20060102"))
				if err != nil || d == nil || len(d.EventLoss) != 1 || testFlowStoredBytes(t, dir, d.Date, period620Dev) != fresh {
					t.Fatalf("缺少旧终值，应保留新流 %d B 并报告缺口，实际 %v %v", fresh, d, err)
				}
				return
			}
			n, sec := testFlowHour(t, dir, start)
			if n != 37+fresh || tc.name == "active" && sec != 10 {
				t.Fatalf("旧连接只剩 37 B，新连接 %d B，实际计入 %d B，活跃 %d 秒", fresh, n, sec)
			}
		})
	}
}
