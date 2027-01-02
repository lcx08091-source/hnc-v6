//go:build linux

package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 终值可补回已付差分所缺的字节，但必须与对应的采样轮共用活跃阈值。
// 用相同快照和终值比较正常读取、较迟读取、较早读取但较迟入队。
func TestUsageGenerationTime(t *testing.T) {
	for _, mode := range []string{"on_time", "late_pair", "late_new", "late_both", "after_close"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 3)
			feed := currentCTFeed()
			feed.pushDestroy(testFlowEvent(t, 1000, 1000+3*8192))
			end := func(up, down uint64) {
				ev := testFlowEvent(t, 1200, up)
				ev.DnB = down
				feed.pushDestroy(ev)
			}
			key := testFlowEvent(t, 1200, 0).Key
			feed.pushNew(key, time.Now())
			next := at.Add(30 * time.Second)
			tick := func(up, down int) {
				next = next.Add(10 * time.Second)
				usageFeed620(t, dir, s, next, generationRow(up, down))
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
			}
			want, seconds := uint64(3*8192+9017+24570), uint32(50)
			switch mode {
			case "on_time", "late_pair":
				tick(9000, 0)
				for j := 0; j < 3; j++ {
					if mode == "on_time" && j == 0 || mode == "late_pair" && j == 2 {
						feed.pushNew(key, time.Now())
						end(9017, 0)
					}
					// 9017 低于 24567，后两个 1B 的窗口不可能含旧流尾段。
					tick(24567+j, 0)
				}
				end(24570, 0)
			case "after_close":
				tick(9000, 1000)
				tick(18000, 2000)
				feed.pushNew(key, time.Now())
				end(9080, 1064)
				tick(0, 0)
				end(18080, 2064)
				want = 3*8192 + 10144 + 20144
			default:
				tick(9000, 1000)
				started := time.Now()
				tick(9020, 1010)
				// B 的 NEW 早于 B 的快照，与 C 的 NEW 同批才入队。
				feed.pushNew(key, started)
				end(9080, 1064)
				if mode == "late_new" {
					end(9100, 1074)
				}
				feed.pushNew(key, time.Now())
				tick(12000, 2000)
				if mode == "late_both" {
					end(9100, 1074)
					tick(0, 0)
				}
				end(12080, 2064)
				want, seconds = 3*8192+10144+10174+14144, 60
			}
			tick(0, 0)
			tick(0, 0)
			s.finishAppUsage(next.Add(time.Second))
			got, sec := testFlowHour(t, dir, at)
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatal(err)
			}
			limit := testFlowLimit(t, s)
			dns := testFlowDNS(dir)
			alert := strings.Contains(readFileStr(filepath.Join(dir, "run/alerts.jsonl")), "app_time_exhausted")
			block := seconds >= 60
			if got != want || sec != seconds || limit["used_sec"] != float64(seconds) || limit["exhausted"] != block || dns != block || alert != block || len(day.EventLoss) > 0 {
				t.Fatalf("应计 %d B、%d 秒，实际 %d B、%d 秒，限时 %v，DNS 封锁 %v，告警 %v，缺口 %v", want, seconds, got, sec, limit, dns, alert, day.EventLoss)
			}
		})
	}
}

// 第二个读数也不超过第一条终值。缺少前一轮的建连证据时，
// 它既可能是独立新行，也可能是旧流多了 30 B，下一代未经过读表。
// 两种情况的终值相同，只能确认 50 秒，不得提前执行一分钟限时。
func TestUsageGenerationTimeGap(t *testing.T) {
	for _, mode := range []string{"late_all", "late_next", "no_new", "no_new_late_end"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 3)
			feed := currentCTFeed()
			feed.pushDestroy(testFlowEvent(t, 1000, 1000+3*8192))
			key := testFlowEvent(t, 1200, 0).Key
			start := func() { feed.pushNew(key, time.Now()) }
			end := func(u, d uint64) { ev := testFlowEvent(t, 1200, u); ev.DnB = d; feed.pushDestroy(ev) }
			next := at.Add(30 * time.Second)
			tick := func(u, d int) {
				next = next.Add(10 * time.Second)
				usageFeed620(t, dir, s, next, generationRow(u, d))
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
				if testFlowDNS(dir) {
					t.Fatal("未确认第六个有效区间就提前封锁")
				}
			}
			if mode == "late_next" {
				start()
			}
			tick(9000, 1000)
			if mode == "late_all" {
				start()
			}
			tick(9020, 1010)
			if !strings.HasPrefix(mode, "no_new") {
				start()
			}
			end(9080, 1064)
			if mode != "no_new_late_end" {
				end(9100, 1074)
			}
			tick(12000, 2000)
			if !strings.HasPrefix(mode, "no_new") {
				start()
			}
			if mode == "no_new_late_end" {
				end(9100, 1074)
				tick(0, 0)
			}
			end(12080, 2064)
			tick(0, 0)
			tick(0, 0)
			s.finishAppUsage(next.Add(time.Second))
			s.finishAppUsage(next.Add(2 * time.Second))
			got, sec := testFlowHour(t, dir, at)
			day, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || day == nil {
				t.Fatal(err)
			}
			if got != 59038 || sec != 50 || len(day.EventLoss) != 1 || strings.Contains(readFileStr(filepath.Join(dir, "run/alerts.jsonl")), "app_time_exhausted") {
				t.Fatalf("应计 59038 B、至少 50 秒且限时不触发，实际 %d B、%d 秒，缺口 %v", got, sec, day.EventLoss)
			}
			gap := day.EventLoss[0]
			if gap.TimeMAC != period620Dev || gap.Start != at.Unix()+40 || gap.End != at.Unix()+50 || gap.Count != 1 {
				t.Fatalf("缺口应只覆盖第二次采样 %v", gap)
			}
			resetAppTimeGlobals(t)
			l := testFlowLimit(t, s)
			if l["usage_available"] != false || l["usage_lower_bound"] != true || l["used_sec"] != float64(50) || l["exhausted"] != false {
				t.Fatalf("限时应只显示已确认的 50 秒 %v", l)
			}
			dur := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
			bytes := period620Get(t, s, "app_usage?days=1&mac="+period620Dev)
			other := period620Get(t, s, "app_time?days=1&mac="+period620Old)
			if dur["history_status"] != "partial" || dur["events_lost"] != true || bytes["history_status"] != "available" || bytes["events_lost"] != false || other["events_lost"] != false {
				t.Fatalf("缺口仅适用于本设备时长，时长 %v，流量 %v，其它设备 %v", dur["history_status"], bytes["history_status"], other["history_status"])
			}
		})
	}
}

func TestUsageGenerationBoundaries(t *testing.T) {
	for _, mode := range []string{"handoff", "after_handoff", "expired"} {
		t.Run(mode, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			feed := currentCTFeed()
			end := testFlowEvent(t, 1200, 9017)
			feed.pushNew(end.Key, time.Now())
			usageFeed620(t, dir, s, at.Add(10*time.Second), generationRow(9000, 0))
			count := 4
			if mode == "expired" {
				count = 17
			}
			for i := 0; i < count; i++ {
				if mode == "handoff" && i == count-1 || mode == "after_handoff" && i == count-2 {
					usageDeviceFile(t, dir, period620Old)
				}
				if i == count-1 {
					feed.pushNew(end.Key, time.Now())
					feed.pushDestroy(end)
				}
				usageFeed620(t, dir, s, at.Add(time.Duration(i+2)*10*time.Second), generationRow(24567+i, 0))
			}
			feed.pushDestroy(testFlowEvent(t, 1200, uint64(24567+count)))
			next := at.Add(time.Duration(count+2) * 10 * time.Second)
			usageFeed620(t, dir, s, next, "")
			s.finishAppUsage(next.Add(time.Second))
			date := at.Format("20060102")
			d, err := readAppUsageDay(dir, date)
			if err != nil || d == nil {
				t.Fatal(err)
			}
			first := testFlowStoredBytes(t, dir, date, period620Dev)
			other := testFlowStoredBytes(t, dir, date, period620Old)
			_, sec := testFlowHour(t, dir, at)
			expectedOld, expectedOther := uint64(24569), uint64(1)
			if mode == "after_handoff" {
				expectedOld, expectedOther = 24568, 2
			}
			if mode == "expired" {
				expectedOld, expectedOther = 9017+24567+17, 0
			}
			if first != expectedOld || other != expectedOther || sec != 20 || len(d.EventLoss) != 1 {
				t.Fatalf("前后设备应计 %d/%d B、20 秒及一处缺口，实际 %d/%d B、%d 秒，缺口 %v", expectedOld, expectedOther, first, other, sec, d.EventLoss)
			}
		})
	}
}

// 同一设备的另一个端口会改变本轮判定。两种换代解释都已活跃或
// 都未活跃时，限时读数完整。只有一种解释能过阈值时，才保留缺口。
func TestUsageParallelGenerationTime(t *testing.T) {
	for _, tc := range []struct {
		name                string
		first, delta, extra int
		seconds             uint32
		gap                 bool
	}{
		{"single", 9000, 20, 0, 20, true},
		{"already_active", 9000, 20, 8192, 30, false},
		{"exact_threshold", 9000, 20, 8172, 30, false},
		{"steady", 9000, 0, 8192, 30, false},
		{"below_threshold", 3000, 20, 0, 10, false},
		{"combined_uncertain", 3000, 20, 6200, 10, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			feed := currentCTFeed()
			end := func(n int) { feed.pushDestroy(testFlowEvent(t, 1200, uint64(n))) }
			for i, up := range []int{tc.first, tc.first + tc.delta, 12000, 0, 0} {
				switch i {
				case 2:
					end(tc.first + 80)
					end(tc.first + 100)
				case 3:
					end(12080)
				}
				line := generationRow(up, 0)
				if i > 0 && tc.extra > 0 {
					line += usageCT620(usageTarget, 2000, tc.extra)
				}
				usageFeed620(t, dir, s, at.Add(time.Duration(i+1)*10*time.Second), line)
			}
			if err := s.finishAppUsage(at.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			n, seconds := testFlowHour(t, dir, at)
			resetAppTimeGlobals(t)
			limit := testFlowLimit(t, s)
			dur := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
			bytes := period620Get(t, s, "app_usage?days=1&mac="+period620Dev)
			want := uint64(tc.first*2 + 180 + 12080 + tc.extra)
			if n != want || seconds != tc.seconds || limit["used_sec"] != float64(tc.seconds) || limit["usage_available"] != !tc.gap || dur["events_lost"] != tc.gap || bytes["events_lost"] != false {
				t.Errorf("应计 %d B、%d 秒，时长缺口 %v，实际 %d B、%d 秒，时长缺口 %v，流量缺口 %v，限时 %v", want, tc.seconds, tc.gap, n, seconds, dur["events_lost"], bytes["events_lost"], limit)
			}
		})
	}
}

// 换代尚无终值。等到尾段自然过期或主动停止，缺口都归原读数所在日。
func TestUsageGenerationExpiryDay(t *testing.T) {
	for _, mode := range []string{"stop", "expire"} {
		t.Run(mode, func(t *testing.T) {
			mono := fakeMono(t)
			edge := time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)
			at := edge.Add(-35 * time.Second)
			dir, s := testFlowDayFixture(t, at)
			currentCTFeed().pushNew(testFlowEvent(t, 1200, 0).Key, time.Now())
			for i := 1; i <= 16; i++ {
				*mono += 10 * time.Second
				up := 320
				if i == 1 {
					up = 10000
				}
				usageFeed620(t, dir, s, at.Add(time.Duration(i)*10*time.Second), generationRow(up, 0))
				if mode == "stop" && i == 4 {
					break
				}
			}
			for i := 0; i < 2; i++ {
				if err := s.finishAppUsage(edge.Add(3 * time.Minute)); err != nil {
					t.Fatal(err)
				}
			}
			old, err := readAppUsageDay(dir, at.Format("20060102"))
			if err != nil || old == nil {
				t.Fatal(err)
			}
			today, err := readAppUsageDay(dir, edge.Format("20060102"))
			if err != nil {
				t.Fatal(err)
			}
			var gaps []usageLoss
			if today != nil {
				gaps = today.EventLoss
			}
			n, sec := testFlowHour(t, dir, at)
			if n != 10000 || sec != 10 || len(old.EventLoss) != 1 || old.EventLoss[0].Count != 1 || old.EventLoss[0].End != at.Unix()+20 || len(gaps) != 0 {
				t.Errorf("应计前日 10000 B、10 秒及一处缺口，实际 %d B、%d 秒，前日 %v，次日 %v", n, sec, old.EventLoss, gaps)
			}
		})
	}
}

// 两条终值都迟于第二代离表，第一条同时覆盖两个读数。收到第二条
// 之前只结算确定的差分，收到后应补到原采样轮，不能激活空表。
func TestUsageGenerationLatePair(t *testing.T) {
	type receipt struct{ tick, bytes, down int }
	for _, tc := range []struct {
		name          string
		first, second int
		a, b          receipt
		want          uint64
		seconds       uint32
		timeGap       bool
	}{
		{"close_together", 9000, 9001, receipt{2, 9017, 0}, receipt{2, 9018, 0}, 50803, 50, false},
		{"close_split", 9000, 9001, receipt{2, 9017, 0}, receipt{3, 9018, 0}, 50803, 50, false},
		{"decreasing_together", 18000, 9000, receipt{2, 18017, 0}, receipt{2, 9017, 0}, 59802, 50, false},
		{"decreasing_split", 18000, 9000, receipt{2, 18017, 0}, receipt{3, 9017, 0}, 59802, 50, false},
		{"decreasing_missing", 18000, 9000, receipt{2, 18017, 0}, receipt{}, 59785, 50, false},
		{"close_missing", 9000, 9001, receipt{2, 9017, 0}, receipt{}, 41785, 50, false},
		{"large_old", 9000, 9001, receipt{3, 18017, 117}, receipt{4, 9018, 0}, 59920, 50, false},
		{"large_old_reversed", 9000, 9001, receipt{3, 9018, 0}, receipt{4, 18017, 117}, 59920, 50, false},
		{"large_new", 9000, 9001, receipt{3, 9017, 117}, receipt{4, 18018, 0}, 59920, 60, false},
		{"large_new_reversed", 9000, 9001, receipt{3, 18018, 0}, receipt{4, 9017, 117}, 59920, 60, false},
		{"ambiguous", 9000, 9001, receipt{3, 18017, 0}, receipt{4, 9018, 0}, 59803, 50, true},
		{"ambiguous_reversed", 9000, 9001, receipt{3, 9018, 0}, receipt{4, 18017, 0}, 59803, 50, true},
		{"ambiguous_same", 9000, 9001, receipt{2, 9018, 0}, receipt{2, 18017, 0}, 59803, 50, true},
		{"decreasing_reversed", 18000, 9000, receipt{3, 9017, 0}, receipt{4, 18017, 0}, 59802, 50, false},
		{"decreasing_after_blank", 18000, 9000, receipt{3, 18017, 0}, receipt{4, 9017, 0}, 59802, 50, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, s, at, _ := usageSessionFixture(t)
			period620Set(t, s)
			testFlowSeed(t, dir, s, at, 3)
			feed := currentCTFeed()
			key := testFlowEvent(t, 1200, 0).Key
			feed.pushDestroy(testFlowEvent(t, 1000, 1000+3*appActiveMinBytes))
			var inc []uint64
			for i, up := range []int{tc.first, tc.second, 0, 0, 0} {
				down := 0
				if i == 0 && tc.a.down+tc.b.down > 0 {
					down = 100
				}
				line := generationRow(up, down)
				if i > 0 {
					line += usageCT620(usageTarget, 2000, 8192)
				}
				if i < 2 {
					feed.pushNew(key, time.Now())
				}
				for _, r := range []receipt{tc.a, tc.b} {
					if r.tick == i && r.bytes > 0 {
						ev := testFlowEvent(t, 1200, uint64(r.bytes))
						ev.DnB = uint64(r.down)
						feed.pushDestroy(ev)
					}
				}
				inc = append(inc, usageFeed620(t, dir, s, at.Add(time.Duration(i+4)*10*time.Second), line))
				if tc.b.bytes == 0 && i == tc.a.tick && usageSum620(t, "douyin") != tc.want {
					t.Error("应立即按原应用结清可确认的差分")
				}
				s.appTimeEnforce(time.Now())
				s.connBlockRefresh()
			}
			if err := s.finishAppUsage(at.Add(90 * time.Second)); err != nil {
				t.Fatal(err)
			}
			n, seconds := testFlowHour(t, dir, at)
			limit := testFlowLimit(t, s)
			data := period620Get(t, s, "app_usage?days=1&mac="+period620Dev)
			dns := testFlowDNS(dir)
			alert := strings.Contains(readFileStr(filepath.Join(dir, "run/alerts.jsonl")), "app_time_exhausted")
			missing, block := tc.b.bytes == 0, tc.seconds >= 60
			dur := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
			if dur["events_lost"] != (tc.timeGap || missing) || !missing && limit["usage_available"] != !tc.timeGap {
				t.Errorf("时长缺口应为 %v，实际 %v，限时 %v", tc.timeGap || missing, dur["events_lost"], limit)
			}
			if n != tc.want || seconds != tc.seconds || limit["used_sec"] != float64(tc.seconds) || limit["exhausted"] != block || dns != block || alert != block || data["events_lost"] != missing {
				t.Fatalf("应计 %d B、%d 秒，缺口 %v，实际 %d B、%d 秒，增量 %v，限时 %v，DNS %v，告警 %v，缺口 %v", tc.want, tc.seconds, missing, n, seconds, inc, limit, dns, alert, data["events_lost"])
			}
		})
	}
}

// A、B 的第一条终值晚于 B 离表。C 使用同一端口，第二条终值可能
// 来自三代中的任一代。先记两个方向都能证明的部分，重复回执不得重收。
func TestUsageGenerationThird(t *testing.T) {
	for _, firstDown := range []int{700, 920} {
		for _, arrival := range []int{5, 6} {
			for _, end := range []int{0, 4020} {
				t.Run(fmt.Sprintf("down%d_tick%d_end%d", firstDown, arrival, end), func(t *testing.T) {
					dir, s, at, _ := usageSessionFixture(t)
					f := currentCTFeed()
					event := func(up, down int) ctDestroy {
						ev := testFlowEvent(t, 1200, uint64(up))
						ev.DnB = uint64(down)
						return ev
					}
					check := func(want [2]uint64) {
						t.Helper()
						d, err := readAppUsageDay(dir, at.Format("20060102"))
						if err != nil || d == nil {
							t.Fatal(err)
						}
						got := d.Hours[fmt.Sprint(at.Hour())][period620Dev+"|douyin"]
						if got != want {
							t.Errorf("已确认用量应为 %v，实际 %v，缺口 %v", want, got, d.EventLoss)
						}
					}
					floor := [2]uint64{27034, 1670}
					if firstDown == 920 {
						floor = [2]uint64{31044, 2000}
					}
					var replay ctDestroy
					for i, row := range [][2]int{{9000, firstDown}, {9001, 705}, {}, {4000, 100}, {4010, 110}, {}, {}, {}, {}} {
						if i == 0 || i == 1 || i == 3 {
							f.pushNew(event(0, 0).Key, time.Now())
						}
						if replay.Key != "" {
							f.pushDestroy(replay)
							replay = ctDestroy{}
						}
						switch i {
						case 2:
							replay = event(9017, firstDown+20)
						case arrival:
							replay = event(18017, 950)
						case 7:
							if end > 0 {
								replay = event(end, 122)
							}
						}
						if replay.Key != "" {
							f.pushDestroy(replay)
							f.pushDestroy(replay)
						}
						now := at.Add(time.Duration(i+1) * 10 * time.Second)
						usageFeed620(t, dir, s, now, generationRow(row[0], row[1]))
						if i == arrival {
							if err := s.appUsageFlush(now); err != nil {
								t.Fatal(err)
							}
							check(floor)
						}
					}
					for i := 0; i < 2; i++ {
						if err := s.finishAppUsage(at.Add(91 * time.Second)); err != nil {
							t.Fatal(err)
						}
					}
					if end > 0 {
						floor = [2]uint64{31054, uint64(firstDown + 1092)}
					}
					check(floor)
					data := period620Get(t, s, "app_usage?days=1&mac="+period620Dev)
					dur := period620Get(t, s, "app_time?days=1&mac="+period620Dev)
					if data["events_lost"] != (end == 0) || dur["events_lost"] != true {
						t.Errorf("流量与时长缺口判定错误 %v / %v", data["events_lost"], dur["events_lost"])
					}
				})
			}
		}
	}
}

// 变换午夜位置和两条兼容终值的接收顺序，日分布与缺口次数不变。
func TestUsageGenerationThirdDay(t *testing.T) {
	for _, before := range []int{25, 55} {
		for _, reverse := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d_reverse%v", before, reverse), func(t *testing.T) {
				mono := fakeMono(t)
				edge := time.Date(2028, 3, 1, 0, 0, 0, 0, time.UTC)
				at := edge.Add(-time.Duration(before) * time.Second)
				dir, s := testFlowDayFixture(t, at)
				feed := currentCTFeed()
				key := testFlowEvent(t, 1200, 0).Key
				for i, up := range []int{9000, 9001, 0, 4000, 4010, 0, 0, 0} {
					*mono += 10 * time.Second
					if i == 0 || i == 1 || i == 3 {
						feed.pushNew(key, time.Now())
					}
					if i == 2 {
						feed.pushDestroy(testFlowEvent(t, 1200, 9017))
					}
					if i == 5 || i == 6 {
						terminal := 9018
						if (i == 5) == reverse {
							terminal = 18017
						}
						feed.pushDestroy(testFlowEvent(t, 1200, uint64(terminal)))
					}
					usageFeed620(t, dir, s, at.Add(time.Duration(i+1)*10*time.Second), generationRow(up, 0))
				}
				if err := s.finishAppUsage(edge.Add(time.Minute)); err != nil {
					t.Fatal(err)
				}
				a, b := testFlowHour(t, dir, at)
				c, d := testFlowHour(t, dir, edge)
				want := uint64(18018)
				if before == 55 {
					want = 22045
				}
				if a != want || a+c != 36052 || b != 20 || d != 0 {
					t.Fatalf("前日应计 %d B、20 秒，次日 %d B、0 秒，实际 %d/%d B、%d/%d 秒", want, 36052-want, a, c, b, d)
				}
				for _, stamp := range []time.Time{at, edge} {
					day, err := readAppUsageDay(dir, stamp.Format("20060102"))
					if err != nil || day == nil {
						t.Fatal("缺少日表")
					}
					n := 0
					for _, g := range day.EventLoss {
						if g.TimeMAC == "" {
							n += int(g.Count)
						}
					}
					if n != 1 {
						t.Errorf("每个不确定窗口只应报告一次跨日流量缺口 %v", day.EventLoss)
					}
				}
			})
		}
	}
}
