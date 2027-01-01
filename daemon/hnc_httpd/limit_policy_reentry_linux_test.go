package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 14 日最后一分钟已确认 8 MiB，15 日再增加 1 MiB。改结算日只改变窗口，
// 缩短后不能用旧量限流，重新扩大后不能把旧量丢掉，重启和重读也不应重复结算。
func TestQuotaReentry(t *testing.T) {
	for _, mode := range []string{"counter", "natural", "natural_history_rotated", "midnight", "same_history", "rotated", "history", "history_rotated"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 12, 14, 23, 57, 0, 0, time.UTC))
			set := func(day int) {
				t.Helper()
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(day)}, r.now); !v.OK {
					t.Fatal(v)
				}
			}
			check := func(day int, rx, tx, today uint64) {
				t.Helper()
				_, q := hnc04View(t, r.c, tMAC)
				month, status := r.month(day)
				total := r.c.monthUsageLocked(billingPeriodStart(r.now, day))[tMAC]
				want, sum := rxTxPair{rx << 20, tx << 20}, (rx+tx)<<20
				if month != want || total != sum || q["used_month"] != sum || q["used_today"] != today<<20 || r.rules[tMAC].Blocked != (sum >= 7<<20) {
					t.Errorf("结算日 %d 应计月 %+v 日 %d MiB，月账 %+v %s，全局 %d，配额 %v，封锁 %t", day, want, today, month, status, total, q, r.rules[tMAC].Blocked)
				}
			}
			if mode == "natural" || mode == "natural_history_rotated" {
				set(15)
			} else {
				set(1)
			}
			r.quota(tMAC, "monthly_gb", "0.006")
			root := filepath.Join(r.dir, "data/dpi_history")
			old := filepath.Join(root, "stats.20261214.jsonl")
			history := mode != "counter" && mode != "natural" && mode != "midnight"
			onlyHistory := mode == "history" || mode == "history_rotated" || mode == "natural_history_rotated"
			rotated := mode == "rotated" || mode == "history_rotated" || mode == "natural_history_rotated"
			oldRow := usageRow620(r.now, tMAC, 6<<20, 2<<20)
			if history {
				writeFileT(t, old, oldRow)
			}
			sample := func(rx, tx int64) {
				if onlyHistory {
					rx, tx = 0, 0
				}
				r.sample(rx<<20, tx<<20)
			}
			sample(0, 0)
			sample(6, 2)
			sample(6, 2)
			if !r.rules[tMAC].Blocked {
				t.Fatal("初始 8 MiB 未触发月限")
			}
			if rotated {
				if err := os.Remove(old); err != nil {
					t.Fatal(err)
				}
			}
			set(15)
			if history {
				writeFileT(t, filepath.Join(root, "stats.20261215.jsonl"), usageRow620(r.now, tMAC, 0, 1<<20))
			}
			if mode == "midnight" {
				sample(6, 3)
				check(15, 0, 1, 1)
			} else {
				sample(6, 2)
				if !history {
					check(15, 0, 0, 0)
				}
			}
			sample(6, 3)
			check(15, 0, 1, 1)
			r.newCtl()
			set(1)
			cold, _ := r.month(1)
			if cold != (rxTxPair{6 << 20, 3 << 20}) {
				t.Errorf("切回后冷读应为 6/3 MiB，实际 %+v", cold)
			}
			sample(6, 3)
			check(1, 6, 3, 1)
			// 旧文件恢复后，不能把同一笔已结历史重复计入。
			if rotated {
				writeFileT(t, old, oldRow)
			}
			r.newCtl()
			sample(6, 3)
			check(1, 6, 3, 1)
			set(15)
			sample(6, 3)
			check(15, 0, 1, 1)
			set(1)
			sample(6, 3)
			check(1, 6, 3, 1)
			r.jump(time.Date(2027, 1, 1, 0, 1, 0, 0, time.UTC).Sub(r.now))
			sample(6, 3)
			check(1, 0, 0, 0)
		})
	}
}

// 向西换区使本地日首提前。月分段中只有起点落在本日内的才可补入日账。
func TestQuotaReentryWest(t *testing.T) {
	for _, mode := range []string{"hot", "restart", "history", "outside", "uncertain", "future"} {
		t.Run(mode, func(t *testing.T) {
			east := time.FixedZone("east", 8*3600)
			start := time.Date(2026, 12, 14, 23, 57, 0, 0, east)
			r := quotaLabStart(t, start)
			r.quota(tMAC, "daily_gb", "0.006")
			if mode == "outside" || mode == "uncertain" {
				// UTC 日界前已有读数。中间缺少样本时不能按两次读数之间的时长摊分。
				r.now = start.Add(-17 * time.Hour)
				r.sample(0, 0)
				if mode == "outside" {
					r.sample(6<<20, 2<<20)
				}
				r.jump(start.Sub(r.now))
			} else {
				r.sample(0, 0)
			}
			at := r.now
			r.sample(6<<20, 2<<20)
			r.jump(time.Date(2026, 12, 15, 0, 0, 0, 0, east).Sub(r.now))
			r.sample(6<<20, 2<<20)
			last := r.now
			r.sample(6<<20, 3<<20)
			if mode == "history" {
				writeFileT(t, filepath.Join(r.dir, "data/dpi_history/stats.20261214.jsonl"), usageRow620(at, tMAC, 6<<20, 2<<20)+usageRow620(last, tMAC, 0, 1<<20))
			}
			r.checkpoint()
			if mode != "hot" {
				r.newCtl()
			}
			want := uint64(9 << 20)
			if mode == "outside" || mode == "uncertain" {
				want = 1 << 20
			}
			if mode == "future" {
				old := clockAutoTime
				clockAutoTime = func() (bool, bool) { return true, true }
				t.Cleanup(func() { clockAutoTime = old })
				r.now = r.now.Add(-48 * time.Hour)
				want = 0
			} else {
				r.now = r.now.UTC()
			}
			for i := 0; i < 2; i++ {
				r.sample(6<<20, 3<<20)
				_, q := hnc04View(t, r.c, tMAC)
				month, _ := r.month(1)
				if q["used_today"] != want || q["used_month"] != uint64(9<<20) || month != (rxTxPair{6 << 20, 3 << 20}) || r.rules[tMAC].Blocked != (want > 6<<20) {
					t.Fatalf("第 %d 次日账应为 %d 字节，月账 %+v，配额 %v，封锁 %t", i+1, want, month, q, r.rules[tMAC].Blocked)
				}
				r.newCtl()
			}
			if mode == "future" {
				return
			}
			r.now = r.now.In(east)
			r.sample(6<<20, 4<<20)
			_, q := hnc04View(t, r.c, tMAC)
			if q["used_today"] != uint64(2<<20) || q["used_month"] != uint64(10<<20) || r.rules[tMAC].Blocked {
				t.Fatalf("返回东八区后仅计当日 2 MiB，实际 %v", q)
			}
		})
	}
}

// 新日计费时原始记录仍在，切换时区前发生轮转。持久化的月历史有完整首末时间。
func TestQuotaReentryWestDPI(t *testing.T) {
	east := time.FixedZone("east", 8*3600)
	r := quotaLabStart(t, time.Date(2026, 12, 14, 23, 57, 0, 0, east))
	r.quota(tMAC, "daily_gb", "0.006")
	path := filepath.Join(r.dir, "data/dpi_history/stats.20261214.jsonl")
	old := usageRow620(r.now, tMAC, 6<<20, 2<<20)
	writeFileT(t, path, old)
	r.sample(0, 0)
	r.sample(0, 0)
	r.sample(0, 0)
	writeFileT(t, path, old+usageRow620(r.now, tMAC, 0, 1<<20))
	r.sample(0, 0)
	_, q := hnc04View(t, r.c, tMAC)
	if q["used_today"] != uint64(1<<20) || q["used_month"] != uint64(9<<20) || r.rules[tMAC].Blocked {
		t.Fatalf("跨日后日账应为 1 MiB，月账 9 MiB，实际 %v", q)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.checkpoint()
	r.newCtl()
	r.now = r.now.UTC()
	r.sample(0, 0)
	_, q = hnc04View(t, r.c, tMAC)
	if q["used_today"] != uint64(9<<20) || q["used_month"] != uint64(9<<20) || !r.rules[tMAC].Blocked {
		t.Fatalf("向西换区后已核实的历史均在日内，实际 %v", q)
	}
}

// 完整采样应在重算后恢复健康。起点不明或缺了结算日首笔时只能报告下限。
func TestQuotaReentryCoverage(t *testing.T) {
	for _, mode := range []string{"complete", "idle", "missing", "late"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
			if mode == "late" {
				start = start.Add(time.Hour)
			}
			r := quotaLabStart(t, start)
			r.quota(tMAC, "monthly_gb", "0.006")
			r.sample(0, 0)
			r.sample(8<<20, 0)
			if mode != "missing" {
				r.jump(time.Date(2026, 12, 14, 23, 59, 0, 0, time.UTC).Sub(r.now))
				r.sample(8<<20, 0)
			} else {
				r.jump(time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC).Sub(r.now))
			}
			var at int64 = 8
			if mode == "missing" {
				at++
			}
			r.sample(at<<20, 0)
			if mode == "idle" {
				r.sample(at<<20, 0)
				r.sample(at<<20, 0)
			}
			r.sample((at+1)<<20, 0)
			r.checkpoint()
			for _, day := range []int{15, 1, 15, 1} {
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(day)}, r.now); !v.OK {
					t.Fatal(v)
				}
				r.newCtl()
				r.sample((at+1)<<20, 0)
				_, q := hnc04View(t, r.c, tMAC)
				_, status := r.month(day)
				healthy := mode == "complete" || mode == "idle" || mode == "late" && day == 15 || mode == "missing" && day == 1
				if (q["history_status"] == "ok") != healthy || (status == "ok") != healthy {
					t.Errorf("结算日 %d 应核实=%t，月账状态 %s，配额 %v", day, healthy, status, q)
				}
			}
		})
	}
}

// 旧状态可以没有末笔时间。已声明的分段、时间区间和总量必须可核验。
func TestQuotaReentryState(t *testing.T) {
	const day int64 = 1797206400
	old := usageAcc{MonthKey: "2026-12-15", DayKey: "2026-12-15", MonthBytes: 7, MonthRx: 7, MonthWindow: counterWindow{First: day}, Evidence: &monthEvidence{Segments: []counterSegment{{First: day, RX: 7}}}, HistMonthRx: 8, HistMonthStart: day}
	archived := &monthEvidence{Segments: []counterSegment{{First: day, Last: day + 2, RX: 8}}}
	for _, mode := range []string{"legacy", "valid", "inverted", "overlap", "overflow", "oversize", "future", "history_overflow", "bad_segment"} {
		t.Run(mode, func(t *testing.T) {
			u := old
			valid := false
			if mode != "legacy" {
				u.HistEarlier = archived
				u.HistMonthStart = day + 3
				u.HistMonthLast = day + 4
			}
			switch mode {
			case "legacy", "valid", "future":
				valid = true
			case "inverted":
				u.HistMonthLast = day + 1
			case "overlap":
				u.HistEarlier = &monthEvidence{Segments: []counterSegment{{First: day, Last: day + 3, RX: 8}, {First: day + 3, Last: day + 5, TX: 1}}}
			case "overflow":
				u.ClosedMonth = &monthEvidence{Segments: []counterSegment{{First: day, Last: day + 1, RX: ^uint64(0), TX: 1}}}
			case "history_overflow":
				u.HistEarlier = &monthEvidence{Segments: []counterSegment{{First: day, Last: day + 1, RX: ^uint64(0)}, {First: day + 2, Last: day + 2, TX: 1}}}
			case "bad_segment":
				u.ClosedMonth = &monthEvidence{Segments: []counterSegment{{First: day + 1, Last: day, RX: 7}}}
			case "oversize":
				u.ClosedMonth = &monthEvidence{}
				for i := int64(0); i <= maxMonthSegments; i++ {
					u.ClosedMonth.Segments = append(u.ClosedMonth.Segments, counterSegment{First: day + i, RX: 1})
				}
			}
			s := ctlStateFile{Devices: map[string]*ctlDevState{tMAC: {Usage: u}}}
			raw, err := json.Marshal(s)
			if err != nil {
				t.Fatal(err)
			}
			sf, err := decodePolicyState(raw)
			if (err == nil) != valid {
				t.Fatalf("加载状态应为 %t，实际 %v", valid, err)
			}
			if !valid {
				return
			}
			u = sf.Devices[tMAC].Usage
			if mode == "future" {
				then := time.Date(2026, 10, 14, 0, 0, 0, 0, time.UTC)
				u.rollover(then.Format(time.DateOnly), "2026-10-01", then, billingPeriodStart(then, 1).Unix())
				if amount := u.historyAt(billingPeriodStart(then, 1).Unix(), 0); amount != (rxTxPair{}) {
					t.Fatalf("校时回退不能采用未来的历史分段 %+v", amount)
				}
			}
		})
	}
}

// 经常出现零点前 12 秒、零点后 5 秒各一次采样。先后改结算日必须一致。
// 上一轮太早、换时区后原日界不同或设备换址时不能补出同样的边界。
func TestQuotaReentryMorning(t *testing.T) {
	for _, mode := range []string{"before", "after", "idle", "missing", "shift", "owner"} {
		t.Run(mode, func(t *testing.T) {
			at := time.Date(2028, 1, 15, 0, 0, 0, 0, time.UTC)
			start := at.Add(-132 * time.Second)
			if mode == "shift" {
				start = start.In(time.FixedZone("west", -8*3600))
			}
			r := quotaLabStart(t, start)
			r.quota(tMAC, "monthly_gb", "0.00099")
			set := func() {
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": "15"}, r.now); !v.OK {
					t.Fatal(v)
				}
			}
			const morning = 23441
			feed := func(n int64) {
				countAt630(t, r.ctlFixture, r.now, n, 0)
				r.c.tick(r.now)
			}
			feed(0)
			r.jump(time.Minute)
			feed(8 << 20)
			if mode != "missing" {
				r.jump(time.Minute)
				feed(8 << 20)
			}
			if mode == "before" {
				set()
			}
			r.checkpoint()
			r.newCtl()
			r.jump(at.Add(5 * time.Second).Sub(r.now))
			r.now = r.now.UTC()
			extra := int64(morning)
			if mode == "idle" {
				extra = 0
			}
			// 实际读数归到不同 IP 时，差分只能重新建基线。
			next := func(rx int64) {
				if mode == "owner" {
					r.snapshotWithStep(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.11","online":true,"last_seen":%d,"rx_bytes":%d,"tx_bytes":0,"stats_families":[%d,0,0,0]}}`, tMAC, r.now.Unix(), rx, rx), true, time.Second)
				} else {
					feed(rx)
				}
			}
			next(8<<20 + extra)
			r.jump(time.Minute)
			next(9<<20 + extra)
			r.checkpoint()
			r.newCtl()
			set()
			cold, _ := r.month(15)
			r.c.tick(r.now)
			hot, status := r.month(15)
			_, q := hnc04View(t, r.c, tMAC)
			confirmed := mode == "before" || mode == "after" || mode == "idle"
			want := uint64(1 << 20)
			if confirmed {
				want += uint64(extra)
			}
			if cold != (rxTxPair{RX: want}) || hot != cold || q["used_month"] != want || (q["history_status"] == "ok") != confirmed || (status == "ok") != confirmed || r.rules[tMAC].Blocked != (want > 1<<20) {
				t.Fatalf("月账要 %d 字节，冷读 %+v 热读 %+v %s，配额 %v，封锁 %t", want, cold, hot, status, q, r.rules[tMAC].Blocked)
			}
		})
	}
}
