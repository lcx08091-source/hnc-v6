package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 测试中只动临时快照的文件时间，驱动真实控制器，动作仍由 ctlFixture 接管。
func countAt630(t *testing.T, f *ctlFixture, at time.Time, rx, tx int64) {
	t.Helper()
	p := filepath.Join(f.dir, "data", "devices.json")
	// 夹具确认两方向均来自同一 IPv4 链，复位后当前值有明确来源。
	writeFileT(t, p, fmt.Sprintf(`{"%s":{"ip":"192.168.43.10","online":true,"last_seen":%d,"rx_bytes":%d,"tx_bytes":%d,"stats_families":[%d,%d,0,0]}}`, tMAC, at.Unix(), rx, tx, rx, tx))
	if err := os.Chtimes(p, at, at); err != nil {
		t.Fatal(err)
	}
}

// UTC+8 月初首小时的量在 UTC 月初之前。仅靠日期标签会把它再次
// 计入新窗口。测试同时覆盖重新切回原时区、方向保持和正常跟进。
func TestPolicy630FirewallWindow(t *testing.T) {
	for _, period := range []string{"daily", "monthly"} {
		for _, mode := range []string{"warm", "restart", "no_history", "inside"} {
			t.Run(period+"/"+mode, func(t *testing.T) {
				mono := fakeMono(t)
				f := newFixture(t)
				now := time.Date(2026, 6, 1, 1, 0, 0, 0, tzCST)
				if mode == "inside" {
					now = now.Add(8 * time.Hour)
				}
				step := func(d time.Duration) { now = now.Add(d); *mono += d }
				sample := func(rx, tx int64) { countAt630(t, f, now, rx, tx); f.c.tick(now) }
				sample(0, 0)
				step(time.Minute)
				sample(1200000000, 300000000)
				step(10 * time.Hour)
				sample(1200000000, 300000000)
				if err := f.c.saveStateLocked(now, true); err != nil {
					t.Fatal(err)
				}
				if mode != "warm" {
					f.newCtl()
				}
				step(time.Minute)
				now = now.UTC()
				if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, period + "_gb": "1", "action": "block"}); !r.OK {
					t.Fatal(r)
				}
				if mode != "no_history" {
					writeFileT(t, filepath.Join(f.dir, "data/dpi_history/stats.20260601.jsonl"), usageRow620(now, tMAC, 20, 2))
				}
				s := &server{hncDir: f.dir, limitCtl: f.c}
				view := func() map[string]any { return s.usageMonthSnapshot(t.Context(), now, billingPeriodStart(now, 1), 1) }
				cold := view()
				if mode == "no_history" {
					if cold["history_reason"] != unverifiedPeriod || cold["available"] != false {
						t.Fatalf("冷读混入旧账 %+v", cold)
					}
				} else {
					want := rxTxPair{20, 2}
					if mode == "inside" {
						want = rxTxPair{1200000000, 300000000}
					}
					if got := cold["devices"].(map[string]rxTxPair)[tMAC]; got != want {
						t.Fatalf("冷读 %+v，应为 %+v", cold, want)
					}
				}
				sample(1200000020, 300000010)
				check := func(want rxTxPair, blocked bool) {
					t.Helper()
					_, q := hnc04View(t, f.c, tMAC)
					total := want.RX + want.TX
					ms := billingPeriodStart(now, 1)
					out := view()
					if f.rules[tMAC].Blocked != blocked || q["used_today"] != total || q["used_month"] != total ||
						f.c.monthUsageLocked(ms)[tMAC] != total || out["devices"].(map[string]rxTxPair)[tMAC] != want {
						t.Fatalf("预期 %+v，封锁 %v，实际 %+v %+v", want, blocked, q, out)
					}
				}
				if mode == "inside" {
					check(rxTxPair{1200000020, 300000010}, true)
					return
				}
				check(rxTxPair{20, 10}, false)
				if f.alerts() != 0 {
					t.Fatal("窗外旧量触发了新告警")
				}
				step(time.Minute)
				sample(1200000030, 300000015)
				check(rxTxPair{30, 15}, false)
				if err := f.c.saveStateLocked(now, true); err != nil {
					t.Fatal(err)
				}
				f.newCtl()
				s.limitCtl = f.c
				step(time.Minute)
				now = now.In(tzCST)
				sample(1200000035, 300000020)
				check(rxTxPair{1200000035, 300000020}, true)
				if f.alerts() != 1 {
					t.Fatal("切回原窗口未按完整累计执行")
				}
			})
		}
	}
}

func TestPolicy630RollbackAcrossMidnight(t *testing.T) {
	mono := fakeMono(t)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	f, _ := quotaInput620(t, start)
	countAt630(t, f, start, 0, 0)
	f.c.tick(start)
	*mono += time.Minute
	countAt630(t, f, start.Add(time.Minute), 1500000000, 0)
	f.tickExpect(start.Add(time.Minute), 1, "先确认月初已超额")
	*mono += time.Minute
	f.tickExpect(start.Add(-time.Minute), 0, "跨午夜的小幅回拨不能清空本月")
	*mono += 3 * time.Minute
	countAt630(t, f, start.Add(2*time.Minute), 1500000015, 0)
	f.tickExpect(start.Add(2*time.Minute), 0, "时间恢复后继续记账")
	if !f.rules[tMAC].Blocked || f.alerts() != 1 || f.c.st.Devices[tMAC].Usage.MonthBytes != 1500000015 {
		t.Fatalf("同一账期丢失或重复记账 %+v", f.c.st.Devices[tMAC])
	}
}

func TestPolicy630CounterEvidence(t *testing.T) {
	f := newFixture(t)
	now := time.Date(2026, 12, 1, 3, 0, 0, 0, time.UTC)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	countAt630(t, f, now, 2000000000, 0)
	f.c.tick(now)
	next := now.Add(time.Minute)
	countAt630(t, f, next, 2000000005, 0)
	f.c.tick(next)
	if err := f.c.saveStateLocked(next, true); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	countAt630(t, f, now, 2000000000, 0)
	f.tickExpect(next.Add(time.Minute), 0, "旧快照不可解释为复位")
	countAt630(t, f, next.Add(24*time.Hour), 4000000000, 0)
	f.tickExpect(next.Add(2*time.Minute), 0, "未来观测不计费")
	path := filepath.Join(f.dir, "data/devices.json")
	writeFileT(t, path, `{"aa:bb:cc:dd:ee:01":{"rx_bytes":4000000000,"tx_bytes":0},"AA:BB:CC:DD:EE:01":{"rx_bytes":4100000000,"tx_bytes":0}}`)
	f.tickExpect(next.Add(3*time.Minute), 0, "同一地址冲突不按遍历顺序结算")
	next = next.Add(4 * time.Minute)
	countAt630(t, f, next, 2000000015, 0)
	f.c.tick(next)
	if got := f.c.st.Devices[tMAC].Usage.DayBytes; got != 15 {
		t.Fatalf("恢复后应为 15，实际 %d", got)
	}
	next = next.Add(time.Minute)
	countAt630(t, f, next, 1500000000, 0)
	f.tickExpect(next, 1, "真实计数器复位仍按新增计费")
}

func TestPolicy630HistoryEvidence(t *testing.T) {
	for _, tc := range []struct {
		fields string
		valid  bool
	}{
		{"", false}, {`,"rx":null,"tx":null`, false}, {`,"rx":null,"tx":800`, false},
		{`,"rx":1500000000,"tx":null`, false}, {`,"rx":0,"tx":0`, true}, {`,"rx":20`, true}, {`,"tx":10`, true},
	} {
		t.Run(tc.fields, func(t *testing.T) {
			f, now, path := zoneUsage620(t, "monthly")
			now = now.UTC().Add(time.Minute)
			writeFileT(t, path, fmt.Sprintf(`{"t":%d,"mac":"%s"%s}`+"\n", now.Unix(), tMAC, tc.fields))
			f.newCtl()
			f.c.tick(now)
			_, q := hnc04View(t, f.c, tMAC)
			if f.rules[tMAC].Blocked == tc.valid || !tc.valid && (q["history_reason"] != "invalid_row" || q["preserved"] != true) {
				t.Fatalf("历史字段 %q 未正确区分实测零和缺失 %+v", tc.fields, q)
			}
		})
	}
}

func TestPolicy630BillingEvidence(t *testing.T) {
	for _, file := range []string{billingPhone, billingRules} {
		t.Run(file, func(t *testing.T) {
			f := newFixture(t)
			p := filepath.Join(f.dir, "data", file)
			writeFileT(t, p, `{"billing_day":15,"devices":{},"blacklist":[]}`)
			f.c.tick(at(28, 21, 50))
			if f.c.readBillingDay() != 15 {
				t.Fatal("未记录原计费日")
			}
			for _, bad := range []string{`{}`, `{"billing_day":15,"billing_day":1}`} {
				writeFileT(t, p, bad)
				f.newCtl()
				f.c.tick(at(28, 21, 51))
				if f.c.readBillingDay() != 0 || f.c.viewIssue == "" {
					t.Fatalf("错误账期被接受 %s", bad)
				}
			}
			writeFileT(t, p, `{"billing_day":1,"devices":{},"blacklist":[]}`)
			f.c.tick(at(28, 21, 52))
			if f.c.readBillingDay() != 1 || f.c.viewIssue != "" {
				t.Fatal("明确重设计费日未恢复")
			}
		})
	}
}

func TestPolicy630InvalidSavedCountersAndWindows(t *testing.T) {
	for _, usage := range []string{`"prev_rx":-1`, `"prev_tx":-2`, `"day_bytes":0,"day_bytes":1500000000`, `"hist_month_tx":18446744073709551615,"hist_month_rx":1`} {
		if _, err := decodePolicyState([]byte(`{"devices":{"` + tMAC + `":{"usage":{` + usage + `}}}}`)); err == nil {
			t.Fatalf("异常账本未被识别 %s", usage)
		}
	}
	for _, fields := range []string{`"days":[null]`, `"days":null`, `"down_mbps":null`, `"block":false,"BLOCK":true`} {
		if _, err := parseWindows(`[{"start":"00:00","end":"00:00",` + fields + `}]`); err == nil {
			t.Fatalf("异常时段输入被采用 %s", fields)
		}
	}
}

func TestPolicy630MergeWindows(t *testing.T) {
	day := "2026-06-01"
	start := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC).Unix()
	before := counterWindow{First: start - 3600}
	after := counterWindow{First: start + 3600}
	makeDev := func(w counterWindow, rx, tx uint64) *ctlDevState {
		return &ctlDevState{Usage: usageAcc{
			DayKey: day, MonthKey: day, DayBytes: rx + tx, MonthBytes: rx + tx, MonthRx: rx, MonthTx: tx, DayWindow: w, MonthWindow: w,
		}}
	}
	for _, reverse := range []bool{true, false} {
		a, b := makeDev(before, 1200000000, 300000000), makeDev(after, 20, 10)
		if reverse {
			a, b = b, a
		}
		original := a.Usage
		tr := mergeCtlUsageWithTransfer(a, b)
		if amount, pair, _ := a.Usage.monthAt(start); amount != 30 || pair != (rxTxPair{20, 10}) || a.Usage.dayAt(start) != 30 {
			t.Fatalf("合并混入旧区间，反向=%t，%+v", reverse, a.Usage)
		}
		if amount, _, _ := a.Usage.monthAt(start - 7200); amount != 1500000030 || a.Usage.dayAt(start-7200) != amount {
			t.Fatal("切回后合计丢失")
		}
		archive := macMergeArchive{MergedAt: start + 4000, UsageTransferred: tr}
		archive.ToBefore.CtlState = &ctlDevState{Usage: original}
		raw, err := json.Marshal(archive)
		if err != nil {
			t.Fatal(err)
		}
		var reloaded macMergeArchive
		if err := json.Unmarshal(raw, &reloaded); err != nil {
			t.Fatal(err)
		}
		withNew := *a
		withNew.Usage.DayBytes += 100
		withNew.Usage.MonthBytes += 100
		withNew.Usage.MonthRx += 100
		revertCtlUsageTransfer(&withNew, reloaded.UsageTransferred, &reloaded)
		want := original.dayAt(start) + 100
		if total, _, _ := withNew.Usage.monthAt(start); total != want || withNew.Usage.dayAt(start) != want {
			t.Fatalf("拆分丢失合并后的新增量 %+v", withNew.Usage)
		}
		revertCtlUsageTransfer(a, reloaded.UsageTransferred, &reloaded)
		if a.Usage != original {
			t.Fatalf("跨重启拆分未完整还原 %+v，期望 %+v", a.Usage, original)
		}
	}
}

// 只有一份旧区间的基线，下一次读到计数时已经在新时区。
// 横跨新日界的累计不能证明全部流量属于新窗口。
func TestPolicy630FirstDeltaInShorterWindow(t *testing.T) {
	mono := fakeMono(t)
	f := newFixture(t)
	now := time.Date(2026, 6, 1, 1, 0, 0, 0, tzCST)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "monthly_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	countAt630(t, f, now, 0, 0)
	f.c.tick(now)
	now = now.Add(10 * time.Hour).UTC()
	*mono += 10 * time.Hour
	// 先刷新新时区的历史，再收到跨区间的计数器文件。
	f.c.tick(now)
	now = now.Add(time.Minute)
	*mono += time.Minute
	countAt630(t, f, now, 1500000000, 0)
	f.tickExpect(now, 0, "第一次增量可能含窗外旧量")
	_, q := hnc04View(t, f.c, tMAC)
	if q["state"] != "unknown" || q["used_today"] != uint64(0) || q["used_month"] != uint64(0) {
		t.Fatalf("初次跨窗计量 %+v", q)
	}
	server := &server{hncDir: f.dir, limitCtl: f.c}
	if out := server.usageMonthSnapshot(t.Context(), now, billingPeriodStart(now, 1), 1); out["history_reason"] != unverifiedPeriod || out["available"] != false {
		t.Fatalf("月账未报告存疑计数 %+v", out)
	}
	now = now.Add(time.Minute)
	*mono += time.Minute
	countAt630(t, f, now, 1500000030, 0)
	f.tickExpect(now, 0, "确认后续 30 字节的增量")
	_, q = hnc04View(t, f.c, tMAC)
	if q["used_today"] != uint64(30) || q["used_month"] != uint64(30) {
		t.Fatalf("真实增量未保留 %+v", q)
	}
}

// 午夜时先读到旧样本，再读到新样本，应与午夜后直接读新样本相同。
func TestPolicy630NaturalRolloverAfterStaleRead(t *testing.T) {
	mono := fakeMono(t)
	f := newFixture(t)
	now := time.Date(2026, 12, 31, 23, 59, 0, 0, time.UTC)
	if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "1", "action": "block"}); !r.OK {
		t.Fatal(r)
	}
	countAt630(t, f, now, 120, 30)
	f.c.tick(now)
	now = now.Add(time.Minute)
	*mono += time.Minute
	f.c.tick(now)
	if err := f.c.saveStateLocked(now, true); err != nil {
		t.Fatal(err)
	}
	f.newCtl()
	now = now.Add(time.Minute)
	*mono += time.Minute
	countAt630(t, f, now, 1500000120, 60)
	f.tickExpect(now, 1, "新年首个真实增量仍应生效")
	_, q := hnc04View(t, f.c, tMAC)
	if q["used_today"] != uint64(1500000030) || q["used_month"] != uint64(1500000030) {
		t.Fatalf("自然跨年丢失增量 %+v", q)
	}
}
