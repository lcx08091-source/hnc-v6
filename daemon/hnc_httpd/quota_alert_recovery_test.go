package main

import (
	"bytes"
	"fmt"
	"log"
	"os"
	"strings"
	"testing"
	"time"

	"hnc.io/dpid/alert"
)

func TestQuotaAlertRecovery(t *testing.T) {
	for _, mode := range []string{"device", "global_warn", "global_over"} {
		t.Run(mode, func(t *testing.T) {
			const MiB = 1 << 20
			f := gqSetup(t, 100*MiB, 75)
			cfg := alert.NewConfig(f.dir)
			mono := fakeMono(t)
			now := time.Date(2026, 12, 15, 12, 58, 0, 0, time.UTC)
			signals := 0
			notify := func(_, kind string) {
				if kind != "quota" {
					t.Fatal(kind)
				}
				signals++
			}
			f.c.emitNotify = notify
			expected, amount := 1, int64(80*MiB)
			if mode == "device" {
				if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "0.03125", "monthly_gb": "0.0625", "action": "block"}); !r.OK {
					t.Fatal(r)
				}
				expected = 2
			} else if mode == "global_over" {
				amount = 120 * MiB
			}
			sample := func(n int64) {
				countAt630(t, f, now, n, 0)
				f.c.tick(now)
				*mono += time.Minute
				now = now.Add(time.Minute)
			}
			sample(0)
			if err := f.c.saveStateLocked(now, true); err != nil {
				t.Fatal(err)
			}
			// 站内记录成功，状态文件不能替换。恢复后跨整点读取同一组计数。
			restore := puBlockWrite630(t, f.c.statePath())
			sample(amount)
			restore()
			check := func() {
				t.Helper()
				rows, err := alert.ListRecent(cfg, 10)
				if err != nil || len(rows) != expected || signals != 1 {
					t.Fatalf("期望 %d 条提醒和一次通知，实际记录 %+v，通知 %d，错误 %v", expected, rows, signals, err)
				}
			}
			check()
			f.newCtl()
			f.c.emitNotify = notify
			sample(amount)
			check()
			if mode == "device" && !f.rules[tMAC].Blocked {
				t.Fatal("恢复告警后仍须执行设备限额")
			}
			if mode == "global_warn" {
				amount = 120 * MiB
				sample(amount)
				got := gqAlerts(f)
				if len(got) != 2 || signals != 2 || !strings.Contains(got[1], `"warn_level":"over"`) {
					t.Fatalf("同一账期升级应单独提醒 %v，通知 %d", got, signals)
				}
			}
			// 恢复标记也应随账本补存，清空日志再启动不重发。
			if err := alert.Clear(cfg); err != nil {
				t.Fatal(err)
			}
			f.newCtl()
			f.c.emitNotify = notify
			before := signals
			sample(amount)
			if rows, err := alert.ListRecent(cfg, 10); err != nil || len(rows) != 0 || signals != before {
				t.Fatalf("恢复的去重状态未持久化 %+v %v", rows, err)
			}
		})
	}
}

func TestQuotaAlertRecoveryReadRetry(t *testing.T) {
	f := gqSetup(t, 100, 80)
	cfg := alert.NewConfig(f.dir)
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	mono := fakeMono(t)
	signal := 0
	f.c.emitNotify = func(string, string) { signal++ }
	feed := func(rx int64) {
		countAt630(t, f, now, rx, 0)
		f.c.tick(now)
		now = now.Add(time.Minute)
		*mono += time.Minute
	}
	feed(0)
	if err := os.Mkdir(cfg.AlertsJSONLPath, 0700); err != nil {
		t.Fatal(err)
	}
	feed(120)
	if signal != 0 {
		t.Fatal("未写入站内记录即发出通知")
	}
	if err := os.Remove(cfg.AlertsJSONLPath); err != nil {
		t.Fatal(err)
	}
	feed(120)
	feed(120)
	if got := gqAlerts(f); len(got) != 1 || signal != 1 {
		t.Fatalf("恢复后未能重试一次 %v，通知 %d", got, signal)
	}
}

func TestQuotaAlertRecoveryScope(t *testing.T) {
	f := gqSetup(t, 100, 80)
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	// 每次只留下站内日志，检查同一时刻不同设备和同月改结算日的区别。
	for _, tc := range []struct {
		mac  string
		day  int
		want bool
	}{
		{tMAC, 1, true},
		{tMAC, 1, false},
		{"aa:bb:cc:dd:ee:02", 1, true},
		{tMAC, 15, true},
		{tMAC, 15, false},
	} {
		f.newCtl()
		start := billingPeriodStart(now, tc.day)
		key := start.Format(time.DateOnly)
		f.c.st.BillingDay = tc.day
		f.c.devState(tc.mac).Usage = usageAcc{MonthKey: key, MonthBytes: 120, MonthRx: 120}
		got := f.c.checkGlobalQuotaLocked(key, start, now)
		if got != tc.want || f.c.st.GlobalAlertOver[tc.mac] != key {
			t.Fatalf("设备 %s 账期 %s 提醒=%v 记录=%v", tc.mac, key, got, f.c.st.GlobalAlertOver)
		}
	}
	if got := gqAlerts(f); len(got) != 3 {
		t.Fatalf("不同设备或账期被混淆 %v", got)
	}
}

func TestQuotaAlertBillingDayReturn(t *testing.T) {
	for _, mode := range []string{"device", "global"} {
		t.Run(mode, func(t *testing.T) {
			f := gqSetup(t, 64<<20, 80)
			now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
			mono := fakeMono(t)
			if mode == "device" {
				if r := f.c.actionQuotaSet(map[string]string{"mac": tMAC, "monthly_gb": "0.0625", "action": "block"}); !r.OK {
					t.Fatal(r)
				}
			}
			signals := 0
			f.c.emitNotify = func(string, string) { signals++ }
			countAt630(t, f, now, 0, 0)
			f.c.tick(now)
			for i, day := range []string{"1", "15", "1", "15"} {
				now = now.Add(time.Minute)
				*mono += time.Minute
				if r := actionPhoneUsageSetAt(f.dir, map[string]string{"billing_day": day}, now); !r.OK {
					t.Fatal(r)
				}
				countAt630(t, f, now, 80<<20, 0)
				f.c.tick(now)
				key := f.c.st.Devices[tMAC].Usage.MonthKey
				if key != map[string]string{"1": "2026-12-01", "15": "2026-12-15"}[day] {
					t.Fatalf("账期未切换到 %s 日 %s", day, key)
				}
				rows, err := alert.ListRecent(alert.NewConfig(f.dir), 10)
				want := min(i+1, 2)
				if err != nil || len(rows) != want || signals != want {
					t.Fatalf("恢复到 %s 时应累计 %d 条，实际通知 %d 记录 %+v 错误 %v", key, want, signals, rows, err)
				}
			}
		})
	}
}

func TestQuotaAlertDiagnostics(t *testing.T) {
	for _, scope := range []string{"global", "device", "mixed"} {
		for _, op := range []string{"读取", "写入"} {
			t.Run(scope+"/"+op, func(t *testing.T) {
				f := gqSetup(t, 64<<20, 50)
				cfg := alert.NewConfig(f.dir)
				now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
				mono := fakeMono(t)
				const other = "aa:bb:cc:dd:ee:02"
				for _, mac := range []string{tMAC, other} {
					if scope == "global" || (scope == "mixed" && mac == other) {
						continue
					}
					if r := f.c.actionQuotaSet(map[string]string{"mac": mac, "daily_gb": "0.03125", "monthly_gb": "0.0625", "action": "block"}); !r.OK {
						t.Fatal(r)
					}
					f.rules[mac] = limitRule{Blocked: true}
				}
				f.writeRules()
				signals := 0
				f.c.emitNotify = func(string, string) { signals++ }
				feed := func(rx int64) {
					row := func(mac string, ip int) string {
						return fmt.Sprintf(`"%s":{"ip":"192.168.43.%d","online":true,"last_seen":%d,"rx_bytes":%d,"tx_bytes":0,"stats_families":[%d,0,0,0]}`, mac, ip, now.Unix(), rx, rx)
					}
					writeFileT(t, cfg.DevicesJSON, "{"+row(tMAC, 10)+","+row(other, 11)+"}")
					if err := os.Chtimes(cfg.DevicesJSON, now, now); err != nil {
						t.Fatal(err)
					}
					f.c.tick(now)
					for _, mac := range []string{tMAC, other} {
						s := f.c.st.Devices[mac]
						if s == nil || !s.Usage.HavePrev || s.Usage.MonthBytes != uint64(rx) {
							t.Fatalf("设备 %s 未计入预期用量 %d", mac, rx)
						}
					}
					now = now.Add(time.Minute)
					*mono += time.Minute
				}
				feed(0)
				twoRounds := func(rx int64) *bytes.Buffer {
					var diag bytes.Buffer
					defer log.SetOutput(log.Writer())
					log.SetOutput(&diag)
					feed(rx)
					feed(rx)
					return &diag
				}
				path := cfg.AlertsJSONLPath
				if op == "写入" {
					path += ".lock"
				}
				writeFileT(t, path, "")
				// 日配额和月预警先触发，恢复后再触发月配额和全局超额。
				for i, rx := range []int64{40 << 20, 80 << 20} {
					restore := puBlockWrite630(t, path)
					diag := twoRounds(rx).String()
					if signals != i || strings.Count(diag, "limitctl:") != 1 || !strings.Contains(diag, "配额告警"+op+"失败") {
						t.Fatalf("第 %d 次故障应仅有一条诊断且不通知，累计通知 %d，日志 %q", i+1, signals, diag)
					}
					for _, private := range []string{f.dir, "alerts.jsonl", tMAC, other, "aabbccddee", "192.168.43."} {
						if strings.Contains(diag, private) {
							t.Fatalf("诊断泄露身份或路径 %q", diag)
						}
					}
					restore()
					diag = twoRounds(rx).String()
					rows, err := alert.ListRecent(cfg, 10)
					perMAC := make(map[string]int)
					for _, a := range rows {
						perMAC[a.MAC]++
					}
					if err != nil || len(rows) != 2*(i+1) || perMAC[tMAC] != i+1 || perMAC[other] != i+1 || signals != i+1 || diag != "" {
						t.Fatalf("恢复后应为每台补一次并合发通知，记录 %d，通知 %d，错误 %v，日志 %q", len(rows), signals, err, diag)
					}
				}
			})
		}
	}
}
