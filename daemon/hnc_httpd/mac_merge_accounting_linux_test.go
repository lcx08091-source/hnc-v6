//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

// 两端保持各自的计数代次，-1 表示本轮未列出该设备。
func mergeCounterPair(r *quotaLab, a, b int, tick bool) {
	r.t.Helper()
	rows := map[string]any{}
	for i, mb := range []int{a, b} {
		if mb < 0 {
			continue
		}
		mac := []string{identityA, identityB}[i]
		rows[mac] = map[string]any{"ip": fmt.Sprintf("192.168.43.%d", i+10), "iface": "wlan2",
			"last_seen": r.now.Unix(), "online": true, "stats_binding": fmt.Sprintf("device%d", i),
			"rx_bytes": mb << 20, "tx_bytes": 0, "stats_families": [4]int{mb << 20}}
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		r.t.Fatal(err)
	}
	r.snapshotWithStep(raw, tick, 5*time.Second)
}

func mergeMissingCounter(r *quotaLab, binding string, tick bool) {
	r.t.Helper()
	row := fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.14","stats_binding":%q,"last_seen":%d,"online":true}}`, identityA, binding, r.now.Unix())
	r.snapshotWithStep(row, tick, 5*time.Second)
}

func TestMergeLedgerCounterCoverage(t *testing.T) {
	for _, tc := range []struct {
		name    string
		first   int
		missing bool
		status  string
	}{
		{"连续计数", 0, false, "ok"},
		{"短暂缺测后补齐", 0, true, "ok"},
		{"此前没有可信起点", 2, false, "partial"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			r.quota(identityA, "daily_gb", "1")
			mergeQuotaSample(r, tc.first, "same", true)
			mergeQuotaSample(r, 7, "same", true)
			if tc.missing {
				mergeMissingCounter(r, "same", true)
			}
			mergeQuotaSample(r, 10, "same", false)
			mergeAt(t, s, identityA, identityB, r.now)
			check := func(stage string) {
				t.Helper()
				m := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
				if m["data_status"] != tc.status {
					t.Errorf("%s 月账应为 %s，得到 %v", stage, tc.status, m)
				}
			}
			check("移交")
			r.newCtl()
			s.limitCtl = r.c
			mergeQuotaSample(r, 12, "same", true)
			check("重启后")
			checkMergeMonth(r, s, "重启后", 2<<20, uint64(10-tc.first)<<20)
			splitQuotaLab(t, s, r.now)
			mergeQuotaSample(r, 13, "same", true)
			check("拆分")
			_, view := hnc04View(t, r.c, identityA)
			if view["history_status"] != tc.status || view["used_today"] != uint64(13-tc.first)<<20 {
				t.Errorf("拆分后配额有误 %v", view)
			}
		})
	}
}

func TestMergeLedgerTargetFirstZero(t *testing.T) {
	for _, split := range []bool{false, true} {
		t.Run(fmt.Sprint("先拆分=", split), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			mergeCounterPair(r, -1, 0, false)
			mergeAt(t, s, identityA, identityB, r.now)
			if split {
				splitQuotaLab(t, s, r.now)
			}
			r.newCtl()
			s.limitCtl = r.c
			mergeCounterPair(r, -1, 1200, true)
			checkMergeMonth(r, s, "目标设备首个增量", 0, 1200<<20)
		})
	}
}

// 跨时区使日、月标签一起变化，两端全部读数仍落在当天及当月内。
func TestMergeLedgerSplitZone(t *testing.T) {
	for _, tick := range []bool{false, true} {
		t.Run(fmt.Sprint("先结算=", tick), func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": "13"}, r.now); !v.OK {
				t.Fatal(v)
			}
			r.jump(6 * time.Hour)
			mergeCounterPair(r, 0, 0, true)
			mergeCounterPair(r, 700, 20, true)
			mergeAt(t, s, identityA, identityB, r.now)
			r.now = r.now.In(time.FixedZone("east", 8*3600))
			mergeCounterPair(r, 720, 31, tick)
			splitQuotaLab(t, s, r.now)
			r.newCtl()
			s.limitCtl = r.c
			r.quota(identityA, "daily_gb", "0.7")
			r.quota(identityB, "daily_gb", "0.7")
			mergeCounterPair(r, 735, 35, true)
			m := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 13), 13)
			d, _ := m["devices"].(map[string]rxTxPair)
			for mac, want := range map[string]uint64{identityA: 735 << 20, identityB: 35 << 20} {
				_, q := hnc04View(t, r.c, mac)
				if q["used_today"] != want || q["used_month"] != want || d[mac] != (rxTxPair{RX: want}) || r.rules[mac].Blocked != (mac == identityA) {
					t.Errorf("%s 应计 %d，月账 %v，配额 %v，断网=%t", mac, want, d[mac], q, r.rules[mac].Blocked)
				}
			}
		})
	}
}

// 移交时没有实测分界。相同代次恢复后，两段历史合计 715 MiB 与累计实测
// 735 MiB 只能择一。换代后新会话的 30 MiB 则应单独加在原下限 710 MiB 上。
func TestMergeLedgerMissingBoundary(t *testing.T) {
	for _, phase := range []string{"先结算恢复读数", "拆分时恢复", "拆分后恢复", "移交先于轮询", "连续缺测", "重新分配"} {
		t.Run(phase, func(t *testing.T) {
			r, s := mergeQuotaLab(t)
			mergeQuotaSample(r, 0, "orig", true)
			mergeQuotaSample(r, 700, "orig", true)
			mergeMissingCounter(r, "orig", phase != "移交先于轮询")
			path := mergeQuotaHistory(r, r.now, identityA, 710<<20)
			mergeAt(t, s, identityA, identityB, r.now)
			r.jump(time.Second)
			appendMergeHistory(t, path, usageRow620(r.now, identityA, 5<<20, 0))
			switch phase {
			case "先结算恢复读数", "拆分时恢复":
				mergeQuotaSample(r, 720, "orig", phase == "先结算恢复读数")
			case "连续缺测":
				mergeMissingCounter(r, "orig", true)
			case "重新分配":
				mergeQuotaSample(r, 0, "new", true)
			}
			splitQuotaLab(t, s, r.now)
			r.newCtl()
			s.limitCtl = r.c
			r.quota(identityA, "monthly_gb", "0.72")
			want := uint64(735 << 20)
			if phase == "重新分配" {
				want = 740 << 20
				mergeQuotaSample(r, 30, "new", true)
			} else {
				mergeQuotaSample(r, 735, "orig", true)
			}
			checkMergeMonth(r, s, phase, want, 0)
			r.c.mu.Lock()
			totals := r.c.monthUsageLocked(billingPeriodStart(r.now, 1))
			r.c.mu.Unlock()
			if totals[identityA] != want || totals[identityB] != 0 {
				t.Errorf("告警的用量与月账不一致 %v", totals)
			}
			_, q := hnc04View(t, r.c, identityA)
			if q["used_today"] != want || q["used_month"] != want || r.rules[identityA].Blocked != (phase == "重新分配") || phase != "重新分配" && q["history_status"] != "ok" {
				t.Fatalf("拆分后应计 %d，得到 %v，断网=%t", want, q, r.rules[identityA].Blocked)
			}
		})
	}
}

func TestMergeLedgerMidnightBeforeTick(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.jump(time.Date(r.now.Year(), r.now.Month()+1, 1, 0, 0, 0, 0, time.UTC).Sub(r.now) - 10*time.Second)
	mergeCounterPair(r, 0, 0, true)
	mergeCounterPair(r, 700, 20, true)
	mergeCounterPair(r, 720, 31, false)
	mergeAt(t, s, identityA, identityB, r.now)
	mergeCounterPair(r, 735, 35, true)
	checkMergeMonth(r, s, "月初移交", 15<<20, 35<<20)
	splitQuotaLab(t, s, r.now)
	mergeCounterPair(r, 740, 38, true)
	checkMergeMonth(r, s, "月初拆分", 40<<20, 18<<20)
}

func TestMergeLedgerZonePartialDay(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "daily_gb", "2")
	mergeCounterPair(r, 0, 0, true)
	mergeCounterPair(r, 700, 0, true)
	r.jump(6 * time.Hour)
	mergeCounterPair(r, 700, 0, true)
	mergeCounterPair(r, 700, 700, true)
	mergeAt(t, s, identityA, identityB, r.now)
	r.now = r.now.In(time.FixedZone("east", 8*3600))
	mergeCounterPair(r, 720, 731, true)
	_, q := hnc04View(t, r.c, identityB)
	if q["used_today"] != uint64(731<<20) || q["used_month"] != uint64(1431<<20) {
		t.Errorf("新日应保留目标自身的 731 MiB，得到 %v", q)
	}
	splitQuotaLab(t, s, r.now)
	mergeCounterPair(r, 735, 740, true)
	_, q = hnc04View(t, r.c, identityB)
	if q["used_today"] != uint64(740<<20) {
		t.Errorf("拆分后目标自身的流量丢失 %v", q)
	}
}

func TestMergeLedgerRolloverSameLabel(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityB, "daily_gb", "2")
	r.jump(12*time.Hour - 20*time.Second)
	mergeCounterPair(r, 0, 0, true)
	mergeCounterPair(r, 700, 0, true)
	mergeAt(t, s, identityA, identityB, r.now)
	r.jump(12 * time.Second)
	mergeCounterPair(r, 700, 0, true)
	mergeCounterPair(r, 710, 30, true)
	r.now = r.now.In(time.FixedZone("west", -8*3600))
	mergeCounterPair(r, 720, 35, true)
	splitQuotaLab(t, s, r.now)
	r.newCtl()
	s.limitCtl = r.c
	mergeCounterPair(r, 730, 40, true)
	_, q := hnc04View(t, r.c, identityB)
	if q["used_today"] != uint64(40<<20) {
		t.Errorf("日期标签重复，不能再次撤销已在午夜清零的转入 %v", q)
	}
}

func TestMergeLedgerFirstMissing(t *testing.T) {
	r, s := mergeQuotaLab(t)
	r.quota(identityA, "monthly_gb", "2")
	mergeMissingCounter(r, "first", false)
	mergeAt(t, s, identityA, identityB, r.now)
	r.newCtl()
	s.limitCtl = r.c
	mergeCounterPair(r, -1, 0, true)
	m := s.usageMonthSnapshot(t.Context(), r.now, billingPeriodStart(r.now, 1), 1)
	_, q := hnc04View(t, r.c, identityB)
	if q["history_status"] != "unavailable" || m["data_status"] != "unavailable" || q["state"] != "unknown" || r.rules[identityB].Blocked {
		t.Errorf("首次已知缺测不能按完整零用量处理 %v %v", q, m)
	}
}
