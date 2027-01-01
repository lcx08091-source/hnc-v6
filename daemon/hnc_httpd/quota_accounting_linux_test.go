//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

const quotaLabMiB = 1 << 20

// ctlFixture 在临时目录写入规则并断开系统通知，实际走计费、恢复、月账和策略协调。
type quotaLab struct {
	*ctlFixture
	now  time.Time
	mono *time.Duration
}

func quotaLabStart(t *testing.T, now time.Time) *quotaLab {
	r := &quotaLab{newFixture(t), now, fakeMono(t)}
	old := clockBootUp
	clockBootUp = func() time.Duration { return *r.mono }
	t.Cleanup(func() { clockBootUp = old; clockForget(r.dir) })
	return r
}

func (r *quotaLab) jump(d time.Duration) {
	r.now = r.now.Add(d)
	*r.mono += d
}

func (r *quotaLab) quota(mac, field, cap string) {
	r.t.Helper()
	if v := r.c.actionQuotaSet(map[string]string{"mac": mac, field: cap, "action": "block"}); !v.OK {
		r.t.Fatal(v)
	}
}

func (r *quotaLab) snapshot(b []byte, process bool) {
	r.snapshotWithStep(b, process, time.Minute)
}

func (r *quotaLab) snapshotWithStep(b []byte, process bool, step time.Duration) {
	r.t.Helper()
	p := filepath.Join(r.dir, "data", "devices.json")
	if err := os.WriteFile(p, b, 0600); err != nil {
		r.t.Fatal(err)
	}
	if err := os.Chtimes(p, r.now, r.now); err != nil {
		r.t.Fatal(err)
	}
	if process {
		r.c.tick(r.now)
	}
	r.jump(step)
}

func (r *quotaLab) sample(rx, tx int64) {
	r.t.Helper()
	countAt630(r.t, r.ctlFixture, r.now, rx, tx)
	r.c.tick(r.now)
	r.jump(time.Minute)
}

func (r *quotaLab) checkpoint() {
	r.t.Helper()
	if err := r.c.saveStateLocked(r.now.Add(-time.Minute), true); err != nil {
		r.t.Fatal(err)
	}
}

func (r *quotaLab) month(day int) (rxTxPair, string) {
	s := &server{hncDir: r.dir, limitCtl: r.c}
	m := s.usageMonthSnapshot(r.t.Context(), r.now, billingPeriodStart(r.now, day), day)
	pairs, _ := m["devices"].(map[string]rxTxPair)
	return pairs[tMAC], fmt.Sprint(m["data_status"])
}

func TestQuotaAddressReturn(t *testing.T) {
	const other = "aa:bb:cc:dd:ee:02"
	const ip = "192.168.43.10"
	for _, mode := range []string{"transfer", "checkpoint", "between_ticks", "new_ip", "same_owner_missing", "reset_at_handoff"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 12, 10, 12, 0, 1, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "0.006")
			r.quota(other, "monthly_gb", "0.025")
			table := devscan.NewTable("wlan2", 7)
			feed := func(owner, addr string, rx, tx int64, process bool) {
				table.FullSync([]neigh.Entry{{IfIndex: 7, IP: net.ParseIP(addr), MAC: owner, State: neigh.NUDReachable, HasCacheInfo: true}}, r.now)
				table.EvictOffline(r.now)
				owners := table.SnapshotStatsOwners()
				stats := map[string][2]int64{}
				if rx >= 0 {
					stats[addr] = [2]int64{rx * quotaLabMiB, tx * quotaLabMiB}
				}
				b := table.RenderObservedJSON(stats, nil, owners)
				var check map[string]map[string]any
				if err := json.Unmarshal(b, &check); err != nil || check[owner]["ip"] != addr {
					t.Fatalf("归属未切换 %s", b)
				}
				if rx >= 0 && (check[owner]["rx_bytes"] != float64(rx*quotaLabMiB) || check[owner]["tx_bytes"] != float64(tx*quotaLabMiB)) {
					t.Fatalf("快照同输入不符 %s", b)
				}
				step := time.Minute
				// 两次计费轮询间传出两个归属 B 的快照，间隔 20 秒。
				if mode == "between_ticks" && (owner == other || rx == 1) {
					step = 20 * time.Second
				}
				r.snapshotWithStep(b, process, step)
			}
			feed(tMAC, ip, 0, 0, true)
			feed(tMAC, ip, 1, 1, true)
			secondIP := ip
			if mode == "new_ip" {
				secondIP = "192.168.43.11"
			}
			if mode == "same_owner_missing" {
				feed(tMAC, ip, -1, -1, true)
				feed(tMAC, ip, -1, -1, true)
			} else {
				process := mode != "between_ticks"
				feed(other, secondIP, 1, 1, process)
				feed(other, secondIP, 5, 4, process)
			}
			if mode == "checkpoint" {
				r.checkpoint()
				r.newCtl()
			}
			if mode == "reset_at_handoff" {
				feed(tMAC, secondIP, 0, 0, true)
			} else {
				feed(tMAC, secondIP, 5, 4, true)
			}
			_, a := hnc04View(t, r.c, tMAC)
			_, b := hnc04View(t, r.c, other)
			part, health := r.month(1)
			own := uint64(2)
			if mode == "same_owner_missing" {
				own = 9
			}
			got := a["used_today"].(uint64) / quotaLabMiB
			otherUsage := b["used_today"].(uint64) / quotaLabMiB
			otherVisible := mode != "between_ticks" && mode != "same_owner_missing"
			t.Logf("#003 %s 样本归属A=%dMiB A日=%dMiB A月=%d+%dMiB B日=%dMiB 拦截A=%t 月状态=%s", mode, own, got, part.RX/quotaLabMiB, part.TX/quotaLabMiB, otherUsage, r.rules[tMAC].Blocked, health)
			if got != own || part.RX+part.TX != own*quotaLabMiB || r.rules[tMAC].Blocked != (own == 9) || otherVisible != (otherUsage == 7) || a["used_month"] != a["used_today"] || r.rules[other].Blocked {
				t.Fatalf("异常或对照结果变化 A=%v B=%v", a, b)
			}
		})
	}
}

func TestQuotaBillingChange(t *testing.T) {
	for _, tc := range []struct{ day, dpi int }{{1, -1}, {20, -1}, {15, -1}, {1, 0}, {20, 2}, {20, 7}} {
		t.Run(fmt.Sprintf("day%d_dpi%d", tc.day, tc.dpi), func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 10, 25, 12, 0, 1, 0, time.UTC))
			set := func(day int) {
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(day)}, r.now); !v.OK {
					t.Fatal(v)
				}
			}
			set(15)
			r.quota(tMAC, "monthly_gb", "0.005")
			r.sample(0, 0)
			if tc.dpi >= 0 {
				writeFileT(t, filepath.Join(r.dir, "data/dpi_history/stats.20261025.jsonl"), usageRow620(r.now, tMAC, uint64(tc.dpi)*quotaLabMiB, 0))
			}
			r.sample(3*quotaLabMiB, 4*quotaLabMiB)
			before, _ := r.month(15)
			if !r.rules[tMAC].Blocked || before != (rxTxPair{3 * quotaLabMiB, 4 * quotaLabMiB}) {
				t.Fatal("预置账失败")
			}
			set(tc.day)
			cold, coldStatus := r.month(tc.day)
			r.sample(3*quotaLabMiB, 4*quotaLabMiB)
			warm, warmStatus := r.month(tc.day)
			_, q := hnc04View(t, r.c, tMAC)
			r.newCtl()
			r.sample(3*quotaLabMiB, 4*quotaLabMiB)
			reboot, _ := r.month(tc.day)
			dpi := "无历史"
			if tc.dpi >= 0 {
				dpi = fmt.Sprintf("%dMiB", tc.dpi)
			}
			t.Logf("#005 15→%d DPI=%s 日=%dMiB 变更前月=7MiB 冷读=%d/%s 刷新=%d/%s 重启=%d(MiB) 拦截=%t", tc.day, dpi, q["used_today"].(uint64)/quotaLabMiB, (cold.RX+cold.TX)/quotaLabMiB, coldStatus, (warm.RX+warm.TX)/quotaLabMiB, warmStatus, (reboot.RX+reboot.TX)/quotaLabMiB, r.rules[tMAC].Blocked)
			want := uint64(7 * quotaLabMiB)
			if q["used_today"] != uint64(7*quotaLabMiB) || q["used_month"] != want || cold.RX+cold.TX != want || warm != reboot || warm.RX+warm.TX != want || r.rules[tMAC].Blocked != (want == 7*quotaLabMiB) {
				t.Fatal(q, cold, warm, reboot)
			}
		})
	}
}

func TestQuotaMidnightRecovery(t *testing.T) {
	for _, mode := range []string{"steady", "restart", "shutdown_flush", "checkpoint", "old_first", "noon", "daily_restart", "same_month"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Date(2026, 11, 30, 23, 56, 1, 0, time.UTC)
			if mode == "noon" {
				now = now.Add(-12 * time.Hour)
			}
			if mode == "daily_restart" || mode == "same_month" {
				now = now.Add(-24 * time.Hour)
			}
			r := quotaLabStart(t, now)
			field := "monthly_gb"
			if mode == "daily_restart" {
				field = "daily_gb"
			}
			r.quota(tMAC, field, "0.008")
			for _, i := range []int64{0, 2, 4, 6} {
				r.sample(i*quotaLabMiB, 0)
			}
			if r.rules[tMAC].Blocked {
				t.Fatal("预置超额")
			}
			if mode == "shutdown_flush" {
				s := &server{hncDir: r.dir, limitCtl: r.c}
				s.flushCriticalStateOnShutdown(r.now.Add(-15 * time.Second))
			}
			if mode == "checkpoint" {
				r.checkpoint()
			}
			b, err := os.ReadFile(r.c.statePath())
			if err != nil {
				t.Fatal(err)
			}
			persisted, err := decodePolicyState(b)
			if err != nil {
				t.Fatal(err)
			}
			disk := persisted.Devices[tMAC].Usage.PrevRx / quotaLabMiB
			if mode != "steady" {
				r.newCtl()
			}
			if mode == "old_first" {
				r.c.tick(r.now)
				r.jump(time.Minute)
			}
			r.sample(9*quotaLabMiB, 0)
			_, q := hnc04View(t, r.c, tMAC)
			day := q["used_today"].(uint64) / quotaLabMiB
			month := q["used_month"].(uint64) / quotaLabMiB
			t.Logf("#006 %s 上次已见=6MiB 磁盘基线=%dMiB 后续新增=3MiB 日=%dMiB 月=%dMiB 拦截=%t", mode, disk, day, month, r.rules[tMAC].Blocked)
			wantDay, wantMonth := uint64(3), uint64(3)
			if mode == "noon" {
				wantDay = 9
			}
			if mode == "noon" || mode == "daily_restart" || mode == "same_month" {
				wantMonth = 9
			}
			if day != wantDay || month != wantMonth || r.rules[tMAC].Blocked != (mode == "same_month" || mode == "noon") || (mode != "noon" && disk != 6) {
				t.Fatal(q)
			}
		})
	}
}

// 同一时区，通知从未关闭。在触发过设备月限后，明确调高月限、正常解除。
// 再用一条独立的一分钟时段测试，已过期时段是否会被归为配额目标继续执行。
func TestQuotaScheduleReceipt(t *testing.T) {
	for _, mode := range []string{"stale", "no_prior_alert", "no_history_error", "no_schedule", "clear_and_readd", "hot"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 12, 15, 12, 0, 1, 0, time.UTC))
			if ans := actionAlertConfigSet(r.dir, map[string]string{"section": "master", "enabled": "true"}); !ans.OK {
				t.Fatal(ans)
			}
			first := "1"
			if mode == "no_prior_alert" {
				first = "3"
			}
			r.quota(tMAC, "monthly_gb", first)
			r.sample(0, 0)
			r.sample(2*bytesPerGB, 0)
			if r.rules[tMAC].Blocked != (first == "1") {
				t.Fatal("初始状态不符")
			}
			if mode == "clear_and_readd" {
				if ans := r.c.actionQuotaClear(map[string]string{"mac": tMAC}); !ans.OK {
					t.Fatal(ans)
				}
				r.sample(2*bytesPerGB, 0)
			}
			r.quota(tMAC, "monthly_gb", "3")
			r.sample(2*bytesPerGB, 0)
			if r.rules[tMAC].Blocked {
				t.Fatal("调高额度后未正常解封")
			}
			if mode != "no_schedule" {
				if a := r.c.actionScheduleSet(map[string]string{"mac": tMAC, "windows": "[{\"start\":\"12:04\",\"end\":\"12:05\",\"block\":true}]"}); !a.OK {
					t.Fatal(a)
				}
			}
			if r.now.Minute() < 4 {
				r.sample(2*bytesPerGB, 0)
			}
			if r.now.Minute() != 4 {
				t.Fatal("未到时段")
			}
			r.sample(2*bytesPerGB, 0)
			mid, _ := hnc04View(t, r.c, tMAC)
			if (mid["reason"] == "schedule") != (mode != "no_schedule") {
				t.Fatal(mid)
			}
			history := filepath.Join(r.dir, "data/dpi_history/stats.20261215.jsonl")
			if mode != "no_history_error" {
				writeFileT(t, history, "{bad row}\n")
			}
			if mode == "hot" {
				r.jump(11 * time.Minute)
			} else {
				r.newCtl()
			}
			r.sample(2*bytesPerGB, 0)
			effective, q := hnc04View(t, r.c, tMAC)
			blocked := r.rules[tMAC].Blocked
			old := r.c.st.Devices[tMAC].AlertedMonth
			t.Logf("#050-扩展 %s 旧告警月=%q 窗口内=%v 窗口外=%v 已用=%dGiB 当前限额=%vGiB 状态=%v 触发=%v 保留=%v 拦截=%t 历史=%v", mode, old, mid["reason"], effective["reason"], q["used_month"].(uint64)/bytesPerGB, q["monthly_gb"], q["state"], q["triggered"], q["preserved"], blocked, q["history_reason"])
			if blocked || q["preserved"] != false || q["triggered"] != false || q["monthly_gb"] != float64(3) || q["used_month"] != uint64(2*bytesPerGB) {
				t.Fatalf("规则状态变化 %+v %+v", effective, q)
			}
			if mode != "no_history_error" {
				if err := os.Remove(history); err != nil {
					t.Fatal(err)
				}
				r.jump(2 * time.Minute)
				r.sample(2*bytesPerGB, 0)
				if r.rules[tMAC].Blocked {
					t.Fatal("历史恢复后未解除")
				}
			}
		})
	}
}
func TestQuotaSilentReceipt(t *testing.T) {
	for _, mode := range []string{"always_on", "off_before", "off_after", "on_after", "on_known_zero", "off_known_zero", "off_same_zone", "off_verified_over", "off_recreated", "off_changed", "off_resaved"} {
		t.Run(mode, func(t *testing.T) {
			loc := time.FixedZone("east", 9*3600)
			r := quotaLabStart(t, time.Date(2026, 9, 8, 13, 0, 1, 0, loc))
			r.quota(tMAC, "monthly_gb", "1")
			alerts := func(enabled bool) {
				if ans := actionAlertConfigSet(r.dir, map[string]string{"section": "master", "enabled": fmt.Sprint(enabled)}); !ans.OK {
					t.Fatal(ans)
				}
			}
			preEnabled := mode == "always_on" || mode == "off_after" || mode == "on_known_zero"
			alerts(preEnabled)
			write := func(at time.Time, amount uint64) {
				writeFileT(t, filepath.Join(r.dir, "data", "dpi_history", "stats."+at.UTC().Format("20060102")+".jsonl"), usageRow620(at, tMAC, 0, amount))
			}
			write(time.Date(2026, 9, 1, 3, 0, 0, 0, loc), 2*bytesPerGB)
			r.sample(0, 0)
			if !r.rules[tMAC].Blocked || preEnabled != (r.alerts() > 0) {
				t.Fatal("初始状态错误")
			}
			if mode == "off_after" || mode == "on_after" {
				alerts(!preEnabled)
			}
			if mode == "off_known_zero" || mode == "on_known_zero" {
				write(time.Date(2026, 9, 1, 3, 0, 0, 0, time.UTC), 0)
			}
			switch mode {
			case "off_recreated":
				if ans := r.c.actionQuotaClear(map[string]string{"mac": tMAC}); !ans.OK {
					t.Fatal(ans)
				}
				r.quota(tMAC, "monthly_gb", "1")
			case "off_changed":
				r.quota(tMAC, "monthly_gb", "3")
			case "off_resaved":
				r.quota(tMAC, "monthly_gb", "1")
			}
			if mode == "off_verified_over" {
				write(time.Date(2026, 9, 2, 3, 0, 0, 0, time.UTC), 2*bytesPerGB)
			}
			r.newCtl()
			if mode != "off_same_zone" {
				r.now = r.now.UTC()
			}
			r.sample(0, 0)
			_, q := hnc04View(t, r.c, tMAC)
			block := r.rules[tMAC].Blocked
			t.Logf("#050 %s 初次告警=%t 本月=%dMiB 状态=%v 理由=%v 保留=%v 拦截=%t", mode, preEnabled, q["used_month"].(uint64)/quotaLabMiB, q["state"], q["history_reason"], q["preserved"], block)
			unconfirmed := mode == "always_on" || mode == "off_before" || mode == "off_after" || mode == "on_after"
			unconfirmed = unconfirmed || mode == "off_recreated" || mode == "off_changed" || mode == "off_resaved"
			keep := unconfirmed && mode != "off_recreated" && mode != "off_changed"
			if block != (keep || mode == "off_same_zone" || mode == "off_verified_over") || q["preserved"] != keep || unconfirmed != (q["history_reason"] == "period_unverified") {
				t.Fatal(q)
			}
		})
	}
}

func TestQuotaLongMonth(t *testing.T) {
	for _, mode := range []string{"exact", "plus1", "earlier_tick", "restart", "policy", "dpi", "next_cycle"} {
		t.Run(mode, func(t *testing.T) {
			// 自定义 15 日结算，1 月 15 日至 2 月 14 日共 31 天。
			r := quotaLabStart(t, time.Date(2026, 1, 15, 2, 0, 1, 0, time.UTC))
			if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": "15"}, r.now); !v.OK {
				t.Fatal(v)
			}
			if mode == "policy" {
				r.quota(tMAC, "monthly_gb", "2")
			}
			r.sample(0, 0)
			if mode == "dpi" {
				writeFileT(t, filepath.Join(r.dir, "data", "dpi_history", "stats.20260115.jsonl"), usageRow620(r.now, tMAC, 0, bytesPerGB))
			}
			last := r.now
			r.sample(0, bytesPerGB)
			r.checkpoint()
			r.writeDevices(map[string][2]int64{})
			if last.Unix() != r.c.st.Devices[tMAC].LastSeen {
				t.Fatal("最后在线时间不符")
			}
			r.jump(last.Add(30 * 24 * time.Hour).Sub(r.now))
			if mode == "earlier_tick" || mode == "restart" {
				r.c.tick(r.now)
				if r.c.st.Devices[tMAC] == nil {
					t.Fatal("刚好 30 天不应被淘汰")
				}
				if mode == "restart" {
					r.newCtl()
				}
			}
			if mode != "exact" {
				r.jump(time.Second)
			}
			if mode == "next_cycle" {
				r.jump(24 * time.Hour)
			}
			before, _ := r.month(15)
			r.c.tick(r.now)
			post, status := r.month(15)
			present := r.c.st.Devices[tMAC] != nil
			if present && (mode == "plus1" || mode == "restart") && r.c.st.Devices[tMAC].Usage.HavePrev {
				t.Error("30 天已过，保留当月账目时应一并淘汰长期离线的旧地址基线")
			}
			r.newCtl()
			restart, _ := r.month(15)
			t.Logf("#051 %s 离线=%ds 旧月账=%dMiB 首轮后=%dMiB 再读=%dMiB 状态=%s 控制器状态仍有记录=%t", mode, int64(r.now.Sub(last).Seconds()), before.TX/quotaLabMiB, post.TX/quotaLabMiB, restart.TX/quotaLabMiB, status, present)
			keep := mode != "next_cycle"
			if (before.TX == bytesPerGB) != (mode != "next_cycle") || post != restart || (post.TX == bytesPerGB) != (keep || mode == "dpi") || present != keep {
				t.Fatal(before, post, restart)
			}
		})
	}
}

// 旧合计下降时无法判定哪一族复位。分族读数应在求和之前分别作差。
func TestQuotaDualStackReset(t *testing.T) {
	for _, tc := range []struct {
		name         string
		v4, v6, want int64
		legacy       bool
	}{
		{"drop", 6, 0, 8, false}, {"equal", 8, 0, 10, false}, {"rise", 10, 0, 12, false},
		{"ipv4", 0, 2, 8, false}, {"both", 0, 0, 8, false}, {"no_reset", 10, 2, 12, false},
		{"legacy", 6, 0, 8, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 12, 10, 12, 0, 1, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "0.01")
			feed := func(a, b int64) {
				row := map[string]any{"ip": "192.168.43.5", "iface": "wlan2", "last_seen": r.now.Unix(), "rx_bytes": (a + b) << 20, "tx_bytes": 0}
				if !tc.legacy {
					row["stats_binding"] = "owner"
					row["stats_families"] = [4]int64{a << 20, 0, b << 20, 0}
				}
				data, err := json.Marshal(map[string]any{tMAC: row})
				if err != nil {
					t.Fatal(err)
				}
				r.snapshot(data, true)
			}
			feed(0, 0)
			feed(6, 2)
			r.checkpoint()
			r.newCtl()
			feed(tc.v4, tc.v6)
			feed(tc.v4, tc.v6)
			_, q := hnc04View(t, r.c, tMAC)
			month, _ := r.month(1)
			want := uint64(tc.want << 20)
			if q["used_today"] != want || q["used_month"] != want || month.RX != want || r.rules[tMAC].Blocked != (tc.want >= 11) || tc.legacy && (q["history_status"] != "partial" || q["history_reason"] != "counter_unverified") {
				t.Fatalf("期望 %d MiB，月账 %+v，配额 %+v，拦截 %t", tc.want, month, q, r.rules[tMAC].Blocked)
			}
		})
	}
}

func TestQuotaFamilyCarry(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 12, 10, 12, 0, 1, 0, time.UTC))
	r.quota(tMAC, "daily_gb", "0.01")
	feed := func(rx, tx int, parts, carry string) {
		r.snapshot(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","iface":"wlan2","last_seen":%d,"rx_bytes":%d,"tx_bytes":%d,"stats_binding":"fixed","stats_families":%s,"stats_carry":%s}}`, tMAC, r.now.Unix(), rx, tx, parts, carry), true)
	}
	feed(0, 0, "[0,0,0,0]", "[0,0,0,0]")
	feed(800, 500, "[600,300,200,200]", "[0,0,0,0]")
	r.checkpoint()
	r.newCtl()
	// 拒绝部分字段、与合计不符的读数，不能用同一剩余地址的存量重置基线。
	feed(1, 1, "[1,1,0]", "[0,0,0,0]")
	feed(1, 1, "[0,0,0,0]", "[0,0,0,0]")
	feed(800, 500, "[600,300,200,200]", "[0,300,200,0]")
	r.checkpoint()
	r.newCtl()
	feed(800, 500, "[600,300,200,200]", "[0,300,200,0]")
	_, q := hnc04View(t, r.c, tMAC)
	month, _ := r.month(1)
	if q["used_today"] != uint64(1800) || q["used_month"] != uint64(1800) || month != (rxTxPair{1000, 800}) {
		t.Fatalf("恢复并重复读取后期望 1000/800，实际 %+v %+v", month, q)
	}
}

// 离零点还很久就失去控制器，下一份读数跨过日界。不能把整段增量归给新日。
func TestQuotaMissingMidnight(t *testing.T) {
	for _, d := range []int{29, 30} {
		for _, dpi := range []bool{false, true} {
			t.Run(fmt.Sprintf("day%d/dpi%t", d, dpi), func(t *testing.T) {
				r := quotaLabStart(t, time.Date(2026, 11, d, 23, 42, 1, 0, time.UTC))
				r.quota(tMAC, "daily_gb", "0.008")
				r.sample(0, 0)
				r.checkpoint()
				r.sample(6<<20, 0)
				r.newCtl()
				r.jump(18 * time.Minute)
				if dpi {
					writeFileT(t, filepath.Join(r.dir, "data/dpi_history/stats."+r.now.Format("20060102")+".jsonl"), usageRow620(r.now, tMAC, 3<<20, 0))
				}
				r.sample(9<<20, 0)
				var day, month uint64
				if dpi {
					day = 3 << 20
				}
				month = day
				if d == 29 {
					month = 9 << 20
				}
				_, q := hnc04View(t, r.c, tMAC)
				if q["used_today"] != day || q["used_month"] != month || q["history_status"] == "ok" || r.rules[tMAC].Blocked {
					t.Fatalf("跨界缺口应只计本期有据下限 %+v", q)
				}
				r.checkpoint()
				r.newCtl()
				r.sample(13<<20, 0)
				_, q = hnc04View(t, r.c, tMAC)
				if q["used_today"] != uint64(4<<20) || r.rules[tMAC].Blocked {
					t.Fatalf("重采后应恢复差分且与历史取大值 %+v", q)
				}
			})
		}
	}
}

func TestQuotaShutdownCheckpoint(t *testing.T) {
	for _, mode := range []string{"loop", "service", "other_installation"} {
		t.Run(mode, func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 10, 2, 14, 0, 0, 0, time.UTC))
			r.quota(tMAC, "daily_gb", "1")
			r.sample(0, 0)
			r.sample(4<<20, 2<<20)
			if mode == "loop" {
				stop := make(chan struct{})
				close(stop)
				r.c.Loop(stop)
			} else {
				var other string
				if mode == "other_installation" {
					other = t.TempDir()
					if err := os.Mkdir(filepath.Join(other, "run"), 0700); err != nil {
						t.Fatal(err)
					}
					prev := puEng.Swap(&puEngine{hncDir: other})
					t.Cleanup(func() { puEng.Store(prev); clockForget(other) })
				}
				eng := puEng.Load()
				s := &server{hncDir: r.dir, limitCtl: r.c}
				s.flushCriticalStateOnShutdown(r.now)
				s.flushCriticalStateOnShutdown(r.now)
				if puEng.Load() != eng {
					t.Fatal("关停不应启动或替换本机流量引擎")
				}
				if other != "" {
					if _, err := os.Stat(filepath.Join(other, "run", "clock_state.json")); !os.IsNotExist(err) {
						t.Fatal("不应补存其他安装目录的时钟或账本")
					}
				}
			}
			r.newCtl()
			if u := r.c.st.Devices[tMAC].Usage; u.MonthBytes != 6<<20 || u.PrevRx != 4<<20 || u.PrevTx != 2<<20 {
				t.Fatalf("停止后未保留落盘前最后增量 %+v", u)
			}
		})
	}
}

func TestQuotaBillingOverlap(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 10, 16, 10, 0, 1, 0, time.UTC))
	set := func(day string) {
		if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": day}, r.now); !v.OK {
			t.Fatal(v)
		}
	}
	set("15")
	r.quota(tMAC, "monthly_gb", "0.008")
	r.sample(0, 0)
	r.sample(10<<20, 0)
	r.jump(6 * 24 * time.Hour)
	r.sample(10<<20, 0)
	r.sample(13<<20, 4<<20)
	r.jump(24 * time.Hour)
	r.sample(13<<20, 4<<20)
	r.sample(14<<20, 4<<20)
	r.checkpoint()
	r.newCtl()
	set("20")
	cold, _ := r.month(20)
	r.sample(14<<20, 4<<20)
	_, q := hnc04View(t, r.c, tMAC)
	hot, _ := r.month(20)
	if cold != (rxTxPair{4 << 20, 4 << 20}) || hot != cold || q["used_month"] != uint64(8<<20) || r.rules[tMAC].Blocked {
		t.Fatalf("新账期只应保留 22、23 日的 8 MiB，冷读 %+v 刷新 %+v 配额 %+v", cold, hot, q)
	}
	r.newCtl()
	set("15")
	r.sample(14<<20, 4<<20)
	_, q = hnc04View(t, r.c, tMAC)
	if q["used_month"] != uint64(18<<20) || !r.rules[tMAC].Blocked {
		t.Fatalf("切回原账期应可恢复 %+v", q)
	}
	r.jump(31 * 24 * time.Hour)
	r.sample(14<<20, 4<<20)
	_, q = hnc04View(t, r.c, tMAC)
	if q["used_month"] != uint64(0) || r.rules[tMAC].Blocked {
		t.Fatalf("自然跨期未清零 %+v", q)
	}
}

// 策略在整分钟后 1 秒调度，看门狗最后一轮可能比它早几秒。
func TestQuotaMidnightPollingSkew(t *testing.T) {
	r := quotaLabStart(t, time.Date(2026, 11, 30, 23, 58, 1, 0, time.UTC))
	r.quota(tMAC, "monthly_gb", "0.008")
	r.sample(0, 0)
	countAt630(t, r.ctlFixture, r.now.Add(-2*time.Second), 6<<20, 0)
	r.c.tick(r.now)
	r.jump(time.Minute)
	r.newCtl()
	r.sample(9<<20, 0)
	_, q := hnc04View(t, r.c, tMAC)
	if q["used_month"] != uint64(3<<20) || q["used_today"] != uint64(3<<20) || r.rules[tMAC].Blocked {
		t.Fatalf("日界前最后一轮已过账，不应丢弃已证实的差额 %+v", q)
	}
}

// 同时超过日限和月限。换区后月限待核实，日限仍然生效；次日不得丢失月限凭据。
func TestQuotaBothReceipts(t *testing.T) {
	loc := time.FixedZone("east", 9*3600)
	r := quotaLabStart(t, time.Date(2026, 9, 8, 13, 0, 1, 0, loc))
	if v := r.c.actionQuotaSet(map[string]string{"mac": tMAC, "daily_gb": "1", "monthly_gb": "3", "action": "block"}); !v.OK {
		t.Fatal(v)
	}
	oldTime := time.Date(2026, 9, 1, 3, 0, 0, 0, loc)
	writeFileT(t, filepath.Join(r.dir, "data/dpi_history/stats."+oldTime.UTC().Format("20060102")+".jsonl"), usageRow620(oldTime, tMAC, 4*bytesPerGB, 0))
	r.sample(0, 0)
	r.sample(2*bytesPerGB, 0)
	if !r.rules[tMAC].Blocked {
		t.Fatal("未触发配额")
	}
	r.now = r.now.UTC()
	r.newCtl()
	r.sample(2*bytesPerGB, 0)
	_, q := hnc04View(t, r.c, tMAC)
	if !r.rules[tMAC].Blocked || q["triggered"] != true || q["history_reason"] != "period_unverified" {
		t.Fatal(q)
	}
	r.jump(24 * time.Hour)
	r.newCtl()
	r.sample(2*bytesPerGB, 0)
	_, q = hnc04View(t, r.c, tMAC)
	if !r.rules[tMAC].Blocked || q["triggered"] != false || q["preserved"] != true {
		t.Fatalf("日限已到期，仍应保持月限 %+v", q)
	}
}

// 账本保留的 DPI 下限来自确有时间戳的记录。日志轮转后，只迁移可证明在窗口内的一份。
func TestQuotaBillingHistoryOnly(t *testing.T) {
	for _, day := range []int{18, 25} {
		t.Run(fmt.Sprintf("day%d", day), func(t *testing.T) {
			r := quotaLabStart(t, time.Date(2026, 10, 25, 14, 0, 1, 0, time.UTC))
			set := func(day string) {
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": day}, r.now); !v.OK {
					t.Fatal(v)
				}
			}
			set("15")
			r.quota(tMAC, "monthly_gb", "0.005")
			at := time.Date(2026, 10, day, 11, 0, 1, 0, time.UTC)
			path := filepath.Join(r.dir, "data/dpi_history/stats."+at.Format("20060102")+".jsonl")
			writeFileT(t, path, usageRow620(at, tMAC, 3<<20, 4<<20))
			r.sample(0, 0)
			if !r.rules[tMAC].Blocked {
				t.Fatal("未触发月限")
			}
			r.checkpoint()
			if err := os.Remove(path); err != nil {
				t.Fatal(err)
			}
			set("20")
			r.newCtl()
			cold, _ := r.month(20)
			r.sample(0, 0)
			_, q := hnc04View(t, r.c, tMAC)
			warm, _ := r.month(20)
			var want rxTxPair
			if day == 25 {
				want = rxTxPair{3 << 20, 4 << 20}
			}
			if cold != want || warm != want || r.rules[tMAC].Blocked != (day == 25) || q["used_month"] != want.RX+want.TX {
				t.Fatalf("按来源时间迁移单独保留的历史下限，期望%+v，冷读%+v/%+v %+v", want, cold, warm, q)
			}
		})
	}
}

func TestQuotaBillingQuietMidnight(t *testing.T) {
	for _, tc := range []struct {
		name string
		day  int
		hour int
		want rxTxPair
	}{
		{"same_day", 20, 22, rxTxPair{13 << 20, 3 << 20}},
		{"within_period", 20, 23, rxTxPair{13 << 20, 3 << 20}},
		{"across_cut", 23, 23, rxTxPair{1 << 20, 0}},
		{"no_baseline", 20, 23, rxTxPair{1 << 20, 0}},
		{"new_zone", 23, 23, rxTxPair{13 << 20, 3 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loc := time.FixedZone("east", 8*3600)
			r := quotaLabStart(t, time.Date(2026, 10, 16, 10, 0, 1, 0, loc))
			set := func(day int) {
				if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(day)}, r.now); !v.OK {
					t.Fatal(v)
				}
			}
			set(15)
			r.quota(tMAC, "monthly_gb", "0.012")
			r.sample(0, 0)
			r.sample(10<<20, 0)
			// 22 日若已重新采到基线，下一分钟的 15 MiB 最早也只能发生在 22 日。
			r.jump(time.Date(2026, 10, 22, tc.hour, 59, 1, 0, loc).Sub(r.now))
			if tc.name == "no_baseline" {
				r.jump(time.Minute)
			} else {
				r.sample(10<<20, 0)
			}
			r.sample(22<<20, 3<<20)
			r.sample(23<<20, 3<<20)
			r.checkpoint()
			r.newCtl()
			if tc.name == "new_zone" {
				r.now = r.now.In(time.FixedZone("east9", 9*3600))
			}
			set(tc.day)
			cold, _ := r.month(tc.day)
			r.sample(23<<20, 3<<20)
			_, q := hnc04View(t, r.c, tMAC)
			hot, _ := r.month(tc.day)
			want := tc.want.RX + tc.want.TX
			if cold != tc.want || hot != tc.want || q["used_month"] != want || r.rules[tMAC].Blocked != (want > 12<<20) {
				t.Fatalf("期望 %+v，冷读 %+v，刷新 %+v，配额 %v，封锁 %t", tc.want, cold, hot, q["used_month"], r.rules[tMAC].Blocked)
			}
		})
	}
}

func TestQuotaCachedObservation(t *testing.T) {
	for _, mode := range []string{"fresh", "cached", "restart", "same_month", "same_day", "invalid_time"} {
		t.Run(mode, func(t *testing.T) {
			now := time.Date(2026, 11, 30, 23, 46, 1, 0, time.UTC)
			if mode == "same_month" {
				now = now.Add(-24 * time.Hour)
			} else if mode == "same_day" {
				now = now.Add(-12 * time.Hour)
			}
			r := quotaLabStart(t, now)
			r.quota(tMAC, "daily_gb", "0.008")
			feed := func(rx int64, cached bool) {
				meta := fmt.Sprintf(`"stats_cached":%t`, cached)
				if mode == "invalid_time" && cached {
					meta = `"stats_at_ms":"bad"`
				}
				r.snapshot(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.101","iface":"wlan2","last_seen":%d,"rx_bytes":%d,"tx_bytes":0,"stats_binding":"fixed",%s}}`, tMAC, r.now.Unix(), rx<<20, meta), true)
			}
			feed(2, false)
			r.jump(12 * time.Minute)
			// 邻居在 23:59 再次活动。只有实际重读到的 2 MiB 可作为跨日基线。
			feed(2, mode != "fresh")
			s := &server{hncDir: r.dir, jsonCache: newJSONFileCache()}
			s.sampleRatesOnce()
			if mode == "restart" {
				r.checkpoint()
				r.newCtl()
			}
			feed(11, false)
			s.sampleRatesOnce()
			if rate := s.rates[tMAC].rxBps; (rate > 0) != (mode == "fresh") {
				t.Fatalf("只有两次有效采样可以产生速率，实际 %d B/s", rate)
			}
			feed(14, false)
			_, q := hnc04View(t, r.c, tMAC)
			m, _ := r.month(1)
			day, month := uint64(3<<20), uint64(3<<20)
			if mode == "fresh" || mode == "same_day" {
				day = 12 << 20
			}
			if day == 12<<20 || mode == "same_month" {
				month = 12 << 20
			}
			if q["used_today"] != day || q["used_month"] != month || m != (rxTxPair{RX: month}) ||
				r.rules[tMAC].Blocked != (day == 12<<20) || (q["history_reason"] == unverifiedPeriod) != (day == 3<<20) {
				t.Fatalf("期望日 %d 月 %d，实际日 %v 月 %v，月账 %+v，封锁 %t，缺口 %v", day, month, q["used_today"], q["used_month"], m, r.rules[tMAC].Blocked, q["history_reason"])
			}
		})
	}
}

func TestQuotaRepublishedMidnight(t *testing.T) {
	for _, mode := range []string{"missed", "already_seen", "same_month", "fresh"} {
		t.Run(mode, func(t *testing.T) {
			start := time.Date(2026, 11, 30, 23, 59, 1, 0, time.UTC)
			if mode == "same_month" {
				start = start.Add(-24 * time.Hour)
			}
			r := quotaLabStart(t, start)
			r.quota(tMAC, "daily_gb", "0.008")
			feed := func(rx int64, stamp string, process bool, step time.Duration) {
				r.snapshotWithStep(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.101","iface":"wlan2","last_seen":%d,"rx_bytes":%d,"tx_bytes":0,"stats_binding":"fixed"%s}}`, tMAC, r.now.Unix(), rx<<20, stamp), process, step)
			}
			feed(2, "", true, 57*time.Second)
			// 23:59:58 读到 11 MiB。三秒后仅重发设备信息，计数属于上一日。
			stamp := fmt.Sprintf(`,"stats_at_ms":%d`, r.now.UnixMilli())
			feed(11, "", mode == "already_seen", 3*time.Second)
			if mode == "fresh" {
				stamp = ""
			}
			feed(11, stamp, true, 5*time.Second)
			_, q := hnc04View(t, r.c, tMAC)
			fresh := mode == "fresh"
			expected := uint64(0)
			if fresh {
				expected = 9 << 20
			}
			if q["used_today"] != expected || r.rules[tMAC].Blocked != fresh {
				t.Errorf("午夜重发后，日 %v，封锁 %t", q["used_today"], r.rules[tMAC].Blocked)
			}
			feed(14, "", true, time.Minute)
			_, q = hnc04View(t, r.c, tMAC)
			day, month := uint64(3<<20), uint64(3<<20)
			if fresh {
				day = 12 << 20
			}
			if fresh || mode == "same_month" {
				month = 12 << 20
			}
			if q["used_today"] != day || q["used_month"] != month || r.rules[tMAC].Blocked != fresh {
				t.Fatalf("期望日 %d 月 %d，实际日 %v 月 %v，封锁 %t", day, month, q["used_today"], q["used_month"], r.rules[tMAC].Blocked)
			}
		})
	}
	t.Run("rate", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			s := &server{hncDir: t.TempDir(), jsonCache: newJSONFileCache()}
			path := filepath.Join(s.hncDir, "data", "devices.json")
			time.Sleep(125 * time.Millisecond)
			start := time.Now()
			for i, delay := range []time.Duration{0, 6 * time.Second, 4 * time.Second} {
				time.Sleep(delay)
				stamp := ""
				if i == 1 {
					stamp = fmt.Sprintf(`,"stats_at_ms":%d`, start.Add(5*time.Second).UnixMilli())
				}
				writeFileT(t, path, fmt.Sprintf(`{"%s":{"rx_bytes":%d,"tx_bytes":%d%s}}`, tMAC, i*12500000, i*150000, stamp))
				if err := os.Chtimes(path, time.Now(), time.Now()); err != nil {
					t.Fatal(err)
				}
				s.sampleRatesOnce()
				if got := s.rates[tMAC]; i > 0 && got != (rateOut{rxBps: 2500000, txBps: 30000}) {
					t.Errorf("第 %d 帧应按原采样间隔五秒换算，实际 %+v", i, got)
				}
			}
		})
	})
}
