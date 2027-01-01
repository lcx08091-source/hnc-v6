//go:build linux

package main

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/devscan"
	"hnc.io/dpid/neigh"
)

// 三组测试各自维护逐笔增量，不用被测控制器的复位、账期和阈值逻辑生成期望值。
// 在隔离目录推进时钟。控制器重启后从磁盘恢复，规则执行沿用 quotaLab 的替身。
// HNC_FULL_ACCOUNTING=1 扩展到 467 日和每组 4097 次原始观测。
const onePercentGiB = (1 << 30) / 100

func replayStatus(status string, usage rxTxPair) bool {
	return status == "ok" || status == "empty" && usage == (rxTxPair{})
}

func TestIndependentCalendarLedger(t *testing.T) {
	for idx, z := range []string{"UTC", "America/New_York", "Asia/Kathmandu"} {
		t.Run(z, func(t *testing.T) {
			loc, err := time.LoadLocation(z)
			if err != nil {
				t.Fatal(err)
			}
			billing := []int{1, 15, 28}[idx]
			date := time.Date(2027, 11, 1, 0, 0, 4, 0, loc)
			r := quotaLabStart(t, date)
			if v := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(billing)}, r.now); !v.OK {
				t.Fatal(v)
			}
			r.quota(tMAC, "daily_gb", "0.01")
			var rx, tx int64
			var monthly rxTxPair
			sample := func(at time.Time, day uint64) {
				t.Helper()
				r.jump(at.Sub(r.now))
				r.snapshotWithStep(fmt.Appendf(nil, `{"%s":{"ip":"192.168.43.5","iface":"wlan2","last_seen":%d,"rx_bytes":%d,"tx_bytes":%d,"stats_binding":"fixture","stats_at_ms":%d,"stats_families":[%d,0,0,%d]}}`, tMAC, r.now.Unix(), rx, tx, r.now.UnixMilli(), rx, tx), true, 0)
				_, q := hnc04View(t, r.c, tMAC)
				got, status := r.month(billing)
				if got != monthly || !replayStatus(status, got) || q["history_status"] != "ok" ||
					q["used_today"] != day || q["used_month"] != monthly.RX+monthly.TX ||
					r.rules[tMAC].Blocked != (day >= onePercentGiB) {
					t.Fatalf("now=%s want day=%d month=%+v got month=%+v %q charge=%v blocked=%v", r.now, day, monthly, got, status, q, r.rules[tMAC].Blocked)
				}
			}
			days := 125
			if os.Getenv("HNC_FULL_ACCOUNTING") == "1" {
				days = 467
			}
			for i := 0; i < days; i++ {
				if date.Day() == billing {
					monthly = rxTxPair{}
				}
				sample(date, 0)
				dr := int64((i*123%9+1)*400 + 17)
				dt := int64((i+1)%4*6_000_000 + 31)
				rx += dr
				tx += dt
				monthly.RX += uint64(dr)
				monthly.TX += uint64(dt)
				sample(time.Date(date.Year(), date.Month(), date.Day(), 12, 0, 0, 0, loc), uint64(dr+dt))
				date = date.AddDate(0, 0, 1)
				sample(date.Add(-20*time.Second), uint64(dr+dt))
				if i%7 == 0 {
					if err := r.c.saveStateLocked(r.now, true); err != nil {
						t.Fatal(err)
					}
					r.newCtl()
					sample(date.Add(-15*time.Second), uint64(dr+dt))
				}
			}
			t.Logf("billing=%d days=%d reloads=%d readings=%d bytes=%d end=%v", billing, days, (days+6)/7, days*3+(days+6)/7, rx+tx, date)
		})
	}
}

// 交互只允许结算日 1 至 28。内部日期函数还要处理旧数据的 29 至 31 和月末截断。
func TestCalendarBoundsOracle(t *testing.T) {
	for _, z := range []string{"Asia/Shanghai", "America/New_York", "America/Santiago", "Australia/Lord_Howe", "Asia/Kathmandu", "Pacific/Apia"} {
		loc, e := time.LoadLocation(z)
		if e != nil {
			t.Fatal(e)
		}
		for day := 1; day <= 31; day++ {
			var entry time.Time
			for date := time.Date(2026, 12, 1, 12, 0, 0, 0, loc); date.Year() <= 2029; date = date.AddDate(0, 0, 1) {
				if date.Day() == day || date.Day() < day && date.AddDate(0, 0, 1).Month() != date.Month() {
					entry = date
				}
				if entry.IsZero() {
					continue
				}
				at := billingPeriodStart(date, day)
				if at.Year() != entry.Year() || at.YearDay() != entry.YearDay() || at.Add(-time.Second).YearDay() == entry.YearDay() || at.After(date) {
					t.Fatalf("zone=%s bill=%d date=%v got=%v want=%v", z, day, date, at, entry)
				}
			}
		}
	}
}

// 逐次推进七个计数器。每次重置单独发生，不假设清零之间还能还原未观测用量。
func TestAccountingPathOracle(t *testing.T) {
	const ip = "192.0.2.88"
	for seed := uint64(1); seed <= 3; seed++ {
		t.Run(fmt.Sprint(seed), func(t *testing.T) {
			g := rand.New(rand.NewPCG(1729, seed))
			r := quotaLabStart(t, time.Date(2028, 2, 29, 2, 20, 0, 0, time.UTC))
			table := devscan.NewTable("wlan2", 7)
			r.quota(tMAC, "daily_gb", "0.125")
			var current [7]int64
			var rx, tx uint64
			var reloads, clears, ticks int
			size := 1024
			if os.Getenv("HNC_FULL_ACCOUNTING") == "1" {
				size = 4096
			}
			for i := 0; i <= size; i++ {
				if i != 0 {
					for j, old := range current {
						if g.IntN(19) == 0 && old > 0 {
							current[j] = 0
							clears++
							continue
						}
						n := g.Int64N(64000)
						current[j] += n
						if j == 1 || j == 6 {
							tx += uint64(n)
						} else {
							rx += uint64(n)
						}
					}
				}
				table.FullSync([]neigh.Entry{{IfIndex: 7, IP: net.ParseIP(ip), MAC: tMAC, State: neigh.NUDReachable, HasCacheInfo: true}}, r.now)
				cur6 := int64(0)
				byAddr := map[string]int64{}
				for j := 2; j < 6; j++ {
					byAddr[fmt.Sprintf("2001:db8::%d", j)] = current[j]
					cur6 += current[j]
				}
				stats := map[string][2]int64{ip: {current[0] + cur6, current[1] + current[6]}}
				owners := table.SnapshotStatsOwners()
				owners.AttachStats(map[string]devscan.FamilyStats{ip: {Bytes: [4]int64{current[0], current[1], cur6, current[6]}, IPv6RX: byAddr}}, stats, nil, nil)
				owners.MarkCached(r.now)
				b := table.RenderObservedJSON(stats, nil, owners)
				if i == 0 || i == size || g.IntN(7) == 0 {
					ticks++
					r.snapshotWithStep(b, true, 0)
					if g.IntN(13) == 0 {
						if err := r.c.saveStateLocked(r.now, true); err != nil {
							t.Fatal(err)
						}
						r.newCtl()
						reloads++
						r.snapshotWithStep(b, true, 0)
					}
					got, status := r.month(1)
					_, q := hnc04View(t, r.c, tMAC)
					if got != (rxTxPair{RX: rx, TX: tx}) || !replayStatus(status, got) ||
						q["used_today"] != rx+tx || q["used_month"] != rx+tx ||
						r.rules[tMAC].Blocked != (rx+tx >= 1<<27) {
						t.Fatalf("i=%d expected rx=%d tx=%d got=%+v status=%s blocked=%v q=%+v json=%s", i, rx, tx, got, status, r.rules[tMAC].Blocked, q, b)
					}
				}
				r.jump(2 * time.Second)
			}
			if !r.rules[tMAC].Blocked || clears == 0 || reloads == 0 {
				t.Fatalf("未触发限额、复位或重启：blocked=%t clears=%d reloads=%d", r.rules[tMAC].Blocked, clears, reloads)
			}
			t.Logf("seed=%d readings=%d columns=7 clear=%d deductions=%d restarts=%d rx=%d tx=%d", seed, size+1, clears, ticks, reloads, rx, tx)
		})
	}
}

// 一份设备表同时交给配额和真实采样脚本，核对闰日交界处的日、周和月查询。
func TestLedgerAllConsumers(t *testing.T) {
	for _, z := range []string{"UTC", "America/New_York", "Asia/Kathmandu"} {
		t.Run(z, func(t *testing.T) {
			const ip = "192.0.2.88"
			loc, err := time.LoadLocation(z)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Date(2028, 2, 28, 23, 46, 45, 0, loc)
			r := quotaLabStart(t, start)
			table := devscan.NewTable("wlan2", 7)
			r.quota(tMAC, "daily_gb", "0.01")
			shell := t.TempDir()
			for _, sub := range []string{"bin", "data", "run", "logs"} {
				if e := os.Mkdir(filepath.Join(shell, sub), 0700); e != nil {
					t.Fatal(e)
				}
			}
			for _, file := range []string{"stats_sample.sh", "stats_rollup.sh", "hnc_clock.sh"} {
				b, e := os.ReadFile(filepath.Join("../../bin", file))
				if e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(filepath.Join(shell, "bin", file), b, 0700); e != nil {
					t.Fatal(e)
				}
			}
			read := func(name string) string {
				b, err := os.ReadFile(filepath.Join(shell, name))
				if err != nil {
					return err.Error()
				}
				return string(b)
			}
			var firstDay rxTxPair
			var through rxTxPair
			step := func(offset int, v4up, v4dn, v6up, v6a, v6b, rd, td int64, newDay bool) {
				t.Helper()
				at := start.Add(time.Duration(offset) * time.Second)
				r.jump(at.Sub(r.now))
				table.FullSync([]neigh.Entry{{IfIndex: 7, IP: net.ParseIP(ip), MAC: tMAC, State: neigh.NUDReachable, HasCacheInfo: true}}, r.now)
				owners := table.SnapshotStatsOwners()
				fields := [4]int64{v4dn << 20, v4up << 20, (v6a + v6b) << 20, v6up << 20}
				rx, tx := fields[0]+fields[2], fields[1]+fields[3]
				stats := map[string][2]int64{ip: {rx, tx}}
				owners.AttachStats(map[string]devscan.FamilyStats{ip: {Bytes: fields, IPv6RX: map[string]int64{"2001:db8::1": v6a << 20, "2001:db8::2": v6b << 20}}}, stats, nil, nil)
				owners.MarkCached(r.now)
				json, flat := table.RenderObservedSnapshot(stats, nil, owners)
				r.snapshotWithStep(json, true, 0)
				for name, b := range map[string][]byte{"data/devices.json": json, "run/devices.flat": flat, "in": fmt.Appendf(nil, "%s %d %d %d %d %d %d 0 0\n", ip, rx, tx, fields[0], fields[1], fields[2], fields[3])} {
					f := filepath.Join(shell, name)
					if err := os.WriteFile(f, b, 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Chtimes(f, r.now, r.now); err != nil {
						t.Fatal(err)
					}
				}
				cmd := exec.CommandContext(t.Context(), "sh", filepath.Join(shell, "bin/stats_sample.sh"))
				cmd.Dir = shell
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HNC_TEST_MODE=1", "TZ=" + z, "HNC_DIR=" + shell,
					"HNC_CLOCK_NOW=" + fmt.Sprint(at.Unix()), "HNC_CLOCK_UPTIME=" + fmt.Sprint(offset+7200),
					"STATS_ALL_CMD=cat in", "BACKUP_RETAIN_DAYS=0", "RAW_RETAIN_HOURS=48",
				}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("shell failed step=%d %v %s %s", offset, err, out, read("logs/stats.log"))
				}
				raw, err := os.ReadFile(filepath.Join(shell, "data/stats_raw.jsonl"))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Contains(raw, []byte(`"stats_carry"`)) {
					t.Fatalf("no evidence in rollup: %s input=%s", read("data/stats_raw.jsonl"), json)
				}
				through.RX += uint64(rd) << 20
				through.TX += uint64(td) << 20
				if !newDay {
					firstDay = through
				}
				if offset == 0 {
					return
				}
				if offset == 780 || offset == 815 {
					if e := r.c.saveStateLocked(r.now, true); e != nil {
						t.Fatal(e)
					}
					r.newCtl()
					r.snapshotWithStep(json, true, 0)
				}
				want := through
				if newDay {
					want.RX -= firstDay.RX
					want.TX -= firstDay.TX
				}
				got, status := r.month(1)
				_, q := hnc04View(t, r.c, tMAC)
				if got != through || status != "ok" || q["used_today"] != want.RX+want.TX || r.rules[tMAC].Blocked != (want.RX+want.TX >= onePercentGiB) {
					t.Fatalf("quota now=%s got=%+v/%s want=%+v day=%+v actual=%v", at, got, status, through, want, q)
				}
				for _, span := range []string{"today", "week", "month"} {
					buckets, gap, e := readLegacyStats(t.Context(), shell, span, tMAC, r.now)
					var gr, gt int64
					for _, b := range buckets {
						gr += b.RX
						gt += b.TX
					}
					total := through
					if span == "today" {
						total = want
					}
					if e != nil || gap || gr != int64(total.RX) || gt != int64(total.TX) {
						t.Fatalf("now=%s span=%s want=%+v got=%d/%d gap=%v err=%v\nraw=%s daily=%s", at, span, total, gr, gt, gap, e, read("data/stats_raw.jsonl"), read("data/stats_daily.jsonl"))
					}
				}
				t.Logf("time=%s day=%+v period=%+v blocked=%t", at, want, through, r.rules[tMAC].Blocked)
			}
			step(0, 0, 0, 0, 0, 0, 0, 0, false)
			step(420, 1, 1, 1, 3, 2, 6, 2, false)
			step(720, 1, 2, 2, 0, 4, 3, 1, false)
			step(780, 2, 0, 2, 1, 0, 1, 1, false)
			step(815, 2, 0, 2, 1, 0, 0, 0, true)
			step(1055, 2, 0, 0, 2, 5, 6, 0, true)
			step(1300, 0, 3, 3, 0, 8, 6, 3, true)
		})
	}
}

// 用独立的逐日流水检验改结算日。常规用例先积累完整的一月，
// 再逐日轮换结算日；扩展用例经过闰日和时区夏令时切换。
func TestIndependentCalendarReprice(t *testing.T) {
	days, zones := 45, []string{"UTC"}
	if os.Getenv("HNC_FULL_ACCOUNTING") == "1" {
		days, zones = 140, []string{"UTC", "America/New_York", "Australia/Lord_Howe", "Asia/Kathmandu"}
	}
	for idx, z := range zones {
		t.Run(z, func(t *testing.T) {
			loc, err := time.LoadLocation(z)
			if err != nil {
				t.Fatal(err)
			}
			date := time.Date(2027, 12, 1, 0, 0, 0, 0, loc)
			r := quotaLabStart(t, date)
			const capBytes = 16 << 20
			r.quota(tMAC, "monthly_gb", "0.015625")
			type entry struct {
				day    int
				rx, tx uint64
			}
			var history []entry
			var rx, tx int64
			probes, loads := 0, 0
			bill := 1
			for n := 0; n < days; n++ {
				if n >= 35 {
					bill = 1 + (13*n+idx)%28
					if resp := actionPhoneUsageSetAt(r.dir, map[string]string{"billing_day": fmt.Sprint(bill)}, r.now); !resp.OK {
						t.Fatal(resp)
					}
				}
				if n > 0 && n%11 == 0 {
					r.newCtl()
					loads++
				}
				next := date.AddDate(0, 0, 1)
				history = append(history, entry{day: date.Day()})
				for j, at := range []time.Time{date.Add(time.Duration(idx+3) * time.Second), date.Add(12 * time.Hour), next.Add(-12 * time.Second)} {
					var dr, dt uint64
					if j == 0 && n > 0 && idx%2 == 0 {
						dr = 23441
					}
					if j == 1 {
						dr, dt = uint64(n%3+1)<<20, uint64((n*7+4)%5+1)*791
					}
					history[n].rx += dr
					history[n].tx += dt
					rx += int64(dr)
					tx += int64(dt)
					r.jump(at.Sub(r.now))
					countAt630(t, r.ctlFixture, at, rx, tx)
					r.c.tick(at)
					var want rxTxPair
					for k := n; k >= 0; k-- {
						want.RX += history[k].rx
						want.TX += history[k].tx
						if history[k].day == bill {
							break
						}
					}
					got, status := r.month(bill)
					_, q := hnc04View(t, r.c, tMAC)
					day, total := history[n].rx+history[n].tx, want.RX+want.TX
					if got != want || !replayStatus(status, got) || q["history_status"] != "ok" || q["used_today"] != day || q["used_month"] != total || r.rules[tMAC].Blocked != (total >= capBytes) {
						t.Fatalf("now=%v billing=%d want=%v/%v got=%v status=%s quota=%v blocked=%t", at, bill, day, want, got, status, q, r.rules[tMAC].Blocked)
					}
					probes++
				}
				date = next
			}
			t.Logf("days=%d probes=%d restarts=%d", days, probes, loads)
		})
	}
}
