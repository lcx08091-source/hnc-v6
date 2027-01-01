//go:build linux

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestLegacyStatsSourceChange(t *testing.T) {
	for _, mode := range []string{"handoff", "stable", "smaller", "mixed", "iface", "binding"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			for _, sub := range []string{"bin", "data", "run", "logs"} {
				if err := os.Mkdir(filepath.Join(dir, sub), 0700); err != nil {
					t.Fatal(err)
				}
			}
			for _, name := range []string{"stats_sample.sh", "stats_rollup.sh", "hnc_clock.sh"} {
				b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
				if err != nil {
					t.Fatal(err)
				}
				if err = os.WriteFile(filepath.Join(dir, "bin", name), b, 0600); err != nil {
					t.Fatal(err)
				}
			}
			const other = "aa:bb:cc:dd:ee:02"
			const oldIP = "192.0.2.10"
			const nextIP = "192.0.2.11"
			start := time.Date(2026, 11, 12, 23, 40, 0, 0, time.UTC)
			snapshot := func(i int, counters map[string][2]int64, owners map[string]string) {
				at := start.Add(time.Duration(i) * 5 * time.Minute)
				var numbers, flat string
				rows := map[string]map[string]any{}
				for _, m := range []string{tMAC, other} {
					ip := owners[m]
					if ip == "" {
						continue
					}
					c := counters[ip]
					numbers += fmt.Sprintf("%s %d %d\n", ip, c[0], c[1])
					iface := "wlan2"
					if mode == "iface" && i >= 2 {
						iface = "wlan3"
					}
					flat += fmt.Sprintf("%s\t%s\t%s\n", m, ip, iface)
					rows[m] = map[string]any{"mac": m, "ip": ip, "iface": iface, "last_seen": at.Unix()}
					if mode == "binding" {
						rows[m]["stats_families"] = [4]int64{c[0], c[1], 0, 0}
						rows[m]["stats_carry"] = [4]int64{0, 10, 0, 20}
						rows[m]["stats_binding"] = "one"
						if i >= 2 {
							rows[m]["stats_binding"] = "two"
						}
					}
				}
				b, _ := json.Marshal(rows)
				writeFileT(t, filepath.Join(dir, "fixture"), numbers)
				writeFileT(t, filepath.Join(dir, "run", "devices.flat"), flat)
				writeFileT(t, filepath.Join(dir, "data", "devices.json"), string(b))
				cmd := exec.CommandContext(t.Context(), "/bin/sh", "bin/stats_sample.sh")
				cmd.Dir = dir
				cmd.Env = []string{"PATH=/usr/bin:/bin", "HNC_DIR=" + dir, "HNC_TEST_MODE=1", "TZ=UTC0", "BACKUP_RETAIN_DAYS=0", "STATS_ALL_CMD=cat ./fixture", fmt.Sprintf("HNC_CLOCK_UPTIME=%d", 3600+i*300), fmt.Sprintf("HNC_CLOCK_NOW=%d", at.Unix())}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("样本%d %v %s %s", i, err, out, readFileStr(filepath.Join(dir, "logs", "stats.log")))
				}
			}
			total := func(i int, span string) ([2]int64, bool) {
				rows, partial, err := readLegacyStats(t.Context(), dir, span, tMAC, start.Add(time.Duration(i)*5*time.Minute))
				if err != nil {
					t.Fatal(err)
				}
				var pair [2]int64
				for _, b := range rows {
					if b.Sampled {
						pair[0] += b.RX
						pair[1] += b.TX
					}
				}
				return pair, partial
			}
			// 首次增量 400/200。新主机接手时旧计数未变，接手后只传 17/13。
			next := [2]int64{20000, 30000}
			if mode == "smaller" {
				next = [2]int64{100, 80}
			}
			if mode == "mixed" {
				next = [2]int64{20000, 80}
			}
			for i := 0; i < 2; i++ {
				owners := map[string]string{tMAC: oldIP}
				if mode != "stable" {
					owners[other] = nextIP
				}
				snapshot(i, map[string][2]int64{oldIP: {int64(i) * 400, int64(i) * 200}, nextIP: next}, owners)
			}
			same := nextIP
			if mode == "stable" || mode == "iface" || mode == "binding" {
				same = oldIP
			}
			snapshot(2, map[string][2]int64{same: next}, map[string]string{tMAC: same})
			next[0] += 17
			next[1] += 13
			snapshot(3, map[string][2]int64{same: next}, map[string]string{tMAC: same})
			today, part := total(3, "today")
			snapshot(4, map[string][2]int64{same: next}, map[string]string{tMAC: same})
			week, pw := total(4, "week")
			month, pm := total(4, "month")
			known := [2]int64{417, 213}
			if mode == "stable" {
				known = next
			}
			t.Logf("#052 %s 可归属收发B=%v 今日=%v 周=%v 月=%v partial=%t/%t/%t", mode, known, today, week, month, part, pw, pm)
			if today != week || week != month || part != pw || part != pm || part != (mode != "stable") || today != known {
				t.Fatal("差分结果或缺口标记变化")
			}
		})
	}
}

func TestAppHistoryDayCoverage(t *testing.T) {
	for _, mode := range []string{"full", "missing", "zero", "invalid", "legacy", "empty", "other", "active", "bytes"} {
		t.Run(mode, func(t *testing.T) {
			dir, s := period620Setup(t)
			now := time.Now()
			for offset := -4; offset <= 0; offset++ {
				date := now.AddDate(0, 0, offset).Format("20060102")
				path := appUsagePath(dir, date)
				value := uint64(111)
				if mode == "empty" {
					continue
				}
				if offset == -2 {
					switch mode {
					case "missing":
						continue
					case "zero":
						value = 0
					case "invalid":
						writeFileT(t, path, "{")
						continue
					case "legacy":
						path = appUsageLegacyPath(dir, date)
					}
				}
				day := newDay(date)
				k := period620Dev + "|sample"
				if offset == -2 && mode == "other" {
					k = "be:ef:00:11:22:33|sample"
				}
				if offset != -2 || mode != "active" {
					day.Hours["0"] = map[string][2]uint64{k: {value, value * 2}}
				}
				if offset != -2 || mode != "bytes" {
					day.Active = map[string]map[string]uint32{"0": {k: uint32(value)}}
				}
				b, err := marshalAppDay(day)
				if err != nil {
					t.Fatal(err)
				}
				writeFileT(t, path, string(b))
			}
			usage := period620Get(t, s, "app_usage?days=5&mac="+period620Dev)
			active := period620Get(t, s, "app_time?days=5&mac="+period620Dev)
			for _, r := range []struct {
				resp         map[string]any
				metric, skip string
			}{{usage, "total_up", "active"}, {active, "total_active_sec", "bytes"}} {
				recorded, zero, missing, failed := []any{}, []any{}, []any{}, []any{}
				status := "available"
				for offset := -4; offset <= 0; offset++ {
					date := now.AddDate(0, 0, offset).Format("20060102")
					switch {
					case mode == "empty":
						status = "empty"
						missing = append(missing, date)
					case offset != -2:
						recorded = append(recorded, date)
					case mode == "missing" || mode == "other" || mode == r.skip:
						missing = append(missing, date)
					case mode == "zero":
						zero = append(zero, date)
					case mode == "invalid":
						status = "partial"
						failed = append(failed, date)
					default:
						recorded = append(recorded, date)
					}
				}
				expected := map[string]any{
					"total_days": 5., "covered_days": float64(len(recorded) + len(zero)),
					"recorded_dates": recorded, "zero_dates": zero,
					"missing_dates": missing, "error_dates": failed,
				}
				t.Logf("#058 %s %s=%v 状态=%v 覆盖=%v", mode, r.metric, r.resp[r.metric], r.resp["history_status"], r.resp["coverage"])
				if !reflect.DeepEqual(r.resp["coverage"], expected) || r.resp["history_status"] != status || r.resp[r.metric] != float64(len(recorded)*111) ||
					(mode != "empty" && r.resp["since"] != now.AddDate(0, 0, -4).Format("20060102")) {
					t.Fatalf("每个日期只能归类一次，期望 %v", expected)
				}
			}
			if mode == "other" {
				all := period620Get(t, s, "app_usage?days=5")
				if all["coverage"].(map[string]any)["covered_days"] != 5. || all["total_up"] != 555. {
					t.Fatal("未过滤设备时应纳入其他设备样本")
				}
			}
		})
	}
}
