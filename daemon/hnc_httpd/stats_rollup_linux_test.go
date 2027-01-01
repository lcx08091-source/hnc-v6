package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestStatsRollupWestward(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(fmt.Sprintf("later_sample=%t", late), func(t *testing.T) {
			dir := t.TempDir()
			for _, name := range []string{"stats_sample.sh", "stats_rollup.sh", "hnc_clock.sh"} {
				b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
				if err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(dir, "bin", name), string(b))
			}
			const device = statsMAC620 + " 192.0.2.5 wlan2\n"
			writeFileT(t, filepath.Join(dir, "run", "devices.flat"), device)
			start := time.Date(2026, 8, 8, 20, 0, 0, 0, time.UTC)
			sample := func(minutes, count int, zone string) time.Time {
				t.Helper()
				at := start.Add(time.Duration(minutes) * time.Minute)
				writeFileT(t, filepath.Join(dir, "in"), fmt.Sprintf("192.0.2.5 %d %d\n", count, 2*count))
				cmd := exec.CommandContext(t.Context(), "/bin/sh", "bin/stats_sample.sh")
				cmd.Dir = dir
				cmd.Env = []string{"PATH=/usr/bin:/bin", "HNC_DIR=" + dir, "HNC_TEST_MODE=1", "TZ=" + zone, "BACKUP_RETAIN_DAYS=0", "STATS_ALL_CMD=cat ./in", fmt.Sprintf("HNC_CLOCK_UPTIME=%d", 172800+minutes*60), fmt.Sprintf("HNC_CLOCK_NOW=%d", at.Unix())}
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("采样 %s %s %v %s %s", at, zone, err, out, readFileStr(filepath.Join(dir, "logs", "stats.log")))
				}
				return at
			}

			// 东二区已结算 7 日 7 字节、8 日 100 字节。原先 9 日前两笔
			// 增量在 UTC 属于 8 日。切换时两地的日期标签都还是 9 日。
			const east = "Etc/GMT-2"
			sample(-1440, 0, east)
			sample(-1380, 7, east)
			sample(-1320, 7, east)
			sample(-1290, 17, east)
			sample(0, 27, east)
			sample(110, 107, east)
			sample(125, 127, east)
			sample(225, 157, east)
			if late {
				sample(242, 162, east)
			}
			check := func(at time.Time, gap bool, want ...int64) {
				t.Helper()
				for _, span := range []string{"week", "month", "all"} {
					rows, partial, err := readLegacyStats(t.Context(), dir, span, statsMAC620, at)
					if err != nil {
						t.Fatal(err)
					}
					d := len(rows) - len(want)
					if d < 0 {
						t.Fatalf("%s %s 缺少日期 %+v", at, span, rows)
					}
					for i, n := range want {
						r := rows[d+i]
						if r.Label != fmt.Sprintf("08-%02d", 7+i) || r.RX != n || r.TX != 2*n || !r.Sampled || r.counterUnverified || partial != gap {
							t.Errorf("%s %s 部分=%v，应为 %v 部分=%v，实际 %+v", at, span, partial, want, gap, rows[d:])
							break
						}
					}
				}
			}
			check(sample(245, 167, "UTC"), false, 7, 150, 10)
			check(sample(245, 167, "UTC"), false, 7, 150, 10)
			check(sample(250, 170, east).In(time.FixedZone(east, 2*3600)), false, 7, 150, 13)
			check(sample(255, 171, "UTC"), false, 7, 150, 14)
			// 退回西一区后 8 日重现。该日已有的 150 字节中包括当地
			// 前一晚的 10 字节，既不能从周月用量中扣除，也不能重复计入 7 日。
			const west = "Etc/GMT+1"
			loc := time.FixedZone(west, -3600)
			check(sample(260, 172, west).In(loc), true, 7, 165)
			if late {
				// 重启后只重建在线设备清单，全部日期标志都已丢失。
				if err := os.Rename(filepath.Join(dir, "run"), filepath.Join(dir, "previous-run")); err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(dir, "run", "devices.flat"), device)
				check(sample(265, 172, west).In(loc), true, 7, 165)
			}
			check(sample(305, 177, west).In(loc), false, 7, 165, 5)
			check(sample(1740, 177, west).In(loc), false, 7, 165, 5, 0)
		})
	}
}

func TestStatsReopenedAliases(t *testing.T) {
	dir := t.TempDir()
	now := statsClock620()
	first := localDayStart(now).Unix()
	const alias = "aa:bb:cc:dd:ee:06"
	writeFileT(t, filepath.Join(dir, "data", "mac_aliases.json"), fmt.Sprintf(`{%q:%q}`, alias, statsMAC620))
	writeFileT(t, filepath.Join(dir, "data", "stats_daily.jsonl"), fmt.Sprintf(`{"raw_start":%d,"raw_end":%d,"raw_points":3,"date":%q,"mac":%q,"rx":150,"tx":3}`, first-7200, first+200, now.Format(time.DateOnly), statsMAC620))
	row := func(mac string, at, rx int64) string {
		return fmt.Sprintf(`{"ts":%d,"mac":%q,"rx":%d,"tx":3}`+"\n", first+at, mac, rx)
	}
	for _, tc := range []struct {
		name, middle string
		want         int64
	}{
		{"endpoint", row(statsMAC620, 200, 200), 177},
		{"missing", "", 167},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeFileT(t, filepath.Join(dir, "data", "stats_raw.jsonl"), row(statsMAC620, 100, 190)+tc.middle+row(statsMAC620, 300, 210)+row(statsMAC620, 400, 215)+row(alias, 10, 0)+row(alias, 150, 12))
			rows, partial, err := readLegacyStats(t.Context(), dir, "week", statsMAC620, now)
			if err != nil {
				t.Fatal(err)
			}
			if got := rows[len(rows)-1]; !partial || !got.Sampled || got.RX != tc.want || got.TX != 3 {
				t.Errorf("保留已封区间后应为 %d/3，实际 %+v 部分=%v", tc.want, got, partial)
			}
		})
	}
}
