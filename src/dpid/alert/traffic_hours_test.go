package alert

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func scanTrafficAt(t *testing.T, cfg Config, at time.Time, want int) []Alert {
	t.Helper()
	withNow(t, at)
	n, err := RunTraffic(cfg)
	if err != nil || n != want {
		t.Fatalf("%s 新增 %d，预期 %d，错误 %v", at, n, want, err)
	}
	rows, err := ListRecent(cfg, 10000)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func TestTrafficCoveredHours(t *testing.T) {
	// 本地 07:00–08:00 的最后一秒属于下一份 UTC 日文件。
	start := time.Date(2026, 10, 1, 7, 0, 0, 0, cst)
	for _, tc := range []struct {
		days             int
		other            bool
		history, current int64
		ratio            float64
	}{
		{0, false, 0, 84 << 20, 0},
		{1, false, 84 << 20, 84 << 20, 0},
		{2, false, 84 << 20, 84 << 20, 0},
		{1, true, 84 << 20, 84 << 20, 7},
		{7, false, 84 << 20, 252 << 20, 3},
		{1, false, 8 << 20, 52<<20 - 1, 0},
		{1, false, 8 << 20, 52 << 20, 6.5},
	} {
		t.Run(fmt.Sprintf("%d/%t/%d", tc.days, tc.other, tc.current), func(t *testing.T) {
			cfg, events := eventFixture(t)
			dir := filepath.Dir(cfg.AlertsJSONLPath)
			for d := 1; d <= 7; d++ {
				hour := start.AddDate(0, 0, -d)
				if d <= tc.days {
					writeRows(t, dir, [3]int64{hour.Add(15 * time.Minute).Unix(), 1, tc.history / 2},
						[3]int64{hour.Add(time.Hour).Unix(), 1, tc.history / 2})
				} else if tc.other {
					writeRows(t, dir, [3]int64{hour.Add(15 * time.Minute).Unix(), 2, 84 << 20})
				} else {
					// 有日文件但本地目标小时缺测，不能补一个零。
					writeRows(t, dir, [3]int64{hour.Add(3 * time.Hour).Unix(), 2, 84 << 20})
				}
			}
			writeRows(t, dir, [3]int64{start.Add(15 * time.Minute).Unix(), 1, tc.current})
			want := 0
			if tc.ratio > 0 {
				want = 1
			}
			rows := scanTrafficAt(t, cfg, start.Add(20*time.Minute), want)
			if len(rows) != want || len(*events) != want || want == 1 && rows[0].Extra["ratio"] != tc.ratio {
				t.Fatalf("告警 %+v，通知 %v，预期倍数 %v", rows, *events, tc.ratio)
			}
		})
	}
}

func TestTrafficUnreadableHistory(t *testing.T) {
	cfg, events := eventFixture(t)
	dir := filepath.Dir(cfg.AlertsJSONLPath)
	now := nowLocal()
	writeRows(t, dir, [3]int64{now.Unix(), 1, 84 << 20}, [3]int64{now.AddDate(0, 0, -1).Unix(), 1, 84 << 20})
	bad := filepath.Join(dir, "stats."+now.AddDate(0, 0, -2).UTC().Format("20060102")+".jsonl")
	if err := os.Mkdir(bad, 0700); err != nil {
		t.Fatal(err)
	}
	if n, err := RunTraffic(cfg); err == nil || n != 0 || len(*events) != 0 {
		t.Fatalf("不可读历史不应误报 n=%d err=%v intents=%v", n, err, *events)
	}
	if err := os.Remove(bad); err != nil {
		t.Fatal(err)
	}
	scanTrafficAt(t, cfg, now.Add(5*time.Minute), 0)
}

func TestTrafficHourBoundaryAndLateSample(t *testing.T) {
	for _, hour := range []int{13, 23} {
		for _, offset := range []int{-239, -1, 0, 1} {
			t.Run(fmt.Sprintf("%d/%d", hour, offset), func(t *testing.T) {
				cfg, events := eventFixture(t)
				dir := filepath.Dir(cfg.AlertsJSONLPath)
				end := time.Date(2026, 11, 30, hour+1, 0, 0, 0, cst)
				expected := hour
				if offset > 0 {
					expected = end.Hour()
				}
				at := end.Add(time.Duration(offset) * time.Second)
				writeRows(t, dir, [3]int64{at.AddDate(0, 0, -1).Unix(), 1, 8 << 20})
				scanTrafficAt(t, cfg, end.Add(-4*time.Minute), 0)
				scanTrafficAt(t, cfg, end.Add(time.Minute), 0)
				// 第一轮跨整点扫描结束后才落盘，仍需按样本原属小时计算。
				writeRows(t, dir, [3]int64{at.Unix(), 1, 96 << 20})
				rows := scanTrafficAt(t, cfg, end.Add(6*time.Minute), 1)
				scanTrafficAt(t, cfg, end.Add(11*time.Minute), 0)
				if len(rows) != 1 || rows[0].Extra["hour"] != float64(expected) || rows[0].Extra["ratio"] != float64(12) ||
					(hour == 13 && !slices.Equal(*events, []string{"anomaly"})) || hour == 23 && len(*events) > 0 {
					t.Fatalf("告警 %+v，通知 %v", rows, *events)
				}
			})
		}
	}
}

func TestTrafficCivilHours(t *testing.T) {
	for _, tc := range []struct{ zone, utc string }{
		{"Europe/Berlin", "2026-10-25T00:45:00Z"},
		{"Europe/Berlin", "2026-10-25T01:45:00Z"},
		{"America/New_York", "2026-11-01T05:45:00Z"},
		{"America/New_York", "2026-11-01T06:45:00Z"},
		{"Europe/Berlin", "2026-03-29T01:45:00Z"},
		{"America/New_York", "2026-03-08T07:45:00Z"},
	} {
		t.Run(tc.zone+"/"+tc.utc, func(t *testing.T) {
			loc, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			now, err := time.Parse(time.RFC3339, tc.utc)
			if err != nil {
				t.Fatal(err)
			}
			now = now.In(loc)
			cfg, events := eventFixture(t)
			dir := filepath.Dir(cfg.AlertsJSONLPath)
			at := now.Add(-30 * time.Minute)
			writeRows(t, dir, [3]int64{at.AddDate(0, 0, -1).Unix(), 1, 8 << 20}, [3]int64{at.Unix(), 1, 96 << 20})
			rows := scanTrafficAt(t, cfg, now, 1)
			if len(rows) != 1 || rows[0].Extra["hour"] != float64(now.Hour()) || len(*events) != 0 {
				t.Fatalf("告警 %+v，通知 %v", rows, *events)
			}
			scanTrafficAt(t, cfg, now.Add(time.Hour), 0)
		})
	}
}

func TestTrafficCooldownAcrossRotation(t *testing.T) {
	for _, size := range []int{50<<10 - 1, 50 << 10, 50<<10 + 1, alertsMaxFileBytes} {
		t.Run(fmt.Sprint(size), func(t *testing.T) {
			cfg, events := eventFixture(t)
			dir := filepath.Dir(cfg.AlertsJSONLPath)
			now := nowLocal()
			writeRows(t, dir, [3]int64{now.AddDate(0, 0, -1).Unix(), 1, 8 << 20}, [3]int64{now.Unix(), 1, 96 << 20})
			first := scanTrafficAt(t, cfg, now, 1)[0]
			if err := MarkSeen(cfg, []string{first.ID}); err != nil {
				t.Fatal(err)
			}
			st, err := os.Stat(cfg.AlertsJSONLPath)
			if err != nil {
				t.Fatal(err)
			}
			// 预放一行，50 KiB 正好落在异常告警行首时也必须去重。
			prefix := "{\"id\":\"prefix\",\"kind\":\"test\"}\n"
			b, err := os.ReadFile(cfg.AlertsJSONLPath)
			if err != nil {
				t.Fatal(err)
			}
			filler := "{\"id\":\"other\",\"kind\":\"test\",\"detail\":\"\"}\n"
			fill := size - int(st.Size()) - len(filler)
			if size == alertsMaxFileBytes {
				fill -= len(prefix)
			}
			if err := os.WriteFile(cfg.AlertsJSONLPath, []byte(prefix+string(b)+strings.Replace(filler, "\"\"", "\""+strings.Repeat("x", fill)+"\"", 1)), 0600); err != nil {
				t.Fatal(err)
			}
			if size == alertsMaxFileBytes {
				if err := Append(cfg.AlertsJSONLPath, Alert{ID: "fresh", Kind: "test"}); err != nil {
					t.Fatal(err)
				}
			}
			rows := scanTrafficAt(t, cfg, now.Add(5*time.Minute), 0)
			count := 0
			for _, a := range rows {
				if a.ID == first.ID {
					count++
				}
			}
			if count != 1 || !slices.Equal(*events, []string{"anomaly"}) {
				t.Fatalf("相同编号共 %d 行，通知 %v", count, *events)
			}
			if err := Clear(cfg); err != nil {
				t.Fatal(err)
			}
			rows = scanTrafficAt(t, cfg, now.Add(10*time.Minute), 1)
			if len(rows) != 1 || len(LoadSeen(cfg)) != 0 {
				t.Fatalf("清空后未恢复提醒 %+v", rows)
			}
		})
	}
}

func TestTrafficHistoryCivilBoundary(t *testing.T) {
	berlin, err := time.LoadLocation("Europe/Berlin")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name          string
		at            time.Time
		first, second time.Time
		dailyBytes    int64
	}{
		{"回拨两段同属一天", time.Date(2026, 10, 26, 2, 35, 0, 0, berlin), time.Date(2026, 10, 25, 0, 15, 0, 0, time.UTC), time.Date(2026, 10, 25, 1, 15, 0, 0, time.UTC), 24 << 20},
		{"跨 UTC 日界", time.Date(2026, 10, 26, 5, 55, 0, 0, time.FixedZone("+0530", 5*3600+1800)), time.Date(2026, 10, 24, 23, 45, 0, 0, time.UTC), time.Date(2026, 10, 25, 0, 15, 0, 0, time.UTC), 24 << 20},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := eventFixture(t)
			dir := filepath.Dir(cfg.AlertsJSONLPath)
			writeRows(t, dir, [3]int64{tc.first.Unix(), 1, tc.dailyBytes / 2}, [3]int64{tc.second.Unix(), 1, tc.dailyBytes / 2}, [3]int64{tc.at.Unix(), 1, tc.dailyBytes * 3})
			rows := scanTrafficAt(t, cfg, tc.at, 1)
			if rows[0].Extra["baseline_bytes"] != float64(tc.dailyBytes) || rows[0].Extra["baseline_days"] != float64(1) {
				t.Fatalf("历史小时被截断或重复计算 %+v", rows)
			}
		})
	}
}

func TestTrafficCooldownExpires(t *testing.T) {
	cfg, events := eventFixture(t)
	dir := filepath.Dir(cfg.AlertsJSONLPath)
	now := nowLocal()
	next := now.Add(24 * time.Hour)
	writeRows(t, dir, [3]int64{now.AddDate(0, 0, -1).Unix(), 1, 8 << 20}, [3]int64{now.Unix(), 1, 96 << 20}, [3]int64{next.Add(-time.Minute).Unix(), 1, 192 << 20})
	scanTrafficAt(t, cfg, now, 1)
	scanTrafficAt(t, cfg, next.Add(-time.Second), 0)
	rows := scanTrafficAt(t, cfg, next, 1)
	if len(rows) != 2 || rows[0].ID == rows[1].ID || !slices.Equal(*events, []string{"anomaly", "anomaly"}) {
		t.Fatalf("冷却到期后告警异常 %+v %v", rows, *events)
	}
}

func TestTrafficUncertainTime(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	body := fmt.Sprintf("{\"t\":%d,\"mac\":\"aa:bb:cc:dd:ee:02\",\"tx\":900,\"time_uncertain\":true}\n", now.Unix())
	if err := os.WriteFile(filepath.Join(dir, "stats.20261130.jsonl"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	totals := map[string]uint64{}
	if err := sumByMAC(dir, now.Unix(), now.Add(time.Minute).Unix(), totals); err == nil || len(totals) != 0 {
		t.Fatalf("不可信时间进入了告警基线 %v，错误 %v", totals, err)
	}
}

func TestTrafficEventAtMidnight(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	const mac = "aa:bb:cc:dd:ee:02"
	body := fmt.Sprintf("{\"t\":%d,\"mac\":%q,\"tx\":900,\"event_time\":true}\n{\"t\":%d,\"mac\":%q,\"rx\":33}\n", at.Unix(), mac, at.Unix(), mac)
	if err := os.WriteFile(filepath.Join(dir, "stats.20261201.jsonl"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	prev, next := trafficHour(at.Add(-time.Hour), at), trafficHour(at, at.Add(time.Hour))
	if err := readTrafficWindows([]string{dir}, []*trafficWindow{prev, next}); err != nil || prev.totals[mac] != 33 || next.totals[mac] != 900 {
		t.Fatalf("实际流事件与旧版采样结束点混淆，前一小时 %v，后一小时 %v，错误 %v", prev.totals, next.totals, err)
	}
}

func TestTrafficRepeatedEventsAcrossMigration(t *testing.T) {
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	const mac = "aa:bb:cc:dd:ee:02"
	line := fmt.Sprintf("{\"t\":%d,\"mac\":%q,\"tx\":900,\"event_time\":true}\n", now.Unix(), mac)
	dirs := []string{t.TempDir(), t.TempDir()}
	for i, dir := range dirs {
		if err := os.WriteFile(filepath.Join(dir, "stats.20261130.jsonl"), []byte(strings.Repeat(line, 2-i)), 0600); err != nil {
			t.Fatal(err)
		}
	}
	w := trafficHour(now, now.Add(time.Hour))
	if err := readTrafficWindows(dirs, []*trafficWindow{w}); err != nil || w.totals[mac] != 1800 {
		t.Fatalf("迁移前后同秒同量事件被合并 %+v %v", w.totals, err)
	}
}

func TestTrafficUncertaintyOnlyMarksItsHour(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	const mac = "aa:bb:cc:dd:ee:02"
	body := fmt.Sprintf("{\"t\":%d,\"mac\":%q,\"tx\":900,\"time_uncertain\":true}\n{\"t\":%d,\"mac\":%q,\"rx\":33}\n", at.Unix()-1, mac, at.Unix()+1, mac)
	if err := os.WriteFile(filepath.Join(dir, "stats.20261201.jsonl"), []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	prev, next := trafficHour(at.Add(-time.Hour), at), trafficHour(at, at.Add(time.Hour))
	if err := readTrafficWindows([]string{dir}, []*trafficWindow{prev, next}); err == nil || !prev.failed || next.failed || next.totals[mac] != 33 {
		t.Fatalf("不应将同一文件的可信时段判为失效 %v %v %v", prev, next, err)
	}
}

func TestTrafficHistoryWriterCoverage(t *testing.T) {
	for _, tc := range []struct {
		name, file string
		hours      int
		want       int
		legacy     bool
	}{
		{"基线缺口", "stats.gaps", 0, 0, false},
		{"本小时缺口", "stats.gaps", 24, 0, false},
		{"未补批次", "stats.pending", 0, 0, false},
		{"写入失败", "stats.write_err", 0, 0, false},
		{"另一小时", "stats.gaps", 1, 1, false},
		{"旧标记在结束秒", "stats.write_err", 1, 0, true},
		{"旧标记在起始秒", "stats.write_err", 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, events := eventFixture(t)
			dir := filepath.Join(cfg.HNCDir, "data", "dpi_history")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			now := nowLocal()
			before := now.AddDate(0, 0, -1)
			writeRows(t, dir, [3]int64{before.Add(-time.Minute).Unix(), 1, 8 << 20}, [3]int64{now.Add(-time.Minute).Unix(), 1, 96 << 20})
			at := before.Truncate(time.Hour).Add(time.Duration(tc.hours) * time.Hour)
			text := at.Format(time.RFC3339) + ": through=" + at.Format(time.RFC3339) + "\n"
			if tc.legacy {
				text = at.Format(time.RFC3339) + ": failed\n"
			}
			if tc.file == "stats.gaps" {
				text = fmt.Sprintf("[[%d,%d]]", at.Unix(), at.Unix())
			}
			if err := os.WriteFile(filepath.Join(dir, tc.file), []byte(text), 0600); err != nil {
				t.Fatal(err)
			}
			n, err := RunTraffic(cfg)
			if n != tc.want || len(*events) != tc.want || tc.want > 0 && err != nil {
				t.Fatalf("覆盖时间=%s，告警=%d 通知=%v，期望=%d，错误=%v", at, n, *events, tc.want, err)
			}
		})
	}
}
