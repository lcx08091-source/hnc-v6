package output

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 校验真正落盘的 UTC 文件名和每条事件的归属，不依赖重试队列的内部结构。
func archivedHistory(t testing.TB) []historySample {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(HistoryDir, "stats.*.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []historySample
	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var row historySample
			if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
				t.Fatal(err)
			}
			if filepath.Base(path) != time.Unix(row.Ts, 0).UTC().Format("stats.20060102.jsonl") {
				t.Fatalf("样本 %v 落错文件 %s", row, path)
			}
			rows = append(rows, row)
		}
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
	}
	return rows
}

func TestHistoryEventMidnight(t *testing.T) {
	for _, zone := range []*time.Location{time.UTC, time.FixedZone("east", 8*3600), time.FixedZone("west", -3*3600-1800), time.FixedZone("quarter", 5*3600+2700)} {
		t.Run(zone.String(), func(t *testing.T) {
			_, w, _ := historyFixture620(t)
			h := NewHistorySampler(w)
			midnight := time.Date(2026, 12, 1, 0, 0, 0, 0, zone)
			before, after := midnight.Add(-time.Second), midnight.Add(time.Second)
			h.Tick(midnight.Add(-time.Minute))
			feedHistory620(t, w, before, 900, 81)
			feedHistory620(t, w, after, 120, 12)
			h.Tick(after.Add(time.Second))
			h.Tick(after.Add(time.Minute))
			rows := archivedHistory(t)
			if len(rows) != 2 || rows[0].Ts != before.Unix() || rows[0].TX != 900 || rows[0].RX != 81 || rows[1].Ts != after.Unix() || rows[1].TX != 120 || rows[1].RX != 12 || rows[0].AppID == "" || rows[0].AppID != rows[1].AppID {
				t.Fatalf("跨月采样丢失时段或改写归属 %+v", rows)
			}
		})
	}
}

func TestHistoryEventLastBytesBeforeDNS(t *testing.T) {
	h, w, start := historyFixture620(t)
	last := start.Add(24 * time.Minute)
	feedHistory620(t, w, last, 90, 80)
	after := last.Add(2 * time.Minute)
	feedHistory620(t, w, after, 0, 0)
	h.Tick(after)
	expectHistory620(t, h, last, 90, 80)
}

func TestHistoryEventEviction(t *testing.T) {
	for _, age := range []bool{true, false} {
		t.Run(fmt.Sprint(age), func(t *testing.T) {
			h, w, start := historyFixture620(t)
			first := start.Add(time.Minute)
			feedHistory620(t, w, first, 300, 12)
			h.Tick(first)
			second := first.Add(time.Minute)
			feedHistory620(t, w, second, 50, 40)
			at := second.Add(25 * time.Hour)
			if !age {
				at = second.Add(time.Minute)
				for i := 0; i < maxClients; i++ {
					w.RecordDNS(fmt.Sprintf("aa:bb:cc:00:00:%02x", i), fmt.Sprintf("192.168.1.%d", i+1), "192.168.1.254", "unused.example", at)
				}
			}
			h.Tick(at)
			feedHistory620(t, w, at, 60, 70)
			h.Tick(at)
			rows := archivedHistory(t)
			if len(rows) != 3 || rows[0].TX != 300 || rows[1].Ts != second.Unix() || rows[1].TX != 50 || rows[1].RX != 40 || rows[2].TX != 60 || rows[2].RX != 70 {
				t.Fatalf("驱逐与重新归属之间漏记或重记 %+v", rows)
			}
		})
	}
}

func BenchmarkHistoryRecordFlow(b *testing.B) {
	old := HistoryDir
	HistoryDir = b.TempDir()
	b.Cleanup(func() { HistoryDir = old })
	w := NewWriter(filepath.Join(b.TempDir(), "dpi_state.json"), "test")
	h := NewHistorySampler(w)
	at := time.Date(2026, 11, 29, 20, 32, 1, 0, time.UTC)
	h.Tick(at)
	const host, ip, mac, remote = "upos-sz-mirrorcos.bilivideo.com", "192.168.43.10", "aa:bb:cc:dd:ee:02", "203.0.113.10"
	tb := NewIPNameTable()
	w.SetIPNameTable(tb)
	tb.RecordDNS(host, []string{remote}, 300, at)
	w.RecordDNS(mac, ip, "192.168.43.1", host, at)
	for b.Loop() {
		w.RecordFlow(mac, ip, remote, false, 443, 1500, true, at)
	}
	h.Tick(at)
	rows := archivedHistory(b)
	if len(rows) != 1 || rows[0].TX != 1500*uint64(b.N) || rows[0].AppID == "" {
		b.Fatalf("实测累计未写入 %+v，包数 %d", rows, b.N)
	}
}

func TestHistoryEventRollback(t *testing.T) {
	h, w, start := historyFixture620(t)
	trusted := start.Add(26 * time.Minute)
	bad := trusted.Add(-2 * time.Minute)
	good := trusted.Add(time.Minute)
	h.Tick(trusted)
	setRetentionClock(t, filepath.Dir(HistoryDir), trusted)
	feedHistory620(t, w, bad, 100, 10)
	h.Tick(bad)
	feedHistory620(t, w, good, 23, 12)
	h.Tick(good)
	rows := archivedHistory(t)
	if len(rows) != 2 || rows[0].TX != 100 || rows[1].TX != 23 {
		t.Fatalf("回拨与恢复后字节不守恒 %+v", rows)
	}
	for _, at := range []time.Time{bad, good} {
		raw, err := os.ReadFile(h.pathFor(at))
		var row struct {
			TimeUncertain bool `json:"time_uncertain"`
		}
		if err != nil || json.Unmarshal(raw, &row) != nil || row.TimeUncertain != at.Equal(bad) {
			t.Fatalf("回拨导致可信日期错误 %q %v", raw, err)
		}
	}
}

func TestHistoryMigrateIdenticalEvents(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	name := "stats.20261210.jsonl"
	line := "{\"t\":1796945760,\"mac\":\"aa:bb:cc:dd:ee:02\",\"tx\":111}\n"
	if err := os.WriteFile(filepath.Join(src, name), []byte(line+line), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, name), []byte(line), 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := MigrateLegacyHistory(src, dst); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := os.ReadFile(filepath.Join(dst, name)); err != nil || string(got) != line+line {
		t.Fatalf("同秒同量的两笔原始增量未完整迁移 %q %v", got, err)
	}
}

func TestHistoryEventIdentity(t *testing.T) {
	old := HistoryDir
	HistoryDir = t.TempDir()
	t.Cleanup(func() { HistoryDir = old })
	dir, w, names := controlRulesFixture(t)
	writeRule650(t, dir, "98-custom.json", `{"rules":[{"id":"app_a","name":"同名","category":"video","suffixes":["one.example"]},{"id":"app_b","name":"同名","category":"video","suffixes":["two.example"]}]}`)
	InvalidateRuleCache()
	h := NewHistorySampler(w)
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	h.Tick(start.Add(-time.Minute))
	const mac, ip = "aa:bb:cc:dd:ee:02", "192.168.43.10"
	for i, host := range []string{"one.example", "two.example"} {
		remote := fmt.Sprintf("203.0.113.%d", 10+i)
		names.RecordDNS(host, []string{remote}, 300, start)
		w.RecordDNS(mac, ip, "192.168.43.1", host, start)
		w.RecordFlow(mac, ip, remote, false, 443, 100+uint64(i), true, start)
	}
	h.Tick(start.Add(time.Second))
	rows := archivedHistory(t)
	byID := map[string]uint64{}
	for _, row := range rows {
		byID[row.AppID] += row.TX
	}
	if len(rows) != 2 || rows[0].App != rows[1].App || byID["app_a"] != 100 || byID["app_b"] != 101 {
		t.Fatalf("同名应用混账 %+v", rows)
	}
}

func TestHistoryCorruptPendingIsPreserved(t *testing.T) {
	h, w, start := historyFixture620(t)
	at := start.Add(time.Minute)
	held, err := openHistory(h.pathFor(at), true)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	feedHistory620(t, w, at, 301, 62)
	h.Tick(at)
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(HistoryDir, "stats.pending")
	saved, err := os.ReadFile(path)
	if err != nil || len(saved) == 0 {
		t.Fatal("缺少待补文件", err)
	}
	damaged := saved[:len(saved)-1]
	if err := os.WriteFile(path, damaged, 0600); err != nil {
		t.Fatal(err)
	}
	w = NewWriter(filepath.Join(HistoryDir, "dpi_state.json"), "test")
	h = NewHistorySampler(w)
	h.Tick(at)
	feedHistory620(t, w, at.Add(time.Minute), 110, 34)
	h.Tick(at.Add(time.Minute))
	if b, err := os.ReadFile(path); err != nil || string(b) != string(damaged) || len(archivedHistory(t)) > 0 {
		t.Fatal("错误接管了损坏的待补文件", err)
	}
	if err := os.WriteFile(path, saved, 0600); err != nil {
		t.Fatal(err)
	}
	h.Tick(at.Add(2 * time.Minute))
	rows := archivedHistory(t)
	if len(rows) != 2 || rows[0].TX != 301 || rows[1].TX != 110 {
		t.Fatalf("恢复后没能接续原有样本 %+v", rows)
	}
}

func TestHistoryEventOverflow(t *testing.T) {
	h, w, at := historyFixture620(t)
	feedHistory620(t, w, at, ^uint64(0)-1, 11)
	feedHistory620(t, w, at, 17, 12)
	h.Tick(at.Add(time.Second))
	rows := archivedHistory(t)
	if len(rows) != 2 || rows[0].TX != ^uint64(0)-1 || rows[1].TX != 17 || rows[0].RX+rows[1].RX != 23 {
		t.Fatalf("计数回卷后增量错误 %+v", rows)
	}
}

func TestHistoryRollbackBeforeNextTick(t *testing.T) {
	for _, tc := range []struct {
		mode           string
		boot, rollback time.Duration
	}{
		{"live", 0, -20 * time.Minute},
		{"cold", -20 * time.Minute, -20 * time.Minute},
		{"tolerance", -5 * time.Minute, -11 * time.Minute},
		{"damaged", 0, -20 * time.Minute},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			h, w, start := historyFixture620(t)
			bad, good := start.Add(tc.rollback), start.Add(time.Minute)
			path := filepath.Join(HistoryDir, "stats.pending")
			if tc.boot < 0 {
				setRetentionClock(t, filepath.Dir(HistoryDir), start)
			}
			if tc.mode == "damaged" {
				if err := os.WriteFile(path, []byte("broken"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.mode != "live" {
				w = NewWriter(filepath.Join(HistoryDir, "dpi_state.json"), "test")
				h = NewHistorySampler(w)
				h.Tick(start.Add(tc.boot))
			}
			feedHistory620(t, w, bad, 900, 81)
			feedHistory620(t, w, good, 120, 12)
			if tc.mode == "damaged" {
				h.Tick(good)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			}
			h.Tick(good.Add(time.Second))
			rows := archivedHistory(t)
			if len(rows) != 2 || rows[0].Ts != bad.Unix() || rows[0].TX != 900 || rows[0].RX != 81 || !rows[0].TimeUncertain ||
				rows[1].Ts != good.Unix() || rows[1].TX != 120 || rows[1].RX != 12 || rows[1].TimeUncertain {
				t.Fatalf("回拨期间的字节混入可信时段 %+v", rows)
			}
		})
	}
}
