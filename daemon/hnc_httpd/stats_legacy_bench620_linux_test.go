// 仅在构造的普通文件上跑基准。近上限用例只写入 b.TempDir；用同一输入
// 断言最终桶值，防止通过漏计或不读部分文件取得不实的性能提升。
package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// 存在同机并行任务时，另列进程实际消耗的用户态与内核态时间。
func statsCPU620(b *testing.B) func() {
	b.Helper()
	read := func() int64 {
		var u syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &u); err != nil {
			b.Fatal(err)
		}
		return u.Utime.Nano() + u.Stime.Nano()
	}
	start := read()
	return func() { b.ReportMetric(float64(read()-start)/float64(b.N), "cpu-ns/op") }
}

func BenchmarkStatsLegacy620Raw(b *testing.B) {
	line := []byte(`{"ts":1790000000,"mac":"aa:bb:cc:dd:ee:01","rx":9007199254740993,"tx":1205000}`)
	b.SetBytes(int64(len(line)))
	b.ReportAllocs()
	defer statsCPU620(b)()
	for b.Loop() {
		var row legacyStatsRow
		if !row.decode(line) || row.TS == nil || *row.TS != 1790000000 {
			b.Fatal("没有读出有效的原始点")
		}
	}
}

func BenchmarkStatsLegacy620Budget(b *testing.B) {
	dir := b.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
		b.Fatal(err)
	}
	now := time.Date(2026, 6, 2, 16, 0, 0, 0, time.UTC)
	// 原始文件取同一天 64 台设备，每秒一批绝对计数。避开日界不确定性。
	const devices = 64
	base := time.Date(2026, 6, 2, 10, 0, 0, 0, time.UTC).Unix()
	write := func(name string, maxBytes int64, render func(int64) string) (n, total int64) {
		f, err := os.Create(filepath.Join(dir, "data", name))
		if err != nil {
			b.Fatal(err)
		}
		w := bufio.NewWriterSize(f, 64<<10)
		for {
			line := render(n)
			if total+int64(len(line)) > maxBytes {
				break
			}
			if _, err := w.WriteString(line); err != nil {
				b.Fatal(err)
			}
			n++
			total += int64(len(line))
		}
		if err := w.Flush(); err != nil {
			b.Fatal(err)
		}
		if err := f.Close(); err != nil {
			b.Fatal(err)
		}
		return n, total
	}
	raw, rawBytes := write("stats_raw.jsonl", maxRawStatsBytes, func(i int64) string {
		j := i / devices
		return fmt.Sprintf("{\"ts\":%d,\"mac\":\"aa:bb:cc:dd:ee:%02x\",\"rx\":%d,\"tx\":%d}\n", base+j, i%devices, 1<<53+j, 100000+2*j)
	})
	// 保留旧日表中含中文、转义引号的名称。每条日账使用不同 MAC。
	daily, dailyBytes := write("stats_daily.jsonl", maxDailyStatsBytes, func(i int64) string {
		return fmt.Sprintf("{\"date\":\"2026-06-01\",\"mac\":\"aa:bb:cc:%02x:%02x:%02x\",\"rx\":3,\"tx\":1,\"name\":\"手机 \\\"甲\\\"\"}\n", i>>16, (i>>8)&255, i&255)
	})
	b.SetBytes(rawBytes + dailyBytes)
	b.ReportAllocs()
	defer statsCPU620(b)()
	for b.Loop() {
		rows, partial, err := readLegacyStats(b.Context(), dir, "week", "", now)
		if err != nil || partial || len(rows) != 7 || !rows[5].Sampled || !rows[6].Sampled || rows[5].RX != daily*3 || rows[5].TX != daily || rows[6].RX != raw-devices || rows[6].TX != 2*(raw-devices) {
			b.Fatalf("统计结果无效 %v %t %+v", err, partial, rows)
		}
	}
	b.ReportMetric(float64(rawBytes), "raw-B/op")
	b.ReportMetric(float64(dailyBytes), "daily-B/op")
}
