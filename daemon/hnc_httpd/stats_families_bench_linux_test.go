//go:build linux

package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 每台设备两天共 576 次采样，每隔 53 点清零后携带已知结转。
// 交换最后两批的写入顺序，校验最迟才发现乱序时的耗时与回退结果。
func BenchmarkStatsFamilyArchive(b *testing.B) {
	for _, devices := range []int{1, 2, 4, 8} {
		for _, late := range []bool{false, true} {
			b.Run(fmt.Sprintf("clients_%d/late_%t", devices, late), func(b *testing.B) {
				b.ReportAllocs()
				d := b.TempDir()
				dir := filepath.Join(d, "data")
				if e := os.Mkdir(dir, 0700); e != nil {
					b.Fatal(e)
				}
				f, e := os.Create(filepath.Join(dir, "stats_raw.jsonl"))
				if e != nil {
					b.Fatal(e)
				}
				wr := bufio.NewWriterSize(f, 64<<10)
				now := time.Date(2028, 2, 29, 23, 59, 59, 0, time.UTC)
				start := now.Add(-48*time.Hour).Unix() + 2
				var total int64
				for pos := range 576 {
					j := pos
					if late && pos >= 574 {
						j = 574 + (575 - pos)
					}
					for n := 0; n < devices; n++ {
						i := j % 53
						reset := j - i
						bytes, err := fmt.Fprintf(wr, `{"ts":%d,"counter_source":"192.0.2.%d@wlan2@U4FY9GN7TN7FVZ7B2BFJ","stats_families":[%d,%d,%d,%d],"stats_carry":[%d,%d,%d,%d],"mac":"aa:bb:cc:dd:ee:%02x","rx":%d,"tx":%d}`+"\n",
							start+int64(j)*300, n+1, 17*i, 11*i, 7*i, 13*i, 17*reset, 11*reset, 7*reset, 13*reset, n, 24*i, 24*i)
						if err != nil {
							b.Fatal(err)
						}
						total += int64(bytes)
					}
				}
				if err := wr.Flush(); err != nil {
					b.Fatal(err)
				}
				if err := f.Close(); err != nil {
					b.Fatal(err)
				}
				if total > 32<<20 {
					b.Fatal(total)
				}
				b.SetBytes(total)
				b.ResetTimer()
				done := statsCPU620(b)
				for i := 0; i < b.N; i++ {
					buckets, gap, err := readLegacyStats(b.Context(), d, "today", "", now)
					if err != nil || gap || len(buckets) != 24 {
						b.Fatalf("gap=%v, buckets=%d err=%v", gap, len(buckets), err)
					}
					for h, bucket := range buckets {
						if !bucket.Sampled || bucket.RX != int64(devices*12*24) || bucket.TX != bucket.RX {
							b.Fatalf("h=%d bucket=%+v", h, bucket)
						}
					}
				}
				done()
				b.StopTimer()
				b.ReportMetric(float64(576*devices), "rows/op")
				b.ReportMetric(float64(total), "input_B/op")
			})
		}
	}
}
