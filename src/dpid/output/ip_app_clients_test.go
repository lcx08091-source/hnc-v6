package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestIPAppClientsBoundedForSharedAddress(t *testing.T) {
	dir := t.TempDir()
	m := NewIPAppMap()
	m.SetPath(filepath.Join(dir, "ip_app_map.json"))
	now := time.Now()
	const shared = "203.0.113.15"
	mac := func(i int) string { return fmt.Sprintf("02:21:30:40:%02x:%02x", i>>8, i&255) }
	record := func(i int) { m.Record(shared, "alpha", "Alpha", "game", now.Unix(), "tls", mac(i)) }
	for i := 0; i < ipAppMapMaxEntries; i++ {
		record(i)
	}
	record(0)
	record(ipAppMapMaxEntries)
	if n := m.Size(); n != ipAppMapMaxEntries {
		t.Fatalf("共享地址的在用项数 %d", n)
	}
	if err := m.Flush(now); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "ip_app_map.flat"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(data), "\n"); n != ipAppMapMaxEntries {
		t.Fatalf("有效观察条数 %d", n)
	}
	for _, i := range []int{0, 1, ipAppMapMaxEntries} {
		want := i != 1
		if strings.Contains(string(data), shared+"\talpha\t"+mac(i)+"\n") != want {
			t.Errorf("客户端 %s 是否保留应为 %t", mac(i), want)
		}
	}
}

// 对比持续更新同一归属和逐包查询，使用真实的 IPv4/IPv6 规范地址与 MAC。
func BenchmarkAppObservationByClient(b *testing.B) {
	const client = "02:12:20:30:40:50"
	for _, tc := range []struct{ family, ip string }{{"IPv4", "203.0.113.17"}, {"IPv6", "2001:db8:1020:3040:5060:7080:90ab:cdef"}} {
		m := NewIPAppMap()
		record := func() { m.Record(tc.ip, "alpha", "Alpha", "game", 12345, "tls", client) }
		record()
		b.Run(tc.family+"/Record", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				record()
			}
		})
		b.Run(tc.family+"/Lookup", func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				m.mu.Lock()
				e := m.entries[ipAppKey(tc.ip, client)]
				m.mu.Unlock()
				if e == nil || e.AppID != "alpha" {
					b.Fatal("归属丢失")
				}
			}
		})
	}
}
