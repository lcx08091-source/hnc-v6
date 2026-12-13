package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestDPIResetHotspotEvidence(t *testing.T) {
	dir := t.TempDir()
	w := NewWriter(filepath.Join(dir, "dpi_state.json"), "test")
	names := NewIPNameTable()
	names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
	w.SetIPNameTable(names)
	now := time.Now()
	mac, cip, dip := "aa:bb:cc:dd:ee:01", "192.168.43.2", "203.0.113.88"
	w.RecordTLS(mac, cip, dip, "first.example", "", now)
	w.RecordFlow(mac, cip, dip, false, 443, 1024, true, now)
	w.RecordTLS("", "192.168.43.3", dip, "anon.example", "", now)
	w.RecordFlow("", "192.168.43.3", dip, false, 443, 512, true, now)
	names.RecordDNS("first.example", []string{dip}, 86400, now, mac)
	names.RecordDNS("self.example", []string{"203.0.113.80"}, 86400, now, SelfCaptureScope)
	w.IPAppMap.Record(dip, "app", "app", "video", now.Unix(), "tls", mac)
	if err := w.IPAppMap.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err := names.Flush(now); err != nil {
		t.Fatal(err)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if !strings.Contains(read("ip_app_map.flat"), dip) || !strings.Contains(read("dpi_ipname.json"), dip) {
		t.Fatal("invalid session fixture")
	}
	if err := w.ResetHotspotEvidence(now); err != nil {
		t.Fatal(err)
	}
	if old := w.clients[mac]; old == nil || old.TxBytes != 1024 || old.ClientIP != "" || len(old.RemoteIPs) != 0 || old.Flows != nil || len(w.ipIndex) != 0 || len(w.clients) != 1 || w.totalActiveFlows != 0 {
		t.Fatalf("wrong session reset: clients=%d indices=%d flows=%d old=%+v", len(w.clients), len(w.ipIndex), w.totalActiveFlows, old)
	}
	if strings.Contains(read("dpi_ipname.json"), dip) || !strings.Contains(read("dpi_ipname.json"), "self.example") || strings.Contains(read("ip_app_map.json"), dip) || read("ip_app_map.flat") != "" {
		t.Fatal("old hotspot mapping survived or self mapping lost")
	}
	w.RecordTLS("aa:bb:cc:dd:ee:02", cip, dip, "next.example", "", now)
	w.RecordFlow("aa:bb:cc:dd:ee:02", cip, dip, false, 443, 256, true, now)
	if w.clients[mac].TxBytes != 1024 || w.clients["aa:bb:cc:dd:ee:02"].TxBytes != 256 {
		t.Fatal("new AP inherited old client's traffic")
	}

	// 模拟掉电后保留的旧租约，空进程也必须覆盖它们。
	for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("old-lease"), 0644); err != nil {
			t.Fatal(err)
		}
	}
	fresh := NewWriter(w.path, "test")
	empty := NewIPNameTable()
	empty.SetPath(names.path)
	fresh.SetIPNameTable(empty)
	if err := fresh.ResetHotspotEvidence(now); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"dpi_ipname.json", "ip_app_map.json", "ip_app_map.flat"} {
		if strings.Contains(read(file), "old-lease") {
			t.Fatalf("stale %s after boot", file)
		}
	}
}

func TestDPIResetFlowSessionSerializesConcurrentFlush(t *testing.T) {
	log := testFlowLog(t)
	now := time.Now()
	for i := 0; i < 100; i++ {
		log.Record("aa:bb:cc:dd:ee:01", "192.168.43.2", 2000+i, "203.0.113.9", 443, false, "t13d_x_y", nil, "first.example", now)
	}
	before := log.session
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := log.Flush(now); err != nil {
				t.Error(err)
			}
		}()
	}
	if err := log.ResetSession(now); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	b, err := os.ReadFile(log.path)
	var got flowLogFile
	if err != nil || json.Unmarshal(b, &got) != nil || got.Session <= before || len(got.Flows) != 0 || got.Seq != 100 {
		t.Fatalf("old snapshot won the reset: %v %+v", err, got)
	}
}

func TestFlowClockRecovery620(t *testing.T) {
	now := time.Unix(1797194112, 7890)
	for _, boot := range []int64{-1, 0, now.Unix() - 60} {
		l := testFlowLog(t)
		l.boot, l.session = boot, time.Unix(boot, 1).UnixNano()
		if err := l.ResetSession(now); err != nil {
			t.Fatal(err)
		}
		want := boot
		if want <= 0 {
			want = now.Unix()
		}
		b, err := os.ReadFile(l.path)
		var got flowLogFile
		if err != nil || json.Unmarshal(b, &got) != nil || got.Boot != want || got.Session != now.UnixNano() {
			t.Errorf("校时后启动秒应可用，原值 %d，期望 %d，记录 %+v，错误 %v", boot, want, got, err)
		}
	}
}
