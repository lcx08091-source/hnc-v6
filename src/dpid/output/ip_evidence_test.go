package output

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAppMapConflictsAndWeakEvidenceCannotDriveLimits(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	dir := t.TempDir()
	m := NewIPAppMap()
	m.SetPath(filepath.Join(dir, "ip_app_map.json"))
	now := time.Now()
	ts := now.Unix()
	m.Record("192.0.2.1", "first", "First", "video", ts-10, "tls", mac)
	m.Record("192.0.2.1", "second", "Second", "video", ts, "tls", mac)
	m.Record("192.0.2.2", "shared_sdk", "SDK", "third_party_telemetry", ts, "tls", mac)
	m.Record("192.0.2.3", "guess", "Guess", "game", ts, "causal_burst", mac)
	m.Record("192.0.2.4", "observed", "Observed", "social", ts, "tls", mac)
	m.Record("192.0.2.4", "older", "Late", "social", ts-5, "tls", mac)
	m.Record("192.168.43.1", "private", "Private", "social", ts, "tls", mac)
	m.Record("198.18.0.1", "fake", "Fake", "social", ts, "tls", mac)
	if err := m.Flush(now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "ip_app_map.flat"))
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "192.0.2.4\tobserved\t"+mac+"\n" {
		t.Errorf("限速输入包含非确定、陈旧或非公网证据 %q", b)
	}
	now = now.Add(295 * time.Second)
	if err := m.Flush(now); err != nil {
		t.Fatal(err)
	}
	b, err = os.ReadFile(filepath.Join(dir, "ip_app_map.flat"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "192.0.2.1\tsecond\t"+mac+"\n") {
		t.Error("旧应用冲突过期后没有恢复")
	}
}

func TestAppMapBoundedBeforeFlush(t *testing.T) {
	m := NewIPAppMap()
	for i := 0; i < ipAppMapMaxEntries*3; i++ {
		m.Record(fmt.Sprintf("203.0.%d.%d", i>>8, i&255), "test", "Test", "video", 1000+int64(i), "flow")
	}
	if m.Size() > ipAppMapMaxEntries {
		t.Fatalf("未落盘时无限增长 %d", m.Size())
	}
}

func TestAppMapFlatWriteFailureIsVisible(t *testing.T) {
	dir := t.TempDir()
	m := NewIPAppMap()
	path := filepath.Join(dir, "ip_app_map.json")
	m.SetPath(path)
	if err := os.Mkdir(filepath.Join(dir, "ip_app_map.flat"), 0700); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m.Record("192.0.2.1", "first", "First", "social", now.Unix(), "tls")
	if err := m.Flush(now); err == nil {
		t.Fatal("下发文件写入失败却报告成功")
	}
	if err := os.Remove(filepath.Join(dir, "ip_app_map.flat")); err != nil {
		t.Fatal(err)
	}
	if err := m.Flush(now); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot ipAppMapFile
	if err := json.Unmarshal(raw, &snapshot); err != nil || len(snapshot.Entries) != 1 {
		t.Fatalf("恢复失败 %+v %v", snapshot, err)
	}
}

func TestDNSEvidenceRejectsOutsideCNAMEChain(t *testing.T) {
	now := time.Now()
	const mac = "aa:bb:cc:00:00:01"
	const client = "192.168.43.23"
	const unrelated = "192.0.2.66"
	records := []DNSAnswer{
		{Name: "api.douyin.com", Type: 5, Value: "service.example", TTL: 180},
		{Name: "service.example", Type: 65, Value: "192.0.2.1", TTL: 180},
		{Name: "other.example", Type: 1, Value: unrelated, TTL: 180},
	}
	w := NewWriter(filepath.Join(t.TempDir(), "state.json"), "test")
	w.RecordDNSAnswersMeta(mac, "api.douyin.com", records, now)
	if name := w.ObserveHandshakeSideChannel(mac, client, unrelated, "", false, 0, 443, now); name != "" {
		t.Error("旁路错误采用了无关 DNS 附加记录", name)
	}
	engine := NewECHBlindEngine(128)
	engine.RecordSVCB(ECHSVCBHint{ClientIP: client, QName: "api.douyin.com", Records: records, ObservedAt: now})
	for _, tc := range []struct{ owner, ip string }{
		{client, unrelated}, {"192.168.43.99", "192.0.2.1"},
	} {
		if verdict, ok := engine.Infer(ECHBlindQuery{ClientIP: tc.owner, RemoteIP: tc.ip, OuterSNI: "cloudflare-ech.com", HasECHExt: true, Now: now}); ok && verdict.AppID == "douyin" {
			t.Errorf("跨设备或无关应答误归属 %v %+v", tc, verdict)
		}
	}
}

func TestScopedDNSConflictsCannotTriggerAppLimits(t *testing.T) {
	const a, b, remote = "aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "192.0.2.91"
	now := time.Now()
	dir := t.TempDir()
	w := NewWriter(filepath.Join(dir, "state.json"), "test")
	names := NewIPNameTable()
	names.SetPath(filepath.Join(dir, "dpi_ipname.json"))
	w.SetIPNameTable(names)
	w.IPAppMap.SetPath(filepath.Join(dir, "ip_app_map.json"))
	names.RecordConnName(remote, "alpha.example", IPNameSrcSNI, now, a)
	if _, ok := names.LookupForClient(remote, a, now); !ok {
		t.Fatal("matched scope missing")
	}
	for _, other := range []string{b, SelfCaptureScope} {
		if _, ok := names.LookupForClient(remote, other, now); ok {
			t.Fatalf("cross-client %s", other)
		}
	}
	w.IPAppMap.Record(remote, "alpha", "Alpha", "video", now.Unix(), "tls", a)
	names.RecordDNS("beta.example", []string{remote}, 120, now, b)
	if _, ok := names.LookupForClient(remote, a, now); ok {
		t.Fatal("shared address retained as unique")
	}
	if err := names.Flush(now); err != nil {
		t.Fatal(err)
	}
	if err := w.IPAppMap.Flush(now); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"dpi_ipname.json", "ip_app_map.flat"} {
		data, err := os.ReadFile(filepath.Join(dir, file))
		if err != nil || strings.Contains(string(data), remote) {
			t.Fatalf("shared address leaked into %s %s %v", file, data, err)
		}
	}
	ring := new(PendingDNSRing)
	ring.RecordResponse(a, remote, "alpha.example", 10000)
	ring.RecordResponse(a, remote, "beta.example", 10100)
	if _, name, ok := ring.MatchHandshake(a, remote, 10500); ok || name != "" {
		t.Fatal("ambiguous ECH name", name)
	}
	ring.RecordResponse(a, remote, "beta.example", 30000)
	if _, name, ok := ring.MatchHandshake(a, remote, 30500); !ok || name != "beta.example" {
		t.Fatal("fresh DNS failed to recover", name)
	}
}
