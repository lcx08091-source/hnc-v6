package output

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFlowPersistenceAdvancesDuringIdle(t *testing.T) {
	ft := newFlowTracker()
	const key = "T|192.0.2.8:443"
	start := bucketStart(1800000000)
	for i := range bucketCount {
		ft.observe(key, start+int64(i)*bucketSeconds, 123)
	}
	last := start + (bucketCount-1)*bucketSeconds
	for _, delay := range []int64{0, 1, 4, 10, bucketCount, bucketCount + 1} {
		now := last + delay*bucketSeconds
		want := float64(max(0, bucketCount-delay)) / bucketCount
		if got := ft.flows[key].persistencePct(now); got != want {
			t.Errorf("空闲 %d 格后仍使用旧窗口，活跃占比 %.4f，期望 %.4f", delay, got, want)
		}
		if got := ft.backgroundShare(now); (got == 1) != (want >= persistenceThreshold) {
			t.Errorf("空闲 %d 格后后台流占比 %.4f", delay, got)
		}
	}
}

func TestFlowReuseExpiresBeforeNextFlush(t *testing.T) {
	ft := newFlowTracker()
	const key = "T|192.0.2.8:443"
	start := bucketStart(1800000000)
	ft.observe(key, start, 100)
	ft.observe(key, start+bucketSeconds, 100)
	last := start + bucketSeconds
	pps, created, removed := ft.observe(key, last+flowMaxIdleSeconds+1, 42)
	f := ft.flows[key]
	if pps != 0 || !created || removed != 1 || f.packets != 1 || f.bytes != 42 || f.firstSeen != f.lastSeen {
		t.Errorf("长时间断开后的复用连接继承了旧样本，pps %g，新建 %v，删除 %d，包 %d，字节 %d", pps, created, removed, f.packets, f.bytes)
	}
}

func TestFlowExpiryFreesCapacityAndPreservesUsage(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dpi_state.json")
	w := NewWriter(path, "test")
	const mac, ip, remote = "aa:bb:cc:dd:ee:01", "192.168.43.10", "192.0.2.8"
	now := time.Now()
	old := now.Add(-time.Duration(flowMaxIdleSeconds+30) * time.Second)
	w.RecordDNS(mac, ip, "192.0.2.53", "fake.example", old)
	for i := range maxFlowsPerClient {
		w.ObserveHandshakeSideChannel(mac, ip, remote, "", false, 46, uint16(i+1), old)
	}
	w.RecordFlow(mac, ip, remote, false, 443, 512, true, old)
	w.ObserveHandshakeSideChannel(mac, ip, remote, "", false, 8, 1, now)
	w.RecordFlow(mac, ip, "192.0.2.9", true, 4400, 42, true, now)
	read := func() ClientProfile {
		t.Helper()
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		var state State
		if err != nil || json.Unmarshal(b, &state) != nil {
			t.Fatalf("读取测试快照失败 %v", err)
		}
		return state.Clients[mac]
	}
	p := read()
	if w.totalActiveFlows != 1 || len(w.clients[mac].Flows.flows) != 1 || p.TxBytes != 554 || p.FlowEvents != 2 {
		t.Errorf("过期流未释放或丢失历史用量，活跃 %d，用量 %d，事件 %d", w.totalActiveFlows, p.TxBytes, p.FlowEvents)
	}
	if len(p.FlowDSCPClass) != 1 || p.FlowDSCPClass["T|192.0.2.8:1"] != DSCPLow {
		t.Errorf("旧连接分类未释放，剩余 %d，新值 %d", len(p.FlowDSCPClass), p.FlowDSCPClass["T|192.0.2.8:1"])
	}
	w.ObserveFlowSideChannel(mac, ip, "192.0.2.9", true, false, 5000, 4400, 42, true, 46, 0, "", now)
	if p := read(); p.FlowDSCPClass["U|192.0.2.9:4400"] != DSCPRealtime || w.totalActiveFlows != 1 {
		t.Errorf("过期后仍无法接纳当前连接，总数 %d，分类 %d", w.totalActiveFlows, p.FlowDSCPClass["U|192.0.2.9:4400"])
	}
}

func TestFlowPersistenceOutOfOrder(t *testing.T) {
	ft := newFlowTracker()
	start := bucketStart(1800000000)
	const key = "T|192.0.2.10:443"
	for _, offset := range []int64{0, 1, 2, 3, 2} {
		ft.observe(key, start+offset*bucketSeconds, 42)
	}
	last := start + 3*bucketSeconds
	f := ft.flows[key]
	if got := f.persistencePct(last); got != 1 || f.lastSeen != last || f.packets != 5 {
		t.Fatalf("迟到包改变窗口或倒退最后观测时间，占比 %.4f，最后观测 %d，包 %d", got, f.lastSeen, f.packets)
	}
}
