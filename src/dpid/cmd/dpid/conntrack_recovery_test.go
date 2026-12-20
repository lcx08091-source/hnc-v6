package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
)

// 所有接口及数据源仅来自测试替身。空接口也不能触发系统连接表或 ARP 读取。
func TestConntrackOutageAndRecovery(t *testing.T) {
	cfg := fakeLiveAP(t)
	cfg.Iface = ""
	oldDiscovery, oldPaths := discoverAPFn, output.ConntrackPaths
	t.Cleanup(func() { discoverAPFn, output.ConntrackPaths = oldDiscovery, oldPaths })
	discoverAPFn = func() ([]capture.IfaceCandidate, error) { return nil, nil }
	path := filepath.Join(cfg.RunDir, "ct")
	output.ConntrackPaths = []string{path}
	statePath := filepath.Join(cfg.RunDir, "dpi_state.json")
	sw := output.NewWriter(statePath, "test")
	tracker := newSHMRuntimeTracker()
	names := output.NewIPNameTable()
	now := time.Now()
	const mac = "aa:bb:cc:dd:ee:01"
	tracker.observePacket(mac, "192.168.43.10", "192.0.2.8", false, 443, 512, true, now.Unix())
	tracker.updateConntrackSplit(output.ConntrackFlowSplit{
		HotspotFlows: 9, HostFlows: 4, PerClientFlows: map[string]uint32{mac: 9},
	}, now.Unix()-30)
	sw.UpdateConntrack(true, true, path, 9)
	sw.ObserveDoTFlows(map[string]struct{}{"tcp|192.168.43.10|43000|192.0.2.99": {}})
	scan := func() output.State {
		t.Helper()
		scanConntrackOrthogonal(cfg, sw, names, tracker)
		if err := sw.Flush(); err != nil {
			t.Fatal(err)
		}
		var s output.State
		b, err := os.ReadFile(statePath)
		if err != nil || json.Unmarshal(b, &s) != nil || s.EncDNS == nil {
			t.Fatalf("读取 DPI 状态失败 %v %s", err, b)
		}
		return s
	}
	got := scan()
	if got.ConntrackReadable || got.ConntrackFlows != 0 || got.EncDNS.DoTFlows != 0 || got.EncDNS.DoTAttempts != 1 {
		t.Errorf("失效期间应只保留累计值，连接数 %d，可读 %v，加密 DNS %+v", got.ConntrackFlows, got.ConntrackReadable, got.EncDNS)
	}
	slots, hotspot, host := tracker.snapshot(now.Unix(), activity.Snapshot{})
	if len(slots) != 1 || slots[0].ActiveFlows != 1 || slots[0].TxBytes != 512 || hotspot != 1 || host != 0 {
		t.Errorf("失效期间应只保留独立采包证据，热点 %d，本机 %d，设备 %+v", hotspot, host, slots)
	}
	if tracker.conntrackUpdatedUnix.Load() < now.Unix() {
		t.Error("失败未记录尝试时间，活跃时每一帧都会重试")
	}
	const local = "ipv4 2 tcp 6 120 ESTABLISHED src=192.0.2.40 dst=192.0.2.53 sport=40000 dport=853\n"
	names.RecordDNS("local.example", []string{"192.0.2.53"}, 600, now.Add(-9*time.Minute))
	if err := os.WriteFile(path, []byte(local+strings.Repeat("x", 1<<20)), 0600); err != nil {
		t.Fatal(err)
	}
	got = scan()
	if got.ConntrackReadable || got.EncDNS.DoTAttempts != 1 {
		t.Errorf("中断的读取被当成有效样本，可读 %v，加密 DNS %+v", got.ConntrackReadable, got.EncDNS)
	}
	if _, ok := names.Lookup("192.0.2.53", now.Add(2*time.Minute)); ok {
		t.Error("中断的读取给过期名称续期")
	}
	if err := os.WriteFile(path, []byte(local), 0600); err != nil {
		t.Fatal(err)
	}
	got = scan()
	_, _, host = tracker.snapshot(now.Unix(), activity.Snapshot{})
	if !got.ConntrackReadable || got.ConntrackFlows != 0 || got.EncDNS.DoTAttempts != 1 || got.EncDNS.DoTFlows != 0 || host != 1 {
		t.Errorf("恢复后的本机连接不应计入热点，本机 %d，热点 %d，可读 %v，加密 DNS %+v", host, got.ConntrackFlows, got.ConntrackReadable, got.EncDNS)
	}
	// 同一个远端同时服务手机和热点。手机的连接只应续期自己的查名证据。
	for _, owner := range []string{mac, output.SelfCaptureScope} {
		names = output.NewIPNameTable()
		names.RecordDNS("local.example", []string{"192.0.2.53"}, 600, now.Add(-9*time.Minute), owner)
		scan()
		if _, ok := names.LookupForClient("192.0.2.53", owner, now.Add(2*time.Minute)); ok != (owner == output.SelfCaptureScope) {
			t.Errorf("本机连接错误续期归属 %q，仍有效 %v", owner, ok)
		}
	}
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	got = scan()
	_, _, host = tracker.snapshot(now.Unix(), activity.Snapshot{})
	if !got.ConntrackReadable || host != 0 {
		t.Fatalf("健康空表应可读且本机连接归零，可读 %v，本机 %d", got.ConntrackReadable, host)
	}
}

func TestConntrackSampleClock630(t *testing.T) {
	// 单独驱动写入时钟，不等待真实采集或系统时钟变化。
	dir := t.TempDir()
	path := filepath.Join(dir, "ct")
	oldPaths := output.ConntrackPaths
	t.Cleanup(func() { output.ConntrackPaths = oldPaths })
	output.ConntrackPaths = []string{path}
	const mac, ip = "aa:bb:cc:dd:ee:01", "192.0.2.1"
	const rows = "tcp 6 60 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=40001 dport=853\n" +
		"tcp 6 60 ESTABLISHED src=192.0.2.1 dst=198.51.100.2 sport=40002 dport=443\n" +
		"tcp 6 60 ESTABLISHED src=192.0.2.9 dst=198.51.100.3 sport=40003 dport=443\n"
	if err := os.WriteFile(path, []byte(rows), 0600); err != nil {
		t.Fatal(err)
	}
	opts := output.ConntrackFlowOptions{HotspotActive: true, Clients: []output.ConntrackClient{{MAC: mac, IPs: []string{ip}}}}
	statePath := filepath.Join(dir, "dpi_state.json")
	w := output.NewWriter(statePath, "test")
	tracker := newSHMRuntimeTracker()
	now := time.Now()
	tracker.observePacket(mac, ip, "198.51.100.1", false, 853, 512, true, now.Unix())
	var previous output.ConntrackFlowSplit
	for _, tc := range []struct {
		age   time.Duration
		valid bool
	}{
		{60 * time.Second, true}, {2 * time.Minute, false}, {-time.Minute, false}, {0, true},
	} {
		at := now.Add(-tc.age)
		split := w.ObserveConntrack(opts, nil, at)
		if tc.valid {
			previous = split
		}
		tracker.updateConntrackSplit(previous, at.Unix())
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
		var s output.State
		b, err := os.ReadFile(statePath)
		if err != nil || json.Unmarshal(b, &s) != nil || s.EncDNS == nil {
			t.Fatal("无状态", err)
		}
		slots, hotspot, host := tracker.snapshot(now.Unix(), activity.Snapshot{})
		wantCT, wantDoT, wantTotal, wantLocal := 0, 0, uint32(1), uint32(0)
		if tc.valid {
			wantCT, wantDoT, wantTotal, wantLocal = 2, 1, 2, 1
		}
		if s.ConntrackReadable != tc.valid || s.ConntrackFlows != wantCT || s.EncDNS.DoTFlows != wantDoT || s.EncDNS.DoTAttempts != 1 {
			t.Errorf("采集距今 %v 的新状态不可信，连接表 %v，热点 %d，加密 DNS %+v", tc.age, s.ConntrackReadable, s.ConntrackFlows, s.EncDNS)
		}
		if len(slots) != 1 || slots[0].ActiveFlows != wantTotal || slots[0].TxBytes != 512 || hotspot != wantTotal || host != wantLocal {
			t.Errorf("采集距今 %v 的共享帧混入失效计数，热点 %d，本机 %d，设备 %+v", tc.age, hotspot, host, slots)
		}
	}
}

func TestConntrackFlushWithoutRescan630(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// 虚拟时钟只推进状态落盘，不再触发连接表采样。
		path := filepath.Join(t.TempDir(), "dpi_state.json")
		w := output.NewWriter(path, "test")
		w.UpdateConntrack(true, true, "ct", 3)
		w.ObserveDoTFlows(map[string]struct{}{"tcp|192.0.2.1|43000|198.51.100.1": {}})
		for _, tc := range []struct {
			advance time.Duration
			valid   bool
		}{{90 * time.Second, true}, {time.Second, false}} {
			time.Sleep(tc.advance)
			if err := w.Flush(); err != nil {
				t.Fatal(err)
			}
			var s output.State
			b, err := os.ReadFile(path)
			if err != nil || json.Unmarshal(b, &s) != nil || s.EncDNS == nil {
				t.Fatal("无状态", err)
			}
			want, live := 0, 0
			if tc.valid {
				want, live = 3, 1
			}
			if s.ConntrackReadable != tc.valid || s.ConntrackFlows != want || s.EncDNS.DoTFlows != live || s.EncDNS.DoTAttempts != 1 {
				t.Errorf("重新落盘仍在给旧连接表续期，时刻 %v，热点 %d，可读 %v，加密 DNS %+v", time.Now(), s.ConntrackFlows, s.ConntrackReadable, s.EncDNS)
			}
		}
	})
}
