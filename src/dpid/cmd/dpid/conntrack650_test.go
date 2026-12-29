package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/capture"
	"hnc.io/dpid/output"
)

// 两个发布协程用同一份本地连接表。没有热点接口，故不会查真实网卡或 ARP。
func TestConntrackSharedScan650(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := fakeLiveAP(t)
		cfg.Iface = ""
		cfg.lease = &hotspotLease{session: "1000000000000000001"}
		path := filepath.Join(cfg.RunDir, "ct")
		const row = "tcp 6 60 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=40001 dport=443\n"
		if err := os.WriteFile(path, []byte(row), 0600); err != nil {
			t.Fatal(err)
		}
		oldDiscovery, oldPaths := discoverAPFn, output.ConntrackPaths
		defer func() { discoverAPFn, output.ConntrackPaths = oldDiscovery, oldPaths }()
		output.ConntrackPaths = []string{path}
		var scans atomic.Int32
		discoverAPFn = func() ([]capture.IfaceCandidate, error) {
			scans.Add(1)
			return nil, nil
		}
		statePath := filepath.Join(cfg.RunDir, stateFileName)
		sw := output.NewWriter(statePath, "test")
		tracker := newSHMRuntimeTracker()
		names := output.NewIPNameTable()
		scan := func() { scanConntrackOrthogonal(cfg, sw, names, tracker) }
		check := func(want int32, readable bool, hosts uint32) {
			t.Helper()
			var wg sync.WaitGroup
			wg.Go(scan)
			wg.Go(scan)
			wg.Wait()
			if scans.Load() != want {
				t.Errorf("扫描次数 %d，期望 %d", scans.Load(), want)
			}
			if err := sw.Flush(); err != nil {
				t.Fatal(err)
			}
			var state output.State
			b, err := os.ReadFile(statePath)
			if err != nil || json.Unmarshal(b, &state) != nil {
				t.Fatal("读取连接表状态失败", err)
			}
			_, hotspot, host := tracker.snapshot(time.Now().Unix(), activity.Snapshot{})
			if state.ConntrackReadable != readable || state.ConntrackFlows != 0 || hotspot != 0 || host != hosts {
				t.Fatalf("可读 %v，热点 %d / %d，本机 %d", state.ConntrackReadable, state.ConntrackFlows, hotspot, host)
			}
		}
		time.Sleep(100 * time.Millisecond) // 首轮从非整秒开始
		check(1, true, 1)
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		time.Sleep(10*time.Second - time.Nanosecond)
		check(1, true, 1)
		time.Sleep(time.Nanosecond)
		check(2, false, 0)
		if err := os.WriteFile(path, []byte(row+row), 0600); err != nil {
			t.Fatal(err)
		}
		// 失败后同窗内不能复活旧值或由每一帧反复重试。
		check(2, false, 0)
		time.Sleep(10 * time.Second)
		check(3, true, 2)
		if err := os.WriteFile(path, nil, 0600); err != nil {
			t.Fatal(err)
		}
		// 只换会话，证明命中必须同时核验代次，不能单靠采样时间。
		cfg.lease.mu.Lock()
		cfg.lease.session = "1000000000000000002"
		cfg.lease.mu.Unlock()
		check(4, true, 0)
		cfg.lease.mu.Lock()
		cfg.lease.stopped = true
		cfg.lease.mu.Unlock()
		time.Sleep(10 * time.Second)
		check(4, true, 0)
	})
}

func TestConntrackSnapshotOwnership650(t *testing.T) {
	const mac = "aa:bb:cc:dd:ee:01"
	at := time.Now().Unix()
	tracker := newSHMRuntimeTracker()
	tracker.seedARPClient(mac, "192.0.2.10", at)
	counts := map[string]uint32{mac: 7}
	tracker.updateConntrackSplit(output.ConntrackFlowSplit{
		HotspotFlows: 7, HostFlows: 2, PerClientFlows: counts,
	}, at)
	clear(counts)
	// 超龄的读者不采信计数，也不能改写另一个发布者手中的样本。
	if _, ap, host := tracker.snapshot(at-10, activity.Snapshot{}); ap != 0 || host != 0 {
		t.Fatalf("读到了未来的连接表值 %d / %d", ap, host)
	}
	for range 2 {
		slots, ap, host := tracker.snapshot(at, activity.Snapshot{})
		if len(slots) != 1 || slots[0].ActiveFlows != 7 || ap != 7 || host != 2 {
			t.Fatalf("读取改变了共用样本 %d / %d, %+v", ap, host, slots)
		}
		slots[0].ActiveFlows = 0
	}
}

// 在连接表读取中发起实际的会话重置。重置应在本轮提交之后清空证据，
// 新代首次发布不应继承上一代的采样期限。
func TestConntrackConcurrentReset650(t *testing.T) {
	cfg := fakeLiveAP(t)
	cfg.Iface = ""
	fd, err := acquireLock(filepath.Join(cfg.RunDir, lockFileName))
	if err != nil {
		t.Fatal(err)
	}
	defer releaseLock(fd)
	g := &hotspotLease{fd: fd, run: cfg.RunDir}
	cfg.lease = g
	defer g.stop()
	oldDiscovery, oldPaths, oldLog := discoverAPFn, output.ConntrackPaths, flowLog
	defer func() { discoverAPFn, output.ConntrackPaths, flowLog = oldDiscovery, oldPaths, oldLog }()
	path := filepath.Join(cfg.RunDir, "ct")
	if err := os.WriteFile(path, []byte("tcp 6 60 ESTABLISHED src=192.0.2.1 dst=198.51.100.1 sport=40001 dport=443\n"), 0600); err != nil {
		t.Fatal(err)
	}
	output.ConntrackPaths = []string{path}
	flowLog = output.NewFlowLog()
	flowLog.SetPath(filepath.Join(cfg.RunDir, flowLogFileName))
	names := output.NewIPNameTable()
	names.SetPath(filepath.Join(cfg.RunDir, ipNameFileName))
	sw := output.NewWriter(filepath.Join(cfg.RunDir, stateFileName), "test")
	sw.SetIPNameTable(names)
	tracker := newSHMRuntimeTracker()
	g.resetHotspotSession(sw, tracker)
	first := g.session
	entered, resume := make(chan struct{}), make(chan struct{})
	discoverAPFn = func() ([]capture.IfaceCandidate, error) {
		if !g.mu.TryLock() {
			t.Error("扫描期间持有热点锁")
		} else {
			g.mu.Unlock()
		}
		close(entered)
		<-resume
		return nil, nil
	}
	var wg sync.WaitGroup
	wg.Go(func() { scanConntrackOrthogonal(cfg, sw, names, tracker) })
	<-entered
	wg.Go(func() { g.resetHotspotSession(sw, tracker) })
	// 等到换代已取得热点锁、正在等待旧扫描，再放行读取。超时也先收回子协程。
	func() {
		defer wg.Wait()
		defer close(resume)
		waitWatchCondition(t, func() bool {
			if !g.mu.TryLock() {
				return true
			}
			g.mu.Unlock()
			return false
		})
	}()
	_, ap, host := tracker.snapshot(time.Now().Unix(), activity.Snapshot{})
	if g.pending || g.session == first || ap != 0 || host != 0 || tracker.conntrackUpdatedUnix.Load() != 0 {
		t.Fatalf("换代后残留连接表证据 %d / %d，代次 %q -> %q", ap, host, first, g.session)
	}
	discoverAPFn = func() ([]capture.IfaceCandidate, error) { return nil, nil }
	scanConntrackOrthogonal(cfg, sw, names, tracker)
	if _, _, host := tracker.snapshot(time.Now().Unix(), activity.Snapshot{}); host != 1 {
		t.Fatal("换代后未立即恢复采样")
	}
}
