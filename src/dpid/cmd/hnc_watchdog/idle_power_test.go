package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hnc.io/dpid/activity"
	"hnc.io/dpid/neigh"
)

func TestPauseMarkerCancelsWatchdog(t *testing.T) {
	oldCtx, oldCancel, oldStop, oldPath := watchdogCtx, cancelWatchdog, stopCh, pausePath
	watchdogCtx, cancelWatchdog = context.WithCancel(context.Background())
	stopCh = watchdogCtx.Done()
	pausePath = filepath.Join(t.TempDir(), "hnc.paused")
	defer func() {
		cancelWatchdog()
		watchdogCtx, cancelWatchdog, stopCh, pausePath = oldCtx, oldCancel, oldStop, oldPath
	}()
	if watchdogShouldStop() {
		t.Fatal("未暂停时应继续工作")
	}
	if err := os.WriteFile(pausePath, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if heartbeatTickOnce() || watchdogCtx.Err() != context.Canceled {
		t.Fatal("发现暂停标记应停止保活并取消在途任务")
	}
	if err := os.Remove(pausePath); err != nil {
		t.Fatal(err)
	}
	if !watchdogShouldStop() || runAction("full_init").err != context.Canceled {
		t.Fatal("旧进程不能跨越暂停继续自愈")
	}
	offloadLoop()
	clsactLoop()
}

func TestOffloadCleanupPersistedMarkers(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	for _, path := range []string{"run/offload_guard.ipc", "data/orig_tether_offload_disabled", "data/offload_suppressed_by_hnc"} {
		p := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("0"), 0600); err != nil {
			t.Fatal(err)
		}
		if !offloadNeedsCleanup(run) {
			t.Fatalf("遗漏待清理标记 %s", path)
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
	}
	if offloadNeedsCleanup(run) {
		t.Fatal("无标记时应暂停")
	}
}

func TestOffloadEmptyHotspotAvoidsRepeatedWake(t *testing.T) {
	var p offloadPlanner
	start := time.Now()
	s := activity.Snapshot{OK: true, Hotspot: true, Level: activity.LevelNoClients}
	for d := time.Duration(0); d < time.Hour; d += offloadWakeEvery {
		now := start.Add(d)
		if p.advance(now, offloadEarlyWake(p.wakeMode, s.Level, p.prevClients, s.Clients)) {
			p.observeActivity(300*time.Second, "hotspot", s, now)
		}
	}
	if p.planCalls != 12 || !offloadEarlyWake(p.wakeMode, activity.LevelActive, p.prevClients, 1) {
		t.Fatalf("无设备时应保持五分钟间隔、上线后立即唤醒，得到 %+v", p)
	}
	s.Level, s.Hotspot = activity.LevelHotspotOff, false
	p.observeActivity(300*time.Second, "hotspot", s, start)
	if !offloadEarlyWake(p.wakeMode, activity.LevelNoClients, p.prevClients, 0) {
		t.Fatal("从已关闭切到空热点需要唤醒")
	}
}

func TestOffloadFirstClientWakeAfterCommit(t *testing.T) {
	m4TestEnv(t)
	oldCh, oldFirst := offloadWakeCh, offloadFirstClient.Swap(false)
	offloadWakeCh = make(chan struct{}, 1)
	defer func() {
		offloadWakeCh = oldCh
		offloadFirstClient.Store(oldFirst)
	}()
	r := newM4GoRunner("wlan2")
	defer r.Stop()
	check := func(wake bool) {
		t.Helper()
		select {
		case <-offloadWakeCh:
			if !wake {
				t.Fatal("重复唤醒")
			}
		default:
			if wake {
				t.Fatal("未立即唤醒")
			}
		}
		want := "HNC_FIRST_CLIENT=0"
		if wake {
			want = "HNC_FIRST_CLIENT=1"
		}
		if env := offloadPlanEnv(); env[len(env)-1] != want {
			t.Fatalf("应传入 %s", want)
		}
		if env := offloadPlanEnv(); env[len(env)-1] != "HNC_FIRST_CLIENT=0" {
			t.Fatal("首台设备信号不能无限沿用")
		}
	}
	write := func() error { return r.writeDevicesAtomic(r.table.RenderJSON(nil, nil)) }
	e := neigh.Entry{IfIndex: 7, IP: net.ParseIP("192.168.43.101"), MAC: "02:5a:00:00:00:01", State: neigh.NUDReachable}
	now := time.Now()
	r.table.Apply(e, now)
	tmp := m4DevicesTmpGo
	m4DevicesTmpGo = filepath.Join(t.TempDir(), "missing", "tmp")
	if write() == nil {
		t.Fatal("未触发写失败")
	}
	check(false)
	m4DevicesTmpGo = tmp
	if err := write(); err != nil {
		t.Fatal(err)
	}
	check(true)
	if err := write(); err != nil {
		t.Fatal(err)
	}
	check(false)
	r.table.Apply(neigh.Entry{IfIndex: 7, IP: e.IP, State: neigh.NUDFailed}, now.Add(time.Second))
	if err := write(); err != nil {
		t.Fatal(err)
	}
	check(false)
	r.table.Apply(e, now.Add(2*time.Second))
	if err := write(); err != nil {
		t.Fatal(err)
	}
	check(true)
}

func TestNativeProbeRejectsDownIfaceWithResidualAddress(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	netInterfaceByNameFn = func(name string) (*net.Interface, error) {
		return &net.Interface{Name: name, Index: 5}, nil
	}
	if r := nativeProbeHotspot(); !r.unknown || r.ok {
		t.Fatalf("接口已关闭但保留旧 IP 时必须重新探测，得到 %+v", r)
	}
}

func TestNativeProbeRechecksSTAAddressChange(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan0", nil, nil)
	ts := strconv.FormatInt(nowFn().Unix(), 10)
	e.write(t, "iface_detect.json", `{"ts":`+ts+`,"iface":"wlan0","authoritative":true,"ipv4":"192.168.20.1"}`)
	n := withDetect(t, func() {
		e.write(t, "iface_detect.json", `{"ts":`+ts+`,"iface":"","method":"none"}`)
	})
	if r := probeHotspot(); r.exitCode == 0 || *n != 1 {
		t.Fatalf("复用旧接口、地址已变应重查一次，得到 %+v 次数 %d", r, *n)
	}
}
