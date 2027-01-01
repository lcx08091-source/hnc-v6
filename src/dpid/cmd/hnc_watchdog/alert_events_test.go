package main

import (
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"hnc.io/dpid/alert"
	"hnc.io/dpid/neigh"
)

func TestAlertPresence(t *testing.T) {
	var p alertPresence
	now := time.Now()
	one := map[string]alert.Device{macA: {}}
	two := map[string]alert.Device{macA: {}, macB: {}}
	empty := map[string]alert.Device{}
	check := func(devs map[string]alert.Device, baseline bool, joined string, gone, pending bool) {
		t.Helper()
		event, due := p.observe(now, devs)
		if event.Baseline != baseline || event.Left != gone || (joined == "" && len(event.Joined) != 0) || (joined != "" && (len(event.Joined) != 1 || !event.Joined[joined])) || pending == due.IsZero() {
			t.Fatalf("event=%+v due=%v", event, due)
		}
	}
	check(nil, true, "", false, false)
	check(one, true, "", false, false)
	check(two, false, macB, false, false)
	check(empty, false, "", false, true)
	now = now.Add(alertLeaveGrace - time.Millisecond)
	check(two, false, "", false, false) // no bounce
	check(one, false, "", false, true)
	now = now.Add(alertLeaveGrace)
	check(nil, false, "", false, false) // bad snapshot breaks continuity
	check(one, false, "", false, true)
	now = now.Add(alertLeaveGrace)
	check(one, false, "", true, false)
	check(one, false, "", false, false)
	check(two, false, macB, false, false)
	check(empty, false, "", false, true)
	now = now.Add(alertLeaveGrace)
	check(empty, false, "", true, false) // one event for both
	check(empty, false, "", false, false)
}

func TestAlertWatchdogPublication(t *testing.T) {
	dir := m4TestEnv(t)
	prevRun, prevLatest, prevWake := natRunDir, alertLatest, alertWake
	oldFirst, oldWake := offloadFirstClient.Load(), offloadWakeCh
	offloadWakeCh = make(chan struct{}, 1)
	t.Cleanup(func() {
		offloadFirstClient.Store(oldFirst)
		offloadWakeCh = oldWake
	})
	natRunDir, alertLatest, alertWake = filepath.Join(dir, "run"), alertPublication{}, make(chan bool, 1)
	t.Cleanup(func() { natRunDir, alertLatest, alertWake = prevRun, prevLatest, prevWake })
	state := func(raw string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(natRunDir, "hnc_state"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	wake := func(want bool) {
		t.Helper()
		select {
		case <-alertWake:
			if !want {
				t.Fatal("unexpected alert wake")
			}
		default:
			if want {
				t.Fatal("missed alert wake")
			}
		}
	}
	now := time.Now()
	state("ACTIVE:wlan2")
	r := newM4GoRunner("wlan2")
	defer r.stopCancel()
	r.table.Fast = func(mac string) (string, string) { return "device", "manual" }
	r.table.Quiet = func() bool { return false }
	add := func(ip, mac string) {
		t.Helper()
		if !r.table.Apply(neigh.Entry{IfIndex: 7, IP: net.ParseIP(ip), MAC: mac, State: neigh.NUDReachable}, now) {
			t.Fatal("test neighbour rejected")
		}
	}
	add("192.0.2.2", macA)
	b := r.table.RenderJSON(nil, nil)
	// During a failed full dump, even a successfully published table does
	// not signal an arrival. Recovery can confirm the same unchanged table.
	if err := r.publishDevices(b, false); err != nil {
		t.Fatal(err)
	}
	wake(false)
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("untrusted dump: %+v", got)
	}
	r.atomicIfIdx.Store(7)
	r.alertSyncIndex.Store(7)
	if err := r.publishDevices(b, true); err != nil {
		t.Fatal(err)
	}
	wake(true)
	if got := readAlertDevices(now); len(got) != 1 || got[macA].IP != "192.0.2.2" {
		t.Fatalf("recovered devices: %+v, JSON=%s", got, b)
	}
	if err := r.publishDevices(r.table.RenderJSON(map[string][2]int64{"192.0.2.2": {12, 9}}, nil), false); err != nil {
		t.Fatal(err)
	}
	wake(false)
	if err := r.publishDevices(r.table.RenderJSON(nil, map[string]bool{macA: true}), false); err != nil {
		t.Fatal(err)
	}
	wake(false)
	if got := readAlertDevices(now); len(got) != 1 || got[macA].Status != "blocked" {
		t.Fatalf("policy change is not a departure: %+v", got)
	}
	add("192.0.2.3", macB)
	flat := m4DevicesFlat
	m4DevicesFlat = dir
	if err := r.publishDevices(r.table.RenderJSON(nil, nil), false); err == nil {
		t.Fatal("expected incomplete commit")
	}
	m4DevicesFlat = flat
	wake(false)
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("partial publish: %+v", got)
	}
	if err := r.publishDevices(r.table.RenderJSON(nil, nil), false); err != nil {
		t.Fatal(err)
	}
	wake(true)
	if got := readAlertDevices(now); len(got) != 2 {
		t.Fatalf("new devices: %+v", got)
	}
	if got := readAlertDevices(now.Add(100 * time.Second)); got != nil {
		t.Fatalf("stale table: %+v", got)
	}
	r.atomicIfIdx.Store(8)
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("retired ifindex: %+v", got)
	}
	r.atomicIfIdx.Store(7)
	r.alertSyncIndex.Store(0)
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("failed full sync: %+v", got)
	}
	r.alertSyncIndex.Store(7)
	state("ACTIVE:wlan3")
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("retired iface: %+v", got)
	}
	state("ACTIVE:wlan2")
	// Replacing the primary behind the writer, even with valid {}, is not
	// a trustworthy transition to no clients.
	putWDTable620(t, m4DevicesJSON, now, "{}")
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("replacement: %+v", got)
	}
	// A truncated payload or valid JSON with fewer records than the writer
	// observed must never be considered an empty or partial snapshot.
	for _, bad := range []string{"{", "null", "{}", string(b)} {
		if err := r.publishDevices([]byte(bad), false); err != nil {
			t.Fatal(err)
		}
		if got := readAlertDevices(now); got != nil {
			t.Fatalf("accepted bad table %q: %+v", bad, got)
		}
	}
	wake(false)
	clearOnlineDevicesIfNonEmpty()
	wake(true)
	if got := readAlertDevices(now); got != nil {
		t.Fatalf("hotspot still active: %+v", got)
	}
	state("PENDING")
	clearOnlineDevicesIfNonEmpty()
	wake(false)
	if got := readAlertDevices(now); got == nil || len(got) != 0 {
		t.Fatalf("idle: %+v", got)
	}
}

func TestAlertLoopBoundedWake(t *testing.T) {
	cfg := alert.NewConfig(t.TempDir())
	cfg.DisableNotify = true
	if err := os.MkdirAll(filepath.Dir(cfg.AlertsConfigPath), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg.AlertsConfigPath, []byte(`{"anomaly_traffic":{"enabled":false}}`), 0600); err != nil {
		t.Fatal(err)
	}
	synctest.Test(t, func(t *testing.T) {
		wake := make(chan bool, 1)
		stop := make(chan struct{})
		cfg.Done = stop
		done := make(chan struct{})
		var calls atomic.Int32
		go func() {
			defer close(done)
			runAlertLoop(cfg, wake, func(time.Time) map[string]alert.Device {
				if calls.Add(1) == 2 {
					return map[string]alert.Device{macA: {Hostname: "demo"}}
				}
				return map[string]alert.Device{}
			})
		}()
		check := func(want int) {
			t.Helper()
			synctest.Wait()
			if got := int(calls.Load()); got != want {
				t.Fatalf("expected %d scans, got %d", want, got)
			}
		}
		start := time.Now()
		wake <- false
		for range 9 {
			time.Sleep(alertMergeWindow / 10)
			wake <- false
		}
		check(0)
		time.Sleep(alertMergeWindow / 10)
		check(1)
		wake <- false
		time.Sleep(alertMergeWindow)
		check(2)
		if got, err := alert.ListRecent(cfg, 5); err != nil || len(got) != 1 || got[0].MAC != macA {
			t.Fatalf("fast scan: %+v, %v", got, err)
		}
		wake <- false
		time.Sleep(alertMergeWindow)
		check(3)
		time.Sleep(alertLeaveGrace)
		check(4)
		time.Sleep(time.Until(start.Add(30 * time.Second)))
		check(5)
		time.Sleep(alertScanEvery)
		check(6)
		wake <- false
		synctest.Wait()
		close(stop)
		<-done
		time.Sleep(alertScanEvery)
		check(6)
	})
}

func TestAlertLoopRetryAndFirstArrival(t *testing.T) {
	cfg := alert.NewConfig(t.TempDir())
	cfg.DisableNotify = true
	synctest.Test(t, func(t *testing.T) {
		wake := make(chan bool, 1)
		stop := make(chan struct{})
		cfg.Done = stop
		var calls atomic.Int32
		go runAlertLoop(cfg, wake, func(time.Time) map[string]alert.Device {
			if calls.Add(1) == 2 {
				return map[string]alert.Device{macA: {Hostname: "demo"}}
			}
			return nil
		})
		defer close(stop)
		wake <- true
		time.Sleep(alertMergeWindow + 3*time.Second)
		synctest.Wait()
		if got, err := alert.ListRecent(cfg, 5); err != nil || len(got) != 1 || got[0].MAC != macA {
			t.Fatalf("retry %+v, %v", got, err)
		}
		wake <- false
		time.Sleep(12 * time.Second)
		synctest.Wait()
		if got := calls.Load(); got != 4 {
			t.Fatalf("unbounded retries: %d", got)
		}
	})
}

func TestAlertStartupPresence(t *testing.T) {
	var p alertPresence
	now := time.Now()
	first := map[string]alert.Device{macA: {}}
	p.observe(now, first)
	p.observe(now, nil)
	p.observe(now, map[string]alert.Device{})
	e, _ := p.observe(now.Add(alertLeaveGrace-time.Second), map[string]alert.Device{macA: {}, macB: {}})
	if !e.Startup[macA] || e.Startup[macB] || !e.Joined[macB] {
		t.Fatalf("离线尚未确认，已有设备不应被当作新加入 %+v", e)
	}
	p.observe(now.Add(alertLeaveGrace), map[string]alert.Device{macB: {}})
	p.observe(now.Add(2*alertLeaveGrace), map[string]alert.Device{macB: {}})
	e, _ = p.observe(now.Add(3*alertLeaveGrace), first)
	if e.Startup[macA] || !e.Joined[macA] {
		t.Fatalf("确认离线后重连应是新加入 %+v", e)
	}
}
