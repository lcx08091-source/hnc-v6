package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	perfTestCPU = "kernel/sys/devices/system/cpu/"
	perfTestAP  = "kernel/sys/class/net/wlan1/"
	perfRX0     = perfTestAP + "queues/rx-0/rps_cpus"
	perfRX1     = perfTestAP + "queues/rx-1/rps_cpus"
)

type perfRig struct {
	t     *testing.T
	s     *server
	dir   string
	temp  float64
	valid bool
}

func (r *perfRig) write(file, value string) {
	r.t.Helper()
	name := filepath.Join(r.dir, file)
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(value+"\n"), 0600); err != nil {
		r.t.Fatal(err)
	}
}
func (r *perfRig) expect(file, value string) {
	r.t.Helper()
	got, err := os.ReadFile(filepath.Join(r.dir, file))
	if err != nil || strings.TrimSpace(string(got)) != value {
		r.t.Fatalf("%s=%q, want %s, err=%v", file, got, value, err)
	}
}
func (r *perfRig) status(state string) {
	r.t.Helper()
	got := r.s.hotspotPerfStatus()
	if got.State != state || got.Active != (state == "active") {
		r.t.Fatalf("expected %s, got %+v", state, got)
	}
}
func (r *perfRig) toggle(enable bool) {
	r.t.Helper()
	if err := r.s.setHotspotPerf(enable); err != nil {
		r.t.Fatalf("toggle %t: %v (%+v)", enable, err, r.s.hotspotPerfStatus())
	}
	if got := r.s.hotspotPerfStatus(); got.Enabled != enable {
		r.t.Fatalf("toggle %t, got %+v", enable, got)
	}
}

// Drive the actual Android shell helper against a private sysfs tree. Do not
// inherit environment variables or allow legacy TC commands to reach the host.
func (r *perfRig) run(args ...string) int {
	cmd := exec.Command("sh", append([]string{"../../bin/hnc_tc_tuning.sh"}, args...)...)
	cmd.Env = []string{"HNC_TEST_MODE=1", "HNC_TUNING_ROOT=" + filepath.Join(r.dir, "kernel"), "HNC_DIR=" + r.dir, "PATH=" + filepath.Join(r.dir, "mock") + ":/usr/bin:/bin"}
	out, err := cmd.CombinedOutput()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			r.t.Logf("helper %v: rc=%d %s", args, e.ExitCode(), out)
			return e.ExitCode()
		}
		r.t.Errorf("helper %v: %v", args, err)
		return -1
	}
	return 0
}
func (r *perfRig) restart() {
	c := newHotspotPerfController(r.dir)
	c.root = filepath.Join(r.dir, "kernel")
	c.available = true
	c.toolsReady = func() bool { return true } // r.run uses the repository helper and a private PATH
	c.temperature = func(*server) (float64, bool) { return r.temp, r.valid }
	c.run = r.run
	c.owned = c.hasRecords()
	r.s = &server{hncDir: r.dir, hotspotPerf: c}
	r.tick()
}
func (r *perfRig) tick() {
	c := r.s.hotspotPerf
	c.mu.Lock()
	defer c.mu.Unlock()
	c.reconcile(r.s)
}
func newPerfRig(t *testing.T) *perfRig {
	r := &perfRig{t: t, dir: t.TempDir(), temp: 36, valid: true}
	for _, tool := range []string{"ethtool", "ip"} {
		r.write("mock/"+tool, "#!/bin/sh\nexit 1")
		if err := os.Chmod(filepath.Join(r.dir, "mock", tool), 0700); err != nil {
			t.Fatal(err)
		}
	}
	r.write("data/private", "")
	r.write("run/hnc_state", "ACTIVE:wlan1")
	r.write("run/iface_detect.json", `{"iface":"wlan1","method":"tethering","authoritative":true}`)
	r.write("kernel/proc/sys/kernel/random/boot_id", "abc-123")
	r.write(perfTestAP+"ifindex", "8")
	r.write(perfTestAP+"operstate", "up")
	r.write(perfRX0, "00000000,000000ff")
	r.write(perfRX1, "3")
	r.write(perfTestCPU+"online", "0-7")
	for i, n := range []int{450, 450, 450, 450, 830, 830, 830, 1024} {
		r.write(fmt.Sprintf("%scpu%d/cpu_capacity", perfTestCPU, i), fmt.Sprint(n))
	}
	r.restart()
	return r
}

func TestHotspotPerfCluster(t *testing.T) {
	r := newPerfRig(t)
	root := r.s.hotspotPerf.root
	for list, want := range map[string]string{"0-7": "70", "0-4,6-7": "50", "0-4,7": "", "0-3": "", "0,5,7,6": "60", "1-3,32": "", "1-0": "", "1-2-3": "", "0-999999": "", "-1": ""} {
		r.write(perfTestCPU+"online", list)
		if got := perfCluster(root); got != want {
			t.Fatalf("%s -> %q want %q", list, got, want)
		}
	}
	r.write(perfTestCPU+"online", "0-7")
	r.write(perfTestCPU+"isolated", "5")
	if got := perfCluster(root); got != "50" {
		t.Fatalf("isolated cores selected: %q", got)
	}
	r.write(perfTestCPU+"cpu2/cpu_capacity", "?")
	if got := perfCluster(root); got != "" {
		t.Fatalf("partial capacity data: %s", got)
	}
	for i, n := range []int{1800, 1800, 1800, 1800, 2400, 2400, 3000, 3000} {
		r.write(fmt.Sprintf("%scpu%d/cpufreq/cpuinfo_max_freq", perfTestCPU, i), fmt.Sprint(n))
	}
	if got := perfCluster(root); got != "c0" {
		t.Fatalf("frequency fallback: %q", got)
	}
}

func TestHotspotPerfLayeredTC(t *testing.T) {
	for _, tcFirst := range []bool{true, false} {
		t.Run(fmt.Sprint("tcFirst=", tcFirst), func(t *testing.T) {
			r := newPerfRig(t)
			r.status("off")
			if r.run("perf-apply", "wlan1", "8", "70") == 0 {
				t.Fatal("missing opt-in accepted")
			}
			if tcFirst && r.run("apply", "wlan1") != 0 {
				t.Fatal("TC setup failed")
			}
			r.toggle(true)
			r.status("active")
			if r.run("apply", "wlan1") != 0 {
				t.Fatal("TC update failed")
			}
			r.expect(perfRX0, "70")
			r.expect(perfRX1, "70")
			r.toggle(false)
			r.expect(perfRX0, "0")
			r.expect(perfRX1, "0")
			r.toggle(true)
			if r.run("restore") != 0 {
				t.Fatal("full restore failed")
			}
			r.expect(perfRX0, "00000000,000000ff")
			r.expect(perfRX1, "3")
		})
	}
}

func TestHotspotPerfReconcile(t *testing.T) {
	r := newPerfRig(t)
	r.write("run/hnc_state", "PENDING")
	r.toggle(true)
	r.status("waiting")
	r.write("run/hnc_state", "ACTIVE:wlan1")
	for _, raw := range []string{
		`{"iface":"wlan1","method":"tethering","authoritative":true,"default_route_ifaces":["v4-wlan1"]}`,
		`{"iface":"wlan1","method":"tethering","authoritative":true,"ts":1}`,
		`{"iface":"wlan1","method":"tethering","authoritative":false}`,
		`{"iface":"wlan1","method":"override","authoritative":true}`,
		`{"iface":"wlan2","method":"tethering","authoritative":true}`,
	} {
		r.write("run/iface_detect.json", raw)
		r.tick()
		r.status("waiting")
		r.expect(perfRX1, "3")
	}
	r.write("run/iface_detect.json", `{"iface":"wlan1","method":"tethering","authoritative":true}`)
	r.tick()
	r.status("active")
	r.expect(perfRX0, "70")
	r.write(perfTestCPU+"online", "0-5,7")
	r.tick()
	r.expect(perfRX0, "30")
	for _, tc := range []struct {
		temp        float64
		valid       bool
		state, want string
	}{
		{42, true, "thermal", "3"}, {40, true, "thermal", "3"}, {39, true, "active", "30"},
		{38, false, "thermal", "3"}, {37, true, "active", "30"},
	} {
		r.temp, r.valid = tc.temp, tc.valid
		r.tick()
		r.status(tc.state)
		r.expect(perfRX1, tc.want)
	}
	r.write(perfTestAP+"operstate", "down")
	r.tick()
	r.status("waiting")
	r.expect(perfRX1, "3")
	r.write(perfTestAP+"operstate", "up")
	r.tick()
	r.status("active")
	r.write(perfTestAP+"ifindex", "9")
	r.write(perfRX0, "a")
	r.write(perfRX1, "c")
	r.tick()
	r.status("active")
	r.write("data/hnc.paused", "pause")
	r.tick()
	r.status("waiting")
	r.expect(perfRX0, "a")
	r.expect(perfRX1, "c")
}

func TestHotspotPerfFailsClosed(t *testing.T) {
	r := newPerfRig(t)
	r.write(perfTestCPU+"online", "0-3")
	if err := r.s.setHotspotPerf(true); err == nil {
		t.Fatal("homogeneous cores accepted")
	}
	r.status("unsupported")
	if got, err := loadFeatureFlag(r.dir, "perf"); err != nil || got {
		t.Fatal("unsupported setting persisted")
	}
	r.write(perfTestCPU+"online", "0-7")
	if err := os.Remove(filepath.Join(r.dir, perfRX1)); err != nil {
		t.Fatal(err)
	}
	if err := r.s.setHotspotPerf(true); err == nil {
		t.Fatal("missing RPS support accepted")
	}
	if got, err := loadFeatureFlag(r.dir, "perf"); err != nil || got {
		t.Fatal("unavailable queue left setting enabled")
	}
	r.expect(perfRX0, "00000000,000000ff")
	r.status("unsupported")
	r.write(perfRX1, "3")
	if got := r.s.hotspotPerfStatus(); !got.Available || got.Enabled || got.State != "off" {
		t.Fatalf("support change not reflected: %+v", got)
	}
}

func TestHotspotPerfExternalChanges(t *testing.T) {
	for _, restart := range []bool{false, true} {
		t.Run(fmt.Sprint("restart=", restart), func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			r.write(perfRX1, "4")
			if restart {
				r.restart()
			}
			r.tick()
			r.status("changed")
			r.expect(perfRX0, "00000000,000000ff")
			r.expect(perfRX1, "4")
			r.toggle(false)
			r.toggle(true)
			r.status("active")
			r.toggle(false)
			r.expect(perfRX1, "4")
		})
	}
}

func TestHotspotPerfCrashAndRetry(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	c := r.s.hotspotPerf
	c.run = func(...string) int { return 124 }
	if err := r.s.setHotspotPerf(false); err == nil {
		t.Fatal("restore timeout swallowed")
	}
	r.status("restore_pending")
	if !c.hasRecords() {
		t.Fatal("unconfirmed restore discarded ownership")
	}
	r.restart()
	r.status("off")
	r.expect(perfRX1, "3")
	c = r.s.hotspotPerf
	c.run = func(args ...string) int {
		if args[0] == "perf-apply" {
			r.write(perfRX1, "invalid")
			rc := r.run(args...)
			r.expect(perfRX0, "70")
			r.write(perfRX1, "3")
			return rc
		}
		return r.run(args...)
	}
	if err := r.s.setHotspotPerf(true); err == nil {
		t.Fatal("partial queue write accepted")
	}
	r.status("error")
	r.expect(perfRX0, "00000000,000000ff")
	if c.hasRecords() {
		t.Fatal("rollback left stale records")
	}
}

func TestHotspotPerfStop(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	var wg sync.WaitGroup
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { r.s.hotspotPerfLoop(stop); close(done) }()
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.s.hotspotPerfStatus() }()
	}
	close(stop)
	wg.Wait()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("stop stalled")
	}
	r.status("off")
	r.expect(perfRX0, "00000000,000000ff")
	if err := r.s.setHotspotPerf(true); err == nil {
		t.Fatal("reactivated after shutdown")
	}
}

func TestHotspotPerfDamagedFlagAndUnavailableStartup(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	r.write("data/perf_enabled", "?")
	r.tick()
	r.status("error")
	if r.s.hotspotPerfStatus().Enabled {
		t.Fatal("invalid opt-in trusted")
	}
	r.expect(perfRX0, "00000000,000000ff")
	r.toggle(false)
	r.toggle(true)
	c := r.s.hotspotPerf
	c.available = false
	r.tick()
	r.status("unsupported")
	if got := r.s.hotspotPerfStatus(); got.Available || !got.Enabled {
		t.Fatalf("saved setting and runtime support conflated: %+v", got)
	}
	r.expect(perfRX1, "3")
	r.toggle(false)
	r.status("unsupported")
	r.expect("data/perf_enabled", "0")
}

func TestHotspotPerfLockAndRetry(t *testing.T) {
	r := newPerfRig(t)
	lock := "run/tc_tuning/abc-123/tuning.lock"
	r.write(lock, "")
	f, err := os.OpenFile(filepath.Join(r.dir, lock), os.O_RDWR, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	r.toggle(true)
	r.status("waiting")
	r.expect(perfRX1, "3")
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	r.tick()
	r.status("active")
	r.expect(perfRX1, "70")
	r.s.hotspotPerf.run = func(...string) int { t.Fatal("steady state spawned shell"); return 1 }
	r.tick()
	r.status("active")
}

func TestHotspotPerfDisableDuringRestore(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	marker := filepath.Join("data", backupTxnDir, backupTxnMarker)
	r.write(marker, "pending")
	if err := r.s.setHotspotPerf(false); err == nil {
		t.Fatal("save during restore allowed")
	}
	r.expect("data/perf_enabled", "1")
	r.expect(perfRX1, "3")
	if err := os.Remove(filepath.Join(r.dir, marker)); err != nil {
		t.Fatal(err)
	}
	r.tick()
	if got := r.s.hotspotPerfStatus(); !got.Enabled || got.Active || got.State != "error" {
		t.Fatalf("save failure should suspend and allow retry, got %+v", got)
	}
	r.expect(perfRX1, "3")
	r.toggle(false)
	r.status("off")
	r.expect("data/perf_enabled", "0")
	r.toggle(true)
	r.status("active")
}

func TestHotspotPerfRefreshBeforeControlTick(t *testing.T) {
	for _, event := range []struct{ file, value string }{
		{perfTestAP + "ifindex", "9"},
		{perfTestAP + "operstate", "down"},
		{perfRX1, "4"},
		{"run/hnc_state", "PENDING"},
	} {
		t.Run(event.file, func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			before := readHotspotFeatureView(t, r.s)
			if !before.Perf.Active {
				t.Fatal(before.Perf)
			}
			r.write(event.file, event.value)
			r.s.hotspotPerf.run = func(...string) int { t.Fatal("GET started a helper"); return 1 }
			after := readHotspotFeatureView(t, r.s)
			if after.Perf.Active || after.Perf.State == "active" || !after.Perf.Enabled || before.Revision != after.Revision {
				t.Fatalf("refresh returned stale or inconsistent performance state: %+v", after.Perf)
			}
			r.expect(event.file, event.value)
			r.expect(perfRX0, "70")
		})
	}
}

func TestHotspotPerfRevokedBeforeTick(t *testing.T) {
	for _, optIn := range []string{"0", "?"} {
		t.Run(optIn, func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			before := readHotspotFeatureView(t, r.s)
			r.write("data/perf_enabled", optIn)
			after := readHotspotFeatureView(t, r.s)
			if after.Perf.Enabled || after.Perf.Active || after.Perf.State != "restore_pending" || after.Revision == before.Revision {
				t.Fatalf("revoked setting still reported as active: %+v", after.Perf)
			}
			r.expect(perfRX1, "70") // reads must not run a restore helper
			r.tick()
			r.expect(perfRX1, "3")
			if optIn == "?" {
				r.status("error")
			} else {
				r.status("off")
			}
		})
	}
}
