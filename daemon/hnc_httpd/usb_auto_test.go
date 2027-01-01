package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// The hardware boundary is synthetic. Time-dependent controller tests run in
// synctest with a fake clock; only the flag storage and cancellation are real.
type usbFixture struct {
	mu                         sync.Mutex
	cable                      usbCable
	link                       int
	idle, existing, unreadable bool
	result, probe              string
	usbCounts
}

type usbCounts struct{ attempts, probes, samples, reads int }

func (f *usbFixture) counts() usbCounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.usbCounts
}

func (f *usbFixture) plug(v usbCable) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cable = v
}
func (f *usbFixture) mode(idx int, result string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.link = idx
	f.result = result
}

func usbFake(t *testing.T, dir string, fx *usbFixture) *server {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	u := newUSBAutoController(dir)
	u.hw = usbHardware{
		supported: func() bool { return true },
		cable: func() usbCable {
			fx.mu.Lock()
			defer fx.mu.Unlock()
			fx.samples++
			return fx.cable
		},
		idle: func(context.Context) bool { return fx.idle },
		tether: func(context.Context) (string, bool) {
			fx.mu.Lock()
			defer fx.mu.Unlock()
			fx.reads++
			if fx.unreadable {
				return "", false
			}
			if fx.existing || fx.attempts != 0 && fx.link > 0 {
				return "rndis0", true
			}
			return "", true
		},
		helper: func(ctx context.Context, verb string) string {
			fx.mu.Lock()
			defer fx.mu.Unlock()
			if verb == "probe" {
				fx.probes++
				return fx.probe
			}
			if verb != "start" {
				t.Error("invalid verb", verb)
				return "FAILED"
			}
			fx.attempts++
			return fx.result
		},
		link: func(iface string) int {
			fx.mu.Lock()
			defer fx.mu.Unlock()
			if iface != "rndis0" {
				t.Error("unexpected link", iface)
			}
			return fx.link
		},
	}
	return &server{hncDir: dir, usbAuto: u}
}

func runFakeUSB(s *server) func() {
	stop, done := make(chan struct{}), make(chan struct{})
	go func() { defer close(done); s.usbAutoLoop(stop) }()
	synctest.Wait()
	return func() { close(stop); <-done }
}
func advanceUSB(t time.Duration) { time.Sleep(t); synctest.Wait() }

func TestUSBAutoSession(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		f := &usbFixture{cable: usbConnected, idle: true, link: 5, result: "REQUESTED", probe: "READY"}
		s := usbFake(t, dir, f)
		halt := runFakeUSB(s)
		advanceUSB(30 * time.Minute)
		if f.counts().samples != 0 || f.counts().probes != 0 || f.counts().attempts != 0 || s.usbAutoStatus().Enabled {
			t.Fatal("disabled listener polled")
		}
		if err := s.setUSBAutoContext(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if err := s.setUSBAutoContext(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		advanceUSB(2 * usbSampleInterval)
		if st := s.usbAutoStatus(); st.State != "connected" || st.Active || f.counts().attempts != 0 || f.counts().probes != 1 {
			t.Fatal(st, f.counts())
		}
		halt()

		s = usbFake(t, dir, f)
		defer runFakeUSB(s)()
		advanceUSB(4 * usbSampleInterval)
		if f.counts().attempts != 0 || f.counts().probes != 2 || !s.usbAutoStatus().Enabled {
			t.Fatal("restart toggled already connected cable", f.counts())
		}
		for _, event := range []usbCable{usbDetached, usbConnected, usbDetached, usbDetached, usbUnknown, usbConnected} {
			f.plug(event)
			advanceUSB(usbSampleInterval)
		}
		if f.counts().attempts != 0 {
			t.Fatal("unconfirmed edges", f.counts())
		}
		f.plug(usbDetached)
		advanceUSB(2 * usbSampleInterval)
		if s.usbAutoStatus().State != "armed" {
			t.Fatal(s.usbAutoStatus())
		}
		f.plug(usbPowerOnly)
		advanceUSB(usbSampleInterval)
		f.plug(usbConnected)
		advanceUSB(usbSampleInterval + time.Second)
		if st := s.usbAutoStatus(); st.State != "verified" || !st.Active || f.counts().attempts != 1 {
			t.Fatal(st, f.counts())
		}
		f.mode(6, "REQUESTED") // User switched functions; a reused interface name is not the same one.
		advanceUSB(usbSampleInterval)
		if st := s.usbAutoStatus(); st.State != "changed" || st.Active {
			t.Fatal(st)
		}
		f.plug(usbDetached)
		advanceUSB(usbSampleInterval)
		f.plug(usbConnected)
		advanceUSB(3 * usbSampleInterval)
		if st := s.usbAutoStatus(); st.State != "changed" || f.counts().attempts != 1 {
			t.Fatal(st, f.counts())
		}
		f.plug(usbDetached)
		advanceUSB(2 * usbSampleInterval)
		f.plug(usbConnected)
		f.mode(0, "UNCONFIRMED")
		advanceUSB(3 * time.Minute)
		if st := s.usbAutoStatus(); st.State != "unconfirmed" || st.Active || f.counts().attempts != 2 {
			t.Fatal(st, f.counts())
		}
		if err := s.setUSBAutoContext(t.Context(), false); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		samples := f.counts().samples
		advanceUSB(time.Hour)
		if f.counts().samples != samples || s.usbAutoStatus().Enabled {
			t.Fatal("disabled worker continued polling")
		}
	})
}

func TestUSBAutoBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, result                    string
		idle, existing, badRead, paused bool
		idx                             int
		state                           string
		starts, reads                   int
	}{
		{"mtp", "", false, false, false, false, 0, "skipped", 0, 0},
		{"existing", "", true, true, false, false, 1, "skipped", 0, 1},
		{"unreadable", "", true, false, true, false, 0, "skipped", 0, 1},
		{"paused", "", true, false, false, true, 0, "skipped", 0, 0},
		{"locked", "LOCKED", true, false, false, false, 0, "skipped", 1, 1},
		{"broadcast-changed", "BUSY", true, false, false, false, 0, "skipped", 1, 1},
		{"denied", "DENIED", true, false, false, false, 0, "failed", 1, 1},
		{"unsupported", "UNSUPPORTED", true, false, false, false, 0, "unavailable", 1, 1},
		{"accepted-no-interface", "REQUESTED", true, false, false, false, 0, "unconfirmed", 1, 4},
		{"binder-timeout-readback", "UNCONFIRMED", true, false, false, false, 2, "verified", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{cable: usbDetached, idle: tc.idle, existing: tc.existing, link: tc.idx, result: tc.result, probe: "READY"}
				s := usbFake(t, dir, f)
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				f.reads = 0 // exclude the read-only enable probe
				f.unreadable = tc.badRead
				defer runFakeUSB(s)()
				advanceUSB(usbSampleInterval)
				if tc.paused {
					if err := os.WriteFile(filepath.Join(dir, "data", "hnc.paused"), nil, 0600); err != nil {
						t.Fatal(err)
					}
				}
				f.plug(usbConnected)
				advanceUSB(time.Minute)
				if st := s.usbAutoStatus(); st.State != tc.state || st.Active != (tc.state == "verified") || f.counts().attempts != tc.starts || f.counts().reads != tc.reads {
					t.Fatal(st, f.counts())
				}
			})
		})
	}
}

func TestUSBAutoCancellation(t *testing.T) {
	for _, disable := range []bool{true, false} {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			f := &usbFixture{cable: usbDetached, idle: true, probe: "READY"}
			s := usbFake(t, dir, f)
			if err := s.setUSBAutoContext(t.Context(), true); err != nil {
				t.Fatal(err)
			}
			f.reads = 0
			started, exited := make(chan struct{}), make(chan struct{})
			s.usbAuto.hw.helper = func(ctx context.Context, verb string) string {
				if verb != "start" {
					t.Error("unexpected probe", verb)
				}
				close(started)
				<-ctx.Done()
				close(exited)
				return "UNCONFIRMED"
			}
			halt := runFakeUSB(s)
			advanceUSB(usbSampleInterval)
			f.plug(usbConnected)
			advanceUSB(usbSampleInterval)
			<-started
			if disable {
				if err := s.setUSBAutoContext(t.Context(), false); err != nil {
					t.Fatal(err)
				}
				<-exited
				synctest.Wait()
				if st := s.usbAutoStatus(); st.State != "disabled" || st.Active || st.Enabled {
					t.Fatal(st)
				}
			}
			halt()
			<-exited
			if f.counts().reads != 1 {
				t.Fatal("checked after cancellation", f.counts().reads)
			}
		})
	}
}

func TestUSBAutoFlagsAndProbe(t *testing.T) {
	dir := t.TempDir()
	f := &usbFixture{probe: "UNSUPPORTED"}
	s := usbFake(t, dir, f)
	if s.setUSBAutoContext(t.Context(), true) == nil {
		t.Fatal("unsupported opt-in accepted")
	}
	if enabled, err := loadFeatureFlag(dir, "usb"); err != nil || enabled {
		t.Fatal(enabled, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	f.probe = "READY"
	f.unreadable = true
	if s.setUSBAutoContext(t.Context(), true) == nil || s.usbAutoStatus().Enabled {
		t.Fatal("no readback support")
	}
	f.unreadable = false
	s.usbAuto.hw.helper = func(context.Context, string) string { cancel(); return "READY" }
	if s.setUSBAutoContext(ctx, true) == nil || s.usbAutoStatus().Enabled {
		t.Fatal("committed canceled request")
	}
	s = usbFake(t, dir, f)
	if err := s.setUSBAutoContext(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "data", "usb_enabled")
	if err := os.WriteFile(path, []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	s = usbFake(t, dir, f)
	if st := s.usbAutoStatus(); st.Enabled || st.State != "failed" || !st.Available {
		t.Fatal(st)
	}
	if err := s.setUSBAutoContext(t.Context(), true); err != nil {
		t.Fatal(err)
	}
	if enabled, err := loadFeatureFlag(dir, "usb"); err != nil || !enabled {
		t.Fatal(enabled, err)
	}
}

func TestUSBAutoFailedSaveStopsWatcher(t *testing.T) {
	dir := t.TempDir()
	synctest.Test(t, func(t *testing.T) {
		f := &usbFixture{probe: "READY", idle: true, cable: usbDetached}
		s := usbFake(t, dir, f)
		if err := s.setUSBAutoContext(t.Context(), true); err != nil {
			t.Fatal(err)
		}
		defer runFakeUSB(s)()
		advanceUSB(usbSampleInterval)
		if st := s.usbAutoStatus(); st.State != "armed" {
			t.Fatal(st)
		}
		path := filepath.Join(dir, "data", "usb_enabled")
		tx := filepath.Join(dir, "data", backupTxnDir)
		if err := os.Mkdir(tx, 0700); err != nil {
			t.Fatal(err)
		}
		marker := filepath.Join(tx, backupTxnMarker)
		if err := os.WriteFile(marker, nil, 0600); err != nil {
			t.Fatal(err)
		}
		if s.setUSBAutoContext(t.Context(), false) == nil {
			t.Fatal("save during restore allowed")
		}
		if st := s.usbAutoStatus(); !st.Enabled || st.Active || !st.Available || st.State != "failed" || !strings.Contains(st.Detail, "重启") {
			t.Fatal(st)
		}
		synctest.Wait()
		samples := f.counts().samples
		f.plug(usbConnected)
		advanceUSB(time.Hour)
		if f.counts().samples != samples || f.counts().attempts != 0 {
			t.Fatal("listener continued after persistence error", f.counts())
		}
		if s.setUSBAutoContext(t.Context(), true) == nil {
			t.Fatal("suspended session reported ready")
		}
		if b, err := os.ReadFile(path); err != nil || string(b) != "1\n" {
			t.Fatal(string(b), err)
		}
		if err := os.Remove(marker); err != nil {
			t.Fatal(err)
		}
		if err := s.setUSBAutoContext(t.Context(), false); err != nil || s.usbAutoStatus().Enabled {
			t.Fatal(err)
		}
	})
}

func TestUSBAutoColdStart(t *testing.T) {
	for _, recovers := range []bool{true, false} {
		dir := t.TempDir()
		synctest.Test(t, func(t *testing.T) {
			f := &usbFixture{probe: "FAILED", cable: usbConnected, idle: true}
			usbFake(t, dir, f) // prepare the data directory
			if err := saveFeatureFlag(dir, "usb", true); err != nil {
				t.Fatal(err)
			}
			s := usbFake(t, dir, f)
			defer runFakeUSB(s)()
			if st := s.usbAutoStatus(); st.State != "checking" || !st.Enabled || f.counts().probes != 1 {
				t.Fatal(st, f.counts())
			}
			if recovers {
				f.mu.Lock()
				f.probe = "READY"
				f.mu.Unlock()
			}
			advanceUSB(5 * time.Minute)
			st := s.usbAutoStatus()
			counts := f.counts()
			if counts.probes != 2 || counts.attempts != 0 || st.Available != recovers || !st.Enabled {
				t.Fatal(st, counts)
			}
			if recovers && st.State != "connected" {
				t.Fatal(st)
			}
			if !recovers && (counts.samples != 0 || st.State != "unavailable") {
				t.Fatal(st, counts)
			}
			if err := s.setUSBAutoContext(t.Context(), false); err != nil || s.usbAutoStatus().Enabled {
				t.Fatal(err)
			}
		})
	}
}

func TestUSBAutoIdle(t *testing.T) {
	for _, tc := range []struct {
		state, config string
		want          bool
	}{
		{"none", "none", true}, {"adb", "adb", true},
		{"adb", "none", false}, {"adb", "mtp,adb", false},
		{"mtp", "mtp", false}, {"ptp", "ptp", false}, {"midi", "midi", false},
		{"rndis,adb", "rndis,adb", false}, {"ncm", "ncm", false}, {"", "", false},
		{"none", "", false}, {"vendor", "vendor", false},
	} {
		if got := usbIdle(func(key string) (string, bool) {
			switch key {
			case "sys.usb.state":
				return tc.state, tc.state != ""
			case "sys.usb.config":
				return tc.config, tc.config != ""
			default:
				t.Fatal(key)
				return "", false
			}
		}); got != tc.want {
			t.Fatal(tc, got)
		}
	}
}
func TestUSBAutoEvidence(t *testing.T) {
	for _, tc := range []struct {
		row, want string
		known     bool
	}{
		{"rndis0 - TetheredState - lastError = 0", "rndis0", true},
		{"usb0 - TetheredState - lastError = 0", "usb0", true},
		{"ncm10 - TetheredState - lastError = 0", "ncm10", true},
		{"wlan1 - TetheredState - lastError = 0", "", true},
		{"rndis0 - AvailableState - lastError = 0", "", true},
		{"rndis0 - TetheredState - lastError = 5", "", false},
		{"rndis0 - LocalHotspotState - lastError = 0", "", false},
		{"rndis0 - TetheredState", "", false},
		{"rndis0 - TetheredState - lastError = 0\n    usb0 - TetheredState - lastError = 0", "", false},
	} {
		sample := "Tethering:\n  Tether state:\n    " + tc.row + "\n    Upstream wanted: true\n    Current upstream interface(s): [rmnet0]\n  Log:\n    rndis1 - TetheredState - lastError = 0"
		if iface, known := usbTetherState(sample); iface != tc.want || known != tc.known {
			t.Fatal(tc, iface, known)
		}
	}
	for _, bad := range []string{
		"Tether state:\n",
		"Tether state:\n  rndis0 - TetheredState - lastError = 0",
		"Tether state:\n  rndis0: unknown\n  Upstream wanted: false",
		"Tethering log:\n  Tether state:\n    rndis0 - TetheredState - lastError = 0\n    Upstream wanted: true",
	} {
		if _, ok := usbTetherState(bad); ok {
			t.Fatal("partial or historical state accepted", bad)
		}
	}
	if iface, ok := usbTetherState("Tethering:\n  Tether state:\n  Upstream wanted: false"); !ok || iface != "" {
		t.Fatal("complete empty state rejected")
	}
	sys := t.TempDir()
	put := func(rel, value string) {
		file := filepath.Join(sys, "class", rel)
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(value+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if got := readUSBCable(sys); got != usbUnknown {
		t.Fatal(got)
	}
	put("power_supply/usb/online", "0")
	put("udc/ctrl.0/state", "not attached")
	if got := readUSBCable(sys); got != usbUnknown {
		t.Fatal("PD re-negotiation is not evidence of removal", got)
	}
	put("power_supply/usb/present", "0")
	if got := readUSBCable(sys); got != usbDetached {
		t.Fatal(got)
	}
	put("power_supply/usb/present", "1")
	if got := readUSBCable(sys); got != usbPowerOnly {
		t.Fatal(got)
	}
	put("udc/ctrl.0/state", "configured")
	if got := readUSBCable(sys); got != usbConnected {
		t.Fatal(got)
	}
	put("udc/ctrl.1/state", "not attached")
	if got := readUSBCable(sys); got != usbUnknown {
		t.Fatal("ambiguous UDC", got)
	}
	put("android_usb/android0/state", "CONNECTED")
	if got := readUSBCable(sys); got != usbConnected {
		t.Fatal(got)
	}
	put("net/rndis0/operstate", "up")
	put("net/rndis0/ifindex", "12")
	if got := usbLinkIndex(sys, "rndis0"); got != 12 {
		t.Fatal(got)
	}
	put("net/rndis0/operstate", "down")
	if got := usbLinkIndex(sys, "rndis0"); got != 0 {
		t.Fatal(got)
	}
}

func TestUSBAutoBoundedCommand(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux shell fixture")
	}
	if out, ok := usbCommand(t.Context(), time.Second, 32, "", "/bin/sh", "-c", "echo DENIED; exit 1"); ok || out != "DENIED" {
		t.Fatal(out, ok)
	}
	if _, ok := usbCommand(t.Context(), time.Second, 4, "", "/bin/sh", "-c", "echo overflow"); ok {
		t.Fatal("overflow ignored")
	}
	start := time.Now()
	if _, ok := usbCommand(t.Context(), 100*time.Millisecond, 4, "", "/bin/sh", "-c", "/bin/sleep 10"); ok || time.Since(start) > 3*time.Second {
		t.Fatal("timeout/cancellation failed")
	}
}

func TestUSBAutoRefreshBeforeCableSample(t *testing.T) {
	for _, event := range []string{"unplug", "ifindex"} {
		t.Run(event, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{cable: usbDetached, idle: true, probe: "READY", link: 5, result: "REQUESTED"}
				s := usbFake(t, dir, f)
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				defer runFakeUSB(s)()
				advanceUSB(usbSampleInterval)
				f.plug(usbConnected)
				advanceUSB(usbSampleInterval + time.Second)
				before := readHotspotFeatureView(t, s)
				if !before.USB.Active {
					t.Fatal(before.USB)
				}
				if event == "unplug" {
					f.plug(usbDetached)
				} else {
					f.mode(6, "REQUESTED")
				}
				counts := f.counts()
				after := readHotspotFeatureView(t, s)
				if after.USB.Active || after.USB.State == "verified" || !after.USB.Enabled || after.Revision != before.Revision {
					t.Fatalf("refresh returned stale or inconsistent USB state: %+v", after.USB)
				}
				if current := f.counts(); current.attempts != counts.attempts || current.reads != counts.reads || current.probes != counts.probes {
					t.Fatal("GET launched an Android command", current)
				}
			})
		})
	}
}

func TestUSBAutoRevokedWhileArmed(t *testing.T) {
	for _, event := range []string{"disabled", "removed", "damaged", "during-check"} {
		t.Run(event, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{cable: usbDetached, idle: true, probe: "READY", link: 5, result: "REQUESTED"}
				s := usbFake(t, dir, f)
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				path := filepath.Join(dir, "data", "usb_enabled")
				if event == "during-check" {
					tether := s.usbAuto.hw.tether
					var once sync.Once
					s.usbAuto.hw.tether = func(ctx context.Context) (string, bool) {
						once.Do(func() {
							if err := os.Remove(path); err != nil {
								t.Error(err)
							}
						})
						return tether(ctx)
					}
				}
				halt := runFakeUSB(s)
				defer halt()
				advanceUSB(usbSampleInterval)
				if st := s.usbAutoStatus(); st.State != "armed" {
					t.Fatal(st)
				}
				var err error
				switch event {
				case "disabled":
					err = saveFeatureFlag(dir, "usb", false)
				case "removed":
					err = os.Remove(path)
				case "damaged":
					err = os.WriteFile(path, []byte("?"), 0600)
				}
				if err != nil {
					t.Fatal(err)
				}
				f.plug(usbConnected)
				advanceUSB(10 * time.Second)
				view := readHotspotFeatureView(t, s)
				if f.counts().attempts != 0 || view.USB.Enabled || view.USB.Active {
					t.Fatalf("USB opt-in revoked but attempts=%d, status=%+v", f.counts().attempts, view.USB)
				}
				if event == "damaged" && view.USB.State != "failed" {
					t.Fatal("read error hidden", view.USB)
				}
				samples := f.counts().samples
				advanceUSB(time.Minute)
				if f.counts().samples != samples {
					t.Fatal("watcher kept polling after revocation")
				}
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				advanceUSB(2 * usbSampleInterval)
				if st := s.usbAutoStatus(); !st.Enabled || st.State != "connected" || f.counts().attempts != 0 {
					t.Fatalf("re-enable with cable connected: %+v, %+v", st, f.counts())
				}
				f.plug(usbDetached)
				advanceUSB(2 * usbSampleInterval)
				f.plug(usbConnected)
				advanceUSB(usbSampleInterval + time.Second)
				if st := s.usbAutoStatus(); !st.Active || f.counts().attempts != 1 {
					t.Fatalf("no recovery on new cable: %+v, %+v", st, f.counts())
				}
			})
		})
	}
}

// 共享框架与 USB 网卡可以独立变化。仍在线的相同接口不能无限续期。
func TestUSBAutoRecheck(t *testing.T) {
	for _, loss := range []string{"off", "unknown", "other", "slow", "disable-inflight", "inconsistent", "unplug-inflight"} {
		t.Run(loss, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{cable: usbDetached, idle: true, link: 7, probe: "READY", result: "REQUESTED"}
				s := usbFake(t, dir, f)
				u := s.usbAuto
				read := u.hw.tether
				var changed atomic.Bool
				var rechecks atomic.Int32
				release := make(chan struct{})
				u.hw.tether = func(ctx context.Context) (string, bool) {
					if !changed.Load() {
						return read(ctx)
					}
					rechecks.Add(1)
					switch loss {
					case "off":
						return "", true
					case "other":
						return "ncm0", true
					case "inconsistent":
						return usbTetherState("Tether state:\n  rndis0 - TetheredState - lastError = 0\nUpstream wanted: false")
					case "slow", "disable-inflight", "unplug-inflight":
						select {
						case <-release:
							return read(ctx)
						case <-ctx.Done():
						}
					}
					return "", false
				}
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				defer runFakeUSB(s)()
				advanceUSB(usbSampleInterval)
				f.plug(usbConnected)
				advanceUSB(usbSampleInterval + time.Second)
				if !readHotspotFeatureView(t, s).USB.Active {
					t.Fatal("未确认初次共享")
				}
				changed.Store(true)
				advanceUSB(2*usbFlagInterval + usbSampleInterval)
				if loss == "disable-inflight" {
					if err := s.setUSBAutoContext(t.Context(), false); err != nil {
						t.Fatal(err)
					}
					close(release)
					synctest.Wait()
					before := f.counts()
					advanceUSB(3 * time.Minute)
					if st := s.usbAutoStatus(); st.Enabled || st.Active || rechecks.Load() != 1 || before.attempts != 1 || f.counts() != before {
						t.Fatal("禁用后迟到的共享回执仍然生效", st, f.counts())
					}
					return
				}
				if loss == "slow" {
					advanceUSB(2 * usbSampleInterval)
				}
				if loss == "unplug-inflight" {
					f.plug(usbDetached)
					if readHotspotFeatureView(t, s).USB.Active {
						t.Fatal("已拔线仍显示共享")
					}
					f.plug(usbConnected)
					close(release)
					synctest.Wait()
				}
				n := rechecks.Load()
				st := readHotspotFeatureView(t, s).USB
				if st.Active || st.State != "unconfirmed" || n != 1 || rechecks.Load() != n || f.counts().attempts != 1 {
					t.Fatal(st, n, rechecks.Load(), f.counts())
				}
				changed.Store(false)
				if loss != "unplug-inflight" {
					close(release)
				}
				advanceUSB(2*usbFlagInterval + usbSampleInterval)
				if !s.usbAutoStatus().Active || f.counts().attempts != 1 {
					t.Fatal("只读复核未恢复，或重复启动", s.usbAutoStatus(), f.counts())
				}
				f.plug(usbDetached)
				before := f.counts()
				advanceUSB(3 * time.Minute)
				if s.usbAutoStatus().State != "armed" || f.counts().reads != before.reads {
					t.Fatal("拔线后继续查询", f.counts())
				}
				if err := s.setUSBAutoContext(t.Context(), false); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				before = f.counts()
				advanceUSB(3 * time.Minute)
				if s.usbAutoStatus().Enabled || f.counts() != before {
					t.Fatal("禁用后继续轮询", f.counts())
				}
			})
		})
	}
}

func TestUSBAutoRefreshLosesEvidence(t *testing.T) {
	for _, event := range []string{"unplug", "ifindex", "no-change"} {
		t.Run(event, func(t *testing.T) {
			dir := t.TempDir()
			synctest.Test(t, func(t *testing.T) {
				f := &usbFixture{cable: usbDetached, idle: true, probe: "READY", link: 5, result: "REQUESTED"}
				s := usbFake(t, dir, f)
				if err := s.setUSBAutoContext(t.Context(), true); err != nil {
					t.Fatal(err)
				}
				defer runFakeUSB(s)()
				advanceUSB(usbSampleInterval)
				f.plug(usbConnected)
				advanceUSB(usbSampleInterval + time.Second)
				before := readHotspotFeatureView(t, s)
				if !before.USB.Active {
					t.Fatal(before.USB)
				}
				switch event {
				case "unplug":
					f.plug(usbDetached)
				case "ifindex":
					f.mode(0, "REQUESTED")
				}
				counts := f.counts()
				if st := readHotspotFeatureView(t, s).USB; st.Active != (event == "no-change") {
					t.Fatal(st)
				}
				f.plug(usbConnected)
				f.mode(5, "REQUESTED")
				after := readHotspotFeatureView(t, s)
				if after.USB.Active != (event == "no-change") || after.Revision != before.Revision || f.counts().reads != counts.reads {
					t.Fatal("未重新查询共享服务，连接恢复后不应复用过期状态", after.USB)
				}
				advanceUSB(usbReviewInterval + usbSampleInterval)
				if !readHotspotFeatureView(t, s).USB.Active || f.counts().attempts != 1 || f.counts().reads != counts.reads+1 {
					t.Fatal("只读复查未恢复或重复请求", f.counts())
				}
			})
		})
	}
}
