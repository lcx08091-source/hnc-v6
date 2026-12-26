package main

import (
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

// The real command transport has no helper in this private installation.
// Refuse before launching sh. In particular do not convert a failed opt-in
// into an unbounded background restore task with no recovery record.
func TestHotspotPerfMissingHelper(t *testing.T) {
	r := newPerfRig(t)
	c := newHotspotPerfController(r.dir)
	c.root, c.available = r.s.hotspotPerf.root, true
	c.temperature = r.s.hotspotPerf.temperature
	r.s.hotspotPerf = c
	calls := 0
	run := c.run
	c.run = func(args ...string) int {
		calls++
		return run(args...)
	}
	if err := r.s.setHotspotPerf(true); err == nil {
		t.Fatal("enabled without the helper")
	}
	st := r.s.hotspotPerfStatus()
	if calls != 0 || st.Enabled || st.Available || st.Active || st.State != "unsupported" || c.owned || c.hasRecords() {
		t.Fatalf("missing helper: calls=%d owned=%t status=%+v", calls, c.owned, st)
	}
	r.expect(perfRX1, "3")
}

func finishPerfRestore(t *testing.T, r *perfRig) int {
	t.Helper()
	for queue, original := range map[string]string{"rx-0": "00000000,000000ff", "rx-1": "3"} {
		if err := os.WriteFile(filepath.Join(r.dir, perfTestAP, "queues", queue, "rps_cpus"), []byte(original+"\n"), 0600); err != nil {
			t.Error(err)
			return 1
		}
		if err := os.Remove(filepath.Join(r.dir, "run/tc_tuning/abc-123/if.wlan1.8/perf."+queue)); err != nil {
			t.Error(err)
			return 1
		}
	}
	return 0
}

// At loop entry and after selecting a tick, the controller requests a
// recheck under mu. Start the loop with the setter notification still
// queued to reproduce a tick that lost the lock to a failed disable.
func TestHotspotPerfStaleTickAfterDisable(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	c := r.s.hotspotPerf
	synctest.Test(t, func(t *testing.T) {
		c.wake = make(chan struct{}, 1)
		calls := 0
		c.run = func(args ...string) int {
			if args[0] != "perf-restore" {
				t.Error("unexpected helper after disable")
				return 1
			}
			calls++
			if calls == 1 {
				return 124
			}
			return finishPerfRestore(t, r)
		}
		if err := r.s.setHotspotPerf(false); err == nil || len(c.wake) != 1 {
			t.Fatal("missing failed restore or setter notification")
		}
		pending := func() {
			t.Helper()
			st := r.s.hotspotPerfStatus()
			// Wait orders past work, not a subsequent timer fired by
			// advancing virtual time. Read the helper count under mu.
			c.mu.Lock()
			defer c.mu.Unlock()
			if calls != 1 || st.Enabled || st.Active || st.State != "restore_pending" || !c.owned || !c.hasRecords() {
				t.Fatalf("early retry: calls=%d owned=%t status=%+v", calls, c.owned, st)
			}
			r.expect(perfRX0, "70")
			r.expect(perfRX1, "70")
		}
		pending()
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); r.s.hotspotPerfLoop(stop) }()
		defer func() { close(stop); <-done }()
		synctest.Wait()
		pending()
		time.Sleep(14 * time.Second)
		synctest.Wait()
		pending()
		time.Sleep(time.Second)
		synctest.Wait()
		state := r.s.hotspotPerfStatus().State
		c.mu.Lock()
		defer c.mu.Unlock()
		if calls != 2 || c.owned || c.hasRecords() || state != "off" {
			t.Fatalf("retry did not restore queues at 15s: calls=%d owned=%t", calls, c.owned)
		}
		r.expect(perfRX0, "00000000,000000ff")
		r.expect(perfRX1, "3")
	})
}

func TestHotspotPerfRecoveryBackoff(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	r.write("data/perf_enabled", "0")
	c := r.s.hotspotPerf
	synctest.Test(t, func(t *testing.T) {
		c.wake = make(chan struct{}, 1)
		calls := 0
		broken := true
		c.run = func(args ...string) int {
			if args[0] != "perf-restore" {
				t.Error("attempted a new application while disabled")
				return 1
			}
			calls++
			if broken {
				return 124
			}
			return finishPerfRestore(t, r)
		}
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); r.s.hotspotPerfLoop(stop) }()
		defer func() { close(stop); <-done }()
		synctest.Wait()
		time.Sleep(10 * time.Minute)
		synctest.Wait()
		t.Logf("recovery attempts over ten simulated minutes: %d", calls)
		if calls < 2 || calls > 13 || !c.owned || !c.hasRecords() || r.s.hotspotPerfStatus().State != "restore_pending" {
			t.Fatalf("persistent helper failure: calls=%d owned=%t status=%+v", calls, c.owned, r.s.hotspotPerfStatus())
		}
		c.mu.Lock()
		broken = false
		c.mu.Unlock()
		time.Sleep(time.Minute)
		synctest.Wait()
		before := calls
		if c.owned || c.hasRecords() || r.s.hotspotPerfStatus().State != "off" {
			t.Fatal("did not recover the original queues after the helper returned")
		}
		r.expect(perfRX1, "3")
		time.Sleep(time.Hour)
		synctest.Wait()
		if calls != before {
			t.Fatal("restore continued after confirmation")
		}
	})
}

// Use real dependency metadata in a private directory. Command execution
// remains isolated in the existing simulated sysfs/TC helper fixture.
func TestHotspotPerfDependenciesLost(t *testing.T) {
	for _, mode := range []string{"script", "flock", "non-executable", "before-apply"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			c := r.s.hotspotPerf
			tools := filepath.Join(r.dir, "tools")
			for _, name := range []string{"sh", "flock", "cat", "mkdir", "mv", "rm"} {
				r.write("tools/"+name, "#!/bin/sh\nexit 1")
				if err := os.Chmod(filepath.Join(tools, name), 0700); err != nil {
					t.Fatal(err)
				}
			}
			const script = "bin/hnc_tc_tuning.sh"
			r.write(script, "#!/bin/sh\nexit 1")
			c.toolsReady = func() bool { return perfToolsReady(r.dir, []string{tools}) }
			if !c.toolsReady() {
				t.Fatal("valid fixture unavailable")
			}
			calls := 0
			c.run = func(args ...string) int { calls++; return r.run(args...) }
			flock := filepath.Join(tools, "flock")
			if mode == "before-apply" {
				r.write("data/perf_enabled", "1")
				c.temperature = func(*server) (float64, bool) {
					if err := os.Remove(flock); err != nil {
						t.Fatal(err)
					}
					return 37, true
				}
				r.tick()
				if st := r.s.hotspotPerfStatus(); calls != 0 || c.owned || st.State != "unsupported" || !st.Enabled {
					t.Fatalf("lost tools during checks: calls=%d, status=%+v", calls, st)
				}
				r.expect(perfRX1, "3")
				return
			}
			r.toggle(true)
			r.status("active")
			calls = 0
			lost := flock
			if mode == "script" {
				lost = filepath.Join(r.dir, script)
			}
			if mode == "non-executable" {
				if err := os.Chmod(lost, 0600); err != nil {
					t.Fatal(err)
				}
			} else if err := os.Remove(lost); err != nil {
				t.Fatal(err)
			}
			if st := r.s.hotspotPerfStatus(); !st.Enabled || st.Active || st.Available || st.State != "restore_pending" {
				t.Fatalf("stale positive status without tools: %+v", st)
			}
			r.tick()
			if mode == "flock" {
				r.write(perfRX1, "4")
			} else {
				if err := r.s.setHotspotPerf(false); err == nil {
					t.Fatal("restore falsely confirmed without tools")
				}
				r.expect("data/perf_enabled", "0")
			}
			r.status("restore_pending")
			if calls != 0 || !c.owned || !c.hasRecords() {
				t.Fatalf("missing tools: calls=%d owned=%t records=%t", calls, c.owned, c.hasRecords())
			}
			r.expect(perfRX0, "70")
			if err := os.WriteFile(lost, []byte("#!/bin/sh\nexit 1\n"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(lost, 0700); err != nil {
				t.Fatal(err)
			}
			r.tick()
			if calls != 1 || c.owned || c.hasRecords() {
				t.Fatalf("unexpected recovery: calls=%d owned=%t", calls, c.owned)
			}
			r.expect(perfRX0, "00000000,000000ff")
			if mode == "flock" {
				r.status("changed")
				r.expect(perfRX1, "4")
			} else {
				r.status("off")
				r.expect(perfRX1, "3")
			}
		})
	}
}
