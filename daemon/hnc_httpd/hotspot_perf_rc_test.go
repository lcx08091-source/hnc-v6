package main

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestHotspotPerfRecheckOnApply(t *testing.T) {
	for _, mode := range []string{"thermal", "sensor", "drain", "revoked", "external"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			c := r.s.hotspotPerf
			applies := 0
			c.run = func(args ...string) int {
				rc := r.run(args...)
				if args[0] == "perf-apply" && rc == 0 {
					applies++
					switch mode {
					case "thermal":
						r.temp = 42
					case "sensor":
						r.valid = false
					case "drain":
						r.s.beginShutdown()
					case "revoked":
						r.write("data/perf_enabled", "0")
					case "external":
						r.write(perfRX1, "4")
					}
				}
				return rc
			}
			// This is a persisted opt-in, not a toggle failing for the first time.
			r.write("data/perf_enabled", "1")
			r.tick()
			st := r.s.hotspotPerfStatus()
			if st.Active || c.owned || c.hasRecords() {
				t.Fatalf("late %s did not immediately restore: state=%+v owned=%t", mode, st, c.owned)
			}
			r.expect(perfRX0, "00000000,000000ff")
			if mode == "external" {
				r.expect(perfRX1, "4")
			} else {
				r.expect(perfRX1, "3")
			}
			r.tick()
			if applies != 1 {
				t.Fatalf("reapplied while paused: %d", applies)
			}
		})
	}
}

func TestHotspotPerfRecheckAfterRestore(t *testing.T) {
	for _, mode := range []string{"thermal", "drain", "revoked"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			r.toggle(true)
			applies := 0
			r.s.hotspotPerf.run = func(args ...string) int {
				rc := r.run(args...)
				if args[0] == "perf-restore" {
					switch mode {
					case "thermal":
						r.temp = 42
					case "drain":
						r.s.beginShutdown()
					case "revoked":
						r.write("data/perf_enabled", "0")
					}
				} else {
					applies++
				}
				return rc
			}
			r.write(perfTestCPU+"online", "0-5,7")
			r.tick()
			if applies != 0 {
				t.Fatalf("started %d new apply after %s during restore", applies, mode)
			}
			r.expect(perfRX1, "3")
		})
	}
}

func TestHotspotPerfExternalDuringThermalPause(t *testing.T) {
	r := newPerfRig(t)
	r.toggle(true)
	r.temp = 42
	r.tick()
	r.status("thermal")
	r.expect(perfRX1, "3")
	r.write(perfRX1, "4")
	r.temp = 39
	r.tick()
	r.status("changed")
	r.expect(perfRX1, "4")
	r.expect(perfRX0, "00000000,000000ff")
	r.toggle(false)
	r.toggle(true)
	r.status("active")
	r.toggle(false)
	r.expect(perfRX1, "4")
}

func TestHotspotPerfTCChangeDuringThermalPause(t *testing.T) {
	for _, transition := range []string{"start", "stop"} {
		t.Run(transition, func(t *testing.T) {
			r := newPerfRig(t)
			if transition == "stop" && r.run("apply", "wlan1") != 0 {
				t.Fatal("TC setup failed")
			}
			r.toggle(true)
			r.temp = 42
			r.tick()
			r.status("thermal")
			if transition == "stop" {
				if r.run("restore") != 0 {
					t.Fatal("TC restore failed")
				}
			} else if r.run("apply", "wlan1") != 0 {
				t.Fatal("TC apply failed")
			}
			r.temp = 39
			r.tick()
			r.status("active")
			r.toggle(false)
			if transition == "start" {
				r.expect(perfRX1, "0")
				if r.run("restore") != 0 {
					t.Fatal("TC restore failed")
				}
			}
			r.expect(perfRX0, "00000000,000000ff")
			r.expect(perfRX1, "3")
		})
	}
}

func TestHotspotPerfQueueMaskGroups(t *testing.T) {
	for raw, want := range map[string]string{"00000000,00000070": "70", "0000000F": "f", "0": "0", "7,0": "", "0,,70": "", ",70": "", "000000000": "", "0,": ""} {
		if got, ok := perfQueueMask(raw); ok != (want != "") || ok && got != want {
			t.Fatalf("%q got=%q,%t want=%q", raw, got, ok, want)
		}
	}
}

// An exit code and matching live masks cannot prove a complete recovery
// snapshot. A malformed record must remain available for operator recovery.
func TestHotspotPerfRecoveryProof(t *testing.T) {
	for _, mode := range []string{"boot-unreadable", "damaged-record"} {
		t.Run(mode, func(t *testing.T) {
			r := newPerfRig(t)
			c := r.s.hotspotPerf
			record := "run/tc_tuning/abc-123/if.wlan1.8/perf.rx-1"
			boot := "kernel/proc/sys/kernel/random/boot_id"
			c.run = func(args ...string) int {
				rc := r.run(args...)
				if args[0] == "perf-apply" && rc == 0 {
					if mode == "boot-unreadable" {
						r.write(boot, "?")
					} else {
						r.write(record, "?")
					}
				}
				return rc
			}
			r.write("data/perf_enabled", "1")
			r.tick()
			r.status("restore_pending")
			if mode == "boot-unreadable" {
				r.expect(record, "3 70")
				r.write(boot, "abc-123")
			} else {
				r.expect(record, "?")
				r.write(record, "3 70")
			}
			c.run = r.run
			r.toggle(false)
			r.expect(perfRX0, "00000000,000000ff")
			r.expect(perfRX1, "3")
		})
	}
}

func TestHotspotPerfIdleAndCanceledToggle(t *testing.T) {
	r := newPerfRig(t)
	synctest.Test(t, func(t *testing.T) {
		c := r.s.hotspotPerf
		c.wake = make(chan struct{}, 1)
		c.run = func(...string) int {
			t.Error("disabled controller started a helper")
			return 1
		}
		c.temperature = func(*server) (float64, bool) {
			t.Error("disabled controller sampled sensors")
			return 0, false
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if r.s.setHotspotPerfContext(ctx, true) == nil {
			t.Fatal("canceled enable accepted")
		}
		stop, done := make(chan struct{}), make(chan struct{})
		go func() { defer close(done); r.s.hotspotPerfLoop(stop) }()
		defer func() { close(stop); <-done }()
		synctest.Wait()
		r.write("data/perf_enabled", "1")
		time.Sleep(time.Hour)
		synctest.Wait()
		if st := r.s.hotspotPerfStatus(); st.Enabled || st.Active {
			t.Fatalf("disabled controller polled for a fresh setting: %+v", st)
		}
	})
}
