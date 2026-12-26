package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"
)

func recoveryFixture(t *testing.T) (*fakeClock, *actionRec, *int) {
	t.Helper()
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	idx := 11
	sysIfIndexFn = func(string) (string, error) { return strconv.Itoa(idx), nil }
	return clk, rec, &idx
}

func stateFixture(t *testing.T, s string) {
	t.Helper()
	if err := wdWriteAtomic(filepath.Join(natRunDir, "hnc_state"), []byte(s), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestColdActivationRequiresCurrentEvidence(t *testing.T) {
	for _, mode := range []string{"missing-ack", "stale-owner", "replacement", "timeout", "ok", "partial", "migrate"} {
		t.Run(mode, func(t *testing.T) {
			_, rec, idx := recoveryFixture(t)
			initial := "PENDING"
			expected := []string{"wlan0", "192.168.43.1", "11"}
			if mode == "migrate" {
				initial = "ACTIVE:ap0"
				expected = append([]string{"ap0"}, expected...)
			}
			stateFixture(t, initial)
			var published os.FileInfo
			path := filepath.Join(natRunDir, "hnc_state")
			runActionFn = func(name string, args ...string) actionResult {
				if name != "full_init" && name != "migrate" {
					return rec.call(name, args...)
				}
				if !slices.Equal(args, expected) {
					t.Errorf("unbound %s argv=%q", name, args)
				}
				res := actionResult{stdout: "ACTIVE:wlan0"}
				current := "ACTIVE:wlan0"
				switch mode {
				case "missing-ack":
					current = "PENDING"
					res.stdout = ""
				case "stale-owner":
					current = "ACTIVE:ap1"
				case "replacement":
					*idx = 19
				case "timeout":
					res.err = context.DeadlineExceeded
				case "partial":
					res.exitCode = 8
				}
				stateFixture(t, current)
				published, _ = os.Stat(path)
				return res
			}
			if mode == "migrate" {
				handleActive("ap0", &restoreThrottle{}, &activeAux{})
			} else {
				handlePending(&restoreThrottle{})
			}
			after, _ := os.Stat(path)
			if published == nil || !os.SameFile(after, published) {
				t.Error("Go rewrote or did not verify shell activation")
			}
			want := mode == "ok" || mode == "partial" || mode == "migrate"
			if (len(offloadWakeCh) == 1) != want || (len(appLimitWakeCh) == 1) != want {
				t.Errorf("activation wake: offload=%d app=%d", len(offloadWakeCh), len(appLimitWakeCh))
			}
		})
	}
}

func TestColdActivationBoundedFailureAndFreshGeneration(t *testing.T) {
	clk, rec, idx := recoveryFixture(t)
	stateFixture(t, "PENDING")
	rec.rc["full_init"] = 14
	r := &restoreThrottle{}
	for range 30 {
		handlePending(r)
		clk.now = clk.now.Add(time.Second)
	}
	if n := rec.counts["full_init"]; n != 1 {
		t.Errorf("failed cold init was retried %d times in 30s", n)
	}
	handlePending(r)
	if n := rec.counts["full_init"]; n != 2 {
		t.Errorf("retry did not resume, calls=%d", n)
	}
	*idx = 12
	handlePending(r)
	if n := rec.counts["full_init"]; n != 3 {
		t.Errorf("replacement interface inherited backoff, calls=%d", n)
	}
}

func TestColdHealthResultCannotRestoreAnotherGeneration(t *testing.T) {
	for _, next := range []int{0, 22} {
		t.Run(strconv.Itoa(next), func(t *testing.T) {
			_, rec, idx := recoveryFixture(t)
			stateFixture(t, "ACTIVE:wlan0")
			checkHealthFn = func(string, *limitScan) int { *idx = next; return natHealthLost }
			r := &restoreThrottle{}
			handleActive("wlan0", r, &activeAux{})
			if rec.counts["full_restore"] != 0 || r.totalRestores != 0 {
				t.Fatalf("stale probe restored new generation: %+v", rec.counts)
			}
		})
	}
}

func TestColdAuxStageHandoff(t *testing.T) {
	for _, mode := range []string{"offload", "security", "aux", "app", "degraded", "changed", "unreadable"} {
		t.Run(mode, func(t *testing.T) {
			_, _, idx := recoveryFixture(t)
			stateFixture(t, "ACTIVE:wlan0")
			stage := mode
			if mode == "degraded" || mode == "changed" || mode == "unreadable" {
				stage = "aux"
			}
			path := filepath.Join(natRunDir, "watchdog_restore_pending")
			if err := os.WriteFile(path, []byte("wlan0 11 "+stage), 0600); err != nil {
				t.Fatal(err)
			}
			runActionFn = func(name string, args ...string) actionResult {
				if name != "restore_aux" || !slices.Equal(args, []string{"wlan0", "11"}) {
					t.Fatalf("unexpected %s %q", name, args)
				}
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				switch mode {
				case "changed":
					*idx = 12
				case "unreadable":
					if err := os.Mkdir(path, 0700); err != nil {
						t.Fatal(err)
					}
				case "degraded":
					return actionResult{exitCode: 8}
				}
				return actionResult{}
			}
			var job auxiliaryRecovery
			job.resume(pendingForGeneration("wlan0", 11))
			plan := mode == "offload" || mode == "aux" || mode == "degraded"
			app := mode == "app" || mode == "aux" || mode == "degraded"
			if (len(offloadWakeCh) == 1) != plan || (len(appLimitWakeCh) == 1) != app {
				t.Errorf("unexpected handoff offload=%d app=%d", len(offloadWakeCh), len(appLimitWakeCh))
			}
			if mode == "unreadable" && job.delay == 0 {
				t.Error("unreadable pending marker treated as success")
			}
		})
	}
}

func TestColdDelayedRefreshSurvivesLockContention(t *testing.T) {
	clk, rec, _ := recoveryFixture(t)
	stateFixture(t, "ACTIVE:wlan0")
	r := &restoreThrottle{activeIface: "wlan0", activeIfIndex: 11, refreshAt: clk.now}
	aux := &activeAux{}
	rec.rc["restore_rules"] = 12
	handleActive("wlan0", r, aux)
	clk.now = clk.now.Add(intervalRecovery)
	rec.rc["restore_rules"] = 0
	handleActive("wlan0", r, aux)
	clk.now = clk.now.Add(time.Minute)
	handleActive("wlan0", r, aux)
	if rec.counts["restore_rules"] != 2 || rec.counts["full_restore"] != 0 {
		t.Fatalf("lost post-DHCP retry: %+v", rec.counts)
	}
}

func TestColdRetirementCannotEraseReplacement(t *testing.T) {
	recoveryFixture(t)
	stateFixture(t, "PENDING")
	if err := recordRetiringIface("wlan2"); err != nil {
		t.Fatal(err)
	}
	runActionFn = func(name string, args ...string) actionResult {
		if err := recordRetiringIface("ap1"); err != nil {
			t.Fatal(err)
		}
		return actionResult{}
	}
	if finishRetirement(&restoreThrottle{}) {
		t.Error("allowed activation with another cleanup pending")
	}
	if b, err := os.ReadFile(filepath.Join(natRunDir, "tc_cleanup_pending")); err != nil || string(b) != "ap1" {
		t.Fatal("replacement cleanup was lost")
	}
}

func TestColdUnknownStateDoesNotStart(t *testing.T) {
	clk, rec, _ := recoveryFixture(t)
	src := filepath.Join(natRunDir, "invalid-source")
	if err := os.WriteFile(src, []byte("ACTIVE:wlan0"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(src, filepath.Join(natRunDir, "hnc_state")); err != nil {
		t.Fatal(err)
	}
	rec.rc["check_health"] = natHealthLost
	newLoopState().tick(readState())
	if rec.counts["full_restore"]+rec.counts["full_init"]+rec.counts["capability_probe"] != 0 {
		t.Fatalf("acted on invalid state at %v: %+v", clk.now, rec.counts)
	}
}
