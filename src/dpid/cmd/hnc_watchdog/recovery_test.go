package main

import (
	"os"
	"testing"
	"time"
)

func TestCapRetryAfterFailureAndInterfaceRecreation(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	old := sysIfIndexFn
	defer func() { sysIfIndexFn = old }()
	idx := "160"
	sysIfIndexFn = func(string) (string, error) { return idx, nil }
	ls := newLoopState()
	probe := func(d time.Duration, calls int) {
		t.Helper()
		clk.now = clk.now.Add(d)
		ls.tick(wdState{kind: stateActive, iface: "wlan0"})
		if rec.counts["capability_probe"] != calls {
			t.Fatalf("time=%v calls=%d want=%d", clk.now, rec.counts["capability_probe"], calls)
		}
	}
	rec.rc["capability_probe"] = 75
	probe(0, 1)
	probe(59*time.Second, 1)
	probe(time.Second, 2)
	probe(time.Minute, 2)
	probe(time.Minute, 3)
	rec.rc["capability_probe"] = 0
	probe(4*time.Minute, 4)
	probe(2*time.Hour, 4)
	idx = "162"
	probe(time.Second, 5)
	probe(time.Minute, 5)
	probe(6*time.Hour, 6)
}

func TestCapRetryBoundedOnPersistentFailure(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	rec.rc["capability_probe"] = -1
	driveHour(newLoopState(), clk, func(int) wdState { return wdState{kind: stateActive, iface: "wlan0"} }, time.Second)
	if got := rec.counts["capability_probe"]; got != 7 {
		t.Fatalf("want 7 attempts at minutes 0/1/3/7/15/30/45, got %d", got)
	}
}

func TestUplinkUnsupportedSkipsRepairWhileProbePending(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	if err := os.WriteFile(natRunDir+"/capabilities.json", []byte("{\"uplink_supported\":false}"), 0600); err != nil {
		t.Fatal(err)
	}
	driveHour(newLoopState(), clk, func(int) wdState { return wdState{kind: stateActive, iface: "wlan0"} }, time.Minute)
	if got := rec.counts["tc_uplink_healthy"]; got != 0 {
		t.Fatalf("unsupported IFB needlessly started %d helpers", got)
	}
}

func TestWatchdogPendingCleanupSurvivesRestart(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	old := writeStateFn
	var saved wdState
	writeStateFn = func(s wdState) { saved = s }
	t.Cleanup(func() { writeStateFn = old })
	rec.probeRC = 1
	rec.rc["retire_iface"] = 12
	handleActive("wlan2", &restoreThrottle{}, &activeAux{})
	if saved.kind != statePending || rec.counts["retire_iface"] != 1 {
		t.Fatalf("missing retirement %v state=%+v", rec.counts, saved)
	}
	if b, err := os.ReadFile(natRunDir + "/tc_cleanup_pending"); err != nil || string(b) != "wlan2" {
		t.Fatalf("lost cleanup after busy: %q err=%v", b, err)
	}
	rec.probeRC = 0
	rec.probeOut = "ap0 192.168.42.1"
	restarted := &restoreThrottle{}
	handlePending(restarted)
	if rec.counts["full_init"] != 0 {
		t.Fatal("must not redirect a second AP into a stale IFB")
	}
	rec.rc["retire_iface"] = 0
	clk.now = clk.now.Add(time.Minute)
	handlePending(restarted)
	if saved.iface != "ap0" || rec.counts["full_init"] != 1 || rec.counts["retire_iface"] != 3 {
		t.Fatalf("resume: %v state=%+v", rec.counts, saved)
	}
	if _, err := os.Stat(natRunDir + "/tc_cleanup_pending"); !os.IsNotExist(err) {
		t.Fatal("successful cleanup still pending")
	}
}

func TestWatchdogActivationDelayedRefreshScopedAndCancelable(t *testing.T) {
	for _, changed := range []bool{false, true} {
		t.Run(map[bool]string{false: "same", true: "recreated"}[changed], func(t *testing.T) {
			clk := &fakeClock{now: time.Unix(1800000000, 0)}
			rec := newActionRec()
			withFakeEnv(t, clk, rec)
			old, oldIdx := writeStateFn, sysIfIndexFn
			t.Cleanup(func() { writeStateFn, sysIfIndexFn = old, oldIdx })
			writeStateFn = func(wdState) {}
			idx := "17"
			sysIfIndexFn = func(string) (string, error) { return idx, nil }
			rec.probeOut = "ap0 192.168.42.1"
			if err := os.WriteFile(natDataDir+"/rules.json", []byte("{\"devices\":{\"aa:bb:cc:dd:ee:ff\":{\"up_mbps\":10}}}"), 0600); err != nil {
				t.Fatal(err)
			}
			throttle := &restoreThrottle{}
			if wait := handlePending(throttle); wait != 15*time.Second {
				t.Fatalf("post-DHCP refresh scheduled after %v", wait)
			}
			if changed {
				idx = "18"
			}
			aux := &activeAux{}
			clk.now = clk.now.Add(15 * time.Second)
			handleActive("ap0", throttle, aux)
			clk.now = clk.now.Add(time.Minute)
			handleActive("ap0", throttle, aux)
			want := 1
			if changed {
				want = 0
			}
			if got := rec.counts["restore_rules"]; got != want {
				t.Fatalf("changed=%v expected %d got %d", changed, want, got)
			}
		})
	}
}

func TestWatchdogPartialInitKeepsPhysicalState(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	var saved wdState
	old := writeStateFn
	writeStateFn = func(s wdState) { saved = s }
	t.Cleanup(func() { writeStateFn = old })
	runActionFn = func(name string, args ...string) actionResult {
		if name == "full_init" {
			return actionResult{exitCode: 8, stdout: "ACTIVE:wlan0"}
		}
		return rec.call(name, args...)
	}
	handlePending(&restoreThrottle{})
	if saved.kind != stateActive || saved.iface != "wlan0" {
		t.Fatalf("partial TC activation lost physical state %+v", saved)
	}
}
