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
