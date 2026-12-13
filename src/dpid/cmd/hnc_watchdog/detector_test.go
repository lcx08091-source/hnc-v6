package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A missing tool, a partial write or a stale result is not a shutdown event.
func TestProbeRequiresExplicitOff(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "", nil, nil)
	script := filepath.Join(t.TempDir(), "detector.sh")
	old := ifaceDetectFn
	ifaceDetectFn = func() bool { return runIfaceDetectAt(script) }
	t.Cleanup(func() { ifaceDetectFn = old })
	marker := filepath.Join(natRunDir, "iface_detect.json")
	ts := time.Now().Unix()
	off := func(epoch int64) string { return fmt.Sprintf(`{"schema":1,"ts":%d,"iface":"","method":"none"}`, epoch) }
	for _, tc := range []struct {
		name string
		rc   int
		data string
		want int
	}{
		{"tool failed", 2, "", 2},
		{"dependency temporarily unavailable", 75, off(ts), 2},
		{"zero without publication", 0, "", 2},
		{"lost publication", 1, "", 2},
		{"corrupt", 1, "{", 2},
		{"missing iface", 1, fmt.Sprintf(`{"schema":1,"ts":%d,"method":"none"}`, ts), 2},
		{"stale", 1, off(ts - 700), 2},
		{"future", 1, off(ts + 90), 2},
		{"confirmed idle", 1, off(ts), 1},
	} {
		_ = os.Remove(marker)
		if tc.data != "" {
			e.write(t, "iface_detect.json", tc.data)
		}
		if err := os.WriteFile(script, []byte(fmt.Sprintf("exit %d\n", tc.rc)), 0600); err != nil {
			t.Fatal(err)
		}
		if res := probeHotspot(); res.exitCode != tc.want || res.stdout != "" {
			t.Errorf("%s returned %+v, want rc=%d", tc.name, res, tc.want)
		}
	}
}

func TestProbeUnexpectedStatusPreservesActive(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	stateFixture(t, "ACTIVE:wlan2")
	for _, rc := range []int{75, -1, 0} {
		rec.probeRC = rc
		rec.probeOut = ""
		if got := handleActive("wlan2", &restoreThrottle{}, &activeAux{}); got != intervalRecovery || !activeGeneration("wlan2", 5) || rec.counts["retire_iface"] != 0 {
			t.Fatalf("rc=%d: interval=%v state=%+v actions=%v", rc, got, readState(), rec.counts)
		}
	}
}
