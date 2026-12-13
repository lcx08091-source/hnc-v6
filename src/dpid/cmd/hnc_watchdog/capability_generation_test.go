package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func capFixture(iface string, index int, when time.Time, htb, uplink bool) string {
	return fmt.Sprintf(`{"schema":2,"probe_complete":true,"probe_iface":%q,"probe_ifindex":%d,"generated_at":%d,"tc_htb":%t,"uplink_supported":%t}`, iface, index, when.Unix(), htb, uplink)
}

func TestCapStaleCannotDisableChecks(t *testing.T) {
	e := newNatTestEnv(t)
	e.inject(t, "wlan2", nil, nil)
	now := nowFn()
	aligned := capFixture("wlan2", 5, now, false, false)
	e.write(t, "capabilities.json", aligned)
	if rc := nativeCheckHealth("wlan2"); rc != natHealthOK {
		t.Fatalf("complete negative ignored: %d", rc)
	}
	for name, data := range map[string]string{
		"other index": capFixture("wlan2", 7, now, false, false),
		"other iface": capFixture("ap0", 5, now, false, false),
		"old":         capFixture("wlan2", 5, now.Add(-6*time.Hour), false, false),
		"future":      capFixture("wlan2", 5, now.Add(time.Minute), false, false),
		"incomplete":  strings.Replace(aligned, "true", "false", 1),
		"legacy":      `{"tc_htb":false,"uplink_supported":false}`,
		"pending":     strings.Replace(aligned, "{", `{"qdisc_probe":"pending",`, 1),
		"duplicate":   strings.Replace(aligned, "{", `{"tc_htb":true,`, 1),
	} {
		e.write(t, "capabilities.json", data)
		if rc := nativeCheckHealth("wlan2"); rc != natHealthLost {
			t.Errorf("%s: wrongly skipped missing HTB: %d", name, rc)
		}
	}
}

func TestCapProbeSuccessRequiresResult(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	n := 0
	runActionFn = func(name string, args ...string) actionResult {
		if name != "capability_probe" {
			return rec.call(name, args...)
		}
		n++
		switch n {
		case 1: // child returned 0 without producing anything
		case 2, 3:
			if err := os.WriteFile(natRunDir+"/capabilities.json", []byte(capFixture("wlan0", 5, clk.now, false, false)), 0600); err != nil {
				t.Fatal(err)
			}
		}
		return actionResult{}
	}
	s := newLoopState()
	tick := func() { s.tick(wdState{kind: stateActive, iface: "wlan0"}) }
	tick()
	clk.now = clk.now.Add(15 * time.Second)
	tick()
	if n != 1 {
		t.Fatal("no cooldown on child error")
	}
	clk.now = clk.now.Add(time.Minute)
	tick()
	if n != 2 {
		t.Fatalf("bare exit(0) consumed success cache: %d calls", n)
	}
	for range 5 {
		clk.now = clk.now.Add(time.Minute)
		tick()
	}
	if n != 2 {
		t.Fatal("a supported negative probe triggered repeated work")
	}
	if err := os.Remove(natRunDir + "/capabilities.json"); err != nil {
		t.Fatal(err)
	}
	tick()
	if n != 3 {
		t.Fatal("lost evidence kept cached for six hours")
	}
}

func TestWatchdogPassiveMarkerLifetime(t *testing.T) {
	root := leaseRuntime(t)
	marker := filepath.Join(root, "run", "watchdog_passive.marker")
	if err := os.WriteFile(marker, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !acquireLock() {
		t.Fatal("startup failed")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatalf("stale passive marker survived restart: %v", err)
	}
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	s := newLoopState()
	marker = filepath.Join(natRunDir, "watchdog_passive.marker")
	for range restoreWindowMax {
		if !s.throttle.onHealthFail() {
			t.Fatal("early passive")
		}
		s.throttle.onRestoreDone()
	}
	if _, err := os.Lstat(marker); err != nil {
		t.Fatal("passive missing", err)
	}
	clk.now = clk.now.Add(s.throttle.currentWindowDur())
	s.tick(wdState{kind: stateActive, iface: "wlan0"})
	if s.throttle.passiveMode {
		t.Fatal("healthy path never expired passive mode")
	}
	if _, err := os.Lstat(marker); !os.IsNotExist(err) {
		t.Fatal("passive marker survived recovery")
	}
}

// A boot boundary can be much more recent than the normal six-hour TTL.
func TestCapProbeCacheAgeAndBootBoundary(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	generated := clk.now.Add(-capProbeEvery + time.Minute)
	capUptime = func() int64 { return 120 }
	b := []byte(capFixture("wlan0", 5, generated, true, false))
	if err := os.WriteFile(natRunDir+"/capabilities.json", b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, valid := currentCapabilities("wlan0"); valid {
		t.Fatal("previous boot survived")
	}
	capUptime = func() int64 { return 86400 }
	calls := 0
	runActionFn = func(name string, args ...string) actionResult {
		if name == "capability_probe" {
			calls++
			if calls == 1 {
				return actionResult{}
			} // shell reused a cache close to expiry
		}
		return rec.call(name, args...)
	}
	s := newLoopState()
	tick := func() { s.tick(wdState{kind: stateActive, iface: "wlan0"}) }
	tick()
	clk.now = clk.now.Add(59 * time.Second)
	tick()
	if calls != 1 {
		t.Fatal("early probe")
	}
	clk.now = clk.now.Add(time.Second)
	tick()
	if calls != 2 {
		t.Fatal("process restart extended TTL")
	}
	if rec.counts["tc_uplink_healthy"] == 0 {
		t.Fatal("upgraded generation did not retry uplink")
	}
}

func TestUplinkCooldownGeneration(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	withFakeEnv(t, clk, newActionRec())
	write := func(iface string, idx int, age int64) {
		b := fmt.Sprintf(`{"ifb_unsupported":true,"since":%d,"iface":%q,"ifindex":%d,"reason":"IFB path verification failed"}`, clk.now.Unix()-age, iface, idx)
		if err := os.WriteFile(natRunDir+"/uplink_unsupported", []byte(b), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("wlan0", 5, 80)
	if !uplinkCooling("wlan0", clk.now) {
		t.Fatal("no cooldown on current IFB failure")
	}
	capUptime = func() int64 { return 70 }
	if uplinkCooling("wlan0", clk.now) {
		t.Fatal("previous boot suppressed IFB")
	}
	capUptime = func() int64 { return 86400 }
	write("wlan0", 6, 60)
	if uplinkCooling("wlan0", clk.now) {
		t.Fatal("wrong index suppressed IFB")
	}
	write("wlan0", 5, 1800)
	if uplinkCooling("wlan0", clk.now) {
		t.Fatal("cooldown never expired")
	}
}
