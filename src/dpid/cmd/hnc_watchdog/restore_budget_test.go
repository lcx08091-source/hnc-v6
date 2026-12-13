package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRestorePending620(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	idx := "19"
	sysIfIndexFn = func(string) (string, error) { return idx, nil }
	r, aux := &restoreThrottle{}, &activeAux{}
	tick := func(delta time.Duration) { clk.now = clk.now.Add(delta); handleActive("wlan0", r, aux) }
	marker := natRunDir + "/watchdog_restore_pending"
	place := func(stage string) {
		t.Helper()
		if err := os.WriteFile(marker, []byte(stage+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{"wan0 19 security", "wlan0 20 app", "wlan0 0 aux", "wlan0 19 obsolete", "wlan0 19 app\nwlan0 19 app", "wlan0 -1 core", "wlan0 19 core extra"} {
		place(bad)
		tick(time.Minute)
	}
	if rec.counts["full_restore"]+rec.counts["restore_aux"] != 0 {
		t.Fatalf("invalid job executed: %+v", rec.counts)
	}
	place("wlan0 19 security")
	// Even an exit code of zero is not proof when the marker is still present.
	for _, d := range []time.Duration{0, time.Second, 59 * time.Second, time.Minute, time.Minute, 3 * time.Minute, time.Minute} {
		tick(d)
	}
	if rec.counts["restore_aux"] != 4 || rec.counts["full_restore"] != 0 || r.totalRestores != 0 {
		t.Fatalf("auxiliary retry schedule or throttle: %+v", rec.counts)
	}
	idx = "20"
	tick(15 * time.Minute)
	if rec.counts["restore_aux"] != 4 {
		t.Fatal("stale generation triggered recovery")
	}
	place("wlan0 20 isolation")
	rec.hook = func(name string) {
		if name == "restore_aux" {
			if err := os.Remove(marker); err != nil {
				t.Fatal(err)
			}
		}
	}
	tick(0)
	tick(time.Hour)
	if rec.counts["restore_aux"] != 5 {
		t.Fatalf("completion not observed: %v", rec.counts)
	}
	place("wlan0 20 core")
	tick(0)
	if rec.counts["full_restore"] != 1 || r.totalRestores != 1 {
		t.Fatalf("missing core recovery despite healthy coarse check: %+v", rec.counts)
	}
}

func TestRestoreSuppression620(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	sysIfIndexFn = func(string) (string, error) { return "33", nil }
	aux := &activeAux{}
	r := &restoreThrottle{}
	for _, tc := range []struct{ k, v string }{{"watchdog_restore_pending", "wlan0 33 aux\n"}, {"cleanup_rules.marker", "1800000000\n"}} {
		if err := os.WriteFile(natRunDir+"/"+tc.k, []byte(tc.v), 0600); err != nil {
			t.Fatal(err)
		}
	}
	handleActive("wlan0", r, aux)
	if rec.counts["restore_aux"] != 0 {
		t.Fatal("manual cleanup suppression ignored")
	}
	clk.now = clk.now.Add(10 * time.Minute)
	rec.rc["check_health"] = natHealthBusy
	handleActive("wlan0", r, aux)
	if rec.counts["restore_aux"] != 0 {
		t.Fatal("ran during unavailable check")
	}
	rec.rc["check_health"] = natHealthOK
	handleActive("wlan0", r, aux)
	if rec.counts["restore_aux"] != 1 {
		t.Fatal("never resumed auxiliary work")
	}
}

func TestRestoreColdBudget620(t *testing.T) {
	for _, name := range []string{"full_init", "full_restore", "restore_rules", "restore_aux", "migrate"} {
		budget := watchdogActionTimeout(name)
		if budget < time.Minute || budget+3*time.Second >= mainLoopHbMaxStale {
			t.Errorf("unsafe recovery deadline %s=%v", name, budget)
		}
	}
	if watchdogActionTimeout("rotate_logs") != actionTimeout {
		t.Fatal("maintenance deadline changed")
	}
	dir := t.TempDir()
	driver := filepath.Join(dir, "driver.sh")
	write := func(body string) {
		t.Helper()
		if e := os.WriteFile(driver, []byte(body), 0600); e != nil {
			t.Fatal(e)
		}
	}
	t.Setenv("HNC_DIR", "/wrong_path")
	t.Setenv("HNC_WATCHDOG_GO", "0")
	write(`[ "$HNC_WATCHDOG_GO" = 1 ] && [ "$HNC_DIR" = "$3" ] && [ "$HNC" = "$3" ] && [ "$1 $2" = 'action full_init' ] || exit 14
echo "ACTIVE:wlan0"
exit 8`)
	if got := invokeAction(context.Background(), dir, driver, "full_init", dir); got.exitCode != 8 || !activated(got, "wlan0") {
		t.Fatalf("partial activation lost: %+v", got)
	}
	write("echo ACTIVE:wlan0; head -c 65536 /dev/zero")
	if got := invokeAction(context.Background(), dir, driver, "full_init"); got.err == nil || activated(got, "wlan0") {
		t.Fatal("truncated output treated as valid activation")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	write("echo ACTIVE:wlan0; sleep 10 & wait")
	start := time.Now()
	got := invokeAction(ctx, dir, driver, "full_init")
	if !errors.Is(got.err, context.DeadlineExceeded) || activated(got, "wlan0") || time.Since(start) > 3*time.Second {
		t.Fatalf("deadline: %+v", got)
	}
}

func TestRestoreUnsupportedHTB620(t *testing.T) {
	w := withQosWorld(t)
	old := sysIfIndexFn
	t.Cleanup(func() { sysIfIndexFn = old })
	idx := "17"
	sysIfIndexFn = func(string) (string, error) { return idx, nil }
	b := fmt.Sprintf(`{"schema":2,"probe_complete":true,"probe_iface":"wlan2","probe_ifindex":17,"tc_htb":false,"uplink_supported":false,"generated_at":%d}`, nowFn().Unix())
	if err := os.WriteFile(filepath.Join(w.run, "capabilities.json"), []byte(b), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(w.data, "rules.json"), []byte(qosRules), 0600); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(w.run, "app_limit.dirty")
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var retry appLimitRetry
	var last time.Time
	step := func() { retry.step(filepath.Join(w.bin, "apply_app_limits.sh"), p, w.data, w.run, &last) }
	for range 30 {
		step()
	}
	if len(w.scripts) != 0 || !last.IsZero() {
		t.Fatal("launched helper for a known unsupported generation")
	}
	if _, e := os.Stat(p); e != nil {
		t.Fatal("lost notification", e)
	}
	idx = "18"
	step()
	if len(w.scripts) == 0 || last.IsZero() {
		t.Fatal("new AP generation still suppressed")
	}
	if _, e := os.Stat(p); !os.IsNotExist(e) {
		t.Fatal("committed request still pending")
	}
}

func TestRestoreRejectUnreadable620(t *testing.T) {
	clk := &fakeClock{now: time.Unix(1800000000, 0)}
	rec := newActionRec()
	withFakeEnv(t, clk, rec)
	for _, p := range []string{natRunDir + "/watchdog_restore_pending", natRunDir + "/capabilities.json", natRunDir + "/cleanup_rules.marker", natDataDir + "/rules.json"} {
		if err := syscall.Mkfifo(p, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := readWDFile(p, 1024); err == nil {
			t.Fatalf("accepted named pipe %s", p)
		}
	}
	if !cleanupRulesMarkerActive(natRunDir, clk.now) {
		t.Fatal("unknown suppression state must not trigger writes")
	}
	if _, ok := currentCapabilities("wlan2"); ok {
		t.Fatal("capabilities on unreadable snapshot")
	}
	if checkOnlineDownlinkClasses("wlan0") != natHealthUnknown {
		t.Fatal("reported health from unavailable rules")
	}
}
