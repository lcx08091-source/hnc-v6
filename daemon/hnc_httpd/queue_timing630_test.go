//go:build linux && hnc_timing_lab

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Real HTTP/action, queue leases, settings and tc_manager.sh. Network tools
// are confined to the fixture. Hold the same lock as the async IPv6 catch-up
// just long enough to exceed the non-interactive three second poll budget.
func TestQueueWaitForIPv6Sync630(t *testing.T) {
	dir := delayHTTPEnv(t)
	s := newServer(dir)
	lock := filepath.Join(dir, "run", "tc_action.lock")
	if err := os.MkdirAll(lock, 0755); err != nil {
		t.Fatal(err)
	}
	owner := filepath.Join(lock, "owner")
	line := fmt.Sprintf("%d v6_sync %d\n", os.Getpid(), time.Now().Unix())
	writeFileT(t, owner, line)
	done := make(chan error, 1)
	go func() {
		time.Sleep(4 * time.Second)
		b, err := os.ReadFile(owner)
		if err == nil && string(b) != line {
			err = fmt.Errorf("live owner changed: %q", b)
		}
		if err == nil {
			err = os.Remove(owner)
		}
		if err == nil {
			err = os.Remove(lock)
		}
		done <- err
	}()
	start := time.Now()
	resp := delayRequest(t, s, "delay_set")
	elapsed := time.Since(start)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	t.Logf("wait and apply %v %+v", elapsed, resp)
	if !resp.OK || resp.Status != actionStatusVerified || elapsed < 4*time.Second || elapsed >= 15*time.Second ||
		!strings.Contains(delayRead(t, dir, "tc-wlan2.leaf"), "delay 41ms 7ms") ||
		!strings.Contains(delayRead(t, dir, "tc-ifb0.leaf"), "delay 40ms 7ms") {
		t.Fatal("interrupted or skipped the device operation after a live v6_sync")
	}
}

func TestQueueSlowSQMResume630(t *testing.T) {
	dir := delayHTTPEnv(t)
	p := map[string]string{"mac": delayTestMAC, "enabled": "true"}
	if r := actionDeviceSQMSet(dir, p); !r.OK || r.Status != actionStatusPendingSync {
		t.Fatalf("defer SQM: %+v", r)
	}
	inner := delayRead(t, dir, "bin/tc_inner.sh")
	needle := `echo "SQM_APPLY_MODE=on"`
	if strings.Count(inner, needle) != 1 {
		t.Fatal("SQM injection point changed")
	}
	writeStub(t, dir, "tc_inner.sh", strings.Replace(inner, needle, "sleep 21\n"+needle, 1))
	start := time.Now()
	r := delayRequest(t, newServer(dir), "delay_clear")
	elapsed := time.Since(start)
	t.Logf("clear and reattach after %v: %+v", elapsed, r)
	dm, _, err := rulesStore.GetDeviceMap(dir, delayTestMAC)
	if elapsed < 21*time.Second || elapsed >= 35*time.Second || !r.OK || r.Status != actionStatusApplied ||
		err != nil || anyToRuleBool(dm["delay_enabled"]) || !anyToRuleBool(dm["sqm_enabled"]) {
		t.Fatalf("SQM not restored: %v %+v %+v", err, dm, r)
	}
	for _, dev := range []string{"wlan2", "ifb0"} {
		if !strings.HasPrefix(delayRead(t, dir, "tc-"+dev+".leaf"), "cake") {
			t.Errorf("missing low latency queue on %s", dev)
		}
	}
}
