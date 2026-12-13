package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Only the interface generation and boot identity are read from the host.
// Real tethering control is never run. The mock only accepts --quota.
func TestOffloadControlRequiresCurrentQuota(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(dir, "run")
	state := filepath.Join(run, "hnc_state")
	path := offloadGuardPath(dir)
	now := time.Now()
	idx := sysIfindex("lo")
	if idx < 1 {
		t.Fatal("loopback index unavailable")
	}
	guard := func() map[string]any { return verifiedGuardFixture(t, "lo", idx, now) }
	quota := func() map[string]any { return verifiedQuotaFixture("lo", idx) }
	stub := func(m map[string]any, rc int, extra string) {
		writeStub(t, dir, "hnc_clsact_ctl", fmt.Sprintf("#!/bin/sh\n[ \"$*\" = 'check lo --quota' ] || exit 3\n%s\necho '%s'\nexit %d\n", extra, clsactReportText(m), rc))
	}
	active := func() bool { return defaultCheckOffloadControlled(dir, "lo") }
	writeFileT(t, state, "ACTIVE:lo")
	writeFileT(t, filepath.Join(run, "offload_guard.state"), "fallback=1")
	writeFileT(t, filepath.Join(run, "offload_slowpath.active"), "1")
	if active() {
		t.Error("legacy hints treated as live control")
	}
	writeFileT(t, path, clsactReportText(guard()))
	if active() {
		t.Error("quota reader missing")
	}
	stub(quota(), 0, "")
	if !active() {
		t.Error("valid current guard and verified quota rejected")
	}
	for key := range guard() {
		m := guard()
		delete(m, key)
		writeFileT(t, path, clsactReportText(m))
		if active() {
			t.Errorf("guard missing %s permitted", key)
		}
	}
	for key, bad := range map[string]any{
		"mode": "off", "iface": "wlan2", "ifindex": idx + 1, "boot_id": "11111111-2222-3333-4444-555555555555",
		"offload_state": "ACTIVE", "fallback_active": "true", "sample_available": false, "sample_reason": "permission_denied",
		"reason_code": "node_missing", "slowpath": "empty", "hwnat": "detected_no_knob",
		"tether_setting_known": false, "tether_offload_disabled": false, "last_check": now.Add(-2 * offloadSampleTTL).Unix(),
	} {
		m := guard()
		m[key] = bad
		writeFileT(t, path, clsactReportText(m))
		if active() {
			t.Errorf("guard %s=%v permitted", key, bad)
		}
	}
	for _, tm := range []any{now.Add(5 * time.Minute).Unix(), float64(now.Unix()) + 0.5, fmt.Sprint(now.Unix())} {
		m := guard()
		m["last_check"] = tm
		writeFileT(t, path, clsactReportText(m))
		if active() {
			t.Errorf("bad timestamp %v permitted", tm)
		}
	}
	writeFileT(t, path, clsactReportText(guard()))
	for k, v := range map[string]any{"iface": "wlan2", "ifindex": idx + 1, "probe": "cached", "check_available": false, "tether_limit_zeroed": false, "tether_limit_entries": 0, "tether_limit_nonzero": 1} {
		m := quota()
		m[k] = v
		stub(m, 0, "")
		if active() {
			t.Errorf("bad quota %s=%v permitted", k, v)
		}
	}
	stub(quota(), 5, "")
	if active() {
		t.Error("failed quota command accepted")
	}
	stub(quota(), 0, "echo PENDING > \"$HNC_DIR/run/hnc_state\"")
	if active() {
		t.Error("accepted a check spanning hotspot shutdown")
	}
	writeFileT(t, state, "ACTIVE:lo")
	if err := os.Chtimes(path, now.Add(-time.Second), now.Add(-time.Second)); err != nil {
		t.Fatal(err)
	}
	stub(quota(), 0, "")
	if active() {
		t.Error("pre-restart guard reused on same interface")
	}
	writeFileT(t, path, clsactReportText(guard()))
	if !active() {
		t.Error("current post-restart guard not promoted")
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".old", path); err != nil {
		t.Fatal(err)
	}
	if active() {
		t.Error("symlink accepted as current guard")
	}
}

func verifiedGuardFixture(t *testing.T, iface string, idx int, now time.Time) map[string]any {
	t.Helper()
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"mode": "auto", "iface": iface, "ifindex": idx, "boot_id": strings.TrimSpace(string(boot)),
		"offload_state": "CAPABLE", "fallback_active": true, "last_check": now.Unix(),
		"sample_available": true, "sample_reason": "ok", "reason_code": "ok", "slowpath": "ok",
		"hwnat": "skipped_not_mtk", "tether_setting_known": true, "tether_offload_disabled": true,
	}
}
func verifiedQuotaFixture(iface string, idx int) map[string]any {
	return map[string]any{
		"iface": iface, "ifindex": idx, "probe": "tether_quota", "check_available": true,
		"tether_limit_zeroed": true, "tether_limit_entries": 1, "tether_limit_nonzero": 0,
	}
}
func writeProbeController(t *testing.T, dir, iface string, idx int) {
	t.Helper()
	writeStub(t, dir, "hnc_clsact_ctl", fmt.Sprintf("#!/bin/sh\ncase \"$*\" in\n'check %s --hooks') echo '%s';;\n'check %s --quota') echo '%s';;\n*) exit 4;;\nesac\n",
		iface, clsactReportText(clsactTestReport(iface, idx)), iface, clsactReportText(verifiedQuotaFixture(iface, idx))))
}
