package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These reports match hnc_clsact_ctl check. Only the controller reads BPF.
func clsactTestReport(iface string, index int) map[string]any {
	return map[string]any{
		"iface": iface, "ifindex": index, "ok": true, "check_available": true, "reason_code": "ok",
		"qdisc": true, "bpf_filter": true, "map": true, "mac_map": true, "stats_map": true,
		"egress_filter": true, "egress_expected": true, "egress_degraded": false,
		"downlink_stats_ok": true, "bpf_map_readable": true, "map_binding_verified": true,
		"ip_entries": 2, "mac_entries": 3,
	}
}
func clsactReportText(m map[string]any) string {
	b, err := json.Marshal(m)
	if err != nil {
		panic(err)
	}
	return string(b)
}
func TestClsactDataplaneRequiresCurrentController(t *testing.T) {
	const filters = "filter parent ffff: protocol all pref 1 bpf chain 0 handle 0x1 hnc_clsact direct-action\nfilter parent ffff: protocol all pref 2 u32 chain 0 action mirred (Egress Redirect to device ifb0)\n"
	dir := t.TempDir()
	state := filepath.Join(dir, "run", "hnc_state")
	writeFileT(t, state, "ACTIVE:wlan2")
	base := clsactTestReport("wlan2", 11)
	var cmdErr error
	var raw string
	index := 11
	switched := false
	env := &dpVerifyEnv{HNCDir: dir, Ifindex: func(string) int { return index }, ReadFile: os.ReadFile, Exists: func(string) bool { return false }, RunCmd: func(_ context.Context, name string, args ...string) (string, error) {
		if filepath.Base(name) != "hnc_clsact_ctl" || strings.Join(args, " ") != "check wlan2" {
			t.Fatalf("unexpected command %s %v", name, args)
		}
		if switched {
			index = 12
		}
		return raw, cmdErr
	}}
	inspect := func() DataplaneBPFMaps { return dpInspectBPFMaps(env, "wlan2", true, filters, DataplaneOffloadGuard{}) }
	raw = clsactReportText(base)
	if got := inspect(); !got.ClsactAttached || !got.BpfMapReadable || got.IPMarkEntries != 2 || got.MACMarkEntries != 3 || !got.IFBRedirectPrio2 {
		t.Fatalf("complete live report lost: %+v", got)
	}
	for k := range base {
		m := clsactTestReport("wlan2", 11)
		delete(m, k)
		raw = clsactReportText(m)
		if got := inspect(); got.ClsactAttached {
			t.Errorf("accepted report missing %s", k)
		}
	}
	for k, v := range map[string]any{"iface": "wlan3", "ifindex": 13, "egress_degraded": true, "check_available": false, "map_binding_verified": false, "mac_entries": -1, "ip_entries": "0", "ok": "true", "reason_code": "binding_mismatch"} {
		m := clsactTestReport("wlan2", 11)
		m[k] = v
		raw = clsactReportText(m)
		if got := inspect(); got.ClsactAttached {
			t.Errorf("accepted %s=%v", k, v)
		}
	}
	for _, raw = range []string{"", "{}", "bad", "{\"ifindex\":5," + clsactReportText(base)[1:]} {
		if got := inspect(); got.ClsactAttached || got.BpfMapReadable {
			t.Errorf("accepted untrusted controller output %.26s", raw)
		}
	}
	raw = clsactReportText(base)
	cmdErr = errors.New("permission denied")
	if got := inspect(); got.ClsactAttached || got.BpfMapReadable {
		t.Errorf("accepted failed command: %+v", got)
	}
	cmdErr = nil
	switched = true
	if got := inspect(); got.ClsactAttached || got.BpfMapReadable {
		t.Errorf("accepted changed ifindex: %+v", got)
	}
	switched = false
	index = 11
	writeFileT(t, state, "PENDING")
	if got := inspect(); got.ClsactAttached {
		t.Errorf("stopped hotspot accepted: %+v", got)
	}
}
func TestClsactTetherEmptyAndBadCounts(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2")
	pin := filepath.Join(dir, "tether")
	writeFileT(t, pin, "[]")
	m := clsactTestReport("wlan2", 11)
	env := &dpVerifyEnv{HNCDir: dir, Ifindex: func(string) int { return 11 }, ReadFile: os.ReadFile, Exists: func(path string) bool { return path == pin }, BPFTetherLimitPin: pin,
		RunCmd: func(context.Context, string, ...string) (string, error) { return clsactReportText(m), nil }}
	inspect := func() DataplaneBPFMaps { return dpInspectBPFMaps(env, "wlan2", true, "", DataplaneOffloadGuard{}) }
	if got := inspect(); got.TetherLimitZeroed || !got.TetherLimitReadable {
		t.Errorf("empty map is readable but not proof of suppression: %+v", got)
	}
	m["tether_limit_zeroed"] = true
	m["tether_limit_entries"] = 0
	m["tether_limit_nonzero"] = 0
	for _, v := range []any{nil, 0, -1, "1", 2.5} {
		m["tether_limit_entries"] = v
		if got := inspect(); got.TetherLimitZeroed {
			t.Errorf("accepted invalid tether entry count %v", v)
		}
	}
	m["tether_limit_entries"] = 2
	writeFileT(t, pin, "20: 0\n21: 0")
	if got := inspect(); !got.TetherLimitZeroed {
		t.Errorf("lost nonempty verified zero map: %+v", got)
	}
	m["tether_limit_nonzero"] = 1
	if got := inspect(); got.TetherLimitZeroed {
		t.Errorf("conflicting tether evidence: %+v", got)
	}
	m["mac_entries"] = "bad"
	if got := inspect(); got.BpfMapReadable {
		t.Errorf("malformed map count treated as readable: %+v", got)
	}
}
func TestClsactTierRejectsSavedMarkers(t *testing.T) {
	dir := t.TempDir()
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:lo")
	writeFileT(t, filepath.Join(dir, "run", "clsact.state"), "attached")
	if defaultCheckClsactPinnedReady(dir, "lo") {
		t.Error("old marker bypassed live objects")
	}
	if err := os.MkdirAll(filepath.Join(dir, "bin"), 0700); err != nil {
		t.Fatal(err)
	}
	m := clsactTestReport("lo", sysIfindex("lo"))
	stub := func(m map[string]any, rc int) {
		writeStub(t, dir, "hnc_clsact_ctl", fmt.Sprintf("#!/bin/sh\n[ \"$*\" = 'check lo --hooks' ] || exit 8\necho '%s'\nexit %d\n", clsactReportText(m), rc))
	}
	stub(m, 0)
	if !defaultCheckClsactPinnedReady(dir, "lo") {
		t.Error("valid current check rejected")
	}
	stub(m, 2)
	if defaultCheckClsactPinnedReady(dir, "lo") {
		t.Error("nonzero command accepted")
	}
	stub(m, 0)
	writeFileT(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2")
	if defaultCheckClsactPinnedReady(dir, "lo") {
		t.Error("cross-interface marker accepted")
	}
}
