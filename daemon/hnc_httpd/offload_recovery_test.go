package main

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOffloadEvidenceAndCache(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "data", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(name, value string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, "run", name), []byte(value), 0600); err != nil {
			t.Fatal(err)
		}
	}
	s := newServer(dir)
	get := func() map[string]any {
		t.Helper()
		rec := httptest.NewRecorder()
		s.apiOffloadStatus(rec, httptest.NewRequest("GET", "/api/offload_status", nil))
		var m map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	write("hnc_state", "ACTIVE:ap0")
	now := time.Now().Unix()
	write("mtk_hwnat.json", fmt.Sprintf("{\"ts\":%d,\"action\":\"detected_no_knob\"}", now))
	guard := func(state, hw string, disabled bool, ts int64) {
		write("offload_guard.json", fmt.Sprintf("{\"last_check\":%d,\"mode\":\"auto\",\"iface\":\"ap0\",\"offload_state\":\"%s\",\"hwnat\":\"%s\",\"tether_offload_disabled\":%t,\"sample_available\":%t,\"sample_reason\":\"node_missing\"}", ts, state, hw, disabled, state == "ACTIVE"))
	}
	guard("CAPABLE", "detected_no_knob", false, now)
	s.runOffloadCheck()
	m := get()
	if m["active"] != false || m["detail"] != "CAPABLE" || m["sample_available"] != false || m["hwnat"] != "detected_no_knob" || strings.Contains(asString(m["hint"]), "=1") {
		t.Fatalf("unverified evidence: %v", m)
	}
	guard("ACTIVE", "none", false, now)
	m = get()
	if m["active"] != true || m["hint"] != nil || m["hwnat"] != nil {
		t.Fatalf("older no-knob result shadowed fresh active traffic: %v", m)
	}
	s.runOffloadCheck()
	write("hnc_state", "ACTIVE:ap1")
	m = get()
	if m["active"] != false || m["offload_guard"] != nil {
		t.Fatalf("old interface leaked: %v", m)
	}
	write("hnc_state", "PENDING")
	m = get()
	if m["detail"] != "NOHOTSPOT" || m["active"] != false || m["hint"] != nil {
		t.Fatalf("cached stale active state: %v", m)
	}
	write("hnc_state", "ACTIVE:ap0")
	// 测试机无需真的存在该网卡，不能核对正 ifindex 时也不应采信。
	write("offload_guard.json", fmt.Sprintf("{\"offload_state\":\"ACTIVE\",\"iface\":\"ap0\",\"ifindex\":2147483647,\"last_check\":%d}", now))
	if _, ok := offloadGuardFreshState(dir, 90*time.Second); ok {
		t.Fatal("old AP generation accepted")
	}
	guard("ACTIVE", "none", false, now+3600)
	if _, ok := offloadGuardFreshState(dir, 90*time.Second); ok {
		t.Fatal("future sample accepted")
	}
}

func TestOffloadProbeCommandFailureIsUnknown(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "data", "bin"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	writeStub(t, dir, "check_offload.sh", "echo ACTIVE; exit 2\n")
	s := newServer(dir)
	s.runOffloadCheck()
	if s.offloadCache.Active || s.offloadCache.Detail != "UNKNOWN" {
		t.Fatalf("nonzero exit accepted: %+v", s.offloadCache)
	}
}

func TestClsactActionReadback(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "bin", "data"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "run", "hnc_state"), []byte("ACTIVE:lo"), 0600); err != nil {
		t.Fatal(err)
	}
	writeStub(t, dir, "hnc_offload_guard.sh", "echo installed\n")
	// Read only the loopback index. Every command is a local fixture.
	index := sysIfindex("lo")
	full := clsactTestReport("lo", index)
	missing := clsactTestReport("lo", index)
	missing["egress_filter"] = false
	degraded := clsactTestReport("lo", index)
	degraded["ok"] = false
	degraded["egress_degraded"] = true
	degraded["reason_code"] = "egress_degraded"
	for _, tc := range []struct {
		name, json      string
		exit            int
		available, good bool
	}{
		{"denied", `{"check_available":false,"iface":"wlan2","qdisc":true,"map":true,"bpf_filter":true}`, 5, false, false},
		{"malformed", `garbage "ok":true,"qdisc":true,"map":true,"bpf_filter":true`, 0, false, false},
		{"stale", `{"check_available":true,"iface":"ap0","ok":true,"qdisc":true,"map":true,"bpf_filter":true}`, 0, false, false},
		{"missing_egress", clsactReportText(missing), 0, true, false},
		{"degraded", clsactReportText(degraded), 0, true, false},
		{"full", clsactReportText(full), 0, true, true},
		{"exit_failure", clsactReportText(full), 3, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			writeStub(t, dir, "hnc_clsact_ctl", fmt.Sprintf("#!/bin/sh\necho '%s'\nexit %d\n", tc.json, tc.exit))
			check := actionClsactCheck(dir)
			var got clsactCheckResult
			if check.OK != tc.available || (tc.available && (json.Unmarshal([]byte(check.Detail), &got) != nil || got.OK != tc.good)) {
				t.Errorf("invalid check %+v", check)
			}
			repair := actionClsactRepair(dir)
			if repair.OK != tc.good || (tc.good && repair.Status != actionStatusVerified) {
				t.Errorf("repair unverified %+v", repair)
			}
		})
	}
	writeStub(t, dir, "hnc_offload_guard.sh", "echo not_wanted\n")
	if r := actionClsactRepair(dir); r.OK {
		t.Fatalf("skipped repair reported success: %+v", r)
	}
}

func TestClsactModeSetFailurePropagation(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"run", "bin", "data"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0700); err != nil {
			t.Fatal(err)
		}
	}
	p := map[string]string{"mode": "on"}
	writeStub(t, dir, "json_set.sh", "exit 0\n")
	writeStub(t, dir, "hnc_offload_guard.sh", "exit 12\n")
	if r := actionClsactModeSet(dir, p); r.OK {
		t.Fatalf("empty write claimed success: %+v", r)
	}
	writeStub(t, dir, "json_set.sh", `echo '{"clsact_bpf_mode":"on"}' > "$HNC_DIR/data/rules.json"`+"\n")
	if r := actionClsactModeSet(dir, p); r.Status != actionStatusPendingSync || r.OK {
		t.Fatalf("lock busy not pending: %+v", r)
	}
	writeStub(t, dir, "hnc_offload_guard.sh", `echo '{"mode":"off","clsact":"off"}'`+"\n")
	if r := actionClsactModeSet(dir, p); r.Status != actionStatusPendingSync || r.OK {
		t.Fatalf("stale mode reply accepted: %+v", r)
	}
	writeStub(t, dir, "hnc_offload_guard.sh", `echo '{"mode":"on","iface":"wlan2","offload_state":"IDLE","clsact":"degraded","fallback_active":true}'`+"\n")
	if r := actionClsactModeSet(dir, p); r.Status != actionStatusPartial || !r.OK {
		t.Fatalf("degraded mode lost: %+v", r)
	}
}
