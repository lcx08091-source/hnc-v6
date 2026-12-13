//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 使用仓库的真实 action → runBin → apply_device_rule → hnc_json 路径。
// 仅 TC、iptables 与接口发现为本地替身，命令不会发往宿主。
func limitScriptEnv(t *testing.T) (string, string) {
	t.Helper()
	dir := setupNativeTierTestEnv(t, hnc08Iface)
	hnc08Online(t, dir)
	hnc08Seed(t, dir, "10", "2")
	installLimitScriptFixture(t, dir)
	return dir, filepath.Join(dir, "run", "script.trace")
}

func mockScriptExit(t *testing.T, dir, key, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "run", key), []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestLimitScriptIntentAndClear(t *testing.T) {
	for _, mode := range []string{"capability", "runtime", "policy", "offline"} {
		t.Run(mode, func(t *testing.T) {
			dir, trace := limitScriptEnv(t)
			p := map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "2500kbit"}
			setLimitCaps(t, dir, mode != "capability")
			if mode == "offline" {
				if err := os.WriteFile(filepath.Join(dir, "data", "devices.json"), []byte(`{"`+hnc08MAC+`":{"ip":"`+hnc08IP+`","online":false}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "runtime" || mode == "policy" {
				mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "8")
			}
			r := actionSetLimit(dir, p, mode == "policy", nil)
			if mode == "offline" {
				if !r.OK || r.Status != actionStatusPendingSync || hnc08ScriptCalls(trace) != "" {
					t.Fatal(r, hnc08ScriptCalls(trace))
				}
				checkSchedule(t, dir, true, "")
				return
			}
			if !r.OK || r.Status != actionStatusPartial || r.Steps[limitStepUp] != actionStepUnsupported {
				t.Fatalf("unexpected downgrade: %+v %s", r, hnc08ScriptCalls(trace))
			}
			if dn, up := hnc08Cfg(t, dir); dn != "12" || up != "0" {
				t.Fatalf("incorrect state: %s/%s", dn, up)
			}
			if mode == "policy" {
				checkSchedule(t, dir, false, "")
			} else {
				checkSchedule(t, dir, false, "2.5")
			}
			mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "0")
			if clear := actionRuleClear(dir, p); !clear.OK {
				t.Fatal(clear)
			}
			checkSchedule(t, dir, false, "")
			if dn, up := hnc08Cfg(t, dir); dn != "0" || up != "0" {
				t.Fatalf("clear failed: %s/%s", dn, up)
			}
		})
	}
}

func TestLimitScriptNoLossOnFailure(t *testing.T) {
	for _, mode := range []string{"reject-only-up", "rollback-denied", "remove-denied", "unmark-denied", "partial-write", "busy", "conflict"} {
		t.Run(mode, func(t *testing.T) {
			dir, trace := limitScriptEnv(t)
			setLimitCaps(t, dir, true)
			p := map[string]string{"mac": hnc08MAC, "rate_down": "0", "rate_up": "3mbit"}
			wantRepair := false
			want := "unsupported"
			switch mode {
			case "rollback-denied":
				mockScriptExit(t, dir, "HNC_MOCK_RESTORE_RC", "14")
				wantRepair = true
				want = "partial"
				fallthrough
			case "reject-only-up":
				mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "8")
			case "remove-denied":
				mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "14")
				wantRepair = true
				want = "partial"
			case "unmark-denied":
				mockScriptExit(t, dir, "HNC_MOCK_UNMARK_RC", "1")
				wantRepair = true
				want = "partial"
			case "partial-write":
				if err := os.WriteFile(filepath.Join(dir, "bin", "json_set_batch.sh"), []byte("exit 3\n"), 0700); err != nil {
					t.Fatal(err)
				}
				wantRepair = true
				want = "partial"
			case "busy":
				mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "12")
				want = "tc_busy"
			case "conflict":
				mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "13")
				want = "conflict"
			}
			var r actionResp
			if mode == "remove-denied" || mode == "unmark-denied" {
				r = actionRuleClear(dir, p)
			} else {
				r = actionRuleSet(dir, p)
			}
			if r.OK || r.Error != want {
				t.Errorf("expected %s: %+v %s", want, r, hnc08ScriptCalls(trace))
			}
			if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
				t.Fatalf("lost old values %s/%s trace=%s", dn, up, hnc08ScriptCalls(trace))
			}
			if mode == "reject-only-up" || mode == "rollback-denied" {
				if !strings.Contains(hnc08ScriptCalls(trace), "tc: set_limit wlan2 9 10 2 ") {
					t.Fatalf("no previous TC recovery: %s", hnc08ScriptCalls(trace))
				}
			}
			if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); (err == nil) != wantRepair {
				t.Fatalf("repair marker mismatch: %v", err)
			}
		})
	}
}

func TestLimitScriptUnverifiedAckRemainsPending(t *testing.T) {
	for _, mode := range []string{"clear", "limit"} {
		t.Run(mode, func(t *testing.T) {
			dir, _ := limitScriptEnv(t)
			if err := os.WriteFile(filepath.Join(dir, "bin", "tc_manager.sh"), []byte("exit 0\n"), 0700); err != nil {
				t.Fatal(err)
			}
			if err := rulesStore.SetDeviceField(dir, hnc08MAC, "limit_pending_sync", true); err != nil {
				t.Fatal(err)
			}
			var r actionResp
			p := map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "3mbit"}
			if mode == "clear" {
				r = actionRuleClear(dir, p)
			} else {
				r = actionRuleSet(dir, p)
			}
			if r.OK || r.Status != actionStatusPartial {
				t.Fatalf("unverified action acknowledged: %+v", r)
			}
			if dn, up := hnc08Cfg(t, dir); dn != "10" || up != "2" {
				t.Fatalf("lost intent %s/%s", dn, up)
			}
			checkSchedule(t, dir, true, "")
		})
	}
}

func TestLimitScriptClearWithoutHotspotDoesNotClaimKernelCheck(t *testing.T) {
	dir, trace := limitScriptEnv(t)
	if err := os.WriteFile(filepath.Join(dir, "bin", "device_detect.sh"), []byte("exit 0\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"active_iface", "hnc_state"} {
		if err := os.Remove(filepath.Join(dir, "run", name)); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	r := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
	if !r.OK || r.stepState(limitStepDown) != actionStepNotApplicable || r.stepState(limitStepUp) != actionStepNotApplicable {
		t.Fatalf("offline clear result: %+v", r)
	}
	if calls := hnc08ScriptCalls(trace); calls != "" {
		t.Fatalf("offline clear touched kernel: %s", calls)
	}
	if dn, up := hnc08Cfg(t, dir); dn != "0" || up != "0" {
		t.Fatalf("clear was not persisted: %s/%s", dn, up)
	}
}
