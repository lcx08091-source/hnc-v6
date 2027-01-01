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
	installLimitScriptFixture(t, dir, 5, 6)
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
			if wantRepair {
				// 旧测试把首次失败等同于必须全量重放。现在显式拒绝本轮
				// 单设备补偿，确保两处失败后仍保留准确的恢复凭据。
				mockScriptExit(t, dir, "HNC_MOCK_RESTORE_RC", "14")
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
			checkLimitScriptTicket(t, dir, wantRepair)
		})
	}
}

func checkLimitScriptTicket(t *testing.T, dir string, pending bool) {
	t.Helper()
	p := filepath.Join(dir, "run", "tc_limit_repair_9")
	b, err := os.ReadFile(p)
	if pending && (err != nil || string(b) != hnc08MAC+" 9\n") || !pending && !os.IsNotExist(err) {
		t.Fatalf("unexpected per-slot repair ticket %q err=%v pending=%v", b, err, pending)
	}
}

func TestLimitScriptRecoveryReceipts(t *testing.T) {
	for _, mode := range []string{"tc", "unmark", "json", "lost-ack"} {
		t.Run(mode, func(t *testing.T) {
			dir, trace := limitScriptEnv(t)
			setLimitCaps(t, dir, true)
			p := map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "3mbit"}
			batch := filepath.Join(dir, "bin", "json_set_batch.sh")
			switch mode {
			case "tc":
				mockScriptExit(t, dir, "HNC_MOCK_TC_RC", "14")
			case "unmark":
				mockScriptExit(t, dir, "HNC_MOCK_UNMARK_RC", "1")
			case "json", "lost-ack":
				body := "exit 3\n"
				if mode == "lost-ack" {
					if err := os.Rename(batch, batch+".real"); err != nil {
						t.Fatal(err)
					}
					body = "sh \"$0.real\" \"$@\" || exit 2\n" + body
				}
				if err := os.WriteFile(batch, []byte(body), 0700); err != nil {
					t.Fatal(err)
				}
			}
			var r actionResp
			if mode == "unmark" {
				r = actionRuleClear(dir, p)
			} else {
				r = actionRuleSet(dir, p)
			}
			calls := hnc08ScriptCalls(trace)
			if r.OK || !strings.Contains(calls, "tc: repair_limit wlan2 9 "+hnc08MAC) {
				t.Fatalf("repair was not attempted after failed write: %+v %q", r, calls)
			}
			dn, up := hnc08Cfg(t, dir)
			if mode == "lost-ack" {
				if dn != "12" || up != "3" || r.Error != "partial" || r.Status != actionStatusPartial || r.stepState("reconcile") != actionStepVerified {
					t.Fatalf("committed change overwritten or mislabeled: %s/%s %+v %q", dn, up, r, calls)
				}
			} else if dn != "10" || up != "2" || r.Error != "apply failed" || r.Status != actionStatusFailed ||
				r.stepState("rollback") != actionStepCompensated || !strings.Contains(calls, "tc: set_limit wlan2 9 10 2 ") {
				t.Fatalf("previous rule not restored: %s/%s %+v %q", dn, up, r, calls)
			}
			checkLimitScriptTicket(t, dir, false)
			if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); !os.IsNotExist(err) {
				t.Fatalf("verified recovery spuriously scheduled full restore: %v", err)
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

func TestLimitScriptRejectsAmbiguousDeviceIdentity(t *testing.T) {
	for _, mode := range []string{"stale", "reused", "wrong-interface", "wrong-mac", "missing-online", "bad-json", "legacy-flat"} {
		t.Run(mode, func(t *testing.T) {
			dir, trace := limitScriptEnv(t)
			const staleIP = "192.168.43.15"
			raw := "{\"" + hnc08MAC + "\":{\"ip\":\"" + staleIP + "\","
			switch mode {
			case "stale":
				raw += "\"last_seen\":1}}"
			case "reused":
				raw += "\"online\":true},\"" + slotMAC2 + "\":{\"ip\":\"" + staleIP + "\",\"online\":true}}"
			case "wrong-interface":
				raw += "\"iface\":\"wlan9\"}}"
			case "wrong-mac":
				raw += "\"mac\":\"" + slotMAC2 + "\"}}"
			case "missing-online":
				raw = "{\"" + hnc08MAC + "\":{\"name\":\"" + hnc08MAC + "\"}}"
			case "bad-json":
				raw = "{"
			}
			mockScriptExit(t, dir, "devices.flat", hnc08MAC+"\t"+staleIP+"\twlan2\n")
			if mode == "legacy-flat" {
				if e := os.Remove(filepath.Join(dir, "data", "devices.json")); e != nil {
					t.Fatal(e)
				}
			} else {
				limitTestDevices(t, dir, raw)
			}
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit"})
			calls := hnc08ScriptCalls(trace)
			if mode == "legacy-flat" {
				if !r.OK || r.Status != actionStatusApplied || !strings.Contains(calls, "iptables: mark "+staleIP+" "+hnc08MAC+" 9") {
					t.Fatalf("legacy flat not resolved: %+v %q", r, calls)
				}
				return
			}
			if calls != "" {
				t.Fatalf("untrusted client reached kernel: %q", calls)
			}
			if mode == "bad-json" {
				if r.OK || r.Status != actionStatusFailed {
					t.Fatalf("bad table accepted: %+v", r)
				}
				if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
					t.Fatalf("lost old rule: %s/%s", d, u)
				}
			} else if !r.OK || r.Status != actionStatusPendingSync {
				t.Fatalf("offline preset result: %+v", r)
			}
		})
	}
}

func TestLimitScriptClearDoesNotReuseFormerAddress(t *testing.T) {
	dir, trace := limitScriptEnv(t)
	limitTestDevices(t, dir, "{\""+hnc08MAC+"\":{\"online\":false},\""+slotMAC2+"\":{\"ip\":\""+hnc08IP+"\"}}")
	r := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
	calls := hnc08ScriptCalls(trace)
	if !r.OK || !strings.Contains(calls, "iptables: unmark  "+hnc08MAC+" 9") || strings.Contains(calls, hnc08IP) {
		t.Fatalf("reused former IPv4: %+v %q", r, calls)
	}
}

func TestLimitScriptMixedTCReceiptsDoNotCommit(t *testing.T) {
	dir, trace := limitScriptEnv(t)
	if err := os.WriteFile(filepath.Join(dir, "bin", "tc_manager.sh"), []byte("echo LIMIT_VERIFY=verified\necho LIMIT_VERIFY=unknown\n"), 0700); err != nil {
		t.Fatal(err)
	}
	r := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
	if r.OK || r.Status != actionStatusPartial || strings.Contains(hnc08ScriptCalls(trace), "unmark") {
		t.Fatalf("contradictory receipts accepted: %+v %q", r, hnc08ScriptCalls(trace))
	}
	if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
		t.Fatalf("lost old rule: %s/%s", d, u)
	}
}

// 仅替换 TC 返回值。动作脚本必须在改写配置前核对模式和两个接口代次。
func TestLimitScriptRejectsInconsistentPortReceipt(t *testing.T) {
	for _, tc := range []struct{ name, output string }{
		{"missing", "LIMIT_APPLY_MODE=full"},
		{"stale-ap", "LIMIT_APPLY_MODE=full\nLIMIT_PORTS=wlan2 15 6"},
		{"stale-ifb", "LIMIT_APPLY_MODE=full\nLIMIT_PORTS=wlan2 5 16"},
		{"absent-ifb", "LIMIT_APPLY_MODE=full\nLIMIT_PORTS=wlan2 5 -"},
		{"duplicate", "LIMIT_APPLY_MODE=full\nLIMIT_PORTS=wlan2 5 6\nLIMIT_PORTS=wlan2 5 6"},
		{"wrong-mode", "LIMIT_APPLY_MODE=down_only\nLIMIT_PORTS=wlan2 5 6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, _ := limitScriptEnv(t)
			setLimitCaps(t, dir, true)
			body := "[ \"$1\" = set_limit ] || exit 14\nprintf '%s\\n' '" + tc.output + "' LIMIT_VERIFY=verified\n"
			if err := os.WriteFile(filepath.Join(dir, "bin", "tc_manager.sh"), []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "3mbit"})
			if r.OK || r.Status != actionStatusPartial || !strings.Contains(r.Detail, "missing or ambiguous readback") {
				t.Fatalf("未在写入前拒绝错误 TC 回执 %+v", r)
			}
			if down, up := hnc08Cfg(t, dir); down != "10" || up != "2" {
				t.Fatalf("错误回执覆盖旧目标 %s/%s", down, up)
			}
			checkLimitScriptTicket(t, dir, true)
		})
	}
}
