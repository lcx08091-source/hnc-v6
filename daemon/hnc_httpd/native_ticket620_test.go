//go:build linux || android

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// 真实写入弱网动作的逐槽恢复记录，TC、IFB 和防火墙均为 hnc08 的内存替身。
// 模拟首次分配已落盘，创建叶子后没有可证明的完成回执。
func nativeQueueTicket620(t *testing.T, dir string) string {
	t.Helper()
	if err := rulesStore.Mutate(dir, func(root map[string]any) error {
		dm := root["devices"].(map[string]any)[hnc08MAC].(map[string]any)
		dm["limit_enabled"] = false
		delete(dm, "down_mbps")
		delete(dm, "up_mbps")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	d, r := startInteractiveDelayChange(dir, hnc08MAC)
	if d == nil || d.mid != 9 {
		t.Fatal(r)
	}
	d.iface, d.newMID = hnc08Iface, true
	r = d.failTC("netem apply failed", 14, "unverified")
	if r.OK || r.stepState("slot_repair") != actionStepPending {
		t.Fatal(r)
	}
	return limitRepairPath(dir, 9)
}

func TestNativeTicket620Queue(t *testing.T) {
	for _, op := range []string{"rule_set", "policy", "clear", "double_zero", "offline_preset", "inactive_clear", "pending_sync", "disabled_rates", "app_takeover", "root_unavailable"} {
		t.Run(op, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			path := nativeQueueTicket620(t, dir)
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			switch op {
			case "offline_preset":
				writeFileT(t, filepath.Join(dir, "data", "devices.json"), "{}")
			case "inactive_clear":
				if err := os.Remove(filepath.Join(dir, "run", "hnc_state")); err != nil {
					t.Fatal(err)
				}
			case "pending_sync", "disabled_rates":
				if err := rulesStore.Mutate(dir, func(root map[string]any) error {
					dm := root["devices"].(map[string]any)[hnc08MAC].(map[string]any)
					dm["down_mbps"] = 4
					dm["limit_enabled"] = op == "pending_sync"
					dm["limit_pending_sync"] = op == "pending_sync"
					return nil
				}); err != nil {
					t.Fatal(err)
				}
			case "app_takeover":
				writeFileT(t, filepath.Join(dir, "run", "app_qos.pending"), "wlan3 9\n")
			case "root_unavailable":
				nlLimitRootOwnedFn = func(string, string, int) bool { return false }
			}
			rules := filepath.Join(dir, "data", "rules.json")
			snapshot, err := os.ReadFile(rules)
			if err != nil {
				t.Fatal(err)
			}
			trace := hnc08Script(t, dir, 77)
			fw, retained := 0, 0
			nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { fw++; return nil }
			// 使用真实叶选择逻辑确认调速保留已有 netem，与单纯验证 HTB 速率区分。
			k.upsertHook = func(_ int, c hnc08Call) error {
				parent := rtnlHtbRootMaj | uint32(minor)
				up := c.Ifidx == hnc08Up
				handle, _ := deviceLeafHandles(parent, up)
				target, e := deviceLeafTarget([]rtnlQdiscBrief{{parent: parent, handle: handle, kind: "netem"}}, parent, up, "auto")
				if e == nil && target == 0 {
					retained++
				}
				return e
			}
			p := map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"}
			var r actionResp
			switch op {
			case "clear", "inactive_clear":
				r = actionRuleClear(dir, p)
			case "policy":
				r = actionRuleSetForPolicy(dir, p)
			case "double_zero":
				p["rate_down"], p["rate_up"] = "0", "0"
				r = actionRuleSet(dir, p)
			default:
				r = actionRuleSet(dir, p)
			}
			now, e := os.Lstat(path)
			same := e == nil && os.SameFile(before, now)
			raw, e := os.ReadFile(rules)
			unchanged := e == nil && bytes.Equal(raw, snapshot)
			calls := hnc08ScriptCalls(trace)
			t.Logf("result=%+v fw=%d upserts=%d deletes=%d retained_netem=%d same_ticket=%t same_rules=%t script=%q", r, fw, len(k.upserts), len(k.deletes), retained, same, unchanged, calls)
			if r.OK || r.Error != "tc_busy" || actionHTTPStatus(r) != 409 || r.stepState("slot_repair") != actionStepPending ||
				fw != 0 || len(k.upserts)+len(k.deletes) != 0 || calls != "" || !same || !unchanged {
				t.Fatal("逐槽恢复前不应写入规则、改动队列或消费旧票")
			}
		})
	}
}

func TestNativeTicket620AfterRepair(t *testing.T) {
	for _, mode := range []string{"consumed", "other_slot", "active", "legacy", "legacy_cold"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			path := limitRepairPath(dir, 9)
			if mode == "consumed" || mode == "other_slot" {
				path = nativeQueueTicket620(t, dir)
				// 此处只模拟恢复方已核实并消费记录，真实恢复见 test_queue_repair620.sh。
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if mode == "other_slot" {
					writeFileT(t, limitRepairPath(dir, 8), "aa:bb:cc:dd:ee:07 8\n")
				}
			} else {
				if mode == "legacy" || mode == "legacy_cold" {
					if err := rulesStore.Mutate(dir, func(root map[string]any) error {
						delete(root["devices"].(map[string]any)[hnc08MAC].(map[string]any), "limit_enabled")
						return nil
					}); err != nil {
						t.Fatal(err)
					}
				}
				if mode == "legacy_cold" {
					rulesStore.Invalidate(dir)
				}
				writeFileT(t, path, hnc08MAC+" 9\n")
			}
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
			d, u := hnc08Cfg(t, dir)
			if _, err := os.Lstat(path); !os.IsNotExist(err) || !r.OK || r.stepState("readback") != actionStepVerified || d != "20" || u != "5" || len(k.upserts) < 2 {
				t.Fatalf("正常限速重试受阻 %+v raw=%s/%s ticket=%v", r, d, u, err)
			}
			if mode == "other_slot" {
				if b, e := os.ReadFile(limitRepairPath(dir, 8)); e != nil || string(b) != "aa:bb:cc:dd:ee:07 8\n" {
					t.Fatal(e)
				}
			}
		})
	}
}

func TestNativeTicket620LegacyIntent(t *testing.T) {
	// 仅无开关的有效旧限速与从同一份文件重新推断的 true 等价。
	for _, tc := range []struct {
		name string
		flag any
		rate string
		same bool
	}{
		{"valid", true, "2", true},
		{"explicit_false", false, "2", false},
		{"explicit_zero", 0, "2", false},
		{"null", nil, "2", false},
		{"zero_rates", true, "0", false},
		{"invalid_rate", true, "broken", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := map[string]any{"mark_id": 9, "down_mbps": tc.rate}
			b := map[string]any{"mark_id": 9, "down_mbps": tc.rate, "limit_enabled": tc.flag}
			if (limitWrite{expected: a}).matches(b) != tc.same || (limitWrite{expected: b}).matches(a) != tc.same {
				t.Fatalf("旧限速启用开关判定错误 %+v %+v", a, b)
			}
		})
	}
}

func TestNativeTicket620ConcurrentDisable(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	if err := rulesStore.Mutate(dir, func(root map[string]any) error {
		delete(root["devices"].(map[string]any)[hnc08MAC].(map[string]any), "limit_enabled")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	path := limitRepairPath(dir, 9)
	writeFileT(t, path, hnc08MAC+" 9\n")
	changed := false
	k.upsertHook = func(n int, _ hnc08Call) error {
		if n == 1 {
			if err := rulesStore.Mutate(dir, func(root map[string]any) error {
				root["devices"].(map[string]any)[hnc08MAC].(map[string]any)["limit_enabled"] = false
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			changed = true
		}
		return nil
	}
	r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
	dm, _, err := rulesStore.limitDeviceAndSlot(dir, hnc08MAC)
	if err != nil || !changed || r.OK || r.stepState("config") != actionStepFailed || dm["limit_enabled"] != false ||
		anyToRuleString(dm["down_mbps"]) != "10" || anyToRuleString(dm["up_mbps"]) != "2" {
		t.Fatalf("并发关闭丢失：%+v %v %v", r, dm, err)
	}
	if raw, e := os.ReadFile(path); e != nil || string(raw) != hnc08MAC+" 9\n" {
		t.Fatal("恢复记录丢失", e)
	}
}

func TestNativeTicket620OfflineOwner(t *testing.T) {
	for _, op := range []string{"preset", "clear", "foreign_preset", "foreign_clear"} {
		t.Run(op, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			if err := os.Remove(filepath.Join(dir, "run", "hnc_state")); err != nil {
				t.Fatal(err)
			}
			path := limitRepairPath(dir, 9)
			foreign := op == "foreign_clear" || op == "foreign_preset"
			record := hnc08MAC + " 9\n"
			if foreign {
				record = "aa:bb:cc:dd:ee:09 9\n"
			}
			writeFileT(t, path, record)
			trace := hnc08Script(t, dir, 77)
			p := map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"}
			var r actionResp
			if op == "clear" || op == "foreign_clear" {
				r = actionRuleClear(dir, p)
			} else {
				r = actionRuleSet(dir, p)
			}
			d, u := hnc08Cfg(t, dir)
			if raw, e := os.ReadFile(path); e != nil || string(raw) != record || hnc08ScriptCalls(trace) != "" || len(k.upserts)+len(k.deletes) != 0 || r.stepState("readback") == actionStepVerified {
				t.Fatalf("离线动作改写队列或旧票 %+v %q %v", r, raw, e)
			}
			if foreign {
				if r.OK || actionHTTPStatus(r) != 409 || d != "10" || u != "2" {
					t.Fatalf("异主旧票被覆盖 %+v %s/%s", r, d, u)
				}
			} else if !r.OK || op == "clear" && (d != "0" || u != "0") || op == "preset" && (d != "20" || u != "5" || r.Status != actionStatusPendingSync) {
				t.Fatalf("离线重试异常 %+v %s/%s", r, d, u)
			}
		})
	}
}

// 预检之后才出现的票据，以及内容相同但已换代的票据都不能由本次操作消费。
func TestNativeTicket620Generation(t *testing.T) {
	for _, mode := range []string{"late", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			path := limitRepairPath(dir, 9)
			record := hnc08MAC + " 9\n"
			if mode == "replaced" {
				writeFileT(t, path, record)
			}
			var current os.FileInfo
			nlEnsureFWBaseHooksFn = func() bool {
				writeFileT(t, path+".new", record)
				if err := os.Rename(path+".new", path); err != nil {
					t.Fatal(err)
				}
				var e error
				current, e = os.Lstat(path)
				if e != nil {
					t.Fatal(e)
				}
				return true
			}
			fw := 0
			nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { fw++; return nil }
			trace := hnc08Script(t, dir, 77)
			r := actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"})
			next, err := os.Lstat(path)
			d, u := hnc08Cfg(t, dir)
			if err != nil || current == nil || !os.SameFile(current, next) || r.OK || fw != 0 || len(k.deletes)+len(k.upserts) > 0 || hnc08ScriptCalls(trace) != "" || d != "10" || u != "2" {
				t.Fatalf("预检后票据变化仍继续写入 %+v fw=%d %s/%s %v", r, fw, d, u, err)
			}
		})
	}
}
