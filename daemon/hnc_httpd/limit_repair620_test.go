//go:build linux || android

package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// 替身观察第一条可能改变系统状态的操作，出错前后还要检查真实文件和规则。
func TestLimitRepair620Native(t *testing.T) {
	for _, mode := range []string{"first", "change", "clear", "compensated", "ifindex", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			if mode == "first" {
				if err := rulesStore.Mutate(dir, func(root map[string]any) error {
					delete(root["devices"].(map[string]any), hnc08MAC)
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				delete(k.rates[hnc08Down], hnc08Minor(t, 9))
				delete(k.rates[hnc08Up], hnc08Minor(t, 9))
			}
			path := filepath.Join(dir, "run", "tc_limit_repair_9")
			want := hnc08MAC + " 9\n"
			count := 0
			nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error {
				count++
				raw, err := os.ReadFile(path)
				if err != nil || string(raw) != want {
					t.Errorf("防火墙变更 #%d 前恢复记录 %q %v", count, raw, err)
				}
				return nil
			}
			if mode == "compensated" {
				k.upsertErr[hnc08Up] = errors.New("ifb rejected")
			}
			k.upsertHook = func(n int, c hnc08Call) error {
				if n == 1 && mode == "ifindex" {
					k.idx[hnc08Iface] = hnc08NewIf
				}
				if n == 1 && mode == "replaced" {
					// 相同内容的新一代文件不能由旧请求删除。
					if err := os.WriteFile(path+".new", []byte(want), 0600); err != nil {
						t.Fatal(err)
					}
					if err := os.Rename(path+".new", path); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			var res limitNativeResult
			if mode == "clear" {
				res = tryNativeRuleClearEx(dir, hnc08MAC)
			} else {
				res = tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			}
			if count == 0 {
				t.Fatal(res)
			}
			raw, err := os.ReadFile(path)
			if mode == "ifindex" || mode == "replaced" {
				if res.OK || !res.PendingRepair || err != nil || string(raw) != want {
					t.Fatalf("丢失待恢复状态 %+v %q %v", res, raw, err)
				}
				if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !os.IsNotExist(err) || res.PendingRepair || !res.Verified {
				t.Fatalf("终态不一致 %+v %q %v", res, raw, err)
			}
			if mode == "compensated" {
				if res.OK || !res.Compensated {
					t.Fatal(res)
				}
			} else if !res.OK {
				t.Fatal(res)
			}
		})
	}
}

func TestLimitRepair620Conflict(t *testing.T) {
	for _, mode := range []string{"other_link", "other_epoch", "foreign", "symlink", "fifo", "oversize", "bad"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, _ := hnc08Env(t)
			path := filepath.Join(dir, "run", "tc_limit_repair_9")
			var err error
			switch mode {
			case "symlink":
				err = os.Symlink("does-not-exist", path)
			case "fifo":
				err = syscall.Mkfifo(path, 0600)
			default:
				body := map[string]string{"foreign": "aa:bb:cc:dd:ee:09 9\n", "other_link": hnc08MAC + " 9\n", "other_epoch": hnc08MAC + " 9\n", "oversize": strings.Repeat("x", 128), "bad": "?\n"}[mode]
				err = os.WriteFile(path, []byte(body), 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if other := map[string]string{"other_link": "tc_class_owned_wlan3.12.9", "other_epoch": "tc_police_wlan2.44.9"}[mode]; other != "" {
				if err := os.WriteFile(filepath.Join(dir, "run", other), []byte("9\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			old, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			calls := 0
			nlPipeFirewallOnlyFn = func(_, _, _, _ string, _ int, _, _ bool) error { calls++; return nil }
			trace := hnc08Script(t, dir, 0)
			for _, r := range []actionResp{
				actionRuleSet(dir, map[string]string{"mac": hnc08MAC, "rate_down": "20mbit", "rate_up": "5mbit"}),
				actionRuleClear(dir, map[string]string{"mac": hnc08MAC}),
			} {
				if r.OK || r.Error != "conflict" || calls > 0 || len(k.upserts)+len(k.deletes) > 0 || hnc08ScriptCalls(trace) != "" {
					t.Fatalf("未完成旧事务时写入 %+v fw=%d", r, calls)
				}
			}
			if next, err := os.Lstat(path); err != nil || !os.SameFile(old, next) {
				t.Fatalf("替换已有记录 %v", err)
			}
			if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
				t.Fatal(d, u)
			}
		})
	}
}

func TestLimitRepair620Receipts(t *testing.T) {
	const prior = "error: partial_json_fail=1 limit_rollback=verified"
	const latest = "error: partial_json_fail=1 limit_reconciled=verified"
	for _, tc := range []struct {
		code              int
		out, status, step string
	}{
		{1, prior, actionStatusFailed, actionStepCompensated},
		{1, latest, actionStatusPartial, actionStepVerified},
		{1, prior + " limit_rollback=verified", actionStatusPartial, ""},
		{1, prior + " limit_reconciled=verified", actionStatusPartial, ""},
		{1, "error: tc set_limit failed (rc=12) limit_repair_pending=1", actionStatusPartial, ""},
		{1, "error: limit_repair_pending=1 limit_rollback=verified", actionStatusPartial, ""},
		{1, prior + "\nextra", actionStatusPartial, ""},
		{1, "error: tc set_limit failed (rc=14) limit_rollback=verified", actionStatusFailed, actionStepCompensated},
		{1, "warning: partial_json_fail=1 limit_rollback=verified", actionStatusPartial, ""},
		{1, "error: partial_json_fail=1 not_limit_rollback=verified", actionStatusPartial, ""},
		{124, prior, actionStatusPartial, ""}, {-1, latest, actionStatusPartial, ""}, {75, prior, actionStatusPartial, ""}, {125, prior, actionStatusPartial, ""},
	} {
		r := limitScriptFailure(tc.code, tc.out, nil)
		if r.OK || r.Status != tc.status || r.Steps["rollback"]+r.Steps["reconcile"] != tc.step {
			t.Errorf("rc=%d %q => %+v", tc.code, tc.out, r)
		}
	}
}

func TestLimitRepair620Recheck(t *testing.T) {
	_, dir, _ := hnc08Env(t)
	before, _, err := rulesStore.limitDeviceAndSlot(dir, hnc08MAC)
	if err != nil {
		t.Fatal(err)
	}
	hnc08Seed(t, dir, "11", "3")
	r := repairScriptLimit(dir, hnc08MAC, before, scriptLimitIntent{mid: 9, down: "11", up: "3", enabled: true}, actionResp{Error: "verify failed", Status: actionStatusPartial})
	if r.OK || r.Status != actionStatusPartial {
		t.Fatal(r)
	}
	if d, u := hnc08Cfg(t, dir); d != "10" || u != "2" {
		t.Fatal(d, u)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "run", "tc_limit_repair_9")); err != nil || string(raw) != hnc08MAC+" 9\n" {
		t.Fatalf("没有恢复记录 %q %v", raw, err)
	}
	hnc08Seed(t, dir, "32", "4")
	repairScriptLimit(dir, hnc08MAC, before, scriptLimitIntent{mid: 9, down: "11", up: "3", enabled: true}, actionResp{Error: "verify failed", Status: actionStatusPartial})
	if d, u := hnc08Cfg(t, dir); d != "32" || u != "4" {
		t.Fatal(d, u)
	}
}

func TestLimitRepair620SameOwnerRetry(t *testing.T) {
	k, dir, _ := hnc08Env(t)
	path := filepath.Join(dir, "run", "tc_limit_repair_9")
	if err := os.WriteFile(path, []byte(hnc08MAC+" 9\n"), 0600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	k.upsertErr[hnc08Up] = errors.New("ifb unavailable")
	r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
	if r.OK || !r.PendingRepair || !r.Compensated || !r.Verified {
		t.Fatal(r)
	}
	if next, err := os.Stat(path); err != nil || !os.SameFile(before, next) {
		t.Fatalf("旧操作仍待恢复: %v", err)
	}
	delete(k.upsertErr, hnc08Up)
	if r := tryNativeRuleSetEx(dir, hnc08MAC, "20", "5"); !r.OK || !r.Verified || r.PendingRepair {
		t.Fatal(r)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("重试成功后仍有恢复记录: %v", err)
	}
}
