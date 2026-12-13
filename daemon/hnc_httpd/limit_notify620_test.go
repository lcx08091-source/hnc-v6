//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"testing"
)

// 沿用真实动作、脚本及提交路径。TC、网卡枚举、iptables 由临时目录夹具隔离。
func TestLimitNotify620ScriptFailure(t *testing.T) {
	for _, mode := range []string{"set", "clear", "no-marker"} {
		t.Run(mode, func(t *testing.T) {
			dir, _ := limitScriptEnv(t)
			setLimitCaps(t, dir, true)
			writeFileT(t, filepath.Join(dir, "data", "app_limits.flat"), hnc08MAC+" bilibili 3\n")
			for _, file := range []string{"app_limit.dirty", "tc_restore_pending"} {
				if file == "tc_restore_pending" && mode != "no-marker" {
					continue
				}
				if err := os.Mkdir(filepath.Join(dir, "run", file), 0700); err != nil {
					t.Fatal(err)
				}
			}
			p := map[string]string{"mac": hnc08MAC, "rate_down": "12mbit", "rate_up": "4mbit"}
			var r actionResp
			wantDown, wantUp := "12", "4"
			if mode == "clear" {
				r = actionRuleClear(dir, p)
				wantDown, wantUp = "0", "0"
			} else {
				r = actionRuleSet(dir, p)
			}
			if down, up := hnc08Cfg(t, dir); down != wantDown || up != wantUp {
				t.Fatalf("意外覆盖已提交的设备目标 %s/%s %+v", down, up, r)
			}
			repair := actionStepPending
			if mode == "no-marker" {
				repair = actionStepFailed
			}
			if r.OK || r.Status != actionStatusPartial || r.Steps["app_limits"] != actionStepFailed || r.Steps["repair"] != repair || r.Steps["readback"] != actionStepVerified {
				t.Fatalf("未区分设备队列和应用队列的结果 %+v", r)
			}
			checkLimitScriptTicket(t, dir, true)
		})
	}
}

func TestLimitNotify620ReceiptScope(t *testing.T) {
	const line = "error: app_limits_notify=failed limit_repair_pending=1"
	for _, tc := range []struct {
		rc      int
		message string
	}{{124, line}, {1, "log\n" + line}, {1, line + " limit_rollback=verified"}, {1, line + "\n" + line}, {1, "error: prefix " + line}, {1, "error: app_limits_notify=failed"}, {0, line}} {
		r := limitScriptFailure(tc.rc, tc.message, nil)
		if r.OK || r.Steps["app_limits"] != "" || r.Steps["readback"] == actionStepVerified {
			t.Fatalf("误信 %d %q %+v", tc.rc, tc.message, r)
		}
	}
}

func TestLimitNotify620ManualBaseline(t *testing.T) {
	for _, mode := range []string{"notification", "config", "reconcile", "stale", "rollback", "other-error", "unknown", "not-reconciled"} {
		t.Run(mode, func(t *testing.T) {
			f := policyNight(t, true)
			f.tickExpect(at(28, 22, 0), 1, "临时规则")
			if f.rules[tMAC].DownKbit != 2000 || f.rules[tMAC].UpKbit != 1000 {
				t.Fatal(f.rules[tMAC])
			}
			// 此刻用户恰好手动选择与临时策略相同的值。仅读规则差异无法判断其意图。
			p := map[string]string{"mac": tMAC, "rate_down": "2mbit", "rate_up": "1000kbit"}
			r := actionResp{Error: "partial", Status: actionStatusPartial, Steps: map[string]string{"readback": actionStepVerified, "app_limits": actionStepFailed}}
			want := limitRule{DownKbit: 10000, UpKbit: 5000}
			switch mode {
			case "notification", "config", "reconcile":
				want = f.rules[tMAC]
				if mode == "config" {
					r.Steps = map[string]string{"config": actionStepVerified, "app_limits": actionStepFailed}
				}
				if mode == "reconcile" {
					r.Steps = map[string]string{"reconcile": actionStepVerified}
				}
			case "stale":
				p["rate_down"] = "9mbit"
			case "rollback":
				r.Steps = map[string]string{"rollback": actionStepCompensated}
			case "other-error":
				r.Steps = map[string]string{"readback": actionStepVerified}
			case "unknown":
				r.Steps["readback"] = actionStepUnknown
			case "not-reconciled":
				r.Steps = map[string]string{"reconcile": actionStepPending}
			}
			ret := f.c.manualResult("rule_set", p, r)
			if ret.OK || ret.Status != actionStatusPartial {
				t.Fatal("不能改变部分失败回执", ret)
			}
			f.newCtl()
			f.c.tick(at(29, 7, 5))
			if f.rules[tMAC] != want {
				t.Fatalf("重启且临时规则到期后 %+v，期望 %+v", f.rules[tMAC], want)
			}
		})
	}
}
