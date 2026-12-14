//go:build linux || android

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// 设备打标和 offload 提示面向全局，设备类与应用重算按下游归属。
// 真实生成 IPv4/IPv6 打标规则，提交给内存替身，hnc_ipc 只写临时日志。
func TestNativeCrossMark620(t *testing.T) {
	for _, mode := range []string{"pending", "qos", "devs", "tree", "local", "other_slot", "retired", "both", "both_ticket", "rollback", "retry", "set"} {
		t.Run(mode, func(t *testing.T) {
			k, dir, minor := hnc08Env(t)
			run := func(name string) string { return filepath.Join(dir, "run", name) }
			owner, body := "app_qos.pending", "wlan3 9\n"
			switch mode {
			case "qos":
				owner = "app_qos.state"
			case "devs":
				owner = "app_limits.devs"
			case "tree":
				owner, body = "app_limits.tree", "DEV wlan3 9 9 -\nAPP wlan3 1:9 1:9001\n"
			case "retired":
				owner, body = "app_limits.tree", "DEV wlan3 9 9 -\n"
			case "local":
				body = hnc08Iface + " 9\n"
			case "other_slot":
				body = "wlan3 8\n"
			case "rollback":
				k.delErr[hnc08Up] = errors.New("simulated IFB delete failure")
			}
			writeFileT(t, run(owner), body)
			ticket := limitRepairPath(dir, 9)
			if mode == "retry" || mode == "both_ticket" {
				writeFileT(t, ticket, hnc08MAC+" 9\n")
			}
			dual := mode == "both" || mode == "both_ticket"
			if dual {
				k.idx["wlan3"] = 13
				k.put(13, minor, hnc08Bps(t, "10"))
				for name, value := range map[string]string{"tc_class_owned_wlan3.13.9": "9", "tc_ifindex_wlan3": "13", "tc_root_owned_wlan3": "wlan3"} {
					writeFileT(t, run(name), value+"\n")
				}
			}
			var marks []bool
			nlPipeFirewallOnlyFn = func(dir, iface, mac, ip string, mid int, keep, block bool) error {
				root, err := rulesStore.ReadAll(dir)
				if err != nil {
					return err
				}
				m, b, err := desiredFirewallDevices(dir, root, map[string]string{mac: ip}, mac, mid, keep, block)
				if err != nil {
					return err
				}
				v4, v6 := renderDeviceFirewall(dir, m, b, nil, false)
				target := []byte("--mac-source " + hnc08MAC + " -m mark ")
				have4, have6 := bytes.Contains(v4, target), bytes.Contains(v6, target)
				if have4 != have6 {
					t.Errorf("双栈打标不一致: %q %q", v4, v6)
				}
				marks = append(marks, have4)
				return nil
			}
			writeStub(t, dir, "hnc_ipc", "#!/bin/sh\necho \"$*\" >> \"$HNC_DIR/run/ipc.log\"\n")
			trace := hnc08Script(t, dir, 77)
			var r limitNativeResult
			if dual {
				a := actionRuleClear(dir, map[string]string{"mac": hnc08MAC})
				ipc := hnc08ScriptCalls(run("ipc.log"))
				other, ok := k.rate(13, minor)
				calls := hnc08ScriptCalls(trace)
				if a.OK || len(marks) != 0 || ipc != "" || len(k.upserts)+len(k.deletes) > 0 || !ok || other != hnc08Bps(t, "10") || (mode == "both_ticket" && (a.Error != "conflict" || calls != "")) || (mode == "both" && calls == "") {
					t.Fatalf("已建双口应完整交接或阻塞，不能单口下发 %+v fw=%v ipc=%q script=%q", a, marks, ipc, calls)
				}
				if mode == "both_ticket" {
					if raw, e := os.ReadFile(ticket); e != nil || string(raw) != hnc08MAC+" 9\n" {
						t.Fatalf("旧票丢失 %q %v", raw, e)
					}
				}
				return
			}
			if mode == "set" {
				r = tryNativeRuleSetEx(dir, hnc08MAC, "20", "5")
			} else {
				r = tryNativeRuleClearEx(dir, hnc08MAC)
			}
			ipc := hnc08ScriptCalls(run("ipc.log"))
			d, u := hnc08Cfg(t, dir)
			_, down := k.rate(hnc08Down, minor)
			_, up := k.rate(hnc08Up, minor)
			t.Logf("marks=%v ipc=%q queues=%t/%t rates=%s/%s result=%+v", marks, ipc, down, up, d, u, r)
			if raw, e := os.ReadFile(run(owner)); e != nil || string(raw) != body {
				t.Fatalf("改写应用记录 %q %v", raw, e)
			}
			if mode == "rollback" {
				if r.OK || !r.Compensated || !r.Verified || len(marks) != 2 || !marks[0] || !marks[1] || ipc != "" || !down || !up || d != "10" || u != "2" {
					t.Fatal("失败期间或补偿后丢失跨口标记或原速率")
				}
				return
			}
			keep := mode != "other_slot" && mode != "retired"
			wantIPC := ""
			if !keep {
				wantIPC = "OFFLOAD_NOTIFY_LIMIT " + hnc08MAC + " 0\n"
			}
			if mode == "set" {
				wantIPC = "OFFLOAD_NOTIFY_LIMIT " + hnc08MAC + " 1\n"
			}
			if !r.OK || !r.Verified || len(marks) != 1 || marks[0] != keep || ipc != wantIPC {
				t.Fatalf("全局打标或 offload 释放错误，需要保留=%t", keep)
			}
			if mode == "set" {
				if !down || !up || d != "20" || u != "5" {
					t.Fatal("设置限速未落地")
				}
				return
			}
			if d != "0" || u != "0" || up || down != (mode == "local") {
				t.Fatal("本口 HTB 类被其他下游的持有者错误影响")
			}
			if _, e := os.Lstat(ticket); !os.IsNotExist(e) {
				t.Fatal("已核验的活动限速撤销未完成交接", e)
			}
			_, dirty := os.Stat(run("app_limit.dirty"))
			if mode == "local" {
				if dirty != nil || r.Steps["app_limits"] != actionStepPending {
					t.Fatal("本口应用重算未通知", dirty)
				}
			} else if !os.IsNotExist(dirty) || r.Steps["app_limits"] != "" {
				t.Fatal("错误通知本口应用重算", dirty)
			}
		})
	}
}
