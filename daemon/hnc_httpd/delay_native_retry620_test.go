//go:build linux || android

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 在真实规则事务写盘后中断，丢弃首次请求。仅验证允许下发队列之前的
// 原生恢复步骤。设备、接口与双栈表均为夹具，不提供任何回退脚本。
func TestDelayRetry620NativeInterruptedMark(t *testing.T) {
	for _, op := range []struct {
		name   string
		budget int
	}{{"delay", delayClearSeconds}, {"sqm", delayCommandSeconds}} {
		for _, kind := range []string{"accept", "silent", "handoff"} {
			t.Run(op.name+"/"+kind, func(t *testing.T) {
				dir, w := deviceTableLab(t)
				writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"version":1,"devices":{"`+hnc01MAC+`":{"ip":"192.168.43.55"}},"blacklist":[],"whitelist":[]}`)
				writeFileT(t, filepath.Join(dir, "data", "devices.json"), `{"`+hnc01MAC+`":{"ip":"192.168.43.55","online":true,"iface":"wlan2"}}`)
				first, r := startInteractiveDelayChange(dir, hnc01MAC)
				if !useNativeDataplane(dir) || first == nil || first.mid != 0 {
					t.Fatalf("原生首次分配准备失败 %+v", r)
				}
				mid, err := first.claimFirstMark()
				if err != nil || mid != 6 {
					t.Fatalf("首次编号写盘失败 mid=%d err=%v", mid, err)
				}
				rulesStore.Invalidate(dir)
				d, r := startInteractiveDelayChange(dir, hnc01MAC)
				if d == nil || d.mid != mid {
					t.Fatalf("新请求未读到已分配的编号 %+v", r)
				}
				// 固定临时目录中的热点代次，跳过宿主网卡查询。
				d.iface, d.stateIface = "wlan2", "wlan2"
				d.stateFile, err = os.Stat(filepath.Join(dir, "run", "hnc_state"))
				if err != nil {
					t.Fatal(err)
				}
				d.refreshIP()
				switch kind {
				case "silent":
					w.mode = "silent"
				case "handoff":
					// 写入 IPv4 表后另一个请求开启应用优先级。
					switched := false
					nativePipeRestoreExecFn = func(bin string, args []string, payload []byte, timeout time.Duration) error {
						if err := w.apply(bin, args, payload, timeout); err != nil {
							return err
						}
						if !switched && strings.Contains(w.tables["iptables mangle"], hnc01MAC) {
							switched = true
							return rulesStore.SetDeviceField(dir, hnc01MAC, "app_qos", true)
						}
						return nil
					}
				}
				r = d.allocate(op.budget)
				waitFirewallCompensationIdle()
				dm, ok, err := rulesStore.limitDeviceAndSlot(dir, hnc01MAC)
				if err != nil || !ok || anyToRuleInt(dm["mark_id"]) != mid || d.newMID || d.mid != mid {
					t.Fatalf("旧编号不能删除、重分配或成为本次回滚对象 %+v rule=%+v err=%v", r, dm, err)
				}
				switch kind {
				case "accept":
					v4, v6 := w.tables["iptables mangle"], w.tables["ip6tables mangle"]
					const mark = " -j MARK --set-xmark 0x00860000/0x00ff0000"
					if r.Error != "" || !strings.Contains(v4, hnc01MAC) || !strings.Contains(v4, "-d 192.168.43.55/32"+mark) || !strings.Contains(v6, "-d 2001:db8::5/128"+mark) {
						t.Fatalf("未恢复同一编号的双栈打标 %+v v4=%q v6=%q", r, v4, v6)
					}
				case "silent":
					pending, err := os.ReadFile(filepath.Join(dir, "run", "tc_restore_pending"))
					if r.Error == "" || r.Status != actionStatusPartial || !strings.Contains(strings.Join(w.calls, "\n"), "iptables restore") || err != nil || strings.TrimSpace(string(pending)) != "limit" {
						t.Fatalf("写入回执成功但实际表未变，须停止并保留待恢复状态 %+v calls=%v pending=%q err=%v", r, w.calls, pending, err)
					}
				case "handoff":
					if r.Error == "" || !anyToRuleBool(dm["app_qos"]) {
						t.Fatalf("接管后应保留应用策略并停止队列操作 %+v rule=%+v", r, dm)
					}
				}
			})
		}
	}
}
