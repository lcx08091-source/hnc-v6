package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 在临时命令返回之前让另一项应用策略接手设备类。rules.json 的编号、
// 热点代次都不变，单查主配置看不出应用持有者。无真实网络命令。
func TestQueueReleaseGuard620(t *testing.T) {
	for _, op := range []string{"delay_clear", "sqm_off", "new_delay", "new_sqm"} {
		fresh := strings.HasPrefix(op, "new_")
		for _, where := range []string{"during_remove", "other_iface", "unreadable", "before_remove", "other_slot"} {
			if !fresh && where == "before_remove" {
				continue
			}
			t.Run(op+"/"+where, func(t *testing.T) {
				payload := "wlan2 5"
				switch where {
				case "other_slot":
					payload = "wlan2 7"
				case "other_iface":
					payload = "wlan3 5"
				case "unreadable":
					payload = "wlan2 bad"
				}
				fields := `"limit_enabled":false`
				if op == "delay_clear" {
					fields = `"delay_enabled":true,"delay_ms":20`
				}
				if op == "sqm_off" {
					fields = `"sqm_enabled":true`
				}
				dir := delayTestEnv(t, fields, `claim() {
    echo "`+payload+`" > "$HNC_DIR/run/app_qos.pending" || exit 71
    if [ "`+where+`" != other_slot ]; then echo owner > "$HNC_DIR/run/tc_delay_5" || exit 72; fi
}
case "$1:$4" in
    set_sqm:off) echo SQM_APPLY_MODE=off ;;
    set_delay:*|set_sqm:on)
        if [ "`+where+`" = before_remove ]; then claim; fi
        exit 124 ;;
    remove:*) claim; echo LIMIT_VERIFY=verified ;;
    *) exit 77 ;;
esac`)
				rules := filepath.Join(dir, "data", "rules.json")
				if fresh {
					writeFileT(t, rules, `{"devices":{"`+delayTestMAC+`":{"limit_enabled":false}}}`)
					writeStub(t, dir, "apply_device_rule.sh", `
[ "$1:$2:$3" = "alloc_mid:`+delayTestMAC+`:--new-only" ] || exit 77
echo '{"devices":{"`+delayTestMAC+`":{"limit_enabled":false,"mark_id":5}}}' > "$HNC_DIR/data/next" &&
    mv "$HNC_DIR/data/next" "$HNC_DIR/data/rules.json" || exit 71
echo 5
`)
				}
				for _, name := range []string{"hnc_json", "json_guard.sh", "json_set_batch.sh"} {
					b, e := os.ReadFile(filepath.Join("..", "..", "bin", name))
					if e != nil {
						t.Fatal(e)
					}
					writeStub(t, dir, name, string(b))
				}
				var r actionResp
				switch op {
				case "new_delay":
					r = actionDelaySet(dir, delayParams(delayTestMAC))
				case "delay_clear":
					r = actionDelayClear(dir, map[string]string{"mac": delayTestMAC})
				default:
					enabled := "false"
					if fresh {
						enabled = "true"
					}
					r = actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": enabled})
				}
				log := aqCalls(t, dir)
				t.Logf("result=%+v calls=%q", r, log)
				root, e := readControlRules(dir, nil)
				if e != nil {
					t.Fatal(e)
				}
				dm, _, e := inspectDeviceSlots(root, delayTestMAC)
				if e != nil || dm == nil {
					t.Fatal(e)
				}
				if b, e := os.ReadFile(filepath.Join(dir, "run", "app_qos.pending")); e != nil || string(b) != payload+"\n" {
					t.Fatalf("应用持有记录被改写 %q %v", b, e)
				}
				repair, err := os.ReadFile(filepath.Join(dir, "run", "tc_restore_pending"))
				if where == "other_slot" {
					if r.OK == fresh || (fresh && r.stepState("rollback") != actionStepCompensated) ||
						anyToRuleInt(dm["mark_id"]) != 0 || !os.IsNotExist(err) || strings.Count(log, "iptables unmark ") != 1 {
						t.Fatalf("无关应用占用导致错误拦截或虚假恢复 %+v %v", dm, err)
					}
					return
				}
				wantRemove, stage := 1, "unmark"
				if where == "before_remove" {
					wantRemove, stage = 0, "remove"
				}
				if r.OK || r.Status != actionStatusPartial || r.stepState("rollback") != actionStepFailed ||
					r.stepState("repair") != actionStepPending || r.stepState(stage) != actionStepSkipped ||
					strings.Count(log, "tc remove ") != wantRemove || strings.Contains(log, "iptables ") ||
					strings.Count(log, "tc set_delay ")+strings.Count(log, "tc set_sqm ") > 1 ||
					anyToRuleInt(dm["mark_id"]) != 5 || anyToRuleBool(dm["delay_enabled"]) != (op == "delay_clear") ||
					anyToRuleBool(dm["sqm_enabled"]) != (op == "sqm_off") || err != nil || string(repair) != "limit\n" {
					t.Errorf("接管后不得撤标、重放或释放编号，需全局待修复 rules=%v repair=%q %v", dm, repair, err)
				}
				if b, e := os.ReadFile(filepath.Join(dir, "run", "tc_delay_5")); e != nil || string(b) != "owner\n" {
					t.Errorf("覆盖了接管者的标记 %q %v", b, e)
				}
			})
		}
	}
}

// 只建模首次分配已成功、主命令失败后的状态。区分未启动、命令失败、
// 命令称成功却无读回凭据，不用测试时间的长短推测命令是否执行。
func TestQueueReleaseFailure620(t *testing.T) {
	for _, test := range []struct{ name, stage, state string }{
		{"remove_no_time", "remove", actionStepSkipped},
		{"remove_failed", "remove", actionStepFailed},
		{"remove_no_proof", "remove", actionStepFailed},
		{"repair_failed", "remove", actionStepFailed},
		{"unmark_no_time", "unmark", actionStepSkipped},
		{"unmark_failed", "unmark", actionStepFailed},
		{"release_missing", "release", actionStepSkipped},
		{"release_failed", "release", actionStepFailed},
		{"release_no_commit", "release", actionStepFailed},
	} {
		t.Run(test.name, func(t *testing.T) {
			tc := "echo LIMIT_VERIFY=verified"
			if test.name == "remove_failed" || test.name == "repair_failed" {
				tc = "exit 1"
			}
			if test.name == "remove_no_proof" {
				tc = "exit 0"
			}
			dir := delayTestEnv(t, `"limit_enabled":false`, tc)
			for _, name := range []string{"hnc_json", "json_guard.sh"} {
				b, e := os.ReadFile(filepath.Join("..", "..", "bin", name))
				if e != nil {
					t.Fatal(e)
				}
				writeStub(t, dir, name, string(b))
			}
			if test.name == "unmark_failed" {
				writeStub(t, dir, "iptables_manager.sh", `echo "iptables $*" >> "$HNC_DIR/run/calls.log"; exit 1`)
			}
			if test.name == "release_failed" {
				writeStub(t, dir, "json_set_batch.sh", `echo "save $*" >> "$HNC_DIR/run/calls.log"; exit 1`)
			}
			if test.name == "release_missing" {
				// 撤标前依赖齐全。进入命令后才撤走提交脚本，独立验证写回未启动。
				writeStub(t, dir, "iptables_manager.sh", `[ "$1" = unmark ] || exit 77
echo "iptables $*" >> "$HNC_DIR/run/calls.log"
rm "$HNC_DIR/bin/json_set_batch.sh"`)
			}
			if test.name == "repair_failed" {
				if err := os.Mkdir(filepath.Join(dir, "run", "tc_restore_pending"), 0700); err != nil {
					t.Fatal(err)
				}
			}
			d, r := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			d.iface, d.newMID = "wlan2", true
			if strings.HasSuffix(test.name, "no_time") {
				d.commandDeadline = time.Now().Add(time.Second)
			}
			r = d.releaseNew(actionResp{Error: "netem apply failed", Detail: "timeout after 35s"}, test.name != "unmark_no_time")
			log := aqCalls(t, dir)
			t.Logf("result=%+v calls=%q", r, log)
			pending, e := os.ReadFile(filepath.Join(dir, "run", "tc_restore_pending"))
			if test.name == "repair_failed" {
				if r.OK || r.Status != actionStatusPartial || r.stepState("repair") != actionStepFailed ||
					r.stepState("rollback") != actionStepFailed || r.stepState("remove") != actionStepFailed || e == nil ||
					log != "tc remove wlan2 5\n" {
					t.Fatalf("未落盘的修复标识不得报告为待同步 %+v %v", r, e)
				}
				return
			}
			if r.OK || r.Error != "netem apply failed" || !strings.Contains(r.Detail, "timeout after 35s") ||
				r.Status != actionStatusPartial || r.stepState("rollback") != actionStepFailed ||
				r.stepState("repair") != actionStepPending || r.stepState(test.stage) != test.state ||
				e != nil || string(pending) != "limit\n" {
				t.Fatalf("未能标出失败步骤，待恢复=%q %v", pending, e)
			}
			calls := func(key string) int { return strings.Count(log, key) }
			if (test.state == actionStepSkipped && test.stage != "release" && log != "") ||
				(test.stage == "release" && test.state == actionStepSkipped && calls("save ") != 0) ||
				(test.stage == "remove" && calls("iptables ") != 0) ||
				(test.stage != "release" && calls("save ") != 0) ||
				(test.stage == "release" && calls("iptables unmark ") != 1) ||
				(test.stage == "release" && test.state == actionStepFailed && calls("save release-device ") != 1) {
				t.Fatal("错误地派发或重试后续写操作")
			}
		})
	}
}
