package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 使用临时规则和替身命令。仅验证错误后的队列恢复请求，内核效果另验。
func TestQueueRepair620Receipt(t *testing.T) {
	for _, scenario := range []string{"remove_timeout", "remove_unverified", "no_remove_time", "unmark_failed", "new_missing_receipt", "reused_missing_receipt", "writeback_failed", "active_limit", "app_other_link", "app_new_owner", "foreign_ticket", "lock_unavailable", "blacklisted"} {
		t.Run(scenario, func(t *testing.T) {
			tc := "echo LIMIT_VERIFY=verified"
			switch scenario {
			case "remove_timeout":
				tc = "exit 124"
			case "remove_unverified":
				tc = "exit 0"
			}
			fields := `"limit_enabled":false`
			if scenario == "active_limit" {
				fields = `"limit_enabled":true,"down_mbps":2`
			}
			dir := delayTestEnv(t, fields, tc)
			writeStub(t, dir, "iptables_manager.sh", `echo "iptables $*" >> "$HNC_DIR/run/calls.log"; exit 1`)
			if scenario == "writeback_failed" {
				writeStub(t, dir, "iptables_manager.sh", "exit 0")
				writeStub(t, dir, "json_set_batch.sh", "exit 1")
			}
			d, r := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			d.iface, d.newMID = "wlan2", true
			ticket := filepath.Join(dir, "run", "tc_limit_repair_5")
			marker := filepath.Join(dir, "run", "tc_delay_5")
			wantState := actionStepPending
			owner := delayTestMAC + " 5\n"
			skip := func() { wantState = actionStepSkipped; owner = "" }
			switch scenario {
			case "no_remove_time":
				d.commandDeadline = time.Now().Add(time.Second)
			case "active_limit", "writeback_failed":
				skip()
			case "reused_missing_receipt":
				d.newMID = false
				d.repairedMID = true
			case "blacklisted":
				writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+delayTestMAC+`":{"mark_id":5,"limit_enabled":false}},"blacklist":["`+delayTestMAC+`"]}`)
				rulesStore.Invalidate(dir)
				skip()
			case "app_other_link", "app_new_owner":
				writeFileT(t, filepath.Join(dir, "run", "app_qos.pending"), "ap0 5\n")
				writeFileT(t, marker, "owner\n")
				skip()
				if scenario == "app_new_owner" {
					d.newMID = false
				}
			case "foreign_ticket":
				owner = "02:00:00:aa:bb:cc 5\n"
				writeFileT(t, ticket, owner)
				wantState = actionStepFailed
			case "lock_unavailable":
				writeFileT(t, filepath.Join(dir, "run", "tc_action.lock"), "do not replace\n")
				wantState = actionStepFailed
				owner = ""
			}
			switch scenario {
			case "new_missing_receipt", "reused_missing_receipt", "app_other_link", "app_new_owner", "active_limit", "foreign_ticket", "lock_unavailable", "blacklisted":
				r = d.failTC("netem apply failed", 14, "未核验")
			default:
				r = d.releaseNew(actionResp{Error: "netem apply failed"}, true)
			}
			t.Logf("response=%+v calls=%q", r, aqCalls(t, dir))
			b, e := os.ReadFile(ticket)
			if (owner != "" && (e != nil || string(b) != owner)) || (owner == "" && !os.IsNotExist(e)) {
				t.Errorf("恢复记录=%q err=%v want=%q", b, e, owner)
			}
			if r.OK || r.Status != actionStatusPartial || r.stepState("rollback") != actionStepFailed || r.stepState("repair") != actionStepPending || r.stepState("slot_repair") != wantState {
				t.Errorf("必须分开报告逐设备和全局待办 %+v, want slot=%q", r, wantState)
			}
			if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
				t.Fatal("没有通知重放", err)
			}
			if strings.HasPrefix(scenario, "app_") {
				if v, err := os.ReadFile(marker); err != nil || string(v) != "owner\n" {
					t.Fatalf("覆盖接管者标记 %q %v", v, err)
				}
			} else if scenario != "active_limit" {
				if _, err := os.Lstat(marker); !os.IsNotExist(err) {
					t.Errorf("不能为无旧弱网目标的设备编造清除回执: %v", err)
				}
			}
		})
	}
}

func TestQueueRepair620BeforeMutation(t *testing.T) {
	for _, action := range []string{"delay_set", "delay_clear", "rule_sqm", "ticket_during_remove", "ticket_before_dispatch", "ticket_before_store", "new_application", "retry"} {
		t.Run(action, func(t *testing.T) {
			fields := `"limit_enabled":false`
			if action == "delay_clear" {
				fields = `"delay_enabled":true,"delay_ms":40`
			}
			dir := delayTestEnv(t, fields, "exit 77")
			ticket := filepath.Join(dir, "run", "tc_limit_repair_5")
			d, r := startInteractiveDelayChange(dir, delayTestMAC)
			if d == nil {
				t.Fatal(r)
			}
			d.iface = "wlan2"
			record := delayTestMAC + " 5\n"
			writeFileT(t, ticket, record)
			switch action {
			case "new_application":
				if err := os.Remove(ticket); err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(dir, "run", "app_qos.pending"), "ap0 5\n")
				if rc, out := d.runTC("remove"); rc != 13 || !d.releaseUncertain || aqCalls(t, dir) != "" {
					t.Fatalf("接管后派发移除命令 rc=%d out=%s calls=%q", rc, out, aqCalls(t, dir))
				}
				return
			case "ticket_during_remove":
				if err := d.iptables("unmark"); err == nil || d.unmarked {
					t.Fatal("修复记录出现后仍然撤标", err)
				}
			case "ticket_before_dispatch":
				if rc, out := d.runTC("remove"); rc == 0 {
					t.Fatalf("修复记录出现后仍能删除 %s", out)
				}
			case "ticket_before_store":
				d.unmarked = true
				if err := d.writeFields(map[string]any{"mark_id": 0}); err == nil {
					t.Fatal("修复记录出现后允许清号")
				}
			case "retry":
				if err := os.Remove(ticket); err != nil {
					t.Fatal(err)
				}
				d, r = startInteractiveDelayChange(dir, delayTestMAC)
				if d == nil || d.mid != 5 || d.newMID {
					t.Fatalf("恢复完成后必须允许旧编号重试 %+v %+v", d, r)
				}
				return
			default:
				p := delayParams(delayTestMAC)
				p["enabled"] = "true"
				r = dispatchAction(&server{hncDir: dir}, action, p, true)
				if r.OK || r.Error != "tc_busy" || actionHTTPStatus(r) != 409 || r.stepState("slot_repair") != actionStepPending {
					t.Errorf("未报告仍在恢复的编号 %+v", r)
				}
			}
			if b, err := os.ReadFile(ticket); err != nil || string(b) != record || aqCalls(t, dir) != "" {
				t.Fatalf("原票被覆盖或命令意外执行 %q %v %q", b, err, aqCalls(t, dir))
			}
			if dm, ok, e := rulesStore.limitDeviceAndSlot(dir, delayTestMAC); e != nil || !ok || anyToRuleInt(dm["mark_id"]) != 5 {
				t.Fatalf("意外释放编号 %v %v", dm, e)
			}
		})
	}
}
