package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 取真实 TC 脚本和 JSON 写入路径，网络命令只访问 delayHTTPEnv 的临时文件。
// 丢弃当前事务，分别模拟进程死在写回前、写回后尚未清票两个位置。
func TestQueueJournal630Recovery(t *testing.T) {
	for _, op := range []string{"delay", "sqm"} {
		for _, phase := range []string{"before", "after"} {
			t.Run(op+"/"+phase, func(t *testing.T) {
				dir := delayHTTPEnv(t)
				for f, v := range map[string]string{
					"run/hnc_state":     "ACTIVE:wlan2",
					"data/rules.json":   `{"devices":{"` + delayTestMAC + `":{"mark_id":5,"ip":"192.168.43.5"}}}`,
					"data/devices.json": `{"` + delayTestMAC + `":{"online":true,"ip":"192.168.43.5","iface":"wlan2"}}`,
				} {
					writeFileT(t, filepath.Join(dir, f), v+"\n")
				}
				for _, f := range []string{"tc-wlan2.rate", "tc-wlan2.leaf", "tc-ifb0.rate", "tc-ifb0.leaf", "run/tc_class_owned_wlan2.5.5", "run/tc_class_owned_ifb0.6.5"} {
					if err := os.Remove(filepath.Join(dir, f)); err != nil {
						t.Fatal(err)
					}
				}
				body, err := os.ReadFile(filepath.Join("..", "..", "bin", "tc_restore_plan.sh"))
				if err != nil {
					t.Fatal(err)
				}
				writeStub(t, dir, "tc_restore_plan.sh", string(body))
				writeStub(t, dir, "iptables_manager.sh", `echo "$1 $3 $4" >> "$HNC_DIR/run/calls.log"`)
				d, r := startInteractiveDelayChange(dir, delayTestMAC)
				if d == nil || d.detectIface().Error != "" {
					t.Fatalf("初始代次不可用 %+v", r)
				}
				// 防火墙已经分配并恢复了 5 号槽位。不要使用真实防火墙。
				d.repairedMID = true
				fields := map[string]any{"sqm_enabled": true}
				queue := "cake"
				if op == "delay" {
					target := delayTarget{loss: 100}
					rc, out := d.apply(target, delayCommandSeconds)
					if mode, verified := delayReceipt(out); rc != 0 || mode != "full" || !verified {
						t.Fatalf("首次下发 rc=%d out=%q", rc, out)
					}
					fields, queue = d.delayFields(target, "full"), "loss 100%"
				} else if r = d.applySQM(true); !r.OK || r.Status != actionStatusVerified {
					t.Fatalf("首次下发 %+v", r)
				}
				committed := phase == "after"
				if committed {
					if err := d.writeFields(fields); err != nil {
						t.Fatal(err)
					}
				}
				if got := delayRead(t, dir, "run/tc_limit_repair_5"); got != delayTestMAC+" 5" {
					t.Fatalf("遗留槽位没有登记 %q", got)
				}
				if next, r := startInteractiveDelayChange(dir, delayTestMAC); next != nil || r.Error != "tc_busy" {
					t.Fatalf("其他事务误用在途编号 %+v", r)
				}
				for _, dev := range []string{"wlan2", "ifb0"} {
					if !strings.Contains(delayRead(t, dir, "tc-"+dev+".leaf"), queue) {
						t.Fatalf("未触发 %s 的写入", dev)
					}
				}
				rc, out := runBin(dir, "tc_manager.sh", "restore", "wlan2")
				if rc != 0 || !strings.Contains(out, "RESTORE_VERIFY=verified") {
					t.Fatalf("恢复失败 rc=%d %s", rc, out)
				}
				if _, err := os.Lstat(limitRepairPath(dir, 5)); !os.IsNotExist(err) {
					t.Fatalf("核验后仍有票据 %v", err)
				}
				for _, dev := range []string{"wlan2", "ifb0"} {
					leaf, _ := os.ReadFile(filepath.Join(dir, "tc-"+dev+".leaf"))
					filters, _ := os.ReadFile(filepath.Join(dir, "tc-"+dev+".filters"))
					if strings.Contains(string(leaf), queue) != committed ||
						strings.Contains(string(filters), "flowid 1:5") != committed ||
						strings.Contains(string(filters), "classid 1:5") != committed {
						t.Errorf("恢复与配置不符 %s leaf=%q filters=%q", dev, leaf, filters)
					}
				}
				if strings.Contains(aqCalls(t, dir), "unmark "+delayTestMAC+" 5") == committed {
					t.Fatalf("标记处置错误 %q", aqCalls(t, dir))
				}
			})
		}
	}
}

// 首次分配和复用旧裸编号都要在进入命令前登记。原子替换同内容票据，
// 分别验证脚本执行、策略落盘和错误补偿三个阶段不能误删下一代记录。
func TestQueueJournal630Lifecycle(t *testing.T) {
	for _, op := range []string{"delay", "sqm"} {
		for _, fault := range []string{"commit", "reused", "abort", "reused_abort", "swap_tc", "swap_commit", "swap_remove", "missing_write"} {
			t.Run(op+"/"+fault, func(t *testing.T) {
				t.Setenv("HNC_SYS_NET", t.TempDir())
				dir := delayTestEnv(t, `"limit_enabled":false`, `
ticket="$HNC_DIR/run/tc_limit_repair_5"
[ "$(cat "$ticket")" = "`+delayTestMAC+` 5" ] && [ -f "$HNC_DIR/run/tc_action.lock/owner" ] || exit 77
echo registered >> "$HNC_DIR/run/calls.log"
case "`+fault+`:$1" in
    swap_tc:*|swap_remove:remove) mv "$ticket" "$ticket.old" && cp "$ticket.old" "$ticket" || exit 77 ;;
esac
case "$1:$4" in
    set_delay:0) echo DELAY_APPLY_MODE=none; echo DELAY_VERIFY=verified ;;
    set_delay:*) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
    set_sqm:on) echo SQM_APPLY_MODE=on; echo SQM_QDISC=fq; echo SQM_QDISC_UP=fq ;;
    set_sqm:off) echo SQM_APPLY_MODE=off ;;
    remove:*) echo LIMIT_VERIFY=verified ;;
    *) exit 77 ;;
esac`)
				reused := strings.HasPrefix(fault, "reused")
				if !reused {
					writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"`+delayTestMAC+`":{"limit_enabled":false}}}`)
					writeStub(t, dir, "apply_device_rule.sh", `[ "$1:$3" = "alloc_mid:--new-only" ] || exit 77
echo '{"devices":{"`+delayTestMAC+`":{"mark_id":5,"limit_enabled":false}}}' > "$HNC_DIR/data/rules.json"
echo 5`)
				}
				for _, name := range []string{"hnc_json", "json_guard.sh", "json_set_batch.sh"} {
					b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
					if err != nil {
						t.Fatal(err)
					}
					if name == "json_set_batch.sh" {
						name += ".real"
					}
					writeStub(t, dir, name, string(b))
				}
				writeStub(t, dir, "json_set_batch.sh", `
ticket="$HNC_DIR/run/tc_limit_repair_5"
if [ "$1" = device ]; then
    [ -f "$ticket" ] || exit 77
    case "`+fault+`" in
        abort|reused_abort|swap_remove) exit 75 ;;
        missing_write) exit 0 ;;
    esac
else
    [ ! -e "$ticket" ] || exit 77
fi
sh "$HNC_DIR/bin/json_set_batch.sh.real" "$@" || exit 75
if [ "`+fault+`" = swap_commit ]; then mv "$ticket" "$ticket.old" && cp "$ticket.old" "$ticket" || exit 77; fi`)
				var r actionResp
				if op == "delay" {
					r = actionDelaySet(dir, map[string]string{"mac": delayTestMAC, "delay_ms": "1", "jitter_ms": "0", "loss_pct": "0.5"})
				} else {
					r = actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
				}
				log := aqCalls(t, dir)
				dm, ok, err := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
				if !ok || err != nil || !strings.Contains(log, "registered") {
					t.Fatalf("下发前没有持锁登记 %+v %q %v", r, log, err)
				}
				active := anyToRuleBool(dm[op+"_enabled"])
				mid := anyToRuleInt(dm["mark_id"])
				ticket, err := os.ReadFile(limitRepairPath(dir, 5))
				switch fault {
				case "commit", "reused":
					if !r.OK || r.Status != actionStatusVerified || !active || mid != 5 || !os.IsNotExist(err) {
						t.Fatalf("正常提交 %+v dm=%v ticket=%q log=%q", r, dm, ticket, log)
					}
				case "abort", "reused_abort":
					if r.OK || r.stepState("rollback") != actionStepCompensated || active || (mid == 5) != reused || !os.IsNotExist(err) {
						t.Fatalf("补偿错误 %+v dm=%v ticket=%q log=%q", r, dm, ticket, log)
					}
				default:
					if r.OK || r.Status != actionStatusPartial || r.stepState("repair") != actionStepPending ||
						mid != 5 || active != (fault == "swap_commit") || string(ticket) != delayTestMAC+" 5\n" || strings.Contains(log, "iptables unmark") ||
						(fault != "swap_remove" && strings.Contains(log, "tc remove")) {
						t.Fatalf("归属不明时误清票或误回滚 %+v dm=%v ticket=%q log=%q", r, dm, ticket, log)
					}
				}
			})
		}
	}
}
