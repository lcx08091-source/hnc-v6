package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 兼容模式首次分配在编号写盘后丢失回执。用真实规则存储和配置脚本，
// 外部队列和打标仅记录顺序并返回已知的成功、故障或并发接管结果。
func TestDelayRetry620ReconcilesInterruptedMark(t *testing.T) {
	for _, op := range []string{"delay", "sqm"} {
		for _, kind := range []string{"reject", "handoff", "accept"} {
			t.Run(op+"/"+kind, func(t *testing.T) {
				dir := delayHTTPEnv(t)
				file := filepath.Join(dir, "data", "rules.json")
				writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
				writeFileT(t, file, `{"version":1,"devices":{"`+delayTestMAC+`":{"ip":"192.168.43.5"}},"blacklist":[],"whitelist":[]}`)
				for _, name := range []string{"hnc_json", "json_set.sh", "json_set_batch.sh"} {
					b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
					if err != nil {
						t.Fatal(err)
					}
					writeStub(t, dir, name, string(b))
				}
				writeStub(t, dir, "apply_device_rule.sh", `[ "$1" = alloc_mid ] && [ "$3" = "--new-only" ] || exit 77
sh "$HNC_DIR/bin/json_set.sh" device "$2" mark_id 6 >/dev/null || exit 75
exit 124
`)
				writeStub(t, dir, "iptables_manager.sh", `echo "$1 $3 $4" >> "$HNC_DIR/run/calls.log"
[ "$1" = mark ] && [ "$4" = 6 ] || exit 77
case "`+kind+`" in
 reject) exit 75 ;;
 handoff) sh "$HNC_DIR/bin/json_set.sh" device "$3" app_qos true >/dev/null || exit 1 ;;
esac
exit 0
`)
				writeStub(t, dir, "tc_manager.sh", `echo "tc $1" >> "$HNC_DIR/run/calls.log"
case "$1" in
 set_sqm) echo SQM_APPLY_MODE=on; echo SQM_QDISC=fq; echo SQM_QDISC_UP=fq ;;
 set_delay) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
 *) exit 77 ;;
esac
`)
				issue := func() actionResp {
					if op == "delay" {
						return actionDelaySet(dir, delayParams(delayTestMAC))
					}
					return actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
				}
				if r := issue(); r.OK || r.Status != actionStatusPartial || r.Error != "mid assign failed" || aqCalls(t, dir) != "" {
					t.Fatalf("首次中断应保留编号并停止 %+v calls=%q", r, aqCalls(t, dir))
				}
				r := issue()
				calls := aqCalls(t, dir)
				dm, ok, err := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
				if err != nil || !ok || anyToRuleInt(dm["mark_id"]) != 6 {
					t.Fatalf("不可释放首次请求留下的编号 %+v %+v %v", r, dm, err)
				}
				want := "mark " + delayTestMAC + " 6\n"
				if kind == "accept" {
					if !r.OK || !strings.HasPrefix(calls, want+"tc set_"+op+"\n") || !anyToRuleBool(dm[op+"_enabled"]) {
						t.Fatalf("重试没有先恢复打标再下发 %+v calls=%q rule=%+v", r, calls, dm)
					}
				} else {
					if r.OK || calls != want || anyToRuleBool(dm["sqm_enabled"]) || anyToRuleBool(dm["delay_enabled"]) {
						t.Fatalf("打标未确认或归属已变，不应发队列命令 %+v calls=%q", r, calls)
					}
					if kind == "handoff" && !anyToRuleBool(dm["app_qos"]) {
						t.Fatal("覆盖了接管者的策略")
					}
					if kind == "reject" && r.Status != actionStatusPartial {
						t.Fatal("未明确提示打标待恢复", r)
					}
				}
			})
		}
	}
}

func TestDelayRetry620BudgetBeforeRepair(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":false`, "exit 75")
	writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
	d, r := startInteractiveDelayChange(dir, delayTestMAC)
	if d == nil || d.mid == 0 {
		t.Fatal(r)
	}
	d.commandDeadline = time.Now().Add(46 * time.Second)
	if r := d.allocate(delayClearSeconds); r.Error != "tc_busy" || d.newMID || aqCalls(t, dir) != "" {
		t.Fatal("预算不足时不能开始修复既有编号", r)
	}
}

func TestDelayRetry620MarkBudget(t *testing.T) {
	d := delayChange{}
	if seconds := d.markBudget(delayAllocateSeconds, delayClearSeconds); seconds != execTimeoutSec {
		t.Errorf("后台预算被扩大到 %ds", seconds)
	}
	d.commandDeadline = time.Now().Add(96 * time.Second)
	if first, release := d.markBudget(delayAllocateSeconds, delayClearSeconds), d.markBudget(delayMarkSeconds, 0); first != 30 || release != 24 {
		t.Errorf("新分配、释放上限 = %d, %d", first, release)
	}
	d.commandDeadline = time.Now().Add(60 * time.Second)
	if seconds := d.markBudget(delayAllocateSeconds, delayClearSeconds); seconds < 19 || seconds > 21 {
		t.Errorf("剩 60 秒应保留清理队列和回收子进程的时间，得到 %ds", seconds)
	}
	d.commandDeadline = time.Now().Add(48 * time.Second)
	if seconds := d.markBudget(delayAllocateSeconds, delayClearSeconds); seconds != 0 {
		t.Errorf("不足以执行首次分配时应拒绝，得到 %ds", seconds)
	}
}
