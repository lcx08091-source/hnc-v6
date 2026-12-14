package main

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 用目录锁和本地助手替身复现冷探测，不接触宿主机的网络规则。
func TestDelayColdProbe620(t *testing.T) {
	for _, busy := range []bool{false, true} {
		t.Run(map[bool]string{true: "occupied", false: "available"}[busy], func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":true,"down_mbps":2,"up_mbps":1`, `echo DELAY_APPLY_MODE=full
echo DELAY_VERIFY=verified`)
			writeStub(t, dir, "device_detect.sh", `[ "$1" = iface ] || exit 1
echo started >> "$HNC_DIR/run/probes"
sleep 11
echo wlan2
`)
			lock := filepath.Join(dir, "run", "tc_action.lock")
			owner := fmt.Sprintf("%d v6_sync %d\n", os.Getpid(), time.Now().Unix())
			if busy {
				if err := os.Mkdir(lock, 0700); err != nil {
					t.Fatal(err)
				}
				writeFileT(t, filepath.Join(lock, "owner"), owner)
			}
			start := time.Now()
			r := actionDelaySet(dir, delayParams(delayTestMAC))
			calls := aqCalls(t, dir)
			probes, err := os.ReadFile(filepath.Join(dir, "run", "probes"))
			t.Logf("time=%v HTTP=%d reply=%+v", time.Since(start), actionHTTPStatus(r), r)
			if busy {
				if r.OK || r.Error != "tc_busy" || r.Status != actionStatusFailed || actionHTTPStatus(r) != http.StatusConflict || calls != "" || !os.IsNotExist(err) {
					t.Fatalf("队列长时间被占用时不应启动探测或写入，calls=%q probe=%q %v", calls, probes, err)
				}
				if b, err := os.ReadFile(filepath.Join(lock, "owner")); err != nil || string(b) != owner {
					t.Fatal("改变了其他进程持有的锁", string(b), err)
				}
				return
			}
			if !r.OK || r.Status != actionStatusVerified || strings.Count(calls, "tc set_delay wlan2 ") != 1 || string(probes) != "started\n" || err != nil {
				t.Fatalf("冷探测成功后应只执行一次，calls=%q probe=%q %v", calls, probes, err)
			}
		})
	}
}

func TestDelayProbeLocks620(t *testing.T) {
	const detectWithoutLock = `[ ! -e "$HNC_DIR/run/tc_action.lock" ] || exit 76
[ ! -e "$HNC_DIR/run/lock/gate" ] || exit 77
echo wlan2
`
	const success = "echo DELAY_APPLY_MODE=full\necho DELAY_VERIFY=verified"
	t.Run("short", func(t *testing.T) {
		dir := delayTestEnv(t, `"limit_enabled":true`, success)
		writeStub(t, dir, "device_detect.sh", detectWithoutLock)
		release, err := acquireNativeDataplaneLock(dir, "test_owner")
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		timer := time.AfterFunc(150*time.Millisecond, release)
		defer timer.Stop()
		r := actionDelaySet(dir, delayParams(delayTestMAC))
		if !r.OK || r.Status != actionStatusVerified || strings.Count(aqCalls(t, dir), "tc set_delay ") != 1 {
			t.Fatalf("短暂占用后未正常写入 %+v", r)
		}
	})
	t.Run("expired", func(t *testing.T) {
		dir := delayTestEnv(t, `"limit_enabled":true`, "echo SQM_APPLY_MODE=on\necho SQM_QDISC=fq_codel\necho SQM_QDISC_UP=fq_codel")
		writeStub(t, dir, "device_detect.sh", detectWithoutLock)
		lock := filepath.Join(dir, "run", "tc_action.lock")
		if err := os.Mkdir(lock, 0700); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, filepath.Join(lock, "owner"), "0 test 1\n")
		r := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
		if !r.OK || !strings.Contains(aqCalls(t, dir), "tc set_sqm wlan2 5 on") {
			t.Fatalf("过期锁阻止低延迟设置 %+v", r)
		}
		if _, err := os.Lstat(lock); !os.IsNotExist(err) {
			t.Fatal("残留锁", err)
		}
	})
	t.Run("later_owner", func(t *testing.T) {
		dir := delayTestEnv(t, `"limit_enabled":true`, success)
		owner := fmt.Sprintf("%d v6_sync %d", os.Getpid(), time.Now().Unix())
		writeStub(t, dir, "device_detect.sh", `mkdir "$HNC_DIR/run/tc_action.lock" || exit 77
echo "`+owner+`" > "$HNC_DIR/run/tc_action.lock/owner" || exit 78
echo wlan2
`)
		r := actionDelayClear(dir, delayParams(delayTestMAC))
		b, e := os.ReadFile(filepath.Join(dir, "run", "tc_action.lock", "owner"))
		if r.OK || r.Error != "tc_busy" || aqCalls(t, dir) != "" || e != nil || string(b) != owner+"\n" {
			t.Fatalf("探测后重新核验锁失败 %+v %q %v", r, b, e)
		}
	})
	t.Run("gate", func(t *testing.T) {
		dir := delayTestEnv(t, `"limit_enabled":true`, success)
		writeStub(t, dir, "device_detect.sh", `echo unexpected > "$HNC_DIR/run/calls.log"; exit 13`)
		gate := filepath.Join(dir, "run", "lock", "gate")
		if err := os.MkdirAll(gate, 0700); err != nil {
			t.Fatal(err)
		}
		writeFileT(t, filepath.Join(gate, "pid"), fmt.Sprintf("%d\n", os.Getpid()))
		r := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
		if r.OK || r.Error != "tc_busy" || aqCalls(t, dir) != "" {
			t.Fatalf("全局更新期间不应执行探测 %+v", r)
		}
		if _, err := os.Lstat(gate); err != nil {
			t.Fatal("其他操作的 gate 丢失", err)
		}
	})
}

func TestDelayProbeBudget620(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":false`, "exit 1")
	writeStub(t, dir, "device_detect.sh", `echo unexpected > "$HNC_DIR/run/calls.log"; exit 13`)
	for _, method := range []string{"iface", "scan"} {
		if sec, _ := scriptExecutionLimits("device_detect.sh", method); sec != 10 {
			t.Errorf("不应延长常规 %s 命令时限，得 %d", method, sec)
		}
	}
	d, r := startInteractiveDelayChange(dir, delayTestMAC)
	if d == nil {
		t.Fatal(r)
	}
	d.commandDeadline = time.Now().Add(time.Second)
	if r := d.detectIface(); r.Error != "tc_busy" || r.Detail != delayBudgetExhausted || aqCalls(t, dir) != "" {
		t.Fatal("剩余预算不足仍启动探测", r)
	}
}

func TestDelayProbePreset620(t *testing.T) {
	dir := delayTestEnv(t, `"delay_ms":10`, "exit 1")
	writeStub(t, dir, "device_detect.sh", "exit 13")
	release, err := acquireNativeDataplaneLock(dir, "test_owner")
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	r := actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
	if !r.OK || r.Status != actionStatusPendingSync || strings.Contains(aqCalls(t, dir), "tc set_sqm") {
		t.Fatal("仅保存 SQM 预设不应访问设备队列", r)
	}
}

func TestDelayProbeFirstMark620(t *testing.T) {
	for _, op := range []string{"delay", "sqm"} {
		t.Run(op, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":false`, "exit 75")
			file := filepath.Join(dir, "data", "rules.json")
			original := `{"devices":{"` + delayTestMAC + `":{}}}`
			writeFileT(t, file, original)
			owner := fmt.Sprintf("%d v6_sync %d", os.Getpid(), time.Now().Unix())
			writeStub(t, dir, "device_detect.sh", `mkdir "$HNC_DIR/run/tc_action.lock" || exit 77
echo "`+owner+`" > "$HNC_DIR/run/tc_action.lock/owner" || exit 78
echo wlan2
`)
			var r actionResp
			if op == "delay" {
				r = actionDelaySet(dir, delayParams(delayTestMAC))
			} else {
				r = actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "true"})
			}
			now, err := os.ReadFile(file)
			if r.OK || r.Error != "tc_busy" || r.Status != actionStatusFailed || aqCalls(t, dir) != "" || err != nil || string(now) != original {
				t.Fatalf("新占用者出现后仍尝试分配设备标记 %+v calls=%q rules=%q err=%v", r, aqCalls(t, dir), now, err)
			}
		})
	}
}

func TestDelayProbeSlotChange620(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":false`, "exit 75")
	rule := filepath.Join(dir, "data", "rules.json")
	writeFileT(t, rule, `{"devices":{"aa:bb:cc:00:00:05":{}}}`)
	d, r := startInteractiveDelayChange(dir, delayTestMAC)
	if d == nil || d.mid != 0 {
		t.Fatal(r)
	}
	// 同一设备的其他操作先完成分配。旧请求不能认领这个标记或撤回它。
	mid, err := d.claimFirstMark()
	if err != nil || mid < 1 || mid > 99 {
		t.Fatal(mid, err)
	}
	before, err := os.ReadFile(rule)
	if err != nil {
		t.Fatal(err)
	}
	if got, e := d.claimFirstMark(); got != 0 || e != errLimitChanged {
		t.Fatal("重复分配", got, e)
	}
	if r := d.allocate(delayClearSeconds); r.Error != "conflict" || d.newMID || aqCalls(t, dir) != "" {
		t.Fatal("不能认领既有标记", r)
	}
	if after, err := os.ReadFile(rule); err != nil || string(before) != string(after) {
		t.Fatal("配置被覆盖", string(after), err)
	}
}

func TestDelayProbeFirstMarkBudget620(t *testing.T) {
	dir := delayTestEnv(t, `"limit_enabled":false`, "exit 75")
	writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"devices":{"aa:bb:cc:00:00:05":{}}}`)
	d, r := startInteractiveDelayChange(dir, delayTestMAC)
	if d == nil || d.mid != 0 {
		t.Fatal(r)
	}
	d.commandDeadline = time.Now().Add(36 * time.Second)
	if r := d.allocate(delayClearSeconds); r.Error != "tc_busy" || r.Detail != delayBudgetExhausted || d.newMID || aqCalls(t, dir) != "" {
		t.Fatal("不足以执行队列命令时不应先建标记", r)
	}
}

// 真正的分配脚本、编号槽和 JSON 写入。仅防火墙拒绝、地址和内核由夹具提供。
// 回滚前即使打标失败也要重读设备状态，不能把后来接管的编号一起清空。
func TestDelayScriptFirstMark620(t *testing.T) {
	for _, kind := range []string{"undo", "unmark-failed", "handoff", "receipt-lost"} {
		t.Run(kind, func(t *testing.T) {
			dir := delayHTTPEnv(t)
			writeFileT(t, filepath.Join(dir, "run", "native_dp.disabled"), "1")
			writeFileT(t, filepath.Join(dir, "data", "rules.json"), `{"version":1,"devices":{"`+delayTestMAC+`":{"ip":"192.168.43.5"}},"blacklist":[],"whitelist":[]}`)
			for _, name := range []string{"apply_device_rule.sh", "tc_restore_plan.sh", "hnc_json", "json_set.sh", "json_set_batch.sh"} {
				b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
				if err != nil {
					t.Fatal(err)
				}
				writeStub(t, dir, name, string(b))
			}
			writeStub(t, dir, "iptables_manager.sh", `
echo "$1 $3 $4" >> "$HNC_DIR/run/calls.log"
case "$1" in
    mark)
        if [ "`+kind+`" = handoff ]; then
            sh "$HNC_DIR/bin/json_set.sh" device "$3" app_qos true || exit 44
        fi
        exit 1;;
    unmark) [ "`+kind+`" != unmark-failed ];;
    *) exit 2;;
esac
`)
			if kind == "receipt-lost" {
				script := filepath.Join(dir, "bin", "apply_device_rule.sh")
				if err := os.Rename(script, script+".inner"); err != nil {
					t.Fatal(err)
				}
				writeStub(t, dir, "apply_device_rule.sh", `sh "$HNC_DIR/bin/apply_device_rule.sh.inner" "$@" >/dev/null
exit 124
`)
			}
			r := actionDelaySet(dir, delayParams(delayTestMAC))
			calls := aqCalls(t, dir)
			dm, ok, err := rulesStore.limitDeviceAndSlot(dir, delayTestMAC)
			if r.OK || r.Error != "mid assign failed" || err != nil || !ok || !strings.HasPrefix(calls, "mark "+delayTestMAC+" 6\n") {
				t.Fatalf("未复现脚本首次打标失败 %+v, slot=%v err=%v calls=%q", r, dm, err, calls)
			}
			mid := anyToRuleInt(dm["mark_id"])
			_, pendingErr := os.Lstat(filepath.Join(dir, "run", "tc_restore_pending"))
			undo := strings.Count(calls, "\nunmark "+delayTestMAC+" 6\n")
			if kind == "undo" {
				if undo != 1 || mid != 0 || r.Steps["rollback"] != actionStepCompensated || !os.IsNotExist(pendingErr) {
					t.Fatalf("失败应回收本次编号 %+v slot=%v calls=%q pending=%v", r, dm, calls, pendingErr)
				}
			} else if mid != 6 || pendingErr != nil || r.Status != actionStatusPartial ||
				r.Steps["rollback"] != actionStepFailed || (undo == 1) != (kind == "unmark-failed") ||
				(kind == "handoff" && !anyToRuleBool(dm["app_qos"])) {
				t.Fatalf("归属或回收未核实，应保留编号并提示待恢复 %+v slot=%v calls=%q pending=%v", r, dm, calls, pendingErr)
			}
			if _, err := os.Stat(filepath.Join(dir, "run", "tc.log")); !os.IsNotExist(err) {
				t.Fatal("打标失败不应更改队列", err)
			}
		})
	}
}

// 撤销最后一条设备策略时，脚本通道必须把策略和编号一起写盘。
// 防火墙与队列为临时替身，批量提交和配置读回使用实际脚本。
func TestDelayScriptClearLastPolicy620(t *testing.T) {
	for _, action := range []string{"delay_clear", "rule_sqm"} {
		for _, step := range []string{"commit", "no-write", "concurrent-write"} {
			t.Run(action+"/"+step, func(t *testing.T) {
				fields, key := `"delay_enabled":true,"delay_ms":20`, "delay_enabled"
				if action == "rule_sqm" {
					fields, key = `"sqm_enabled":true`, "sqm_enabled"
				}
				dir := delayTestEnv(t, fields, `case "$1" in
    remove) echo LIMIT_VERIFY=verified ;;
    set_sqm) echo SQM_APPLY_MODE="$4"; if [ "$4" = on ]; then echo SQM_QDISC=fq; echo SQM_QDISC_UP=fq; fi ;;
    set_delay) echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified ;;
    *) exit 1 ;;
esac`)
				for _, name := range []string{"hnc_json", "json_guard.sh", "json_set.sh", "json_set_batch.sh"} {
					b, err := os.ReadFile(filepath.Join("..", "..", "bin", name))
					if err != nil {
						t.Fatal(err)
					}
					writeStub(t, dir, name, string(b))
				}
				if step == "no-write" {
					writeStub(t, dir, "json_set_batch.sh", "exit 0\n")
				} else if step == "concurrent-write" {
					file := filepath.Join(dir, "bin", "json_set_batch.sh")
					if err := os.Rename(file, file+".inner"); err != nil {
						t.Fatal(err)
					}
					writeStub(t, dir, "json_set_batch.sh", `
sh "$HNC_DIR/bin/json_set.sh" device "$2" app_qos true || exit 44
exec sh "$HNC_DIR/bin/json_set_batch.sh.inner" "$@"
`)
				}
				var r actionResp
				if action == "rule_sqm" {
					r = actionDeviceSQMSet(dir, map[string]string{"mac": delayTestMAC, "enabled": "false"})
				} else {
					r = actionDelayClear(dir, map[string]string{"mac": delayTestMAC})
				}
				root, err := readControlRules(dir, nil)
				dm, _, slotErr := inspectDeviceSlots(root, delayTestMAC)
				if err != nil || slotErr != nil || dm == nil || !strings.Contains(aqCalls(t, dir), "iptables unmark") {
					t.Fatalf("未执行末次撤销 err=%v slot=%v %+v calls=%q", err, slotErr, r, aqCalls(t, dir))
				}
				if step == "commit" {
					if !r.OK || anyToRuleString(dm["mark_id"]) != "0" || anyToRuleString(dm[key]) != "false" {
						t.Fatalf("编号和策略必须同时释放 %+v %+v", r, dm)
					}
				} else if r.OK || !anyToRuleBool(dm[key]) || anyToRuleInt(dm["mark_id"]) != 5 ||
					step == "concurrent-write" && !anyToRuleBool(dm["app_qos"]) {
					t.Fatalf("未写入或发生争用时不能误报成功或覆盖状态 %+v %+v", r, dm)
				}
			})
		}
	}
}
