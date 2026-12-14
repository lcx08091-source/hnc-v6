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
