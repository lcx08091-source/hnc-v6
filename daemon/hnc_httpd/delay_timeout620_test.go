package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 运行现有 tc_manager.sh 和独立的双向队列替身，在已经更新两端、还没返回时
// 阻断同一个 shell。执行业务的真实超时路径，不借由 sleep 缩短判定门槛。
func TestDelay620TimeoutAfterBothWrites(t *testing.T) {
	if testing.Short() {
		t.Skip("执行完整超时窗口")
	}
	dir := delayHTTPEnv(t)
	inner := delayRead(t, dir, "bin/tc_inner.sh")
	needle := `echo "DELAY_APPLY_MODE=$DELAY_MODE"`
	if strings.Count(inner, needle) != 1 {
		t.Fatal("丢失故障注入位置")
	}
	writeStub(t, dir, "tc_inner.sh", strings.Replace(inner, needle, `if [ "$loss" = 100 ]; then
     : > "$HNC_DIR/run/changed_both"
     sleep 180
 fi
 `+needle, 1))
	start := time.Now()
	res := actionDelaySet(dir, map[string]string{"mac": delayTestMAC, "delay_ms": "0", "jitter_ms": "0", "loss_pct": "100"})
	t.Logf("elapsed=%s result=%+v", time.Since(start), res)
	if _, err := os.Stat(filepath.Join(dir, "run", "changed_both")); err != nil {
		t.Fatal("did not reach post-write fault", err)
	}
	if res.OK || res.stepState("rollback") != actionStepCompensated || !strings.Contains(res.Detail, "timeout") {
		t.Errorf("应返回动作失败、已核验补偿 %+v", res)
	}
	if _, err := os.Stat(filepath.Join(dir, "run", "tc_action.lock")); !os.IsNotExist(err) {
		t.Errorf("子进程退出后锁未回收 %v", err)
	}
	for _, dev := range []string{"wlan2", "ifb0"} {
		actual := delayRead(t, dir, "tc-"+dev+".leaf")
		if !strings.Contains(actual, "delay 10ms") || !strings.Contains(actual, "loss 1%") || strings.Contains(actual, "loss 100%") {
			t.Errorf("%s 留下本次失败新规则 %q", dev, actual)
		}
	}
	if text := delayRead(t, dir, "run/tc_delay_5"); !strings.HasSuffix(text, "20 0 1 full ifb0:6") {
		t.Errorf("恢复状态未核实 %q", text)
	}
}
func TestDelay620RecoveryNeedsProof(t *testing.T) {
	for _, tc := range []struct{ name, proof, want string }{
		{"verified", "echo DELAY_APPLY_MODE=full; echo DELAY_VERIFY=verified", actionStepCompensated},
		{"no_receipt", "echo DELAY_APPLY_MODE=full", actionStepFailed},
		{"unmeasured", "echo DELAY_APPLY_MODE=full;echo DELAY_VERIFY=applied", actionStepFailed},
		{"incomplete", "echo DELAY_APPLY_MODE=egress_only;echo DELAY_VERIFY=verified", actionStepFailed},
		{"foreign", "exit 13", actionStepFailed},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"limit_enabled":true,"delay_enabled":true,"delay_ms":100`, `if [ "$4" != 100 ]; then exit 124; fi
 `+tc.proof)
			res := actionDelaySet(dir, delayParams(delayTestMAC))
			if res.OK || res.stepState("rollback") != tc.want || strings.Contains(aqCalls(t, dir), "save ") {
				t.Fatalf("unexpected result %+v commands=%s", res, aqCalls(t, dir))
			}
			if tc.want == actionStepFailed {
				if _, err := os.Stat(filepath.Join(dir, "run", "tc_restore_pending")); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestDelay620MissingAndInconclusiveReceipt(t *testing.T) {
	for _, tc := range []struct{ name, script string }{
		{"no_verify", "echo DELAY_APPLY_MODE=full"},
		{"unobservable", "echo DELAY_APPLY_MODE=full;echo DELAY_VERIFY=applied"},
		{"bad_verify", "echo DELAY_APPLY_MODE=full;echo DELAY_VERIFY=unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := delayTestEnv(t, `"delay_enabled":true,"jitter_ms":15`, tc.script)
			err := replayNativeDelay(dir, []string{"wlan2"}, delayTestMAC, "", 5)
			if err == nil {
				t.Errorf("无完整回读就确认了恢复 %s", tc.script)
			} else if queueReplayNeedsRetry(err) != (tc.name != "unobservable") {
				t.Errorf("恢复退避误判 %v", err)
			}
			res := actionDelaySet(dir, delayParams(delayTestMAC))
			if tc.name == "unobservable" {
				if !res.OK || res.Status != actionStatusApplied {
					t.Errorf("未保留明确下发但尚未核实的结果 %+v", res)
				}
			} else if res.OK || strings.Contains(aqCalls(t, dir), "save ") {
				t.Errorf("收据损坏却提交配置 %+v\n%s", res, aqCalls(t, dir))
			}
		})
	}
}

func TestDelay620RollbackAck(t *testing.T) {
	for _, tc := range []struct {
		ack  string
		want bool
	}{
		{"DELAY_ROLLBACK=ok", true},
		{"log DELAY_ROLLBACK=ok", false},
		{"DELAY_ROLLBACK=okay", false},
		{"DELAY_ROLLBACK=ok\nDELAY_ROLLBACK=failed", false},
		{"DELAY_ROLLBACK=ok\nDELAY_ROLLBACK=ok", false},
	} {
		dir := delayTestEnv(t, `"delay_enabled":true,"delay_ms":100`, "printf '%s\\n' '"+tc.ack+"'; exit 1")
		res := actionDelaySet(dir, delayParams(delayTestMAC))
		if res.OK || (res.stepState("rollback") == actionStepCompensated) != tc.want {
			t.Errorf("%q 意外给出 %+v", tc.ack, res)
		}
	}
}
