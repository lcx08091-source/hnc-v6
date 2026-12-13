//go:build linux && hnc_timing_lab

package main

import (
	"strings"
	"testing"
	"time"
)

// 保留完整的 HTTP 写入、跨进程锁和规则回执，仅在测试目录延迟网络命令。
func TestDelayTiming620(t *testing.T) {
	dir := delayHTTPEnv(t)
	inner := delayRead(t, dir, "bin/tc_inner.sh")
	needle := `echo "DELAY_APPLY_MODE=$DELAY_MODE"`
	if strings.Count(inner, needle) != 1 {
		t.Fatal("故障注入点已变化")
	}
	writeStub(t, dir, "tc_inner.sh", strings.Replace(inner, needle, `if [ "$delay_ms" = 81 ];then
    sleep 21
fi
`+needle, 1))
	start := time.Now()
	resp := delayRequest(t, newServer(dir), "delay_set")
	elapsed := time.Since(start)
	t.Logf("双向写后等待 %s 回执 %+v", elapsed, resp)
	if elapsed < 21*time.Second || elapsed >= 35*time.Second || !resp.OK || resp.Status != actionStatusVerified ||
		!strings.Contains(delayRead(t, dir, "tc-wlan2.leaf"), "delay 41ms 7ms") ||
		!strings.Contains(delayRead(t, dir, "tc-ifb0.leaf"), "delay 40ms 7ms") {
		t.Fatal("双向慢回执未得到核实")
	}
}

// 双端已经写入但清除或补偿分别需要完整读回。两项均需独立时间，
// 第一条的回执失败后不能用剩余的一两秒尝试恢复。
func TestDelayTiming620ClearAndRestore(t *testing.T) {
	for _, fail := range []bool{false, true} {
		dir := delayHTTPEnv(t)
		inner := delayRead(t, dir, "bin/tc_inner.sh")
		needle := `echo "DELAY_APPLY_MODE=$DELAY_MODE"`
		if strings.Count(inner, needle) != 1 {
			t.Fatal("故障注入点已变化")
		}
		inject := `if [ "$delay_ms" = 0 ]; then sleep 21; fi
`
		if fail {
			inject = `if [ "$delay_ms" = 0 ]; then exit 124; fi
if [ "$delay_ms" = 20 ]; then sleep 21; fi
`
		}
		writeStub(t, dir, "tc_inner.sh", strings.Replace(inner, needle, inject+needle, 1))
		start := time.Now()
		resp := delayRequest(t, newServer(dir), "delay_clear")
		elapsed := time.Since(start)
		t.Logf("清除故障=%v 耗时 %s 回执 %+v", fail, elapsed, resp)
		want := "delay 0ms"
		if fail {
			want = "delay 10ms"
		}
		if elapsed < 21*time.Second || elapsed >= 45*time.Second ||
			(!fail && (!resp.OK || resp.Status != actionStatusApplied)) ||
			(fail && (resp.OK || resp.stepState("rollback") != actionStepCompensated)) {
			t.Errorf("清除或恢复未核验 %+v", resp)
		}
		for _, dev := range []string{"wlan2", "ifb0"} {
			if line := delayRead(t, dir, "tc-"+dev+".leaf"); !strings.Contains(line, want) {
				t.Errorf("%s 错误叶子 %q", dev, line)
			}
		}
	}
}
