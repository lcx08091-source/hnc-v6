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
