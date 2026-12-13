package main

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// 观察时钟取自这一轮开始，回执取自命令结束。用前一秒内的固定时刻
// 复现原竞态，不靠 sleep 碰整秒。
func TestFilter620CrossSecondCooldown(t *testing.T) {
	at := int64(1800000000)
	for _, tc := range []struct {
		state    string
		attempts int
		hold     time.Duration
	}{
		{actionStepFailed, 1, 0},
		{actionStepFailed, 2, 15 * time.Second},
		{actionStepFailed, 3, 30 * time.Second},
		{actionStepFailed, 32, 5 * time.Minute},
		{actionStepPending, 1, 5 * time.Minute},
		{actionStepPartial, 1, 5 * time.Minute},
	} {
		v := filterSync{State: tc.state, Attempts: tc.attempts, At: at}
		for _, when := range []time.Duration{-time.Hour, -5*time.Second - time.Nanosecond, -5 * time.Second, -time.Second, -time.Nanosecond, 0, tc.hold - time.Nanosecond, tc.hold, time.Hour} {
			want := tc.hold > 0 && when >= -5*time.Second && when < tc.hold
			if v.cooling(time.Unix(at, 0).Add(when)) != want {
				t.Errorf("%s 第 %d 次，偏移 %s，期望退避 %t", tc.state, tc.attempts, when, want)
			}
		}
	}
}

func TestFilter620ReceiptCrossingSecondHoldsBackgroundOnly(t *testing.T) {
	for _, name := range []string{"isolation", "encdns"} {
		t.Run(name, func(t *testing.T) {
			dir, s := filterEnv(t)
			filterWrite(t, filepath.Join(dir, "run", "hnc_state"), "ACTIVE:wlan2\n")
			script, receipt, retry := "iptables_manager.sh", isolationSyncFile, s.retryClientIsolation
			manual := func() actionResp {
				return dispatchAction(s, "client_isolation_set", map[string]string{"enabled": "true"}, true)
			}
			if name == "encdns" {
				script, receipt, retry = "encdns_sync.sh", encSyncFile, s.retryEncdns
				manual = func() actionResp { return actionEncdnsSet(s, map[string]string{"policy": "strict"}) }
			}
			writeStub(t, dir, script, `echo attempted >> "$HNC_DIR/run/calls"
exit 14
`)
			if manual().OK {
				t.Fatal("失败动作被当作成功")
			}
			retry(time.Now())
			rec := lastFilterSync(dir, receipt)
			if rec.Attempts != 2 {
				t.Fatalf("应允许第一次补挂，实际 %+v", rec)
			}
			// 同轮较早的时间戳在回执前 1 ns，不能再次触发同一命令。
			retry(time.Unix(rec.At, 0).Add(-time.Nanosecond))
			calls := func() int { return strings.Count(filterRead(t, filepath.Join(dir, "run", "calls")), "attempted") }
			if got := calls(); got != 2 {
				t.Errorf("同一目标遇整秒边界后重复下发，共 %d 次", got)
			}
			manual()
			if got := calls(); got != 3 {
				t.Errorf("手动操作应继续可重试，总调用 %d", got)
			}
		})
	}
}
