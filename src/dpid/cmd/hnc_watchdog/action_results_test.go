package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRestoreAccounting(t *testing.T) {
	for _, tc := range []struct {
		label          string
		rc             int
		keep, switched bool
		result, reason string
	}{
		{"成功", 0, false, false, "completed", ""},
		{"降级", 8, false, false, "degraded", ""},
		{"写入失败", 14, true, false, "failed", "exit"},
		{"同名新接口", 8, false, true, "failed", "generation"},
		{"降级未清待办", 8, true, false, "failed", "pending"},
		{"成功未清待办", 0, true, false, "failed", "pending"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			clk, _, idx := recoveryFixture(t)
			stateFixture(t, "ACTIVE:wlan0")
			path := filepath.Join(natRunDir, "watchdog_restore_pending")
			if err := os.WriteFile(path, []byte("wlan0 11 app"), 0600); err != nil {
				t.Fatal(err)
			}
			old := wdActions
			wdActions = &actionStats{m: map[string]*actionCounter{}}
			t.Cleanup(func() { wdActions = old })
			runActionFn = func(name string, args ...string) actionResult {
				if name != "restore_aux" {
					t.Fatal(name)
				}
				if !tc.keep {
					if err := os.Remove(path); err != nil {
						t.Fatal(err)
					}
				}
				if tc.switched {
					*idx = 12
				}
				return actionResult{exitCode: tc.rc}
			}
			var aux auxiliaryRecovery
			aux.resume(pendingForGeneration("wlan0", 11))
			got := wdActions.snapshot(clk.now).Actions["restore_aux"]
			done := tc.result != "failed"
			if (aux.task.stage == "") != done || (len(appLimitWakeCh) == 1) != done || got.Calls1H != 1 || got.LastRC != tc.rc || got.LastResult != tc.result || got.LastFailReason != tc.reason || (got.Fails1H == 0) != done || (got.Degraded1H == 1) != (tc.result == "degraded") {
				t.Fatalf("辅助恢复和记账不一致，状态 %+v，快照 %+v，唤醒次数 %d", aux, got, len(appLimitWakeCh))
			}
			if !done && (got.LastFailRC == nil || *got.LastFailRC != tc.rc) {
				t.Fatal("没有保存真实失败返回码")
			}
		})
	}
}

func TestActionResultReason(t *testing.T) {
	clk, _, _ := recoveryFixture(t)
	stateFixture(t, "ACTIVE:wlan0")
	for name, args := range map[string][]string{
		"full_init":     {"wlan0", "192.168.43.1", "11"},
		"migrate":       {"ap0", "wlan0", "192.168.43.1", "11"},
		"full_restore":  {"test", "wlan0", "11"},
		"restore_rules": {"wlan0", "11"},
		"restore_aux":   {"wlan0", "11"},
		"rotate_logs":   nil,
	} {
		res := actionResult{exitCode: 8, stdout: "ACTIVE:wlan0"}
		result := classifyAction(name, args, res)
		if result.completed() != (name != "rotate_logs") {
			t.Errorf("%s 的 8 误判 %+v", name, result)
		}
		if classifyAction(name, nil, res).completed() {
			t.Errorf("%s 未绑定接口代次仍确认降级", name)
		}
	}
	s := &actionStats{m: map[string]*actionCounter{}}
	s.record("rotate_logs", -1, fmt.Errorf("timeout: %w", context.DeadlineExceeded), 2, clk.now)
	s.record("rotate_logs", 0, nil, 3, clk.now.Add(time.Minute))
	got := s.snapshot(clk.now.Add(time.Minute)).Actions["rotate_logs"]
	if got.LastRC != 0 || got.LastFailRC == nil || *got.LastFailRC != -1 || got.LastFailReason != "timeout" || got.Fails1H != 1 || got.LastResult != "completed" {
		t.Fatalf("最近成功不应抹除失败诊断 %+v", got)
	}
}

func TestActionStatsRollback(t *testing.T) {
	base := time.Unix(1800000000, 0)
	const name = "tc_uplink_healthy"
	for _, mode := range []string{"正常", "回拨", "只看快照", "桶内回拨", "近期失败"} {
		t.Run(mode, func(t *testing.T) {
			s := &actionStats{m: map[string]*actionCounter{}}
			when := base.Add(-90 * time.Minute)
			switch mode {
			case "回拨", "只看快照":
				when = base.Add(30 * time.Minute)
			case "桶内回拨":
				when = base.Add(3 * time.Minute)
			case "近期失败":
				when = base.Add(-10 * time.Minute)
			}
			s.record(name, 127, nil, 90, when)
			if mode == "正常" || mode == "回拨" {
				for off := 90; off >= 0; off -= 15 {
					at := base.Add(-time.Duration(off) * time.Minute)
					s.record(name, 0, nil, 1, at)
					s.snapshot(at)
				}
			}
			got := s.snapshot(base).Actions[name]
			if mode == "近期失败" {
				if got.Fails1H != 1 || got.MaxMS != 90 {
					t.Fatal(got)
				}
				return
			}
			if got.Fails1H != 0 || got.MaxMS > 1 || got.LastFailAt > base.Unix() || got.LastRC != 0 {
				t.Errorf("未来或过期动作仍在窗口中 %+v", got)
			}
			if (mode == "回拨" || mode == "正常") && (got.Calls1H != 5 || got.AvgMS != 1) {
				t.Fatal(got)
			}
			for _, mins := range []int{3, 30, 90, 100} {
				after := s.snapshot(base.Add(time.Duration(mins) * time.Minute)).Actions[name]
				if after.Fails1H != 0 || after.MaxMS > 1 {
					t.Errorf("时钟追平 %d 分钟后旧动作再次生效 %+v", mins, after)
				}
			}
		})
	}
}

// 墙钟回拨后可能先记录另一个动作。即使下次刷盘前时间已经追平，
// 前一个动作的异常桶也不得复活，早于回拨点的故障则需保留。
func TestActionStatsRollbackOtherAction(t *testing.T) {
	base := time.Unix(1800000000, 0)
	s := &actionStats{m: map[string]*actionCounter{}}
	s.record("restore_aux", 14, nil, 1, base.Add(-15*time.Minute))
	s.record("restore_aux", 127, nil, 90, base.Add(30*time.Minute))
	s.record("iface_detect", 1, nil, 1, base)
	got := s.snapshot(base.Add(30 * time.Minute)).Actions["restore_aux"]
	if got.Calls1H != 1 || got.Fails1H != 1 || got.LastRC != 14 || got.LastFailRC == nil || *got.LastFailRC != 14 || got.MaxMS != 1 {
		t.Fatalf("其他动作先遇到回拨，旧故障记录异常 %+v", got)
	}
}

func TestActionStatsCompletionClock(t *testing.T) {
	base := time.Unix(1800000000, 0)
	now := base
	s := &actionStats{m: map[string]*actionCounter{}, clock: func() time.Time { return now }}
	s.record("restore_aux", 14, nil, 1, base)
	now = base.Add(time.Minute)
	// 另一个命令较早启动，实际在一分钟后记账。
	s.record("iface_detect", 1, nil, 1, base.Add(-5*time.Second))
	out := s.snapshot(base)
	if out.GeneratedAt != now.Unix() || out.Actions["restore_aux"].Fails1H != 1 || out.Actions["iface_detect"].Calls1H != 1 {
		t.Fatalf("较早启动的命令误清除了故障记录 %+v", out)
	}
}
