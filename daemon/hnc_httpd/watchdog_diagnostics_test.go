package main

import (
	"strings"
	"testing"
	"time"
)

func TestScWatchdogActionReasons(t *testing.T) {
	now := time.Unix(1800000000, 0)
	for _, tc := range []struct {
		label                      string
		fields                     map[string]any
		status, contains, excludes string
	}{
		{"已完成降级", map[string]any{"calls_1h": 1, "fails_1h": 0, "last_rc": 8, "degraded_1h": 1}, "ok", "降级 1 次", "超时"},
		{"写入失败后恢复", map[string]any{"calls_1h": 2, "fails_1h": 1, "last_rc": 0, "last_fail_rc": 14, "last_fail_reason": "exit"}, "warn", "返回码 14", "超时"},
		{"接口换代", map[string]any{"calls_1h": 1, "fails_1h": 1, "last_rc": 8, "last_fail_rc": 8, "last_fail_reason": "generation"}, "warn", "接口代次", "超时"},
		{"未清待办", map[string]any{"calls_1h": 1, "fails_1h": 1, "last_rc": 0, "last_fail_rc": 0, "last_fail_reason": "pending"}, "warn", "待办", "超时"},
		{"超时后成功", map[string]any{"calls_1h": 2, "fails_1h": 1, "last_rc": 0, "last_fail_rc": -1, "last_fail_reason": "timeout"}, "warn", "超时", "127"},
		{"旧版未知", map[string]any{"calls_1h": 2, "fails_1h": 1, "last_rc": 0}, "warn", "未记录失败原因", "127"},
	} {
		t.Run(tc.label, func(t *testing.T) {
			raw := waJSON(now.Unix(), map[string]any{"restore_aux": tc.fields}, nil)
			it := scWatchdogActionsItem(fixtureWA(t, raw, now))
			if it.Status != tc.status || !strings.Contains(it.Detail, tc.contains) || strings.Contains(it.Detail+it.Fix, tc.excludes) {
				t.Fatalf("%+v", it)
			}
		})
	}
}
