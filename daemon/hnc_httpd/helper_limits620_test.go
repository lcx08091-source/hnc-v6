package main

import "testing"

func TestIsolationBudget620(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"set_isolation", "wlan2", "on"}, 30},
		{[]string{"set_isolation", "wlan2", "off"}, 30},
		{[]string{"unmark", "-", "02:5a:00:00:00:05", "5"}, execTimeoutSec},
		{nil, execTimeoutSec},
	} {
		got, limit := scriptExecutionLimits("iptables_manager.sh", tc.args...)
		if got != tc.want || limit != commandTextLimit {
			t.Fatalf("iptables_manager %q got %ds %dB", tc.args, got, limit)
		}
	}
}

func TestLimitScriptBudget620(t *testing.T) {
	for action, want := range map[string]int{"limit": 15, "clear": 15, "alloc_mid": execTimeoutSec, "": execTimeoutSec, "mark": execTimeoutSec} {
		got, limit := scriptExecutionLimits("apply_device_rule.sh", action, "aa:bb:cc:dd:ee:08")
		if got != want || limit != commandTextLimit {
			t.Fatalf("apply_device_rule %q %ds %dB", action, got, limit)
		}
	}
}
