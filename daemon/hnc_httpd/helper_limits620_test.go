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
