package main

import "testing"

func TestLimitOwnerExplicitDelaySwitch(t *testing.T) {
	for _, field := range []string{"delay_ms", "jitter_ms", "loss_pct"} {
		dm := map[string]any{field: 2}
		if !deviceHasDelayOwner(dm) || !deviceHasSecondaryQdiscOwner("", "", "", 1, dm) {
			t.Errorf("旧版 %s 丢失叶子保护", field)
		}
		dm["delay_enabled"] = false
		if deviceHasDelayOwner(dm) || deviceHasSecondaryQdiscOwner("", "", "", 1, dm) {
			t.Errorf("关闭后仍按 %s 持有叶子", field)
		}
		dm["sqm_enabled"] = true
		if deviceHasDelayOwner(dm) || !deviceHasSecondaryQdiscOwner("", "", "", 1, dm) {
			t.Errorf("关闭 %s 影响了 SQM", field)
		}
	}
}
