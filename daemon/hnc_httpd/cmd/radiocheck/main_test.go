package main

import (
	"hnc_httpd/internal/qmibands"
	"testing"
)

func TestProbeRedacts(t *testing.T) {
	for _, tc := range []struct {
		c    qmibands.ClientCheck
		want string
	}{
		{qmibands.ClientCheck{Masks: qmibands.Observed, LTE: "empty", NR: "unknown"}, "EE? 0 0"},
		{qmibands.ClientCheck{Masks: qmibands.Observed, LegacyLTE: true, LTE: "locked", NR: "unlocked"}, "BLU 0 0"},
		{qmibands.ClientCheck{Masks: qmibands.Ambiguous, LTE: "unlocked", NR: "empty"}, "D?? 0 0"},
		{qmibands.ClientCheck{Masks: qmibands.Observed, LegacyLTE: true, ComparedLTE: 15, DifferentLTE: 0, LTE: "empty", NR: "unknown", NRReceiptOnly: true}, "BEA 15 0"},
		{qmibands.ClientCheck{Masks: qmibands.Observed, LegacyLTE: true, ComparedLTE: 15, DifferentLTE: 1}, "B?? 15 1"},
		{qmibands.ClientCheck{Masks: qmibands.Observed, LegacyLTE: true, ComparedLTE: 300, DifferentLTE: -42}, "B?? 0 0"},
		{qmibands.ClientCheck{Masks: "untrusted", LTE: "raw sample", NR: "forbidden"}, "??? 0 0"},
	} {
		if summary(tc.c) != tc.want {
			t.Fatal("unexpected probe output")
		}
	}
}
