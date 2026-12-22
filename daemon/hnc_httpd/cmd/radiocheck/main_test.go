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
		{qmibands.ClientCheck{Masks: qmibands.Observed, LTE: "empty", NR: "unknown"}, "EE?"},
		{qmibands.ClientCheck{Masks: qmibands.Observed, LegacyLTE: true, LTE: "locked", NR: "unlocked"}, "BLU"},
		{qmibands.ClientCheck{Masks: qmibands.Ambiguous, LTE: "unlocked", NR: "empty"}, "D??"},
		{qmibands.ClientCheck{Masks: "untrusted", LTE: "raw sample", NR: "forbidden"}, "???"},
	} {
		if summary(tc.c) != tc.want {
			t.Fatal("unexpected probe output")
		}
	}
}
