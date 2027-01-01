package main

import (
	"strings"
	"testing"
)

func TestEvidenceSingleDirection(t *testing.T) {
	for _, tc := range []struct {
		name, deny string
		up         bool
		code       string
	}{
		{"up-only", "filter show dev wlan2", true, ""},
		{"up-missing-ingress", "filter show dev wlan2", true, "tc_up_read_failed"},
		{"up-only-no-down-class", "class show dev wlan2", true, ""},
		{"up-missing", "filter show dev ifb0", true, "tc_up_read_failed"},
		{"down-only", "filter show dev ifb0", false, ""},
		{"down-missing", "filter show dev wlan2", false, "tc_read_failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newEvidenceFixture()
			if tc.up {
				f.rules = strings.Replace(f.rules, "down_mbps", "up_mbps", 1)
				f.up, f.down = f.down, nil
			}
			f.deny = tc.deny
			if tc.name == "up-only" {
				f.env.NativeFilters = func(_, _ string, _ *dpReadHealth) (string, bool) { return f.ingress, true }
			}
			if tc.code != "" {
				f.sample(t, "unavailable", tc.code)
				return
			}
			f.sample(t, "idle", "baseline")
			active := f.down
			if tc.up {
				active = f.up
			}
			s := active["1:16"]
			s.SentBytes += 120000
			active["1:16"] = s
			f.setBytes(1120000, 1120000)
			d := f.sample(t, "hit", "")
			if tc.up && (d.DownDeltaBytes != 0 || d.UpDeltaBytes != 120000 || !d.UpCoverageReady) || !tc.up && (d.DownDeltaBytes != 120000 || d.UpDeltaBytes != 0 || !d.DownCoverageReady) {
				t.Fatalf("单向核验关联错误 %+v", d)
			}
		})
	}
}
