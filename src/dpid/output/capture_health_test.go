package output

import (
	"path/filepath"
	"testing"
	"time"
)

func TestCaptureHealthRequiresRecentEvidence(t *testing.T) {
	w := NewWriter(filepath.Join(t.TempDir(), "dpi_state.json"), "test")
	epoch := w.SetMode("ok", "", "ap0", false, true, false)
	now := time.Now()
	observe := func(after time.Duration, stats Stats, clients bool, want string) {
		t.Helper()
		t0 := now.Add(after)
		w.ObserveCaptureStats(epoch, stats, clients, t0)
		s := w.state
		s.GeneratedAt = t0.Unix()
		got, reason := s.CaptureObservation(t0)
		if got != want || reason == "" {
			t.Fatalf("t=%s 状态应为%s，结果 %s，原因为%s", after, want, got, reason)
		}
	}
	observe(0, Stats{}, false, "waiting")
	observe(10*time.Minute, Stats{}, false, "waiting")
	observe(11*time.Minute, Stats{Packets: 10, IgnoredPackets: 10}, true, "waiting")
	observe(13*time.Minute, Stats{Packets: 30, IgnoredPackets: 30}, true, "blind")
	s := Stats{Packets: 31, FlowEvents: 1}
	observe(14*time.Minute, s, true, "active")
	observe(15*time.Minute, s, true, "waiting")
	observe(17*time.Minute, s, true, "blind")
	observe(18*time.Minute, s, false, "waiting")
	observe(19*time.Minute, Stats{Packets: 33, FlowEvents: 1, HTTPEvents: 1}, true, "active")
	observe(20*time.Minute, Stats{}, true, "waiting")
}
