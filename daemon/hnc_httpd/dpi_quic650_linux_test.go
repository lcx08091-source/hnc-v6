//go:build linux

package main

import (
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestDPIQUICVisibility650(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	direct := func() map[string]any { return captureGETHandlerJSON(s.apiDPIState, "/api/dpi_state") }
	if got := direct(); got["available"] != false || got["quic_available"] != false || got["udp_443_visibility"] != "partial" {
		t.Fatalf("尚无快照时状态不明确 %v", got)
	}
	run := filepath.Join(dir, "run")
	w := output.NewWriter(filepath.Join(run, "dpi_state.json"), "test")
	epoch := w.SetMode("ok", "", "ap0", false, false, true)
	id, err := strconv.ParseInt(w.BindFlowSession(output.NewFlowLog()), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	flush := func() {
		t.Helper()
		if err := w.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	check := func(stage string, want any) {
		t.Helper()
		r := direct()
		available := want != nil
		if r["available"] != true || r["quic_available"] != available || r["udp_443_visibility"] != "partial" {
			t.Fatalf("%s 独立接口状态不一致 %v", stage, r)
		}
		state, _ := r["state"].(map[string]any)
		for _, got := range []map[string]any{state, s.dpiObservation()} {
			stats, _ := got["stats"].(map[string]any)
			count, reported := stats["quic_handshakes"]
			if got["quic_available"] != available || got["udp_443_visibility"] != "partial" || reported != available || count != want {
				t.Fatalf("%s 期望计数 %v，得到 %v", stage, want, got)
			}
		}
	}

	flush()
	check("未采样", nil)
	w.ObserveCaptureStats(epoch, output.Stats{Packets: 1, FlowEvents: 1}, true, time.Now())
	flush()
	check("没有热点会话锁", nil)
	set := holdDPISession620(t, dir)
	set("ready", id)
	check("已采样且未识别到握手", float64(0))
	w.ObserveCaptureStats(epoch, output.Stats{Packets: 5, TLSEvents: 4, QUICHandshakes: 2, FlowEvents: 1}, true, time.Now())
	flush()
	check("热点握手", float64(2))
	set("reset", id)
	check("换代中", nil)
	set("ready", id+1)
	check("旧快照", nil)
	set("ready", id)
	check("同一缓存重新核实", float64(2))
	writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:ap1")
	check("热点口不同", nil)
	writeFileT(t, filepath.Join(run, "hnc_state"), "OFF")
	check("热点关闭", nil)
	writeFileT(t, filepath.Join(run, "hnc_state"), "ACTIVE:ap0")
	check("原热点仍有效", float64(2))
	w.SetMode("ok", "", "ap0", false, false, true)
	w.ObserveCaptureStats(epoch, output.Stats{Packets: 10, TLSEvents: 9, QUICHandshakes: 7}, true, time.Now())
	flush()
	check("重绑后拒绝原绑定的迟到样本", nil)
}

func TestDPIQUICFreshness650(t *testing.T) {
	dir := fptDir(t)
	s := newServer(dir)
	now := time.Unix(1_800_000_000, 0)
	id := now.Add(-time.Minute).UnixNano()
	holdDPISession620(t, dir)("ready", id)
	stats := map[string]any{"packets": 5, "tls_events": 3, "quic_handshakes": 2}
	raw := map[string]any{
		"mode": "ok", "interface": "ap0", "hotspot_session_ns": strconv.FormatInt(id, 10),
		"generated_at": now.Unix(), "stats_sampled_at": now.Unix(), "last_capture_event_at": now.Unix(),
		"stats": stats, "quic_available": true, "udp_443_visibility": "full",
	}
	check := func(after time.Duration, available bool) {
		t.Helper()
		got := s.observeDPI(raw, now.Add(after))
		counters := got["stats"].(map[string]any)
		n, ok := counters["quic_handshakes"]
		if got["quic_available"] != available || ok != available || available && n != 2 || got["udp_443_visibility"] != "partial" || counters["tls_events"] != 3 {
			t.Fatalf("快照 %v，经过 %s 期望可见性 %t，得到 %v", raw, after, available, got)
		}
	}
	check(45*time.Second, true)
	check(46*time.Second, false)
	check(91*time.Second, false)
	check(0, true)
	for _, n := range []any{nil, -1, 0.5, "1", 4} {
		stats["quic_handshakes"] = n
		check(0, false)
	}
	delete(stats, "quic_handshakes")
	check(0, false)
}
