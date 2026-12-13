package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"hnc.io/dpid/output"
)

func TestDPIStateObservationContract(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	if err := os.MkdirAll(run, 0700); err != nil {
		t.Fatal(err)
	}
	srv := newServer(dir)
	path := filepath.Join(run, "dpi_state.json")
	writer := output.NewWriter(path, "test")
	get := func(available bool, status string) map[string]interface{} {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/dpi_state", nil)
		rec := httptest.NewRecorder()
		srv.apiDPIState(rec, req)
		var resp map[string]interface{}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil || rec.Code != 200 {
			t.Fatalf("状态响应 %s, err=%v", rec.Body.String(), err)
		}
		active := status == "active"
		if resp["available"] != available || resp["capture_available"] != active || resp["capture_status"] != status || resp["capture_reason"] == "" {
			t.Fatalf("期望 available=%v status=%s，收到 %v", available, status, resp)
		}
		state, _ := resp["state"].(map[string]interface{})
		if available && (state["capture_available"] != active || state["capture_status"] != status || state["capture_reason"] != resp["capture_reason"]) {
			t.Fatalf("内外层不一致 %v", resp)
		}
		return state
	}
	flush := func() {
		t.Helper()
		if err := writer.Flush(); err != nil {
			t.Fatal(err)
		}
	}
	get(false, "unknown")
	writeFileT(t, path, "[]")
	get(false, "unknown")
	writeFileT(t, path, `{"clients":{}}`)
	get(true, "unknown")
	now := time.Now()
	epoch := writer.SetMode("ok", "", "ap0", false, false, false)
	flush()
	state := get(true, "waiting")
	if _, ok := state["stats_sampled_at"]; ok {
		t.Fatalf("未采样却有采样时间: %v", state)
	}
	writer.ObserveCaptureStats(epoch, output.Stats{}, true, now)
	flush()
	state = get(true, "waiting")
	if sampledAt, valid := toInt64(state["stats_sampled_at"]); !valid || sampledAt != now.Unix() {
		t.Fatalf("真实零包与未采样混淆: %v", state)
	}
	writer.ObserveCaptureStats(epoch, output.Stats{Packets: 2, ParseErrors: 1, IgnoredPackets: 1}, true, now)
	flush()
	get(true, "waiting")
	writer.ObserveCaptureStats(epoch, output.Stats{Packets: 3, FlowEvents: 1}, true, now)
	flush()
	state = get(true, "active")
	stale := normalizeDPIState(state, now.Add(2*time.Minute))
	if stale["capture_status"] != "stale" || stale["capture_available"] != false || state["capture_status"] != "active" {
		t.Fatal("缓存过期未降级或污染了缓存")
	}
	for _, tc := range []struct{ mode, reason, want string }{
		{"disabled", "disable_capture=true", "disabled"},
		{"blind", "no hotspot iface detected", "idle"},
		{"blind", "AF_PACKET unavailable: EPERM", "blind"},
		{"crash_loop", "err", "blind"},
		{"blind", "capture stopped", "blind"},
		{"ok", "", "waiting"},
	} {
		writer.SetMode(tc.mode, tc.reason, "ap1", false, true, false)
		writer.ObserveCaptureStats(epoch, output.Stats{Packets: 7, FlowEvents: 6}, true, now)
		flush()
		state = get(true, tc.want)
		if _, ok := state["stats_sampled_at"]; ok {
			t.Fatal("绑定变更后接受了旧样本")
		}
	}
}

func TestDPIStateAgesEvenIfFileIsReadable(t *testing.T) {
	now := time.Unix(123456, 0)
	for _, tc := range []struct {
		age, sample, event int64
		health, want       string
	}{
		{0, 0, 0, "ok", "active"},
		{30, 30, 45, "ok", "active"},
		{30, 30, 50, "ok", "waiting"},
		{31, 46, 46, "ok", "stale"},
		{0, 0, 0, "degraded", "blind"},
		{-90, 0, 0, "ok", "stale"},
		{91, 0, 0, "ok", "stale"},
	} {
		raw := map[string]any{
			"mode": "ok", "generated_at": now.Unix() - tc.age, "health": tc.health,
			"stats_sampled_at": now.Unix() - tc.sample, "last_capture_event_at": now.Unix() - tc.event,
			"stats": map[string]any{"packets": 99}, "capture_available": true,
		}
		if got := normalizeDPIState(raw, now); got["capture_status"] != tc.want || got["capture_available"] != (tc.want == "active") {
			t.Errorf("时间状态 %+v 得到 %+v", tc, got)
		}
	}
}
