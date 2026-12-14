package main

import (
	"encoding/json"
	"fmt"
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
		started := time.Now().Unix()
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
		if stamp, ok := toInt64(state["capture_checked_at"]); available && (!ok || stamp < started || stamp > time.Now().Unix()) {
			t.Fatalf("缺少服务端本次核验时间 %v", state)
		}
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
		{"disabled", "disabled", "disabled"},
		{"blind", "invalid_config", "blind"},
		{"blind", "invalid capture configuration", "blind"},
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
		if tc.reason == "invalid_config" || tc.reason == "invalid capture configuration" {
			if state["capture_reason"] != "采集配置损坏，已暂停采集" || state["blind_reason"] != tc.reason {
				t.Errorf("配置错误提示与原始原因不符 %v", state)
			}
		}
		if tc.want == "disabled" || tc.want == "blind" {
			later := normalizeDPIState(state, time.Now().Add(91*time.Second))
			if later["capture_status"] != "stale" || later["capture_available"] != false {
				t.Errorf("停止刷新后仍信任旧的 %s 快照", tc.want)
			}
		}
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

func TestDPIObservationServerClock620(t *testing.T) {
	// 同一份缓存由不同请求读取。磁盘自带的核验时间必须忽略，且不能在响应中回写缓存。
	const first int64 = 198663
	raw := map[string]any{
		"capture_checked_at": int64(2), "mode": "ok", "generated_at": first - 30,
		"stats_sampled_at": first - 31, "last_capture_event_at": first - 45, "stats": map[string]any{"packets": 7},
	}
	for _, tc := range []struct {
		after int64
		want  string
	}{{0, "active"}, {1, "waiting"}, {15, "stale"}} {
		now := time.Unix(first+tc.after, 0)
		got := normalizeDPIState(raw, now)
		if got["capture_status"] != tc.want || got["capture_checked_at"] != now.Unix() || raw["capture_checked_at"] != int64(2) {
			t.Fatalf("复读时间 %d，需要 %s，得到 %+v，缓存 %+v", now.Unix(), tc.want, got, raw)
		}
	}
}

func TestDPIProbe620ValidatesStartupEvidence(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "run", "dpid.probe.json")
	s := newServer(dir)
	get := func(data string, want bool) map[string]any {
		t.Helper()
		if data != "" {
			if err := writeFileAtomicWithPerm(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		w := httptest.NewRecorder()
		s.apiDPIProbe(w, httptest.NewRequest("GET", "/api/dpi_probe", nil))
		var r map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil {
			t.Fatalf("返回格式错误 %d %q", w.Code, w.Body)
		}
		if r["available"] != want || !want && (r["probe"] != nil || r["error"] == nil) {
			t.Errorf("输入 %q 预期 available=%v，返回 %v", data, want, r)
		}
		probe, _ := r["probe"].(map[string]any)
		return probe
	}
	for _, data := range []string{"", "null", "false", "[]", "{}", `{"timestamp":123}`,
		`{"af_packet_available":"false"}`, `{"af_packet_available":true,"conntrack_readable":null}`,
		`{"af_packet_available":false,"af_packet_available":true}`, `{"timestamp":1.9,"offload_hint":true}`} {
		get(data, false)
	}
	// 旧版只上报部分布尔能力，false 是有效的否定结果。
	legacy := get(`{"conntrack_readable":false,"future_field":42}`, true)
	if legacy["conntrack_readable"] != false || legacy["future_field"] != float64(42) {
		t.Errorf("丢失旧探测或扩展字段 %v", legacy)
	}
	const snapshot = `{"af_packet_available":true,"offload_hint":true,"offload_sample_available":true,"offload_sample_iface":"old","offload_sample_ttl_ms":90000}`
	noGuard := get(snapshot, true)
	if noGuard["offload_hint"] != false || noGuard["offload_sample_available"] != false ||
		noGuard["offload_sample_iface"] != nil || noGuard["offload_sample_ttl_ms"] != nil || noGuard["offload_static_hint"] != true {
		t.Errorf("启动快照伪装为当前卸载样本 %v", noGuard)
	}
	g := testGuardSnapshot(t, dir, time.Now().Add(-70*time.Second))
	hint := get("", true)
	if ttl, ok := hint["offload_sample_ttl_ms"].(float64); !ok || ttl <= 0 || ttl > 20000 ||
		hint["offload_sample_iface"] != "lo" || hint["offload_hint"] != true || hint["offload_sample_available"] != true {
		t.Errorf("旧样本不能在查询时重新获得完整有效期 %v", hint)
	}
	g["last_check"] = time.Now().Add(-95 * time.Second).Unix()
	writeFileT(t, offloadGuardPath(dir), clsactReportText(g))
	stale := get("", true)
	if stale["offload_sample_available"] != false || stale["offload_hint"] != false || stale["offload_sample_ttl_ms"] != nil {
		t.Errorf("静态探测未变化，动态样本过期后必须失效 %v", stale)
	}
}

func TestDPIState620RejectsAmbiguousEvidence(t *testing.T) {
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "run"), 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "run", "dpi_state.json")
	s := newServer(dir)
	now := fmt.Sprint(time.Now().Unix())
	for _, tc := range []struct {
		gen, sample, event, packets string
		active                      bool
	}{
		{now, now, now, "0", false},
		{now, now, now, "1.5", false},
		{now, now + ".5", now, "5", false},
		{now + ".25", now, now, "1", false},
		{now, now, now + ".7", "1", false},
		{now, now, now, `0,"packets":1`, false},
		{now, now, now, "1", true},
	} {
		raw := fmt.Sprintf(`{"mode":"ok","generated_at":%s,"stats_sampled_at":%s,"last_capture_event_at":%s,"stats":{"packets":%s}}`, tc.gen, tc.sample, tc.event, tc.packets)
		if err := writeFileAtomicWithPerm(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		s.apiDPIState(w, httptest.NewRequest("GET", "/api/dpi_state", nil))
		var direct map[string]any
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &direct) != nil {
			t.Fatalf("无效响应 %v", w.Body)
		}
		for _, obs := range []map[string]any{direct, s.dpiObservation()} {
			if obs["capture_available"] != tc.active || (obs["capture_status"] == "active") != tc.active {
				t.Errorf("输入 %s 预期当前采集=%v，返回 %v", raw, tc.active, obs)
			}
		}
	}
}
