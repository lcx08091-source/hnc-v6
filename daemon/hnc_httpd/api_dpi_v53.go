package main

// dpid.probe.json 保存启动探测结果。dpi_state.json 采集时通常每 5 秒更新，
// 无在线设备时降为每 30 秒。两个接口都要区分文件可读与当前有观测证据。

import (
	"net/http"
	"path/filepath"
	"time"

	"hnc.io/dpid/output"
)

// normalizeDPIState 是聚合接口与独立接口共用的状态契约。不能改动底层 JSON
// 缓存，也不能把“读到快照”当作采集成功。旧版本没有采样时间，等下一次采样。
func normalizeDPIState(raw interface{}, now time.Time) map[string]interface{} {
	src, _ := raw.(map[string]interface{})
	out := make(map[string]interface{}, len(src)+3)
	for k, v := range src {
		out[k] = v
	}
	var state output.State
	state.Mode, _ = src["mode"].(string)
	state.BlindReason, _ = src["blind_reason"].(string)
	state.Health, _ = src["health"].(string)
	state.GeneratedAt, _ = evidenceInteger(src["generated_at"])
	if _, present := src["generated_at"]; !present {
		// 手动重绑脚本的过渡快照沿用 timestamp。
		state.GeneratedAt, _ = evidenceInteger(src["timestamp"])
	}
	state.StatsSampledAt, _ = evidenceInteger(src["stats_sampled_at"])
	state.LastCaptureEventAt, _ = evidenceInteger(src["last_capture_event_at"])
	stats, _ := src["stats"].(map[string]interface{})
	if n, ok := evidenceInteger(stats["packets"]); ok && n >= 0 {
		state.Stats.Packets = uint64(n)
	} else if state.Mode == "ok" {
		state.StatsSampledAt = 0
	}
	status, reason := state.CaptureObservation(now)
	// 核验时间只写到响应副本。复读同一份采集快照不应给客户端新的 45 秒。
	out["capture_checked_at"] = now.Unix()
	out["capture_available"] = status == "active"
	out["capture_status"] = status
	out["capture_reason"] = reason
	return out
}

//go:noinline
func (s *server) apiDPIState(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.hncDir, "run", "dpi_state.json")
	raw, err := s.jsonCache.read(path)
	state := s.observeDPI(raw, time.Now())
	response := map[string]interface{}{
		"available":          false,
		"capture_available":  state["capture_available"],
		"capture_status":     state["capture_status"],
		"capture_reason":     state["capture_reason"],
		"quic_available":     state["quic_available"],
		"udp_443_visibility": state["udp_443_visibility"],
	}
	_, legacyClients := state["clients"].(map[string]interface{})
	if mode, _ := state["mode"].(string); err != nil || mode == "" && !legacyClients {
		response["error"] = "DPI 状态尚未就绪或格式无效"
		response["hint"] = "请检查 hnc_dpid 运行状态及日志"
	} else {
		response["available"] = true
		response["state"] = state
	}
	writeJSON(w, http.StatusOK, response)
}

// 仅凭 BPF 固定路径存在或 Settings 写入成功，无法判断流量是否走硬件转发。
// 判断时优先采用当前流量样本。
func normalizeDPIProbeOffloadHint(hncDir string, raw interface{}) interface{} {
	src, ok := raw.(map[string]interface{})
	if !ok || src == nil {
		return raw
	}
	out := make(map[string]interface{}, len(src)+1)
	for k, v := range src {
		out[k] = v
	}
	// 只有本次接口代次的卸载守护样本可以设置实时字段。
	for _, key := range []string{"offload_sample_iface", "offload_sample_ttl_ms", "offload_static_hint", "offload_static_evidence"} {
		delete(out, key)
	}
	staticHint, _ := out["offload_hint"].(bool)
	if staticHint {
		out["offload_static_hint"] = true
	}

	if ev, ok := out["offload_evidence"]; ok {
		out["offload_static_evidence"] = ev
		delete(out, "offload_evidence")
	}
	out["offload_hint"] = false
	out["offload_sample_available"] = false
	guard := currentOffloadGuard(hncDir, time.Now())
	if guard["sample_available"] != true {
		return out
	}
	checked, ok := evidenceInteger(guard["last_check"])
	if !ok {
		return out
	}
	// 按采样时间计算剩余有效期，避免重新请求后把快过期的样本再延长 90 秒。
	remaining := min(offloadSampleTTL, time.Until(time.Unix(checked, 0).Add(offloadSampleTTL))).Milliseconds()
	if remaining <= 0 {
		return out
	}
	switch guard["offload_state"] {
	case "ACTIVE":
		out["offload_hint"] = true
		out["offload_evidence"] = []string{"tether_bpf_active"}
	case "IDLE", "CAPABLE":
	default:
		return out
	}
	out["offload_sample_available"] = true
	out["offload_sample_iface"] = guard["iface"]
	out["offload_sample_ttl_ms"] = remaining
	return out
}

// 老版探测不一定包含全部字段。明确的 false 仍是有效结果，缺项不能伪装成 false。
func validDPIProbe(src map[string]any) bool {
	if stamp, present := src["timestamp"]; present {
		if sec, ok := evidenceInteger(stamp); !ok || sec <= 0 {
			return false
		}
	}
	known := false
	for _, key := range []string{"af_packet_available", "conntrack_readable", "netd_log_readable",
		"tls_reassembly", "ipv6_capture", "offload_supported", "offload_hint"} {
		if value, present := src[key]; present {
			if _, ok := value.(bool); !ok {
				return false
			}
			known = true
		}
	}
	return known
}

//go:noinline
func (s *server) apiDPIProbe(w http.ResponseWriter, r *http.Request) {
	path := filepath.Join(s.hncDir, "run", "dpid.probe.json")
	raw, err := s.jsonCache.read(path)
	probe, _ := raw.(map[string]any)
	if err != nil || !validDPIProbe(probe) {
		writeJSON(w, http.StatusOK, map[string]any{
			"available": false,
			"error":     "DPI 探测尚未就绪或格式无效",
			"hint":      "请检查 hnc_dpid 启动状态与日志",
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"available": true,
		"probe":     normalizeDPIProbeOffloadHint(s.hncDir, raw),
	})
}
