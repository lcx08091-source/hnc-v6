package main

import (
	"maps"
	"path/filepath"
	"strconv"
	"time"

	"hnc.io/dpid/output"
	"hnc.io/dpid/runfs"
)

// 只拦截热点的瞬时证据。历史用量、用户纠正、本机采集和独立 DNS 接管各有自己的生命周期。
func dpiSession(root string) string {
	return runfs.HotspotSession(filepath.Join(root, "run"))
}

func sessionMatches(session string, stamp any) bool {
	return session != "" && (session == runfs.LegacySession || stamp == session)
}

func sessionCovers(session string, at int64) bool {
	if session == runfs.LegacySession {
		return true
	}
	id, err := strconv.ParseInt(session, 10, 64)
	return err == nil && at >= id
}

func (s *server) observeDPI(raw any, now time.Time) map[string]any {
	out := normalizeDPIState(s.simMergeDPIState(raw), now)
	checkDPISession(s.hncDir, out)
	return out
}

// 热点已切换而采集器尚未完成重绑时，旧快照即使仍在时效窗口内也不能当成当前接口。
// 兼容没有接口名的旧状态，只有运行态明确关闭、无效或接口冲突时才排除。
func dpiInterfaceMatches(state liveHotspotState, snapshot map[string]any) bool {
	iface := asString(snapshot["interface"])
	return !state.invalid && state.off == "" && (state.iface == "" || iface == "" || state.iface == iface)
}

// 实时接口与自检均须核验锁。只修改归一化后的响应副本，保留独立的本机快照。
func checkDPISession(root string, out map[string]any) {
	state := readLiveHotspotState(root)
	session := dpiSession(root)
	ready := sessionMatches(session, out["hotspot_session_ns"]) && dpiInterfaceMatches(state, out)
	out["hotspot_evidence_ready"] = ready
	// 抓包样本和连接表独立更新。按整份状态的生成时间判断连接表，
	// 不能用抓包样本的 45 秒时限否定同一快照里仍有效的空表。
	if raw, present := out["conntrack_readable"]; present {
		checked, _ := evidenceInteger(out["capture_checked_at"])
		ts, _ := evidenceInteger(out["generated_at"])
		flows, valid := evidenceInteger(out["conntrack_flows"])
		available, reported := out["conntrack_available"]
		if !ready || raw != true || reported && available != true || !valid || flows < 0 ||
			ts <= 0 || ts < checked-output.CaptureStaleSeconds || ts > checked+5 {
			out["conntrack_readable"] = false
			if _, exists := out["conntrack_flows"]; exists {
				out["conntrack_flows"] = 0
			}
		}
	}
	if !ready && out["mode"] == "ok" && (out["capture_status"] == "active" || out["capture_status"] == "waiting") {
		out["capture_available"] = false
		out["capture_status"] = "blind"
		out["capture_reason"] = "热点采集会话尚未核实，等待恢复"
		if state.off != "" {
			out["capture_status"] = "idle"
			out["capture_reason"] = "热点已关闭，等待重新采集"
		}
	}
	checkQUICObservation(out, ready && session != runfs.LegacySession)
}

// UDP 443 只能识别部分握手。旧版快照不报告该计数，不能补零。
// 严格核验热点绑定与采集时效，失效时只从响应副本移除计数。
func checkQUICObservation(out map[string]any, bound bool) {
	out["udp_443_visibility"] = "partial"
	stats, _ := out["stats"].(map[string]any)
	raw, reported := stats["quic_handshakes"]
	count, valid := evidenceInteger(raw)
	tls, tlsOK := evidenceInteger(stats["tls_events"])
	packets, packetsOK := evidenceInteger(stats["packets"])
	available := bound && out["capture_available"] == true && isValidHotspotIfaceName(asString(out["interface"])) &&
		valid && count >= 0 && count < 1<<53 && tlsOK && count <= tls && packetsOK && count <= packets
	out["quic_available"] = available
	if reported && !available {
		clean := maps.Clone(stats)
		delete(clean, "quic_handshakes")
		out["stats"] = clean
	}
}

// SHM 结构保持不变。用生产者已有的纳秒时间排除换代前发布但仍在短时有效窗口的旧帧。
func (s *server) currentDPIFrame(r dpiShmReadResult) dpiShmReadResult {
	if r.Valid && !sessionCovers(dpiSession(s.hncDir), r.UpdatedUnixNs) {
		return dpiShmReadResult{Source: "json_fallback", FallbackReason: "hotspot_session_changed"}
	}
	return r
}

func filterDPINames(names map[string]ipName, session string) {
	for ip, n := range names {
		if n.Client != selfDPIClient && n.session != "" && n.session != session {
			delete(names, ip)
		}
	}
}

// 在两个文件间换代时舍弃混合结果。只读批次外核验，不在逐连接循环访问锁文件。
func (s *server) currentAppEvidence() (map[string]ipName, map[string]ipApp) {
	before := dpiSession(s.hncDir)
	names, apps := s.loadIPNames(), s.loadIPApps()
	if before == "" || before != dpiSession(s.hncDir) {
		filterDPINames(names, "")
		clear(apps)
	}
	return names, apps
}

// 即使本轮流量统计尚未执行，连接列表也不应利用上一轮的握手缓存。
func fpForCurrentSession(dir string) *fpStore {
	st := fpFor(dir)
	session := dpiSession(dir)
	st.mu.Lock()
	if !sessionMatches(session, strconv.FormatInt(st.session, 10)) {
		st.clearBindingsLocked()
		st.flowsKey, st.snapshotAt, st.flowsFile = "", 0, nil
	}
	st.mu.Unlock()
	return st
}
