package main

import (
	"path/filepath"
	"strconv"
	"time"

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

// 实时接口与自检均须核验锁。只修改归一化后的响应副本，保留独立的本机快照。
func checkDPISession(root string, out map[string]any) {
	ready := sessionMatches(dpiSession(root), out["hotspot_session_ns"])
	out["hotspot_evidence_ready"] = ready
	if !ready && out["mode"] == "ok" && (out["capture_status"] == "active" || out["capture_status"] == "waiting") {
		out["capture_available"] = false
		out["capture_status"] = "blind"
		out["capture_reason"] = "热点采集会话尚未核实，等待恢复"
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
