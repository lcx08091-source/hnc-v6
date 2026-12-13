// offload_guard.go — v5.18 tether offload 旁路兜底(bin/hnc_offload_guard.sh)的 httpd 侧读取
//
// 设计与理由见 bin/hnc_offload_guard.sh 文件头。这里只负责:
//   - 从 rules.json 解析生效模式(clsact_bpf_mode, 旧键兼容)
//   - 读 run/offload_guard.json 透出给 /api/config 与 /api/offload_status
//   - 给 OffloadLoop 复用 guard 的新鲜采样, 避免重复跑 check_offload.sh

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// clsactModeFromRules 生效模式: clsact_bpf_mode ∈ {auto,on,off}; 缺失/非法 → auto。
// v5.33: 旧键 clsact_bpf_enabled 由 post-fs-data 开机一次性迁成 clsact_bpf_mode 后删除,
// 这里(以及 offload guard 脚本、设置页)不再各自兼容它。
func clsactModeFromRules(m map[string]interface{}) string {
	if v, ok := m["clsact_bpf_mode"].(string); ok {
		switch v = strings.ToLower(strings.TrimSpace(v)); v {
		case "auto", "on", "off":
			return v
		}
	}
	return "auto"
}

func offloadGuardPath(hncDir string) string {
	return filepath.Join(hncDir, "run", "offload_guard.json")
}

// Runtime files are small atomic snapshots, not stream endpoints. Never
// block on a FIFO or follow a replacement link while handling a status call.
func readOffloadSnapshot(path string, limit int64) ([]byte, os.FileInfo) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, nil
	}
	raw, _, err := readRegularSnapshot(path, st, limit)
	if err != nil {
		return nil, nil
	}
	return raw, st
}

func guardBootMatches(id any) bool {
	boot, ok := id.(string)
	if !ok || len(boot) != 36 {
		return false
	}
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return err == nil && strings.TrimSpace(string(b)) == boot
}

// Older status files can still describe a sample. Only new status files
// with a confirmed boot and a current hotspot generation can prove control.
func readOffloadGuard(hncDir string) map[string]any {
	if hncDir == "" {
		return nil
	}
	b, st := readOffloadSnapshot(offloadGuardPath(hncDir), 4096)
	m := flatProbeFields(string(b))
	if m == nil {
		return nil
	}
	for k, v := range m {
		if n, ok := v.(json.Number); ok {
			i, err := n.Int64()
			if err != nil {
				return nil
			}
			m[k] = i
		}
	}
	delete(m, "generation_current")
	if id, ok := m["boot_id"]; ok {
		delete(m, "boot_id")
		state, err := os.Lstat(filepath.Join(hncDir, "run", "hnc_state"))
		_, pauseErr := os.Lstat(filepath.Join(hncDir, "data", "hnc.paused"))
		m["generation_current"] = os.IsNotExist(pauseErr) && err == nil && state.Mode().IsRegular() &&
			!state.ModTime().After(st.ModTime()) && guardBootMatches(id)
	}
	return m
}

const offloadSampleTTL = 90 * time.Second

// hnc_state 是状态机发布的物理接口。不能用缓存中过期的 ACTIVE 冒充新一代的流量。
func offloadBinding(hncDir string) (iface string, down bool) {
	if hncDir == "" {
		return "", false
	}
	b, st := readOffloadSnapshot(filepath.Join(hncDir, "run", "hnc_state"), 128)
	if st == nil {
		return "", false
	}
	line := strings.TrimSpace(string(b))
	if name, ok := strings.CutPrefix(line, "ACTIVE:"); ok && isValidHotspotIfaceName(name) {
		return name, false
	}
	return "", line == "PENDING"
}

func offloadFresh(g map[string]any, iface string, down bool, maxAge time.Duration) bool {
	return offloadFreshAt(g, iface, down, maxAge, time.Now())
}
func guardInteger(v any) (int64, bool) {
	i, ok := toInt64(v)
	switch n := v.(type) {
	case int64, int:
		return i, ok
	case float64:
		return i, ok && float64(i) == n
	default:
		return 0, false
	}
}

func offloadFreshAt(g map[string]any, iface string, down bool, maxAge time.Duration, now time.Time) bool {
	if g == nil {
		return false
	}
	// Raw files read by the dataplane and the API's normalized copy must
	// agree on the kernel generation. Do not disclose a boot UUID in API data.
	fresh, bound := g["generation_current"]
	if id, raw := g["boot_id"]; raw {
		fresh, bound = guardBootMatches(id), true
	}
	if bound && fresh != true {
		return false
	}
	lc, valid := guardInteger(g["last_check"])
	age := now.Sub(time.Unix(lc, 0))
	if !valid || lc <= 0 || age > maxAge || age < -5*time.Second {
		return false
	}
	state := asString(g["offload_state"])
	if down {
		return state == "NOHOTSPOT" || state == "SKIPPED"
	}
	if iface != "" && iface != asString(g["iface"]) {
		return false
	}
	idx, valid := guardInteger(g["ifindex"])
	if bound && iface != "" && (!valid || idx <= 0) {
		return false
	}
	if idx > 0 && (!isValidHotspotIfaceName(iface) || int64(offloadIfindex(iface)) != idx) {
		return false
	}
	switch state {
	case "ACTIVE", "IDLE", "NOMAP", "CAPABLE", "UNKNOWN", "SKIPPED":
		return true
	case "NOHOTSPOT":
		return iface == ""
	}
	return false
}

func offloadGuardFreshState(hncDir string, maxAge time.Duration) (string, bool) {
	g := readOffloadGuard(hncDir)
	iface, down := offloadBinding(hncDir)
	if !offloadFresh(g, iface, down, maxAge) {
		return "", false
	}
	return asString(g["offload_state"]), true
}

// The controller emits one flat object. Reject duplicate keys (especially
// identity), truncated output, imprecise integers and nested data.
func flatProbeFields(raw string) map[string]any {
	if len(raw) == 0 || len(raw) > 4096 {
		return nil
	}
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.UseNumber()
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	m := make(map[string]any)
	for dec.More() {
		k, err := dec.Token()
		key, ok := k.(string)
		if err != nil || !ok {
			return nil
		}
		if _, duplicate := m[key]; duplicate {
			return nil
		}
		v, err := dec.Token()
		if _, nested := v.(json.Delim); err != nil || nested {
			return nil
		}
		m[key] = v
	}
	if tok, err := dec.Token(); err != nil || tok != json.Delim('}') || strings.TrimSpace(raw[dec.InputOffset():]) != "" {
		return nil
	}
	return m
}

func clsactCount(v any, limit int) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := n.Int64()
	if err != nil || i < 0 || i > int64(limit) {
		return 0, false
	}
	return int(i), true
}

// Use the same resolution as the native ingress preflight. Some ROMs
// grant RTNL read access but restrict the sysfs ifindex file.
func offloadIfindex(iface string) int {
	if !isValidHotspotIfaceName(iface) {
		return 0
	}
	idx, err := nlResolveIfaceIndexFn(iface)
	if err != nil {
		return 0
	}
	return idx
}

func controllerProbeEnv(dir string) *dpVerifyEnv {
	env := realDPVerifyEnv(&server{hncDir: dir})
	env.Ifindex = offloadIfindex
	return env
}

func readControllerProbe(env *dpVerifyEnv, iface, option string) (clsactCheckResult, map[string]any) {
	r := clsactCheckResult{Iface: iface, Reason: "iface_unavailable"}
	if env == nil || env.HNCDir == "" || env.Ifindex == nil || env.ReadFile == nil || !isValidHotspotIfaceName(iface) {
		return r, nil
	}
	statePath := filepath.Join(env.HNCDir, "run", "hnc_state")
	before, st := readOffloadSnapshot(statePath, 128)
	idx := env.Ifindex(iface)
	if idx <= 0 || st == nil || strings.TrimSpace(string(before)) != "ACTIVE:"+iface {
		return r, nil
	}
	r.Reason = "check_unavailable"
	ctl := filepath.Join(env.HNCDir, "bin", "hnc_clsact_ctl")
	if st, err := os.Lstat(ctl); err == nil && (!st.Mode().IsRegular() || st.Mode()&0111 == 0) {
		return r, nil
	}
	args := []string{"check", iface}
	if option != "" {
		args = append(args, option)
	}
	raw, err := dpRunQuickErr(env, ctl, args...)
	after, current := readOffloadSnapshot(statePath, 128)
	if env.Ifindex(iface) != idx || current == nil || !os.SameFile(st, current) ||
		!st.ModTime().Equal(current.ModTime()) || string(before) != string(after) {
		r.Reason = "iface_changed"
		return r, nil
	}
	m := flatProbeFields(raw)
	readIdx, hasIndex := clsactCount(m["ifindex"], 1<<31-1)
	if !hasIndex || readIdx != idx || m["iface"] != iface {
		return r, nil
	}
	reason, _ := m["reason_code"].(string)
	if err != nil || m["check_available"] != true {
		switch reason {
		case "iface_unavailable", "netlink_unavailable", "map_unreadable", "binding_unavailable":
			r.Reason = reason
		}
		return r, nil
	}
	return r, m
}

func clsactProbe(env *dpVerifyEnv, iface string, hooksOnly bool) (clsactCheckResult, map[string]any) {
	opt := ""
	if hooksOnly {
		opt = "--hooks"
	}
	r, m := readControllerProbe(env, iface, opt)
	if m == nil {
		return r, nil
	}
	reason, _ := m["reason_code"].(string)
	for _, k := range []string{"ok", "qdisc", "bpf_filter", "egress_filter", "egress_expected", "egress_degraded", "map", "mac_map", "stats_map", "bpf_map_readable", "map_binding_verified", "downlink_stats_ok"} {
		if _, ok := m[k].(bool); !ok {
			return r, nil
		}
	}
	r.Clsact = m["qdisc"] == true
	r.BPFFilter = m["bpf_filter"] == true
	r.Map = m["map"] == true
	r.Egress = m["egress_filter"] == true
	r.Degraded = m["egress_degraded"] == true
	_, ipOK := clsactCount(m["ip_entries"], 256)
	_, macOK := clsactCount(m["mac_entries"], 256)
	switch {
	case !r.Clsact || !r.BPFFilter:
		r.Reason = "not_attached"
	case !r.Map:
		r.Reason = "map_missing"
	case reason == "binding_mismatch":
		r.Reason = reason
	case !r.Egress || r.Degraded || m["mac_map"] != true || m["stats_map"] != true:
		r.Reason = "egress_degraded"
	case m["ok"] == true && reason == "ok" && m["egress_expected"] == true &&
		m["downlink_stats_ok"] == true && m["map_binding_verified"] == true &&
		m["bpf_map_readable"] == true && ipOK && macOK:
		r.OK = true
		r.Reason = "ok"
	default:
		return r, nil
	}
	r.Available = true
	return r, m
}

// Controls prove a recent verified intervention. Throughput and actual
// enforcement still require live class counters, not just a quiet sample.
func offloadControlCandidate(g map[string]any, iface string) bool {
	if g["generation_current"] != true || !offloadFresh(g, iface, false, offloadSampleTTL) ||
		(g["mode"] != "auto" && g["mode"] != "on") ||
		(g["offload_state"] != "IDLE" && g["offload_state"] != "CAPABLE") ||
		g["sample_available"] != true || g["sample_reason"] != "ok" || g["reason_code"] != "ok" ||
		g["fallback_active"] != true || g["slowpath"] != "ok" ||
		g["tether_setting_known"] != true || g["tether_offload_disabled"] != true {
		return false
	}
	switch g["hwnat"] {
	case "disabled", "already_disabled", "skipped_not_mtk", "skipped_qcom":
		return true
	}
	return false
}

// Probe the active adapter's canonical pin only for plausible candidates.
// A fresh settings value or a nonempty marker alone cannot establish that
// quota suppression survived a map replacement or a hotspot restart.
func verifiedOffloadUntil(hncDir, iface string) time.Time {
	if hncDir == "" || !isValidHotspotIfaceName(iface) {
		return time.Time{}
	}
	g := readOffloadGuard(hncDir)
	if !offloadControlCandidate(g, iface) {
		return time.Time{}
	}
	env := controllerProbeEnv(hncDir)
	_, quota := readControllerProbe(env, iface, "--quota")
	entries, ok := clsactCount(quota["tether_limit_entries"], 256)
	nonzero, nok := clsactCount(quota["tether_limit_nonzero"], 256)
	if quota["probe"] != "tether_quota" || !ok || !nok || entries == 0 || nonzero != 0 || quota["tether_limit_zeroed"] != true {
		return time.Time{}
	}
	after := readOffloadGuard(hncDir)
	if after["last_check"] != g["last_check"] || after["ifindex"] != g["ifindex"] || !offloadControlCandidate(after, iface) {
		return time.Time{}
	}
	checked, _ := guardInteger(after["last_check"])
	return time.Unix(checked, 0).Add(offloadSampleTTL)
}

// Consumers that display intervention require a bound, current sample.
// Keep this separate from raw, potentially historical config diagnostics.
func currentOffloadGuard(dir string, now time.Time) map[string]any {
	iface, down := offloadBinding(dir)
	if iface == "" || down {
		return nil
	}
	g := readOffloadGuard(dir)
	if g["generation_current"] != true || !offloadFreshAt(g, iface, false, offloadSampleTTL, now) {
		return nil
	}
	return g
}

// This describes the guard refresh cadence, not measured forwarding.
func offloadIntervening(g map[string]any) bool {
	return (g["mode"] == "on" || g["mode"] == "auto") && g["fallback_active"] == true &&
		(g["slowpath"] == "ok" || g["hwnat"] == "disabled")
}
