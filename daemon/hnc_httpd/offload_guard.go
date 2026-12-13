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

// readOffloadGuard 解析状态文件; 不存在/损坏返回 nil(JSON 输出 null)
func readOffloadGuard(hncDir string) map[string]interface{} {
	b, err := os.ReadFile(offloadGuardPath(hncDir))
	if err != nil || len(b) == 0 {
		return nil
	}
	var m map[string]interface{}
	if json.Unmarshal(b, &m) != nil {
		return nil
	}
	return m
}

const offloadSampleTTL = 90 * time.Second

// hnc_state 是状态机发布的物理接口。不能用缓存中过期的 ACTIVE 冒充新一代的流量。
func offloadBinding(hncDir string) (iface string, down bool) {
	b, err := os.ReadFile(filepath.Join(hncDir, "run", "hnc_state"))
	if err != nil {
		return "", false
	}
	line := strings.TrimSpace(string(b))
	if strings.HasPrefix(line, "ACTIVE:") {
		return strings.TrimPrefix(line, "ACTIVE:"), false
	}
	return "", line == "PENDING"
}

func offloadFresh(g map[string]any, iface string, down bool, maxAge time.Duration) bool {
	return offloadFreshAt(g, iface, down, maxAge, time.Now())
}
func offloadFreshAt(g map[string]any, iface string, down bool, maxAge time.Duration, now time.Time) bool {
	if g == nil {
		return false
	}
	lc, _ := toInt64(g["last_check"])
	age := now.Sub(time.Unix(lc, 0))
	if lc <= 0 || age > maxAge || age < -5*time.Second {
		return false
	}
	state := asString(g["offload_state"])
	if down {
		return state == "NOHOTSPOT" || state == "SKIPPED"
	}
	if iface != "" && iface != asString(g["iface"]) {
		return false
	}
	if idx, _ := toInt64(g["ifindex"]); idx > 0 && (!isValidHotspotIfaceName(iface) || int64(sysIfindex(iface)) != idx) {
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
func clsactFields(raw string) map[string]any {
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

func clsactProbe(env *dpVerifyEnv, iface string, hooksOnly bool) (clsactCheckResult, map[string]any) {
	r := clsactCheckResult{Iface: iface, Reason: "iface_unavailable"}
	if env == nil || env.HNCDir == "" || env.Ifindex == nil || env.ReadFile == nil || !isValidHotspotIfaceName(iface) {
		return r, nil
	}
	current := func() bool {
		raw, err := env.ReadFile(filepath.Join(env.HNCDir, "run", "hnc_state"))
		return err == nil && strings.TrimSpace(string(raw)) == "ACTIVE:"+iface
	}
	idx := env.Ifindex(iface)
	if idx <= 0 || !current() {
		return r, nil
	}
	r.Reason = "check_unavailable"
	ctl := filepath.Join(env.HNCDir, "bin", "hnc_clsact_ctl")
	if st, err := os.Lstat(ctl); err == nil && (!st.Mode().IsRegular() || st.Mode()&0111 == 0) {
		return r, nil
	}
	args := []string{"check", iface}
	if hooksOnly {
		args = append(args, "--hooks")
	}
	raw, err := dpRunQuickErr(env, ctl, args...)
	if env.Ifindex(iface) != idx || !current() {
		r.Reason = "iface_changed"
		return r, nil
	}
	m := clsactFields(raw)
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
