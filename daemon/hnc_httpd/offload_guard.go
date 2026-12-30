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

// 运行状态文件是原子更新的小型快照。
// 查询状态时拒绝命名管道和符号链接，避免阻塞或误读替换后的文件。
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

// 旧版状态文件仍可展示采样值。要确认干预状态，
// 必须核实新版文件中的启动标识和热点代次仍然有效。
func readOffloadGuard(hncDir string) map[string]any {
	return readOffloadGuardForState(hncDir, nil)
}

func readOffloadGuardForState(hncDir string, state os.FileInfo) map[string]any {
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
		if state == nil {
			state, _ = os.Lstat(filepath.Join(hncDir, "run", "hnc_state"))
		}
		_, pauseErr := os.Lstat(filepath.Join(hncDir, "data", "hnc.paused"))
		m["generation_current"] = os.IsNotExist(pauseErr) && state != nil && state.Mode().IsRegular() &&
			!state.ModTime().After(st.ModTime()) && guardBootMatches(id)
	}
	return m
}

const offloadSampleTTL = 90 * time.Second

// hnc_state 是状态机发布的物理接口。不能用缓存中过期的 ACTIVE 冒充新一代的流量。
func offloadBinding(hncDir string) (iface string, down bool) {
	iface, down, _ = offloadBindingSnapshot(hncDir)
	return iface, down
}

// 看门狗在热点切换时原子发布 hnc_state。同名同索引重开也不能复用上一轮流量样本。
func offloadBindingSnapshot(hncDir string) (iface string, down bool, state os.FileInfo) {
	if hncDir == "" {
		return "", false, nil
	}
	b, st := readOffloadSnapshot(filepath.Join(hncDir, "run", "hnc_state"), 128)
	if st == nil {
		return "", false, nil
	}
	line := strings.TrimSpace(string(b))
	if name, ok := strings.CutPrefix(line, "ACTIVE:"); ok && isValidHotspotIfaceName(name) {
		return name, false, st
	}
	return "", line == "PENDING", st
}

func offloadFresh(g map[string]any, iface string, down bool, maxAge time.Duration) bool {
	return offloadFreshAt(g, iface, down, maxAge, time.Now())
}

func offloadFreshAt(g map[string]any, iface string, down bool, maxAge time.Duration, now time.Time) bool {
	return offloadFreshAtIndex(g, iface, down, maxAge, now, offloadIfindex)
}

// 自检的模拟环境提供自己的接口索引，避免读取宿主网络。
func offloadFreshAtIndex(g map[string]any, iface string, down bool, maxAge time.Duration, now time.Time, index func(string) int) bool {
	if g == nil {
		return false
	}
	// 数据面读取的原始文件和 API 整理后的副本，都要核对是否来自本次启动。
	// API 仅返回核验结果，不暴露启动 UUID。
	fresh, bound := g["generation_current"]
	if id, raw := g["boot_id"]; raw {
		fresh, bound = guardBootMatches(id), true
	}
	if bound && fresh != true {
		return false
	}
	lc, valid := evidenceInteger(g["last_check"])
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
	idx, valid := evidenceInteger(g["ifindex"])
	if bound && iface != "" && (!valid || idx <= 0) {
		return false
	}
	if idx > 0 && (!isValidHotspotIfaceName(iface) || int64(index(iface)) != idx) {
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

// 控制器只返回一个扁平对象。拒绝重复键、截断输出和嵌套数据，
// 尤其要避免标识字段被覆盖。保留数字原文供后续精确校验整数。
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

// 接口索引的查询方式与原生入站预检一致。
// 部分 ROM 允许读取 RTNL，却限制访问 sysfs 中的 ifindex 文件。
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

// 近期干预记录只用于筛选待核实的状态。
// 评估吞吐量和实际限速效果还需实时分类计数，单次空闲采样不足为据。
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

// 仅对通过初筛的状态，读取当前适配器固定路径下的配额表。
// 映射替换或热点重启后，单凭最新设置值或非空标记，
// 无法确认配额对硬件卸载的抑制仍然有效。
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
	checked, _ := evidenceInteger(after["last_check"])
	return time.Unix(checked, 0).Add(offloadSampleTTL)
}

// 展示干预情况时，样本必须在有效期内且匹配当前接口代次。
// 配置诊断可能保留历史记录，需单独处理。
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

// 该判断用于确定守护程序的刷新频率，无法反映实际转发情况。
func offloadIntervening(g map[string]any) bool {
	return (g["mode"] == "on" || g["mode"] == "auto") && g["fallback_active"] == true &&
		(g["slowpath"] == "ok" || g["hwnat"] == "disabled")
}
