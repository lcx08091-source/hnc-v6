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
