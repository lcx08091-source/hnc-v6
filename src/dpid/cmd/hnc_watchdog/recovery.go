package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"
)

// 关热点时即使旧口仍在（如共用 STA/AP 的 WLAN），也必须释放 HNC 自己的重定向。
// 清理失败保留待办；重新上线先清理旧口，避免两个接口共享旧的 IFB 规则。
func recordRetiringIface(iface string) error {
	return wdWriteAtomic(filepath.Join(natRunDir, "tc_cleanup_pending"), []byte(iface), 0600)
}

func finishRetirement(r *restoreThrottle) bool {
	now := nowFn()
	if r != nil && now.Before(r.cleanupAfter) {
		return false
	}
	path := filepath.Join(natRunDir, "tc_cleanup_pending")
	old, err := readWDFile(path, 128)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err == nil {
		// 仅允许本模块写入的合法接口名。对当前代次和资源归属的核对在 tc_manager 锁内完成。
		if !validWDInterface(string(old)) {
			logf("retire_iface: invalid pending interface, dropping corrupt request")
			return os.Remove(path) == nil
		}
		res := runActionFn("retire_iface", string(old))
		touchMainLoopStep()
		if res.err == nil && res.exitCode == 0 {
			if err = os.Remove(path); err == nil || errors.Is(err, os.ErrNotExist) {
				return true
			}
		} else {
			logf("retire_iface: %q rc=%d err=%v, deferring activation", old, res.exitCode, res.err)
		}
	}
	if err != nil {
		logf("retire_iface: marker error: %v", err)
	}
	if r != nil {
		r.cleanupAfter = now.Add(time.Minute)
	}
	return false
}

func validWDInterface(s string) bool {
	if s == "" || s == "lo" || s == "ifb0" || len(s) > 15 || s == "." || s == ".." || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.' || c == '-' || c == ':' {
			continue
		}
		return false
	}
	return true
}

// shell 完成激活后才输出 ACTIVE:<iface>。物理激活和规则恢复是两条独立事实，
// 例如内核缺少 IFB 时 tc_manager 返回部分成功 8，不能因此反复从头初始化。
func activated(res actionResult, iface string) bool {
	if res.err != nil {
		return false
	}
	if res.exitCode == 0 {
		return true
	}
	if res.stdout == "ACTIVE:"+iface {
		logf("ACTIVE:%s rule restore incomplete rc=%d", iface, res.exitCode)
		return true
	}
	return false
}

const dhcpGrace = 15 * time.Second

// 设备规则依赖新租约。仅有这类策略时安排一次初始化后的刷新。
// 待机、暂停、网卡切换、ifindex 变化或完整恢复都会取消它。
func (r *restoreThrottle) afterActivation(iface string, res actionResult) time.Duration {
	if r == nil {
		return intervalNormal
	}
	r.refreshAt = time.Time{}
	r.recordHealthyIface(iface, readPositiveIfIndex(iface))
	if res.exitCode != 0 && res.exitCode != 8 {
		return intervalRecovery
	}
	if r.activeIfIndex <= 0 {
		return intervalNormal
	}
	b, err := readWDFile(filepath.Join(natDataDir, "rules.json"), 16<<20)
	if err != nil {
		return intervalNormal
	}
	var rules struct {
		Devices map[string]json.RawMessage `json:"devices"`
	}
	if json.Unmarshal(b, &rules) != nil || len(rules.Devices) == 0 {
		return intervalNormal
	}
	r.refreshAt = nowFn().Add(dhcpGrace)
	return dhcpGrace
}

func (r *restoreThrottle) refreshDue(iface string, idx int, now time.Time) bool {
	if r == nil || r.refreshAt.IsZero() {
		return false
	}
	if r.activeIface != iface || r.activeIfIndex != idx || idx <= 0 {
		r.refreshAt = time.Time{}
		return false
	}
	if now.Before(r.refreshAt) {
		return false
	}
	r.refreshAt = time.Time{}
	return !cleanupRulesMarkerActive(natRunDir, now)
}

// 运行中 IFB 读回持续失败时，脚本设置半小时冷却；代次变化时立即再试。
func uplinkCooling(iface string, now time.Time) bool {
	b, err := readWDFile(filepath.Join(natRunDir, "uplink_unsupported"), 4096)
	if err != nil {
		return false
	}
	var m struct {
		Iface   string
		Ifindex int
		Since   int64
	}
	if json.Unmarshal(b, &m) != nil || m.Iface != iface || m.Ifindex != readPositiveIfIndex(iface) {
		return false
	}
	age := now.Sub(time.Unix(m.Since, 0))
	return age >= 0 && age < 30*time.Minute
}
