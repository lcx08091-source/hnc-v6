package main

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// 关热点时即使旧口仍在（如共用 STA/AP 的 WLAN），也必须释放 HNC 自己的重定向。
// 清理失败保留待办；重新上线先清理旧口，避免两个接口共享旧的 IFB 规则。
func recordRetiringIface(iface string) error {
	if !validWDInterface(iface) {
		return errors.New("invalid retirement interface")
	}
	path := filepath.Join(natRunDir, "tc_cleanup_pending")
	if err := checkRuntimeTarget(path); err != nil {
		return err
	}
	return wdWriteAtomic(path, []byte(iface), 0600)
}

func finishRetirement(r *restoreThrottle) bool {
	now := nowFn()
	if r != nil && now.Before(r.cleanupAfter) {
		return false
	}
	path := filepath.Join(natRunDir, "tc_cleanup_pending")
	before, _ := os.Lstat(path)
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
			// 脚本执行期间可能收到新的清理请求。
			// 只移除本次已完成的请求，文件的 inode 也必须一致。
			after, seen := os.Lstat(path)
			if os.IsNotExist(seen) {
				return true
			}
			current, readErr := readWDFile(path, 128)
			if seen != nil || before == nil || readErr != nil || !os.SameFile(before, after) || string(current) != string(old) {
				return false
			}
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
	return res.err == nil && res.exitCode >= 0 && validWDInterface(iface) && res.stdout == "ACTIVE:"+iface
}

type activationRetry struct {
	source, iface string
	idx           int
	last          time.Time
	delay         time.Duration
}

// 只有驱动脚本可以提交 ACTIVE。下发动作时绑定已观测的 ifindex，
// 收到脚本的明确确认后还要独立读回核对，
// 两者都通过后才可启动 M4 或为这一代接口安排任务。
func (r *restoreThrottle) activate(source, iface, ip string) time.Duration {
	if r == nil {
		r = &restoreThrottle{}
	}
	if !validWDInterface(iface) {
		return intervalRecovery
	}
	idx := readPositiveIfIndex(iface)
	if idx <= 0 || strings.Contains(ip, ":") || !isHotspotPrivateIPv4(net.ParseIP(ip)) ||
		watchdogShouldStop() || cleanupRulesMarkerActive(natRunDir, nowFn()) {
		return intervalRecovery
	}
	key := &r.activation
	now := nowFn()
	if key.source != source || key.iface != iface || key.idx != idx {
		*key = activationRetry{source: source, iface: iface, idx: idx}
	}
	if age := now.Sub(key.last); age >= 0 && age < key.delay {
		return key.delay - age
	}
	name := "full_init"
	args := []string{iface, ip, strconv.Itoa(idx)}
	if source != "" {
		if !validWDInterface(source) {
			return intervalRecovery
		}
		name = "migrate"
		args = append([]string{source}, args...)
	}
	res := runActionFn(name, args...)
	touchMainLoopStep()
	if !activated(res, iface) || !activeGeneration(iface, idx) {
		key.last = nowFn()
		key.delay = min(max(intervalRecovery, key.delay*2), 5*time.Minute)
		logf("%s %s/%d unconfirmed rc=%d err=%v retry=%v", name, iface, idx, res.exitCode, res.err, key.delay)
		return key.delay
	}
	*key = activationRetry{}
	m4Writer.tick(iface, nowFn())
	wakeAppLimitLoop()
	wakeOffloadSched()
	return r.afterActivation(iface, idx, res)
}

func activeGeneration(iface string, idx int) bool {
	return idx > 0 && !watchdogShouldStop() && !cleanupRulesMarkerActive(natRunDir, nowFn()) &&
		readState() == (wdState{kind: stateActive, iface: iface}) && readPositiveIfIndex(iface) == idx
}

const dhcpGrace = 15 * time.Second

// 设备规则依赖新租约。仅有这类策略时安排一次初始化后的刷新。
// 待机、暂停、网卡切换、ifindex 变化或完整恢复都会取消它。
func (r *restoreThrottle) afterActivation(iface string, idx int, res actionResult) time.Duration {
	if r == nil {
		return intervalNormal
	}
	r.refreshAt = time.Time{}
	r.refreshDelay = 0
	r.recordHealthyIface(iface, idx)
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

// 脚本可能在写入待处理标记前就因锁忙退出。
// 保留延迟的 DHCP 刷新请求，直到刷新成功或由全量恢复接手。
func (r *restoreThrottle) deferRefresh(iface string, idx int) {
	if !activeGeneration(iface, idx) || pendingForGeneration(iface, idx).core() {
		return
	}
	r.refreshDelay = min(max(intervalRecovery, r.refreshDelay*2), 5*time.Minute)
	r.refreshAt = nowFn().Add(r.refreshDelay)
}

// 运行中 IFB 读回持续失败时，脚本设置半小时冷却；代次变化时立即再试。
func uplinkCooling(iface string, now time.Time) bool {
	b, err := readWDFile(filepath.Join(natRunDir, "uplink_unsupported"), 4096)
	if err != nil {
		return false
	}
	var m struct {
		Iface       string
		Ifindex     int
		Since       int64
		Unsupported bool `json:"ifb_unsupported"`
	}
	if json.Unmarshal(b, &m) != nil || !m.Unsupported || m.Iface != iface || m.Ifindex <= 0 || m.Ifindex != readPositiveIfIndex(iface) {
		return false
	}
	age := now.Sub(time.Unix(m.Since, 0))
	return age >= 0 && age < 30*time.Minute && now.Unix()-m.Since <= capUptime()
}
