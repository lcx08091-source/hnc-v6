package main

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// delayTarget 是请求的 RTT、每方向抖动和每方向丢包率。
// 恢复、手动设置和状态查询共用范围检查，避免把损坏的值当成清除。
type delayTarget struct {
	delay, jitter int
	loss          float64
}

func parseDelayTarget(delay, jitter, loss string) (delayTarget, error) {
	d, validDelay := atoiClamp(delay, 0, 10000)
	j, validJitter := atoiClamp(jitter, 0, 5000)
	if !validDelay || !validJitter {
		return delayTarget{}, errors.New("delay_ms(0-10000)/jitter_ms(0-5000) out of range")
	}
	l, err := strconv.ParseFloat(loss, 64)
	if len(loss) > 32 || !floatRE.MatchString(loss) || err != nil || l < 0 || l > 100 {
		return delayTarget{}, errors.New("loss_pct out of range (0-100)")
	}
	return delayTarget{delay: d, jitter: j, loss: l}, nil
}

func (t delayTarget) active() bool       { return t != (delayTarget{}) }
func (t delayTarget) lossString() string { return strconv.FormatFloat(t.loss, 'f', -1, 64) }

func savedDelayTarget(dm map[string]interface{}) (delayTarget, error) {
	if enabled, present := dm["delay_enabled"]; present && !anyToRuleBool(enabled) {
		return delayTarget{}, nil
	}
	value := func(field string) string {
		v := strings.TrimSpace(anyToRuleString(dm[field]))
		if v == "" {
			return "0"
		}
		return v
	}
	return parseDelayTarget(value("delay_ms"), value("jitter_ms"), value("loss_pct"))
}

// 脚本只有完成实际下发后才产生一次收据。拒绝缺失、重复或未知模式，
// 避免把 0 退出码、旧脚本的日志或只恢复了下行误判为双向成功。
func delayReceipt(out string) (mode string, verified bool) {
	seenVerify := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "DELAY_APPLY_MODE="):
			if mode != "" {
				return "", false
			}
			mode = strings.TrimPrefix(line, "DELAY_APPLY_MODE=")
			if mode != "full" && mode != "egress_only" && mode != "none" {
				return "", false
			}
		case strings.HasPrefix(line, "DELAY_VERIFY="):
			if seenVerify || (line != "DELAY_VERIFY=verified" && line != "DELAY_VERIFY=applied") {
				return "", false
			}
			seenVerify = true
			verified = line == "DELAY_VERIFY=verified"
		}
	}
	if !seenVerify || mode == "" {
		return "", false
	}
	return mode, verified
}

func delayRollbackReceipt(out string) bool {
	seen := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "DELAY_ROLLBACK=") {
			continue
		}
		if seen || line != "DELAY_ROLLBACK=ok" {
			return false
		}
		seen = true
	}
	return seen
}

// remove 只返回核验结果；共享叶子的速率重置还需确认双向操作已完成。
func delayRateCleared(out string, reset bool) bool {
	var mode, verified bool
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "LIMIT_VERIFY="):
			if verified || line != "LIMIT_VERIFY=verified" {
				return false
			}
			verified = true
		case strings.HasPrefix(line, "LIMIT_APPLY_MODE="):
			if mode || line != "LIMIT_APPLY_MODE=full" {
				return false
			}
			mode = true
		}
	}
	return verified && (!reset || mode)
}

// 交互式命令和多口重放必须与状态读取使用同一网络目录。
// 指定目录时，缺失的测试接口不能回退成宿主机的同名接口。
func queueIfaceIndex(iface string) int {
	if !isValidHotspotIfaceName(iface) {
		return 0
	}
	if root := os.Getenv("HNC_SYS_NET"); root != "" {
		value, ok := readSmallSysfsFile(filepath.Join(root, iface, "ifindex"))
		n, valid := atoiClamp(value, 1, 2147483647)
		if ok && valid && strconv.Itoa(n) == value {
			return n
		}
		return 0
	}
	n, _ := nlIfaceIndexByName(iface)
	return n
}

// 设备列表仅做有界文件读取。脚本持有 tc_action.lock 时原子写入收据。
// 代次或目标不符时保留用户意图，禁止用上次热点会话证明本次已生效。
func delayDeviceStatus(hncDir, mac string, dm map[string]interface{}) (mode string, pending bool) {
	t, err := savedDelayTarget(dm)
	if err != nil {
		return "none", true
	}
	pending = anyToRuleBool(dm["delay_pending_sync"])
	mid, valid := atoiClamp(anyToRuleString(dm["mark_id"]), 1, 99)
	if !valid || !macRE.MatchString(mac) {
		return "none", pending || t.active()
	}
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "tc_delay_"+strconv.Itoa(mid)), 160)
	if err != nil {
		return "none", !os.IsNotExist(err) || pending || t.active()
	}
	fields := strings.Fields(string(b))
	if len(fields) != 6 || !isValidHotspotIfaceName(fields[0]) || fields[5] == "pending" {
		return "none", true
	}
	if !t.active() {
		return "none", fields[5] != "none"
	}
	applied, err := parseDelayTarget(fields[2], fields[3], fields[4])
	if err != nil || applied != t || (fields[5] != "full" && fields[5] != "egress_only") {
		return "none", true
	}
	root := os.Getenv("HNC_SYS_NET")
	if root == "" {
		root = "/sys/class/net"
	}
	idx, ok := readSmallSysfsFile(filepath.Join(root, fields[0], "ifindex"))
	if _, valid := atoiClamp(idx, 1, 2147483647); !ok || !valid || idx != fields[1] {
		return "none", true
	}
	return fields[5], false
}
