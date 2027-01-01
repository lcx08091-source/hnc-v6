package main

import (
	"errors"
	"math"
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

// netem 以 32 位概率记录丢包；tc 以六位有效数字输出百分比。
// 容许一个概率步长和文本末位的半个单位。这里只比较队列配置，
// 不能由此推断实测丢包率。与 tc_manager.sh 的 loss_ok 保持一致。
func netemLossMatches(got, want float64) bool {
	if got == 0 || want == 0 {
		return got == want
	}
	const quantum = 100.0 / (1<<32 - 1)
	rounding := 0.00005
	for n := want; n > 0 && n < 10; n *= 10 {
		rounding /= 10
	}
	return math.Abs(got-want) <= quantum+rounding
}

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

// 保护记录只能排除冲突，不能单独证明队列已经生效。需要上传半程时
// 必须有同代记录。跨口沿用回执时还需要当前主口的同代记录。
func delayMarkerMatches(dir, root, iface, classID string, want delayTarget, required bool) bool {
	path := filepath.Join(dir, "run", "tc_netem_"+iface+"."+classID)
	record, _, err := readBackupRegular(path, 160)
	if err != nil {
		return !required && os.IsNotExist(err)
	}
	fields := strings.Fields(string(record))
	current, ok := readSmallSysfsFile(filepath.Join(root, iface, "ifindex"))
	if _, valid := atoiClamp(current, 1, 2147483647); !ok || !valid || len(fields) != 4 || fields[0] != current {
		return false
	}
	got, err := parseDelayTarget(fields[1], fields[2], fields[3])
	return err == nil && got.delay == want.delay && got.jitter == want.jitter && netemLossMatches(got.loss, want.loss)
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
	if (len(fields) != 6 && len(fields) != 7) || !isValidHotspotIfaceName(fields[0]) || fields[5] == "pending" || (len(fields) == 7 && fields[5] != "full") {
		return "none", true
	}
	if !t.active() {
		return "none", fields[5] != "none"
	}
	// 接口可以在热点关闭后继续存在。明确停用或状态文件无法核实
	// 时不能沿用上次会话的收据。冷启动尚未生成状态文件时兼容旧版。
	state := readLiveHotspotState(hncDir)
	if state.invalid || state.off != "" {
		return "none", true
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
	classID := classIDStringForMid(mid)
	down := t
	if fields[5] == "full" {
		up := t
		up.delay = t.delay / 2
		down.delay -= up.delay
		// 新收据将必要上行绑定到具体 IFB 代次。旧版六列收据至少要求现有
		// 同代保护记录，防止 IFB 被清理后从待同步重新变成双向。
		if len(fields) == 7 {
			want := "-"
			if up.active() {
				idx, ok := readSmallSysfsFile(filepath.Join(root, "ifb0", "ifindex"))
				if !ok {
					return "none", true
				}
				want = "ifb0:" + idx
			}
			if fields[6] != want {
				return "none", true
			}
		}
		if !delayMarkerMatches(hncDir, root, "ifb0", classID, up, up.active()) {
			return "none", true
		}
	}
	// 多口重放最后写入的下游可能不是主口。仅凭旧接口仍存在，无法
	// 区分同一轮多口重放与主口已被替换但尚未恢复的旧会话。
	if !delayMarkerMatches(hncDir, root, fields[0], classID, down, len(fields) == 7) ||
		state.iface != "" && state.iface != fields[0] && !delayMarkerMatches(hncDir, root, state.iface, classID, down, true) {
		return "none", true
	}
	return fields[5], false
}
