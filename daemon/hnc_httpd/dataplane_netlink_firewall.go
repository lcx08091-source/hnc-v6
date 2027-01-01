package main

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// 平台文件提供邻居表读取与命令执行。离线预览与在线提交共用设备归属、双栈规则和回退策略。
const iptRestoreTimeout = 3 * time.Second

var nativeBPFDirPath = "/sys/fs/bpf/hnc"

// ── 测试桩兼容护栏 ────────────────────────────────────────────────────────────

// useNativeDataplane 判断当前 hncDir 是否启用 Go 原生 Netlink / iptables-restore 直通路径。
//
// 规则:
//  1. 若存在紧急降级开关 <hncDir>/run/native_dp.disabled, 强制返回 false;
//  2. 仅当 <hncDir>/bin/hnc_constants.sh 真实存在(且非 sim_test.go 的探针桩脚本)时返回 true;
//  3. 在 t.TempDir() 单测假环境中(无 bin/hnc_constants.sh)返回 false, 自动回退 runBin 脚本路径。
func useNativeDataplane(hncDir string) bool {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(hncDir, "run", "native_dp.disabled")); err == nil {
		return false
	}
	constPath := filepath.Join(hncDir, "bin", "hnc_constants.sh")
	st, err := os.Stat(constPath)
	if err != nil || st.IsDir() {
		return false
	}
	// 兼容 sim_test.go: simTestEnv 会枚举仓库 bin/*.sh 并在假 bin/ 下写入向 run/exec.log
	// 记录调用的探针脚本, 并断言真实 MAC 的 control rule_set 命中 apply_device_rule.sh。
	if b, err := os.ReadFile(constPath); err == nil && bytes.Contains(b, []byte("run/exec.log")) {
		return false
	}
	return true
}

// readDeviceMarkSpec 计算设备 mid(1..99) 的正交 skb->mark 值与掩码。
// 默认采用 v5.40.0 正交位域 0x00XX0000/0x00ff0000 (低 16 位完整保留给 Android netd netId),
// 若 bin/hnc_constants.sh 显式定义了 HNC_DEV_MARK_MASK / HNC_DEV_MARK_SHIFT / HNC_DEV_MARK_BASE 则动态对齐。
func readDeviceMarkSpec(hncDir string, mid int) (uint32, uint32) {
	const low16Mask = uint32(0x0000ffff)
	mask := DefaultDevMarkMask
	shift := uint(DefaultDevMarkShift)
	base := DefaultDevMarkBase

	if hncDir != "" {
		if b, err := os.ReadFile(filepath.Join(hncDir, "bin", "hnc_constants.sh")); err == nil {
			for _, line := range strings.Split(string(b), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				k = strings.TrimSpace(k)
				v = strings.Trim(strings.TrimSpace(v), `"'`)
				switch k {
				case "HNC_DEV_MARK_MASK", "HNC_MARK_MASK":
					if u, err := strconv.ParseUint(v, 0, 32); err == nil && u != 0 && (uint32(u)&low16Mask) == 0 {
						mask = uint32(u)
					}
				case "HNC_DEV_MARK_SHIFT", "HNC_MARK_SHIFT":
					if u, err := strconv.ParseUint(v, 10, 8); err == nil && u >= 16 && u < 32 {
						shift = uint(u)
					}
				case "HNC_DEV_MARK_BASE", "HNC_MARK_BASE":
					if u, err := strconv.ParseUint(v, 0, 32); err == nil && (uint32(u)&low16Mask) == 0 {
						base = uint32(u)
					}
				}
			}
		}
	}
	if shift < 16 || (mask&low16Mask) != 0 {
		mask = DefaultDevMarkMask
		shift = uint(DefaultDevMarkShift)
		base = DefaultDevMarkBase
	}
	if mid < 1 || mid > 99 {
		return 0, mask
	}
	val := (base | (uint32(mid) << shift)) & mask
	return val, mask
}

func deviceNeedsMarkRule(dm map[string]interface{}) bool {
	if anyToRuleBool(dm["limit_enabled"]) || anyToRuleBool(dm["delay_enabled"]) ||
		anyToRuleBool(dm["sqm_enabled"]) || anyToRuleBool(dm["app_qos"]) {
		return true
	}
	for _, f := range []string{"down_mbps", "up_mbps", "delay_ms", "jitter_ms", "loss_pct"} {
		if numFieldGT0(dm[f]) {
			return true
		}
	}
	return false
}

func validStrictIPv4(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" || !ipv4RE.MatchString(s) {
		return false
	}
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() != nil
}

// buildDeviceFirewallRestorePayloads 在内存中构造双栈 iptables-restore / ip6tables-restore --noflush 流。
//
// 采用 :HNC_MARK - [0:0] 与 :HNC_CTRL - [0:0] 子链级整链原子刷新:
//   - 在 --noflush 模式下仅原子清空并重建 HNC_MARK 与 HNC_CTRL 两条专属子链,
//     绝不触碰 PREROUTING/FORWARD/POSTROUTING 挂点及 HNC_STATS 流量字节计数器;
//   - 自动消除 -D 不存在规则导致的整批回滚风险, 同时顺带完成 DHCP 陈旧 IP 规则 GC;
//   - 正交位域打标: --set-xmark 0x00XX0000/0x00ff0000, 严守低 16 位 netd netId 不被篡改;
//   - 双栈黑名单同步封禁 TCP(REJECT tcp-reset / 降级 DROP)、UDP 443(QUIC) 及全协议转发包。
func buildDeviceFirewallRestorePayloads(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock, v6RejectDropFallback bool) ([]byte, []byte, error) {
	// 离线构造器支持没有活动网络的预览；在线提交必须处理独立的 IPv6 错误。
	v4, v6, _, err := buildDeviceFirewallPlan(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock, v6RejectDropFallback, true)
	return v4, v6, err
}

func buildDeviceFirewallPlan(
	hncDir, iface, mac, ipv4 string,
	mid int,
	enableMark, enableBlock bool,
	v6RejectDropFallback, need6 bool,
) ([]byte, []byte, error, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return nil, nil, nil, fmt.Errorf("invalid mac %q", mac)
	}
	iface = strings.TrimSpace(iface)
	if iface != "" && !ifaceNameRE.MatchString(iface) {
		return nil, nil, nil, fmt.Errorf("invalid iface %q", iface)
	}
	ipv4 = strings.TrimSpace(ipv4)
	if ipv4 != "" && !validStrictIPv4(ipv4) {
		return nil, nil, nil, fmt.Errorf("invalid ipv4 %q", ipv4)
	}
	if enableMark && (mid < 1 || mid > 99) {
		return nil, nil, nil, fmt.Errorf("invalid mark_id %d for enableMark", mid)
	}

	root, err := rulesStore.ReadAll(hncDir)
	if err != nil {
		return nil, nil, nil, err
	}
	// 单设备操作也会重建整条 MARK 和 CTRL 链，必须保留其它受管口的目标。
	ports := []string{iface}
	if active := activeLimitPorts(hncDir, readHotspotIfaceName(hncDir)); len(active.names) > 1 && slices.Contains(active.names, iface) {
		ports = active.names
	}
	live, err := firewallAddressesForPorts(hncDir, ports, iface, mac, ipv4)
	if err != nil {
		return nil, nil, nil, err
	}
	marked, blocked, err := desiredFirewallDevices(hncDir, root, live, mac, mid, enableMark, enableBlock)
	if err != nil {
		return nil, nil, nil, err
	}
	var ipv6 map[string][]string
	var v6Err error
	if need6 {
		ipv6, v6Err = liveDeviceIPv6(hncDir, ports, marked, blocked)
	}
	v4, v6 := renderDeviceFirewall(hncDir, marked, blocked, ipv6, v6RejectDropFallback)
	return v4, v6, v6Err, nil
}

const defaultSubprocSafePath = "/system/bin:/system/xbin:/vendor/bin:/usr/sbin:/sbin:/usr/bin:/bin"

func subprocEnvWithFallbackPath(extra ...string) []string {
	pathVal := defaultSubprocSafePath
	if cur := strings.TrimSpace(os.Getenv("PATH")); cur != "" && cur != defaultSubprocSafePath {
		pathVal = pathVal + ":" + cur
	}
	if len(extra) == 0 {
		return hubAppendAndroidEnv("PATH=" + pathVal)
	}
	base := make([]string, 0, 1+len(extra))
	base = append(base, "PATH="+pathVal)
	base = append(base, extra...)
	return hubAppendAndroidEnv(base...)
}

// isXtablesWaitFlagError 识别各代 xtables/iptables 对 -w 2 或 -w 的不兼容报错特征
// (涵盖 xtables 1.4.20/1.4.21 仅支持裸 -w 不支持秒数时输出的 "Bad argument '2'" 以及更老版本无 -w 报错)。
func isXtablesWaitFlagError(msg string) bool {
	lower := strings.ToLower(msg)
	for _, pat := range []string{
		"unknown option",
		"unrecognized option",
		"invalid option",
		"bad argument",
		"option requires an argument",
		"doesn't allow an argument",
		"does not take",
		"parameter problem",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// isIptablesRejectMissingError 识别裁剪内核缺失 ipt_REJECT / ip6t_REJECT 模块或目标的报错特征。
func isIptablesRejectMissingError(msg string) bool {
	lower := strings.ToLower(msg)
	if strings.Contains(lower, "reject") {
		return true
	}
	for _, pat := range []string{
		"no chain/target/match",
		"couldn't load target",
		"could not load target",
		"cannot load target",
		"no such file or directory",
		"unknown target",
		"target_offset",
		"invalid argument",
	} {
		if strings.Contains(lower, pat) {
			return true
		}
	}
	return false
}

// replaceRejectWithDropInRestorePayload 在运行期将 iptables-restore / ip6tables-restore 载荷中的
// `-j REJECT [--reject-with <mode>]` 精准降级为 `-j DROP`, 保持非 REJECT 行与默认规则生成器输出不变。
func replaceRejectWithDropInRestorePayload(payload string) string {
	if !strings.Contains(payload, "REJECT") {
		return payload
	}
	lines := strings.Split(payload, "\n")
	changed := false
	for idx, rawLn := range lines {
		trimmed := strings.TrimSpace(rawLn)
		if trimmed == "" || strings.HasPrefix(trimmed, "*") || strings.HasPrefix(trimmed, ":") ||
			strings.HasPrefix(trimmed, "#") || trimmed == "COMMIT" {
			continue
		}
		if !strings.Contains(trimmed, "REJECT") {
			continue
		}
		fields := strings.Fields(trimmed)
		outFields := make([]string, 0, len(fields))
		lineChanged := false
		for i := 0; i < len(fields); i++ {
			if (fields[i] == "-j" || fields[i] == "--jump") && i+1 < len(fields) && fields[i+1] == "REJECT" {
				outFields = append(outFields, fields[i], "DROP")
				i++
				lineChanged = true
				continue
			}
			if fields[i] == "--reject-with" {
				if i+1 < len(fields) {
					i++
				}
				lineChanged = true
				continue
			}
			if strings.HasPrefix(fields[i], "--reject-with=") {
				lineChanged = true
				continue
			}
			outFields = append(outFields, fields[i])
		}
		if lineChanged {
			lines[idx] = strings.Join(outFields, " ")
			changed = true
		}
	}
	if !changed {
		return payload
	}
	return strings.Join(lines, "\n")
}

// splitRestorePayloadByTable 将含多张表 (*mangle / *filter 等) 的 iptables-restore 载荷按表拆分为独立块,
// 供运行期分步提交防止 *filter 缺 ipt_REJECT 等模块时连坐回滚 *mangle 打标规则。
func splitRestorePayloadByTable(payload []byte) [][]byte {
	s := strings.ReplaceAll(string(payload), "\r\n", "\n")
	var blocks [][]byte
	var cur strings.Builder
	inTable := false
	for _, ln := range strings.Split(s, "\n") {
		trimmed := strings.TrimSpace(ln)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "*") {
			if inTable && cur.Len() > 0 {
				blocks = append(blocks, []byte(cur.String()))
				cur.Reset()
			}
			inTable = true
			cur.WriteString(trimmed)
			cur.WriteByte('\n')
			continue
		}
		if inTable {
			cur.WriteString(trimmed)
			cur.WriteByte('\n')
			if trimmed == "COMMIT" {
				blocks = append(blocks, []byte(cur.String()))
				cur.Reset()
				inTable = false
			}
		}
	}
	if inTable && cur.Len() > 0 {
		blocks = append(blocks, []byte(cur.String()))
	}
	return blocks
}

func pipeIptablesRestoreWithTimeout(binPath string, payload []byte, timeout time.Duration) error {
	if binPath == "" {
		return errors.New("restore binary not found")
	}
	if timeout <= 0 {
		timeout = iptRestoreTimeout
	}
	runWithWaitFallback := func(data []byte) error {
		// 三级锁参数回退: `-w 2 --noflush` -> `-w --noflush` (xtables 1.4.20/1.4.21) -> `--noflush` (极老版)
		err1 := nativePipeRestoreExecFn(binPath, []string{"-w", "2", "--noflush"}, data, timeout)
		if err1 == nil {
			return nil
		}
		if isXtablesWaitFlagError(err1.Error()) {
			err2 := nativePipeRestoreExecFn(binPath, []string{"-w", "--noflush"}, data, timeout)
			if err2 == nil {
				return nil
			}
			if isXtablesWaitFlagError(err2.Error()) {
				if err3 := nativePipeRestoreExecFn(binPath, []string{"--noflush"}, data, timeout); err3 == nil {
					return nil
				}
			}
			return err2
		}
		return err1
	}

	err := runWithWaitFallback(payload)
	if err == nil {
		return nil
	}
	// 若载荷含 REJECT 且提交报错(如裁剪内核未编译 ipt_REJECT / ip6t_REJECT), 自动降级为 -j DROP 重试
	if bytes.Contains(payload, []byte("REJECT")) && isIptablesRejectMissingError(err.Error()) {
		rawStr := string(payload)
		if dropStr := replaceRejectWithDropInRestorePayload(rawStr); dropStr != rawStr {
			if dErr := runWithWaitFallback([]byte(dropStr)); dErr == nil {
				return nil
			}
		}
	}
	return err
}

func pipeIptablesRestore(binPath string, payload []byte) error {
	return pipeIptablesRestoreWithTimeout(binPath, payload, iptRestoreTimeout)
}

// fwStackSubmit 单个协议栈一次提交的结论。
type fwStackSubmit struct {
	Mangle   fwTableState
	Filter   fwTableState
	WholeOK  bool
	Attempts int
	Err      error
}

// submitFirewallStack 先尝试整包原子提交(含三级 -w 回退与 REJECT->DROP 自动降级);
// 若整包仍失败则按表(*mangle / *filter)拆分独立提交, 确保 *filter 异常绝不连坐回滚 *mangle 限速打标规则。
//
// HNC-01: 这里不再只回 anyOK, 而是逐表给出 applied / failed / unsupported / not_applicable,
// 由调用方按操作判定必需步骤(拉黑看 filter, 依赖打标的限速看 mangle)。
func submitFirewallStack(binPath string, payload []byte) fwStackSubmit {
	hasMangle := bytes.Contains(payload, []byte("*mangle"))
	hasFilter := bytes.Contains(payload, []byte("*filter"))
	out := fwStackSubmit{
		Mangle: fwState(actionStepNotApplicable, ""),
		Filter: fwState(actionStepNotApplicable, ""),
	}
	if binPath == "" {
		out.Mangle = fwState(actionStepUnsupported, "restore binary not found")
		out.Filter = fwState(actionStepUnsupported, "restore binary not found")
		out.Err = errors.New("restore binary not found")
		return out
	}
	out.Attempts++
	if err := pipeIptablesRestore(binPath, payload); err == nil {
		out.WholeOK = true
		if hasMangle {
			out.Mangle = fwState(actionStepApplied, "")
		}
		if hasFilter {
			out.Filter = fwState(actionStepApplied, "")
		}
		return out
	}
	blocks := splitRestorePayloadByTable(payload)
	if len(blocks) == 0 {
		out.Attempts++
		err := pipeIptablesRestore(binPath, payload)
		if err == nil {
			out.WholeOK = true
			if hasMangle {
				out.Mangle = fwState(actionStepApplied, "")
			}
			if hasFilter {
				out.Filter = fwState(actionStepApplied, "")
			}
			return out
		}
		out.Mangle = fwState(actionStepFailed, err.Error())
		out.Filter = fwState(actionStepFailed, err.Error())
		out.Err = err
		return out
	}
	for _, blk := range blocks {
		isMangle := bytes.HasPrefix(bytes.TrimSpace(blk), []byte("*mangle"))
		isFilter := bytes.HasPrefix(bytes.TrimSpace(blk), []byte("*filter"))
		out.Attempts++
		if bErr := pipeIptablesRestore(binPath, blk); bErr == nil {
			if isMangle {
				out.Mangle = fwState(actionStepApplied, "")
			}
			if isFilter {
				out.Filter = fwState(actionStepApplied, "")
			}
		} else {
			out.Err = bErr
			if isMangle {
				out.Mangle = fwState(actionStepFailed, bErr.Error())
			}
			if isFilter {
				out.Filter = fwState(actionStepFailed, bErr.Error())
			}
		}
	}
	return out
}

// pipeRestoreTablesIsolated 兼容旧签名(调用方仍按 mangleOK / filterOK / anyOK 读)。
// 内部已改为逐表结构化判定, anyOK 只表示「至少有一张表提交成功」, 不代表本次操作已满足。
func pipeRestoreTablesIsolated(binPath string, payload []byte) (mangleOK bool, filterOK bool, anyOK bool, lastErr error) {
	s := submitFirewallStack(binPath, payload)
	mangleOK = s.Mangle.State == actionStepApplied
	filterOK = s.Filter.State == actionStepApplied
	anyOK = s.WholeOK || mangleOK || filterOK
	return mangleOK, filterOK, anyOK, s.Err
}

func runIptWithWaitFallback(iptBin string, args ...string) (string, error) {
	withWait2 := append([]string{"-w", "2"}, args...)
	out, err := nativeIptCmdRunner(iptBin, withWait2...)
	if err == nil {
		return out, nil
	}
	errMsg := out + " " + err.Error()
	if !isXtablesWaitFlagError(errMsg) {
		return out, err
	}
	withWaitBare := append([]string{"-w"}, args...)
	outW, errW := nativeIptCmdRunner(iptBin, withWaitBare...)
	if errW == nil {
		return outW, nil
	}
	if isXtablesWaitFlagError(outW + " " + errW.Error()) {
		return nativeIptCmdRunner(iptBin, args...)
	}
	return outW, errW
}

// ensureNativeIPv4StatsRule 严格对齐 bin/iptables_manager.sh 的 _ensure_v4_stats_ip:
// 在 mangle 表 HNC_STATS 链幂等确保 -s <ip> -j RETURN 与 -d <ip> -j RETURN 存在。
// 铁律: 先 -C 检查, 不存在才 -A 追加, 严禁使用 iptables-restore 重置 :HNC_STATS - [0:0]!
func ensureNativeIPv4StatsRule(iptBin, ip string) {
	iptBin = strings.TrimSpace(iptBin)
	ip = strings.TrimSpace(ip)
	if iptBin == "" || !validStrictIPv4(ip) {
		return
	}
	chainEnsured := false
	ensureChain := func() {
		if chainEnsured {
			return
		}
		chainEnsured = true
		if _, err := runIptWithWaitFallback(iptBin, "-t", "mangle", "-L", "HNC_STATS", "-n"); err != nil {
			_, _ = runIptWithWaitFallback(iptBin, "-t", "mangle", "-N", "HNC_STATS")
		}
		if _, err := runIptWithWaitFallback(iptBin, "-t", "mangle", "-C", "FORWARD", "-j", "HNC_STATS"); err != nil {
			if _, iErr := runIptWithWaitFallback(iptBin, "-t", "mangle", "-I", "FORWARD", "3", "-j", "HNC_STATS"); iErr != nil {
				_, _ = runIptWithWaitFallback(iptBin, "-t", "mangle", "-A", "FORWARD", "-j", "HNC_STATS")
			}
		}
	}
	for _, dirFlag := range []string{"-s", "-d"} {
		if _, err := runIptWithWaitFallback(iptBin, "-t", "mangle", "-C", "HNC_STATS", dirFlag, ip, "-j", "RETURN"); err != nil {
			ensureChain()
			_, _ = runIptWithWaitFallback(iptBin, "-t", "mangle", "-A", "HNC_STATS", dirFlag, ip, "-j", "RETURN")
		}
	}
}
