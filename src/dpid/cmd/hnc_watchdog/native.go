// native.go — 看门狗的四项检查(v5.29 T1 M2 起 Go 直接读内核 / 直接 exec 命令;
// v5.33 起是唯一一份: bin/watchdog.sh 的 probe_valid_hotspot / check_health /
// check_httpd_bind_drift、30 分钟对照、开关 run/wd_native.disabled 都删了)。
//
//	检查              判断函数                 判出「要动手」时
//	热点探测          probeHotspot            —(结果驱动 PENDING / ACTIVE 状态机)
//	规则健康          checkHealth             full_restore(shell, 限流见 restoreThrottle)
//	上行链路          nativeUplinkOK          tc_uplink_healthy(shell: 修 ifb0 / mirred,
//	                                          冷却 / 失败计数 / 降级标记都在那边)
//	(httpd 漂移检查已删: 远程端口由 httpd 自己按 remote_enabled 启停, 见 hnc_httpd
//	 remote_listener.go; v5.26 起 run/httpd_bind_ip 就没人写了, 两份漂移检查都是空转。)
//
// 原则:
//   - 判断在 Go;「动手」(恢复规则 / 修上行)仍走 runActionFn 让 shell 执行;
//   - 热点探测信息(run/iface_detect.json)超过 5 分钟或看不出结果 → 跑一次唯一的热点
//     网卡探测器 `sh bin/hnc_iface.sh get`(动作名 iface_detect)刷新, 再判一次;
//   - 规则健康判不了(netlink / iptables 跑不起来)→ 本轮跳过(不误判成规则丢失去
//     full_restore), 记 native_unknown(run/watchdog_actions.json, 自检「看门狗动作」
//     一行可见)。原来这种情况退回 shell 版 check_health —— 同样要 tc / iptables, 判不了
//     的场景两边一样。
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/dataplan"
	"hnc.io/dpid/devscan"
	"hnc.io/dpid/ifacehint"
	"hnc.io/dpid/nlroute"

	"hnc.io/dpid/safeexec"
)

// ── 可注入点(native_test 用) ──────────────────────────────────────
// natRunDir / natDataDir 文件路径根(默认生产 runDir / dataDir; 测试用
// t.TempDir() 覆盖, 才能喂「假文件」覆盖 shell 版的文件分支)。
var natRunDir, natDataDir = runDir, dataDir

var (
	// nlQdiscListFn 查询某网卡的 qdisc(默认 nlroute.QdiscList)。
	nlQdiscListFn  = nlroute.QdiscList
	nlHTBClassesFn = nlroute.HTBClassHandles
	// nlIngressMirredFn 原生 netlink RTM_GETTFILTER 查热点口 ingress/clsact 是否存在
	// 指向目标 ifb0 ifindex 的 mirred 动作(默认 nlroute.HasIngressMirred; 失败回退 tc filter show)。
	nlIngressMirredFn = nlroute.HasIngressMirred
	// iptTargetsPath 内核已注册 xtables target 列表路径(单测可重定向防穿透宿主机)。
	iptTargetsPath = "/proc/net/ip_tables_targets"
	// netInterfaceByNameFn 查网卡(默认 net.InterfaceByName)。
	netInterfaceByNameFn = net.InterfaceByName
	// execCommandFn 直接执行外部命令(不经 sh; iptables / tc 文本探测用),
	// 强制 10s 超时 + 独立进程组 SIGKILL + WaitDelay, 防锁阻塞挂死主循环。
	execCommandFn = func(name string, args ...string) (string, int, error) {
		ctx, cancel := context.WithTimeout(watchdogCtx, nativeExecTimeout)
		defer cancel()
		path := resolveSysBinPath(name)
		if path == "" {
			return "", -1, os.ErrNotExist
		}
		cmd := safeexec.Harden(exec.CommandContext(ctx, path, args...), time.Second)
		out, rc, err := watchdogCapture(ctx, cmd, wdDumpLimit, true)
		return string(out), rc, err
	}
	// netIfAddrsFn 网卡地址列表(默认真实 Addrs 方法; 测试注入假地址)。
	netIfAddrsFn = func(ni *net.Interface) ([]net.Addr, error) { return ni.Addrs() }
	// sysIfIndexFn 读 /sys/class/net/<口>/ifindex(默认真实; 测试注入)。
	sysIfIndexFn = readSysIfIndex
	// ifaceHintReadFn 读权威热点网卡: 只认 5 分钟内的 run/iface_detect.json
	// (不回退 hotspot_iface —— 它没有时间戳, 陈旧了也看不出来)。陈旧 →
	// probeHotspot 跑一次 hnc_iface.sh get 刷新它。
	ifaceHintReadFn = readAPBinding
	// ifaceDetectFn 跑唯一的热点网卡探测器(默认 runIfaceDetect)。
	ifaceDetectFn = runIfaceDetect
	// probeHotspotFn / checkHealthFn 主循环用的两项检查(测试替换成「世界状态」)。
	probeHotspotFn = probeHotspot
	checkHealthFn  = checkHealth
)

// 仅在确实找不到工具时重试。命令被取消、权限不足
// 或管道中断时，不再重复执行同一探测。
func execSysCmd(name string, args ...string) (string, int, error) {
	out, rc, err := execCommandFn(name, args...)
	if rc < 0 && (errors.Is(err, os.ErrNotExist) || errors.Is(err, exec.ErrNotFound)) && !strings.Contains(name, "/") {
		if out2, rc2, err2 := execCommandFn("/system/bin/"+name, args...); rc2 >= 0 {
			return out2, rc2, err2
		}
	}
	return out, rc, err
}

// nativeExecTimeout execCommandFn 的单次外部命令超时(iptables / tc 探测)。
var nativeExecTimeout = 10 * time.Second

// ifaceDetectTimeout hnc_iface.sh get 的超时(它会跑 dumpsys / iptables 探测)。
const ifaceDetectTimeout = 15 * time.Second

// runIfaceDetect `sh bin/hnc_iface.sh get`, 经动作记账(动作名 iface_detect)。
// 输出不用 —— 它把结论写进 run/iface_detect.json, 调用方重读。
// 返回 true 仅表示已证实热点关闭。未能探测时必须保留上次活动代次。
func runIfaceDetect() bool { return runIfaceDetectAt(binDir + "/hnc_iface.sh") }

func runIfaceDetectAt(script string) bool {
	start := nowFn()
	ctx, cancel := context.WithTimeout(watchdogCtx, ifaceDetectTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, shellPath(), script, "get")
	cmd.Env = append(os.Environ(), "HNC_DIR="+hncDir, "HNC="+hncDir, "HNC_IFACE_LIB=0")
	cmd.Stdout, cmd.Stderr = nil, nil
	safeexec.Harden(cmd, time.Second)
	err := cmd.Run()
	rc := 0
	if ctx.Err() == context.DeadlineExceeded {
		rc, err = -1, ctx.Err()
	} else if ee, ok := err.(*exec.ExitError); ok {
		rc, err = ee.ExitCode(), nil
	} else if err != nil {
		rc = -1
	}
	// Shell 执行或文件打开失败也可能返回 rc=1。
	// 只有最新探测明确报告接口为空，才允许清理旧热点。
	if rc == 0 || rc == 1 {
		iface, valid := ifacehint.ReadDetectState(natRunDir, nowFn(), natHintFresh)
		if !valid || (rc == 1) != (iface == "") {
			rc = 75
		}
	}
	runStatsFn("iface_detect", rc, err, nowFn().Sub(start).Seconds()*1000, nowFn())
	return rc == 1 && err == nil
}

// probeHotspot 热点探测(v5.33 起唯一一份; 原 shell probe_valid_hotspot):
// 先用 5 分钟内的探测结果判; 判不了(陈旧 / 没有 / 网卡没私网 IPv4)就跑一次
// hnc_iface.sh get 刷新, 再判一次。成功 → rc 0 + "<口> <IP>"; rc 1(明确关闭)，rc 2(暂不可观测)。
func probeHotspot() actionResult {
	r := nativeProbeHotspot()
	confirmedOff := false
	if r.unknown {
		confirmedOff = ifaceDetectFn()
		r = nativeProbeHotspot()
	}
	if r.ok {
		return actionResult{exitCode: 0, stdout: r.iface + " " + r.ip}
	}
	if r.blocked || !confirmedOff {
		return actionResult{exitCode: 2}
	}
	return actionResult{exitCode: 1}
}

// nativeUnknownTotal 规则健康判不了(本轮跳过)的累计次数 —— 进
// run/watchdog_actions.json 的 native_unknown, 自检「看门狗动作」一行显示。
var nativeUnknownTotal int

// checkHealth 规则健康(v5.33 起唯一一份; 原 shell check_health): 0 健康 /
// 1 规则丢失 → full_restore / 2 临时故障(锁忙等)→ 跳过本轮。判不了按 2 处理并计数。
func checkHealth(iface string, scan *limitScan) int {
	rc := scan.nativeCheckHealth(iface)
	if rc == natHealthUnknown {
		nativeUnknownTotal++
		if nativeUnknownTotal == 1 || nativeUnknownTotal%60 == 0 {
			logf("check_health: 判不了(netlink / iptables 跑不起来), 本轮跳过 (累计 %d 次)", nativeUnknownTotal)
		}
		return natHealthBusy
	}
	return rc
}

// natHintFresh 原生 probe 认可的 iface_detect.json 新鲜度(WORK-v5.29 §T1)。
const natHintFresh = 5 * time.Minute

// nativeProbeResult 热点探测的结论(由 probeHotspot 转成 actionResult)。
type nativeProbeResult struct {
	iface string // 有效的热点网卡(空 = 无)
	ip    string // 该网卡上的私网 IPv4
	ok    bool   // 有效热点: "<iface> <IP>"
	// unknown = 判断不出来(网卡探测陈旧 / 无私网 IP 等); probeHotspot 刷新探测再判一次。
	unknown bool
	blocked bool
}

func isHotspotPrivateIPv4(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	if ip4.IsPrivate() {
		return true
	}
	// RFC 6598 100.64.0.0/10(部分定制 ROM 热点共享网段)
	return ip4[0] == 100 && (ip4[1]&0xc0) == 64
}

func readAPBinding() (string, string, bool) {
	return ifacehint.ReadAPBinding(natRunDir, nowFn(), natHintFresh)
}

// nativeProbeHotspot 照 v5.32 及以前的 shell probe_valid_hotspot 写的:
//   - device_detect.sh iface → ifacehint.ReadAPBinding(陈旧或地址改变即 unknown, probeHotspot 刷新);
//   - ip -4 addr show <口> → net.InterfaceByName + Addrs;
//   - 「必须是私网 IPv4」→ RFC1918 或 100.64.0.0/10;
//   - wlan0 默认视为 STA 口拒绝, 仅当 iface_detect.json 明确含 authoritative=true 或 wlan0_ap=true 时放行。
func nativeProbeHotspot() nativeProbeResult {
	iface, detectedIP, ok := ifaceHintReadFn()
	if !ok || iface == "" {
		return nativeProbeResult{unknown: true}
	}
	ni, err := netInterfaceByNameFn(iface)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ENOBUFS) {
		return nativeProbeResult{unknown: true, blocked: true}
	}
	if err != nil || ni == nil || ni.Flags&net.FlagUp == 0 {
		return nativeProbeResult{unknown: true}
	}
	addrs, err := netIfAddrsFn(ni)
	if err != nil {
		return nativeProbeResult{unknown: true, blocked: true}
	}
	for _, a := range addrs {
		ipn, ok := a.(*net.IPNet)
		if !ok {
			continue
		}
		if isHotspotPrivateIPv4(ipn.IP) && (detectedIP == "" || ipn.IP.To4().String() == detectedIP) {
			return nativeProbeResult{iface: iface, ip: ipn.IP.To4().String(), ok: true}
		}
	}
	return nativeProbeResult{unknown: true} // 无私网 IPv4
}

// 规则健康的结论码(语义照抄 v5.32 及以前的 shell check_health)。
const (
	natHealthUnknown         = -1 // 判不了 → checkHealth 按「跳过本轮」处理并计数
	natHealthOK              = 0
	natHealthLost            = 1 // 规则真丢 → full_restore
	natHealthBusy            = 2 // 锁忙等临时故障 → 跳过本轮
	natHealthDeviceClassLost = 3 // 热点根队列正常，只重放设备规则
)

func isXtablesWaitUnsupported(out string) bool {
	lo := strings.ToLower(out)
	return strings.Contains(lo, "bad argument") ||
		strings.Contains(lo, "unknown option") ||
		strings.Contains(lo, "unrecognized option") ||
		strings.Contains(lo, "invalid option") ||
		strings.Contains(lo, "unknown arg")
}

func isXtablesLockBusy(out string, rc int) bool {
	if rc == 4 {
		return true
	}
	lo := strings.ToLower(out)
	return strings.Contains(lo, "resource temporarily unavailable") ||
		strings.Contains(lo, "xtables lock")
}

func isXtablesChainMissing(out string) bool {
	lo := strings.ToLower(out)
	return strings.Contains(lo, "no chain") ||
		strings.Contains(lo, "does not exist") ||
		strings.Contains(lo, "bad chain")
}

// iptablesDumpChain 查询 mangle 表指定链规则, 支持 `-w 2` → `-w` → 无 `-w` 三级回退,
// 并修复真机 AOSP `iptables -S <CHAIN>` 丢链时返回 rc==1 被误判成锁忙的 P0 漏洞。
func iptablesDumpChain(chain string) (string, int) {
	out, rc, _ := execSysCmd("iptables", "-w", "2", "-t", "mangle", "-S", chain)
	if (rc == 1 || rc == 2) && isXtablesWaitUnsupported(out) {
		out, rc, _ = execSysCmd("iptables", "-w", "-t", "mangle", "-S", chain)
		if (rc == 1 || rc == 2) && isXtablesWaitUnsupported(out) {
			out, rc, _ = execSysCmd("iptables", "-t", "mangle", "-S", chain)
		}
	}
	if rc < 0 {
		return out, natHealthUnknown
	}
	if rc == 0 {
		return out, natHealthOK
	}
	if isXtablesLockBusy(out, rc) {
		return out, natHealthBusy
	}
	if isXtablesChainMissing(out) {
		return out, natHealthLost
	}
	// 权限不足或查询不受支持时也可能返回 rc=1/2。
	// 仅凭无法查看某条链，不能重建正在工作的流控队列。
	return out, natHealthUnknown
}

// connmarkUnsupported 判断内核是否明确缺少 xt_CONNMARK target 支持:
// 仅当 capabilities.json 显式标记 ipt_connmark=false 或 xt_connmark=false,
// 或 /proc/net/ip_tables_targets 可读非空且不含 CONNMARK 时返回 true, 豁免 HNC_RESTORE 空链检查以防恢复风暴。
func connmarkUnsupported(probe capSnapshot) bool {
	if probe.noConnmark {
		return true
	}
	if b, err := os.ReadFile(iptTargetsPath); err == nil {
		if s := strings.TrimSpace(string(b)); s != "" && !strings.Contains(s, "CONNMARK") {
			return true
		}
	}
	return false
}

// nativeCheckHealth 规则健康检查:
//  0. iface 为空或恢复请求等待处理、已领取后中断 → 1;
//  1. 能力 tc_htb 显式 false → 跳过 tc 检查; 否则要求存在 kind=htb 且(parent=root 或 handle="1:");
//  2. /sys/class/net/<口>/ifindex 与 run/tc_ifindex_<口> 不一致 → 1;
//  3. iptables mangle HNC_MARK: 链丢失(rc=1/2, 非锁忙)→ 1; 锁忙(rc=4)→ 2;
//  4. iptables mangle HNC_RESTORE: 链丢失 → 1; 锁忙 → 2; 未豁免 xt_connmark 时输出无 CONNMARK → 1。
func (scan *limitScan) nativeCheckHealth(iface string) int {
	if iface == "" {
		return natHealthLost
	}
	if pending, err := dataplan.RestorePending(natRunDir); err != nil {
		return natHealthUnknown
	} else if pending {
		return natHealthLost
	}
	probe, known := currentCapabilities(iface)
	checkClasses := !known || probe.htb
	if checkClasses {
		qs, err := nlQdiscListFn(ifIndex(iface))
		if err != nil {
			return natHealthUnknown
		}
		if !qdiscHasRootHTB(qs) {
			return natHealthLost
		}
	}
	want, err := sysIfIndexFn(iface)
	if err != nil {
		return natHealthUnknown
	}
	got, gerr := readFileTrim(natRunDir + "/tc_ifindex_" + iface)
	if gerr == nil {
		if got != want {
			return natHealthLost
		}
	}

	if _, st := iptablesDumpChain("HNC_MARK"); st != natHealthOK {
		return st
	}
	out, st := iptablesDumpChain("HNC_RESTORE")
	if st != natHealthOK {
		return st
	}
	if !strings.Contains(out, "CONNMARK") && !connmarkUnsupported(probe) {
		return natHealthLost
	}
	if pending, err := dataplan.LimitRepairPending(natRunDir); err != nil {
		return natHealthUnknown
	} else if pending {
		return natHealthDeviceClassLost
	}
	if checkClasses {
		// 旧的下行缺类检测依旧可用。只有确属当前接口代次时，才按租约变化重放。
		scan.track = gerr == nil && got == want
		return scan.checkOnlineDownlinkClasses(iface)
	}
	return natHealthOK
}

// 同一份设备快照用来检查在线下行类和限速地址的归属变化。
func (scan *limitScan) checkOnlineDownlinkClasses(iface string) int {
	scan.current = make(limitLeases)
	rulePath := filepath.Join(natDataDir, "rules.json")
	data, rulesInfo, err := readWDTable(rulePath)
	if rulesInfo == nil && os.IsNotExist(err) {
		return natHealthOK
	}
	if err != nil {
		return natHealthUnknown
	}
	var rules struct {
		Devices map[string]struct {
			MarkID   json.Number     `json:"mark_id"`
			DownMbps json.Number     `json:"down_mbps"`
			UpMbps   json.Number     `json:"up_mbps"`
			Pending  json.RawMessage `json:"limit_pending_sync"`
			Enabled  json.RawMessage `json:"limit_enabled"`
		} `json:"devices"`
	}
	if !jsontext.Value(data).IsValid() || json.Unmarshal(data, &rules) != nil || string(bytes.TrimSpace(data)) == "null" {
		return natHealthUnknown
	}
	if len(rules.Devices) == 0 {
		return natHealthOK
	}
	devPath := filepath.Join(natDataDir, "devices.json")
	data, devInfo, err := readWDTable(devPath)
	if err != nil {
		return natHealthUnknown
	}
	var devices map[string]struct {
		devscan.Device
		Online json.RawMessage `json:"online"`
		Sim    bool            `json:"sim"`
	}
	if jsonv2.Unmarshal(data, &devices) != nil || devices == nil {
		return natHealthUnknown
	}
	now := nowFn().Unix()
	// 显式离线、模拟、过期或来源冲突的记录都不能触发地址恢复。
	online := make(map[string]string)
	owners := make(map[string]string)
	for mac, device := range devices {
		if !wdRealClient(mac) || device.Iface != iface || device.MAC != "" && !strings.EqualFold(device.MAC, mac) {
			continue
		}
		row := map[string]any{"last_seen": device.LastSeen, "status": device.Status, "sim": device.Sim}
		if device.Online != nil {
			var flag any
			if json.Unmarshal(device.Online, &flag) != nil {
				return natHealthUnknown
			}
			row["online"] = flag
		}
		if on, _ := wdClientPresence(row, now, false); !on {
			continue
		}
		mac = strings.ToLower(mac)
		if _, exists := online[mac]; exists {
			// 同一 MAC 用不同大小写出现时，不能随机选择地址。
			return natHealthUnknown
		}
		online[mac] = device.IP
		if ip := device.IP; clientIPv4(ip) {
			if _, exists := owners[ip]; exists {
				owners[ip] = ""
			} else {
				owners[ip] = mac
			}
		}
	}
	var slots [100]int
	for _, rule := range rules.Devices {
		if mid, _ := rule.MarkID.Int64(); mid >= 1 && mid <= 99 {
			slots[mid]++
		}
	}
	scan.rules, scan.devices = rulesInfo, devInfo
	var wanted []uint32
	for mac, rule := range rules.Devices {
		mac = strings.ToLower(mac)
		mid, _ := rule.MarkID.Int64()
		if !wdRealClient(mac) || mid < 1 || mid > 99 || slots[mid] != 1 {
			continue
		}
		if !leaseFlag(rule.Enabled, true) || !leaseFlag(rule.Pending, false) {
			continue
		}
		down, _ := rule.DownMbps.Float64()
		up, _ := rule.UpMbps.Float64()
		minor := dataplan.DeviceClassMinor(int(mid))
		if minor == 0 || down <= 0 && up <= 0 {
			continue
		}
		id := nlroute.TC_HMaj(1) | uint32(minor)
		ip, ok := online[mac]
		if scan.track {
			scan.observe(id, mac, ip, owners, up > 0)
		}
		if owner, hasIPv4 := owners[ip]; ok && down > 0 && (!hasIPv4 || owner == mac) {
			wanted = append(wanted, id)
		}
	}
	if len(wanted) == 0 {
		return natHealthOK
	}
	observed, err := nlHTBClassesFn(ifIndex(iface))
	if err != nil {
		return natHealthUnknown
	}
	if dataplan.MissingClass(wanted, observed) {
		if !scan.fresh() {
			return natHealthUnknown
		}
		return natHealthDeviceClassLost
	}
	return natHealthOK
}

// HNC 根和 mq 子队列的 HTB 句柄均为 1:，其它模块的根不算。
func qdiscHasRootHTB(qs []nlroute.Qdisc) bool {
	for _, q := range qs {
		if q.Kind != "htb" {
			continue
		}
		if q.Handle == nlroute.TC_HMaj(1) && (q.Parent == nlroute.TC_H_ROOT || q.Parent != 0 && q.Parent>>16 == 0) {
			return true
		}
	}
	return false
}

// ifIndex 网卡的 ifindex; 失败 -1(调用方 netlink 查询会失败 → unknown)。
func ifIndex(iface string) int {
	ni, err := netInterfaceByNameFn(iface)
	if err != nil {
		return -1
	}
	return ni.Index
}

// readSysIfIndex /sys/class/net/<口>/ifindex 的数值(字符串形式)。
func readSysIfIndex(iface string) (string, error) {
	return readFileTrim("/sys/class/net/" + iface + "/ifindex")
}

func readFileTrim(p string) (string, error) {
	b, err := readWDFile(p, 8192)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

// nativeUplinkOK 上行链路「需不需要修」:
//   - 能力 uplink_supported 显式 false → false;
//   - ifb0 不存在或根 qdisc 不是 htb → false;
//   - 热点口 ingress/clsact 是否存在指向 ifb0 的 mirred 动作: 优先走纯 Go nlIngressMirredFn
//     (RTM_GETTFILTER, 0 fork); 若 netlink 查询不可用则回退 tc filter show。
func (scan *limitScan) nativeUplinkOK(iface string) (ok, unknown bool) {
	cap, known := currentCapabilities(iface)
	if known && !cap.uplink {
		return false, false
	}
	ifb, err := netInterfaceByNameFn("ifb0")
	if err != nil || ifb == nil || ifb.Flags&net.FlagUp == 0 || !validWDInterface(iface) {
		return false, errors.Is(err, os.ErrPermission)
	}
	qs, err := nlQdiscListFn(ifb.Index)
	if err != nil {
		return false, true
	}
	rootHTB := false
	for _, q := range qs {
		if q.Kind == "htb" && q.Parent == nlroute.TC_H_ROOT && q.Handle == nlroute.TC_HMaj(1) {
			rootHTB = true
			break
		}
	}
	if !rootHTB {
		return false, false
	}
	classes, err := nlHTBClassesFn(ifb.Index)
	if err != nil {
		return false, true
	}
	if !classes[nlroute.TC_HMaj(1)|1] {
		return false, false
	}
	defer func() {
		if ok && known && cap.uplink && cap.htb {
			scan.checkIFB(ifb.Index, classes)
		}
	}()
	if devIdx := ifIndex(iface); devIdx > 0 && nlIngressMirredFn != nil {
		if hasMirred, nlErr := nlIngressMirredFn(devIdx, ifb.Index); nlErr == nil {
			return hasMirred, false
		}
	}
	out1, rc1, _ := execSysCmd("tc", "filter", "show", "dev", iface, "ingress")
	if rc1 == 0 && hasMirredIfb0(out1) {
		return true, false
	}
	out2, rc2, _ := execSysCmd("tc", "filter", "show", "dev", iface, "parent", "ffff:")
	if rc2 == 0 && hasMirredIfb0(out2) {
		return true, false
	}
	if rc1 != 0 && rc2 != 0 {
		return false, true // 两种写法都跑不动 → 判不了
	}
	return false, false
}

// tc 文本回退也要求协议覆盖完整且目标名精确匹配，不能把 ifb01 或镜像误判为 ifb0。
func hasMirredIfb0(out string) bool {
	proto := ""
	var ip, ip6 bool
	for _, ln := range strings.Split(strings.ToLower(out), "\n") {
		fields := strings.Fields(strings.NewReplacer("(", " ", ")", " ").Replace(ln))
		if len(fields) == 0 {
			continue
		}
		if fields[0] == "filter" {
			proto = ""
			for i, f := range fields {
				if f == "protocol" && i+1 < len(fields) {
					proto = fields[i+1]
					break
				}
			}
		}
		for i, f := range fields {
			if f != "mirred" || i+4 >= len(fields) || fields[i+1] != "egress" || fields[i+2] != "redirect" {
				continue
			}
			dev := fields[i+3:]
			if dev[0] == "to" {
				dev = dev[1:]
			}
			if len(dev) < 2 || (dev[0] != "dev" && dev[0] != "device") || dev[1] != "ifb0" {
				continue
			}
			switch proto {
			case "all":
				return true
			case "ip":
				ip = true
			case "ipv6":
				ip6 = true
			}
		}
	}
	return ip && ip6
}

// wdActionsSnapshotExtra actionstats.flush 之外带出的计数
// (run/watchdog_actions.json 顶层 native_unknown 字段)。
var wdActionsSnapshotExtra = func() int { return nativeUnknownTotal }
