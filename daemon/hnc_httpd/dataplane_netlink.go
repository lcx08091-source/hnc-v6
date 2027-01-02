//go:build linux || android

// dataplane_netlink.go — HNC v5.40.0 T3: Go 原生 RTNetlink tc 调速引擎 + 双栈 iptables-restore 内存管道提交器。
//
// 核心约束与工程保证:
//  1. 零第三方依赖: 仅使用标准库 syscall + encoding/binary.LittleEndian, 零 unsafe.Pointer 强转。
//  2. 32 位 armv7 安全: 含 atomic.Uint64 / atomic.Int64 的结构体一律将 64 位原子字段置于 offset 0。
//  3. 与 iproute2 100% 字节级兼容:
//     - 读取 /proc/net/psched 计算 tick_in_usec, 严格复刻 tc_core_time2tick / tc_calc_xmittime / tc_calc_rtable;
//     - 同时下发 256 项 TCA_HTB_RTAB / TCA_HTB_CTAB 与 64 位 TCA_HTB_RATE64 / TCA_HTB_CEIL64;
//     - TCA_OPTIONS 采用与 iproute2 libnetlink 完全一致的裸类型编码, 接收端兼容 NLA_F_NESTED 掩码剥离。
//  4. 测试桩零回归护栏: useNativeDataplane(hncDir) 在假脚本单测目录自动退回既有 runBin 脚本链路。

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	rtnlSocketTimeoutSec = 2
	rtnlMaxAckTries      = 64
)

// ── /proc/net/psched 时钟刻度换算（严格对齐 iproute2 tc_core.c） ───────────────

var (
	pschedOnce       sync.Once
	cachedTickInUsec float64
)

// readPschedTickInUsec 读取并缓存 /proc/net/psched 的 tick_in_usec。
func readPschedTickInUsec() float64 {
	pschedOnce.Do(func() {
		b, err := os.ReadFile("/proc/net/psched")
		if err != nil {
			cachedTickInUsec = pschedDefaultTickUsec
			return
		}
		cachedTickInUsec = pschedTickInUsecFromContent(string(b))
	})
	if cachedTickInUsec <= 0 {
		return pschedDefaultTickUsec
	}
	return cachedTickInUsec
}

// nlIfaceIndexByName 解析网卡名对应的内核 ifindex (优先轻量 sysfs 读取, 退回 net.InterfaceByName)。
func nlIfaceIndexByName(iface string) (int, error) {
	iface = strings.TrimSpace(iface)
	if iface == "" || !ifaceNameRE.MatchString(iface) {
		return 0, fmt.Errorf("invalid interface name %q", iface)
	}
	// sysfs 的 ifindex 只有十进制正整数和换行。固定读一行，避免
	// 每次核验活动接口都按 sysfs 的整页文件大小预分配。
	if f, err := os.Open("/sys/class/net/" + iface + "/ifindex"); err == nil {
		var buf [16]byte
		n, _ := f.Read(buf[:])
		_ = f.Close()
		if n > 1 && buf[n-1] == '\n' {
			if idx, err := strconv.Atoi(string(buf[:n-1])); err == nil && idx > 0 {
				return idx, nil
			}
		}
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return 0, err
	}
	if ifi.Index <= 0 {
		return 0, fmt.Errorf("interface %q returned non-positive ifindex %d", iface, ifi.Index)
	}
	return ifi.Index, nil
}

// nlAttachAdaptiveLeafQdiscWithMode 按五级兼容链尝试挂载低延迟叶子队列:
// fq_codel(5ms/100ms) -> fq_codel(默认) -> fq -> sfq -> 按速率缩放 pfifo(16..256);
// 当 tc_leaf_aqm=off 时直接挂载按速率缩放 pfifo(16..256)。
func nlAttachAdaptiveLeafQdiscWithMode(fd, ifindex int, parent, leafHandle uint32, rateBps uint64, aqmMode string) string {
	if aqmMode == "off" {
		seqP := rtnlNextSeq()
		if rtnlSendAndWaitAck(fd, buildPfifoScaledLeafMsg(seqP, ifindex, parent, leafHandle, rateBps), seqP) == nil {
			return "pfifo_scaled"
		}
		return "kernel_default"
	}
	seq1 := rtnlNextSeq()
	if rtnlSendAndWaitAck(fd, buildFqCodelLeafMsg(seq1, ifindex, parent, leafHandle, true), seq1) == nil {
		return "fq_codel"
	}
	seq2 := rtnlNextSeq()
	if rtnlSendAndWaitAck(fd, buildFqCodelLeafMsg(seq2, ifindex, parent, leafHandle, false), seq2) == nil {
		return "fq_codel"
	}
	for _, kind := range []string{"fq", "sfq"} {
		seqK := rtnlNextSeq()
		if rtnlSendAndWaitAck(fd, buildSimpleKindLeafMsg(seqK, ifindex, parent, leafHandle, kind), seqK) == nil {
			return kind
		}
	}
	seqP := rtnlNextSeq()
	if rtnlSendAndWaitAck(fd, buildPfifoScaledLeafMsg(seqP, ifindex, parent, leafHandle, rateBps), seqP) == nil {
		return "pfifo_scaled"
	}
	return "kernel_default"
}

// ── RTNetlink Socket 会话管理 ───────────────────────────────────────────────

func openRTNetlinkSocket() (int, error) {
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, syscall.NETLINK_ROUTE)
	if err != nil {
		return -1, fmt.Errorf("rtnl socket: %w", err)
	}
	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		_ = syscall.Close(fd)
		return -1, fmt.Errorf("rtnl bind: %w", err)
	}
	tv := syscall.Timeval{Sec: rtnlSocketTimeoutSec}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)
	return fd, nil
}

// recvfrom 不暴露 MSG_TRUNC。截断数据、非内核来源或中断的 dump 都不能作为删除和核验依据。
func rtnlRecvKernel(fd int, buf []byte) (int, error) {
	n, _, flags, from, err := syscall.Recvmsg(fd, buf, nil, 0)
	if err != nil {
		return 0, err
	}
	if flags&syscall.MSG_TRUNC != 0 || n > len(buf) {
		return 0, syscall.EMSGSIZE
	}
	if src, ok := from.(*syscall.SockaddrNetlink); !ok || src.Pid != 0 {
		return 0, errors.New("netlink: non-kernel reply")
	}
	return n, nil
}

func rtnlSendAndWaitAck(fd int, req []byte, wantSeq uint32) error {
	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	for {
		err := syscall.Sendto(fd, req, 0, dst)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("rtnl sendto: %w", err)
		}
		break
	}

	buf := make([]byte, 8192)
	for tries := 0; tries < rtnlMaxAckTries; tries++ {
		n, err := rtnlRecvKernel(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("rtnl recv ack: %w", err)
		}
		if n <= 0 {
			return errors.New("rtnl recv ack: empty reply")
		}
		matched, ackErr, parseErr := parseRTNLControlAck(buf[:n], wantSeq)
		if parseErr != nil {
			return parseErr
		}
		if matched {
			return ackErr
		}
	}
	return fmt.Errorf("rtnl recv ack: unmatched seq %d after %d frames", wantSeq, rtnlMaxAckTries)
}

func parseRTNLControlAck(b []byte, wantSeq uint32) (bool, error, error) {
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlMsgHdrLen {
			return false, nil, errors.New("rtnl: truncated ack nlmsghdr")
		}
		msgLen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		msgType := binary.LittleEndian.Uint16(b[off+4 : off+6])
		msgSeq := binary.LittleEndian.Uint32(b[off+8 : off+12])
		if msgLen < rtnlMsgHdrLen || msgLen > rem {
			return false, nil, fmt.Errorf("rtnl: invalid ack nlmsg_len %d (rem %d)", msgLen, rem)
		}
		msg := b[off : off+msgLen]
		adv := rtnlAlign(msgLen)
		if adv > rem {
			off = len(b)
		} else {
			off += adv
		}

		if msgSeq != wantSeq {
			continue
		}
		if msgType == rtnlMsgError {
			if len(msg) < rtnlMsgHdrLen+4 {
				return true, nil, errors.New("rtnl: truncated nlmsgerr")
			}
			code := int32(binary.LittleEndian.Uint32(msg[rtnlMsgHdrLen : rtnlMsgHdrLen+4]))
			if code == 0 {
				return true, nil, nil
			}
			errno := syscall.Errno(-code)
			if code > 0 {
				errno = syscall.Errno(code)
			}
			return true, fmt.Errorf("rtnl kernel errno %d: %w", code, errno), nil
		}
	}
	return false, nil, nil
}

func isIgnorableDelErr(err error) bool {
	if err == nil {
		return true
	}
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ESRCH)
}

type rtnlQdiscBrief struct {
	ifIndex      int
	handle       uint32
	parent       uint32
	kind         string
	defaultMinor uint32 // TCA_HTB_INIT.defcls，未知时为 0。
}

func rtnlDumpQdiscsOnSocket(fd int, wantIfIndex int) ([]rtnlQdiscBrief, error) {
	seq := rtnlNextSeq()
	req := rtnlBuildTCMsg(rtnlGetQdisc, rtnlFRequest|rtnlFDump, seq, wantIfIndex, 0, 0, 0, nil)
	if err := rtnlSendtoRetry(fd, req); err != nil {
		return nil, fmt.Errorf("rtnl dump qdisc send: %w", err)
	}
	var out []rtnlQdiscBrief
	buf := make([]byte, 65536)
	for chunks := 0; chunks < 512; {
		n, err := rtnlRecvKernel(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("rtnl dump qdisc recv: %w", err)
		}
		if n <= 0 {
			return nil, errors.New("rtnl dump qdisc: empty recv")
		}
		chunks++
		done, err := parseQdiscBriefChunkWithSeq(buf[:n], seq, wantIfIndex, &out)
		if err != nil {
			return nil, err
		}
		if done {
			return out, nil
		}
	}
	return nil, fmt.Errorf("rtnl dump qdisc: exceeded max chunks without matching NLMSG_DONE (seq %d)", seq)
}

func parseQdiscBriefChunkWithSeq(b []byte, wantSeq uint32, wantIfIndex int, dst *[]rtnlQdiscBrief) (bool, error) {
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlMsgHdrLen {
			return false, errors.New("rtnl: truncated qdisc nlmsghdr")
		}
		msgLen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		msgType := binary.LittleEndian.Uint16(b[off+4 : off+6])
		msgSeq := binary.LittleEndian.Uint32(b[off+8 : off+12])
		if msgLen < rtnlMsgHdrLen || msgLen > rem {
			return false, fmt.Errorf("rtnl: invalid qdisc nlmsg_len %d (rem %d)", msgLen, rem)
		}
		msg := b[off : off+msgLen]
		adv := rtnlAlign(msgLen)
		if adv > rem {
			off = len(b)
		} else {
			off += adv
		}
		if wantSeq != 0 && msgSeq != wantSeq {
			continue
		}

		if done, err := rtnlDumpFrameStatus(msg, msgType); done || err != nil {
			return done, err
		}
		if msgType != rtnlNewQdisc {
			continue
		}
		if len(msg) < rtnlMsgHdrLen+rtnlTcMsgLen {
			return false, errors.New("rtnl: truncated qdisc tcmsg")
		}
		ifidx := int(int32(binary.LittleEndian.Uint32(msg[20:24])))
		handle := binary.LittleEndian.Uint32(msg[24:28])
		parent := binary.LittleEndian.Uint32(msg[28:32])
		var kind string
		var options []byte
		for aoff := rtnlMsgHdrLen + rtnlTcMsgLen; aoff < len(msg); {
			arem := len(msg) - aoff
			if arem < rtnlAttrHdr {
				return false, errors.New("rtnl: truncated qdisc attr header")
			}
			alen := int(binary.LittleEndian.Uint16(msg[aoff : aoff+2]))
			atype := binary.LittleEndian.Uint16(msg[aoff+2:aoff+4]) & nlaTypeMask
			if alen < rtnlAttrHdr || alen > arem {
				return false, fmt.Errorf("rtnl: invalid qdisc attr len %d (rem %d)", alen, arem)
			}
			if atype == rtnlTcaKind {
				kind = rtnlCString(msg[aoff+4 : aoff+alen])
			} else if atype == rtnlTcaOptions {
				options = msg[aoff+4 : aoff+alen]
			}
			nadv := rtnlAlign(alen)
			if nadv > arem {
				aoff = len(msg)
			} else {
				aoff += nadv
			}
		}
		if wantIfIndex > 0 && ifidx != wantIfIndex {
			continue
		}
		var def uint32
		if kind == "htb" && len(options) > 0 {
			opts, ok := readTCFilterAttrs(options)
			if !ok {
				return false, errors.New("rtnl: invalid HTB options")
			}
			if init := opts[rtnlTcaHtbInit]; len(init) >= 12 {
				def = binary.LittleEndian.Uint32(init[8:12])
			}
		}
		*dst = append(*dst, rtnlQdiscBrief{
			ifIndex: ifidx, defaultMinor: def,
			handle: handle,
			parent: parent,
			kind:   kind,
		})
	}
	return false, nil
}

// ── 核心 API 1: nlEnsureHTBRoot ────────────────────────────────────────────

// 兼容旧签名。应用 LAN 等策略时只补缺失的类，不重置已配置的整形速率。
func nlEnsureHTBRoot(ifindex int, defaultMinor uint16, rootRateBps uint64) error {
	return nlEnsureHTBRootWithDir(*flagHNCDir, ifindex, defaultMinor, rootRateBps)
}
func nlEnsureHTBRootWithDir(dir string, ifindex int, defaultMinor uint16, rootRateBps uint64) error {
	dpStats.nlEnsureCalls.Add(1)
	if ifindex <= 0 {
		dpStats.nlErrors.Add(1)
		return fmt.Errorf("nlEnsureHTBRoot: invalid ifindex %d", ifindex)
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		dpStats.nlErrors.Add(1)
		return err
	}
	defer syscall.Close(fd)
	err = ensureMissingHTBClasses(dir, fd, ifindex, defaultMinor, rootRateBps)
	if err != nil {
		dpStats.nlErrors.Add(1)
	}
	return err
}

// ── 核心 API 2: nlUpsertDeviceHTB ──────────────────────────────────────────

// nlUpsertDeviceHTB 在单条 AF_NETLINK 连接内原子完成设备级 HTB 限速类、fq_codel 叶子、
// 正交掩码 fw 过滤器及 IPv4 u32 src/dst 过滤器的下发与热更新。
//
// 参数说明:
//   - ifindex: 热点下行接口 (如 wlan2/ap0, isUplink=false) 或 IFB 上行接口 (如 ifb0, isUplink=true)
//   - classMinor: HTB 次类号 (如 0x0005 -> "1:5", 0x0100 -> "1:100")
//   - rateBps, ceilBps: 保证速率与峰值速率 (单位 Bytes/sec; ceilBps=0 时自动取 rateBps)
//   - burstBytes, cburstBytes, quantum: 桶深与调度量子 (传 0 时按 HNC 时间窗公式自动计算)
//   - markVal, markMask: 正交 skb->mark 值与掩码 (markMask=0 时默认 0x00ff0000; markVal=0 时跳过 fw 过滤器)
//   - ipv4: 客户端 IPv4 地址 (非空合法 IPv4 时下发 u32 dst/src /32 过滤器)
//   - isUplink: false 下行匹配 IPv4 dst(offset 16), true 上行匹配 IPv4 src(offset 12)
func nlUpsertDeviceHTB(
	ifindex int,
	classMinor uint16,
	rateBps, ceilBps uint64,
	burstBytes, cburstBytes, quantum uint32,
	markVal, markMask uint32,
	ipv4 string,
	isUplink bool,
) error {
	return nlUpsertDeviceHTBWithDir("", ifindex, classMinor, rateBps, ceilBps, burstBytes, cburstBytes, quantum, markVal, markMask, ipv4, isUplink)
}

func nlUpsertDeviceHTBWithDir(
	hncDir string,
	ifindex int,
	classMinor uint16,
	rateBps, ceilBps uint64,
	burstBytes, cburstBytes, quantum uint32,
	markVal, markMask uint32,
	ipv4 string,
	isUplink bool,
) error {
	dpStats.nlUpsertCalls.Add(1)
	if ifindex <= 0 {
		dpStats.nlErrors.Add(1)
		return fmt.Errorf("nlUpsertDeviceHTB: invalid ifindex %d", ifindex)
	}
	if classMinor == 0 || classMinor == 1 || classMinor == rtnlDefMinor {
		dpStats.nlErrors.Add(1)
		return fmt.Errorf("nlUpsertDeviceHTB: reserved classMinor 0x%x", classMinor)
	}
	if rateBps == 0 {
		dpStats.nlErrors.Add(1)
		return errors.New("nlUpsertDeviceHTB: rateBps must be > 0")
	}
	if ceilBps == 0 {
		ceilBps = rateBps
	}
	if markMask == 0 {
		markMask = DefaultDevMarkMask
	}

	var parsedIP4 net.IP
	ipv4 = strings.TrimSpace(ipv4)
	if ipv4 != "" {
		ip := net.ParseIP(ipv4)
		if ip == nil || ip.To4() == nil {
			dpStats.nlErrors.Add(1)
			return fmt.Errorf("nlUpsertDeviceHTB: invalid ipv4 %q", ipv4)
		}
		parsedIP4 = ip.To4()
	}

	fd, err := nlOpenRuleSocketFn()
	if err != nil {
		dpStats.nlErrors.Add(1)
		return err
	}
	defer nlCloseSocket(fd)

	classHandle := rtnlHtbRootMaj | uint32(classMinor)

	// 在同一条 Netlink 连接上检查根树、子类占用状态(如 app_qos 3 档子类)及现有叶子队列
	qdiscs, err := nlBatchDumpQdiscsFn(fd, ifindex)
	if err != nil {
		dpStats.nlErrors.Add(1)
		return err
	}
	classes, err := nlBatchDumpClassesFn(fd, ifindex)
	if err != nil {
		dpStats.nlErrors.Add(1)
		return err
	}
	tickInUsec := readPschedTickInUsec()
	target, err := inspectRootDevice(fd, ifindex, hncDir, classMinor, markVal, markMask, qdiscs, classes)
	if err != nil {
		return err
	}
	if target.uplink != isUplink {
		return errors.New("tc: device direction mismatch")
	}

	hasChildren := false
	for _, st := range classes {
		if st.ParentRaw == classHandle {
			hasChildren = true
			break
		}
	}

	var aqmMode string
	var leafMajor uint32
	if !hasChildren {
		if aqmMode, err = deviceLeafAQMMode(hncDir, target.mid); err != nil {
			return err
		}
		if leafMajor, err = deviceLeafTarget(qdiscs, classHandle, isUplink, aqmMode); err != nil {
			return err
		}
	}

	// 1. 原地创建或更新设备 HTB 类 1:<classMinor> (NLM_F_CREATE|NLM_F_REPLACE 零闪断刷新)
	// 全局整形已经生效后新加入的设备也要借用同一份父类预算。
	if quantum == 0 {
		quantum = hncQuantumForRate(ceilBps)
	}
	// 根速率本身不代表已启用共享。既有树可能为默认类另设独立等额带宽。
	// 总控在持锁后整批纳入已有设备，后续单设备写入沿用默认类的共享状态。
	def := classes["1:9999"]
	if def.RateBps != def.CeilBps && !htbSharedDefault(def) {
		return errors.New("tc: 默认类 1:9999 使用未知的自定义保底")
	}
	rateBps, burstBytes = htbChildTerms(htbSharedDefault(def), rateBps, ceilBps, burstBytes)
	// 共享子树仍走原更新路径。叶类仅在同次内核快照能证明每项参数一致时保留令牌桶。
	prior := classes[formatTCHandle(classHandle)]
	if hasChildren || !target.matchesClass(prior, rateBps, ceilBps, burstBytes, cburstBytes, quantum, tickInUsec) {
		seqCls := rtnlNextSeq()
		clsMsg := buildHTBClassUpsertMsg(seqCls, ifindex, rtnlHtbRootCls, classHandle, rateBps, ceilBps, burstBytes, cburstBytes, quantum, 3, tickInUsec)
		if err := nlSendSingleRtnlAckFn(fd, clsMsg, seqCls); err != nil {
			dpStats.nlErrors.Add(1)
			return fmt.Errorf("nlUpsertDeviceHTB: upsert class %s failed: %w", formatTCHandle(classHandle), err)
		}
	}

	if !target.exists {
		if err := writeFileAtomicWithPerm(target.marker, []byte(fmt.Sprintf("%x\n", classMinor)), 0600); err != nil {
			seq := rtnlNextSeq()
			del := rtnlBuildTCMsg(rtnlDelTClass, rtnlFRequest|rtnlFAck, seq, ifindex, classHandle, rtnlHtbRootCls, 0, nil)
			return errors.Join(fmt.Errorf("tc: save ownership: %w", err), nlSendSingleRtnlAckFn(fd, del, seq))
		}
	}

	// 新建类若内核不支持显式叶子可使用内核默认队列。已有叶子切换失败须报告，
	// 不能将未生效的切换视作完成。
	if leafMajor != 0 {
		leaf := nlAttachAdaptiveLeafQdiscWithMode(fd, ifindex, classHandle, leafMajor, ceilBps, aqmMode)
		if target.exists && leaf == "kernel_default" {
			return errors.New("tc: cannot switch leaf qdisc")
		}
	}

	fwOK := target.ensureFW(fd, ifindex)

	// 只删除前置快照中归属于本设备的精确句柄，不按整个优先级删除。
	u32OK := false
	for _, f := range target.current {
		if f.Kind != "u32" || f.Protocol != rtnlEthPIP {
			continue
		}
		if !u32OK && ipv4 != "" && (f.Source == ipv4 || f.Destination == ipv4) {
			u32OK = true
			continue
		}
		if err := deleteRootFilter(fd, ifindex, f); err != nil {
			return err
		}
	}
	if parsedIP4 != nil && !u32OK {
		seqU32 := rtnlNextSeq()
		msg, err := buildU32IPv4FilterMsg(seqU32, ifindex, rtnlHtbRootMaj, u32FilterPrioForMinor(classMinor), parsedIP4, isUplink, classHandle)
		if err != nil {
			return err
		}
		if err := nlSendSingleRtnlAckFn(fd, msg, seqU32); err == nil {
			u32OK = true
		} else if !fwOK || isUplink {
			dpStats.nlErrors.Add(1)
			return fmt.Errorf("nlUpsertDeviceHTB: required IPv4 u32 filter failed on ifindex=%d: %w", ifindex, err)
		}
	}

	if (markVal&markMask) != 0 && !fwOK && !u32OK {
		dpStats.nlErrors.Add(1)
		return fmt.Errorf("nlUpsertDeviceHTB: failed to attach fw filter for mark=0x%x/0x%x", markVal, markMask)
	}
	return target.readBack(fd, ifindex, ipv4, true)
}

// nlDeleteDeviceHTB 幂等卸载指定设备的 u32 过滤器、fw 过滤器及 HTB 类。
func nlDeleteDeviceHTB(hncDir string, ifindex int, classMinor uint16, markVal, markMask uint32) error {
	if ifindex <= 0 || classMinor == 0 || classMinor == 1 || classMinor == rtnlDefMinor {
		return fmt.Errorf("nlDeleteDeviceHTB: invalid target ifindex=%d minor=0x%x", ifindex, classMinor)
	}
	if markMask == 0 {
		markMask = DefaultDevMarkMask
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	qdiscs, err := rtnlDumpQdiscsOnSocket(fd, ifindex)
	if err != nil {
		return err
	}
	classes, err := nlDumpHTBClassStatsOnSocket(fd, ifindex)
	if err != nil {
		return err
	}
	target, err := inspectRootDevice(fd, ifindex, hncDir, classMinor, markVal, markMask, qdiscs, classes)
	if err != nil {
		return err
	}
	for _, c := range classes {
		if c.ParentRaw == target.classID {
			return fmt.Errorf("tc: cannot clear device 1:%x with active children", classMinor)
		}
	}
	for _, f := range target.current {
		if err := deleteRootFilter(fd, ifindex, f); err != nil {
			return err
		}
	}
	if err := target.readBack(fd, ifindex, "", false); err != nil {
		return err
	}
	if target.exists {
		seq := rtnlNextSeq()
		del := rtnlBuildTCMsg(rtnlDelTClass, rtnlFRequest|rtnlFAck, seq, ifindex, target.classID, rtnlHtbRootCls, 0, nil)
		if err := rtnlSendAndWaitAck(fd, del, seq); !limitDelAbsent(err) {
			return fmt.Errorf("tc: delete class %s: %w", formatTCHandle(target.classID), err)
		}
	}
	classes, err = nlDumpHTBClassStatsOnSocket(fd, ifindex)
	if err != nil {
		return err
	}
	if _, ok := classes[formatTCHandle(target.classID)]; ok {
		return errors.New("tc: device class remains")
	}
	if err := os.Remove(target.marker); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// ── 核心 API 3: nlDumpHTBClassStats & parseTCClassDumpMsgs ─────────────────

// nlDumpHTBClassStats 发送 RTM_GETTCLASS (NLM_F_REQUEST|NLM_F_DUMP) 并解析指定网卡上全部 HTB 类的实时计数器与速率。
func nlDumpHTBClassStats(ifindex int) (map[string]HTBClassStat, error) {
	dpStats.nlDumpCalls.Add(1)
	if ifindex <= 0 {
		dpStats.nlErrors.Add(1)
		return nil, fmt.Errorf("nlDumpHTBClassStats: invalid ifindex %d", ifindex)
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		dpStats.nlErrors.Add(1)
		return nil, err
	}
	defer syscall.Close(fd)

	res, err := nlDumpHTBClassStatsOnSocket(fd, ifindex)
	if err != nil {
		dpStats.nlErrors.Add(1)
		return nil, err
	}
	return res, nil
}

func nlDumpHTBClassStatsOnSocket(fd int, ifindex int) (map[string]HTBClassStat, error) {
	seq := rtnlNextSeq()
	req := rtnlBuildTCMsg(rtnlGetTClass, rtnlFRequest|rtnlFDump, seq, ifindex, 0, 0, 0, nil)
	if err := rtnlSendtoRetry(fd, req); err != nil {
		return nil, fmt.Errorf("nlDumpHTBClassStats send: %w", err)
	}

	out := make(map[string]HTBClassStat, 16)
	buf := make([]byte, 65536)
	for chunks := 0; chunks < 1024; {
		n, err := rtnlRecvKernel(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("nlDumpHTBClassStats recv: %w", err)
		}
		if n <= 0 {
			return nil, errors.New("nlDumpHTBClassStats: empty recv")
		}
		chunks++
		done, err := parseTCClassDumpChunkWithSeq(buf[:n], seq, ifindex, out)
		if err != nil {
			return nil, err
		}
		if done {
			return out, nil
		}
	}
	return nil, fmt.Errorf("nlDumpHTBClassStats: exceeded max chunks without matching NLMSG_DONE (seq %d)", seq)
}

// ── 核心 API 4: 双栈 iptables-restore --noflush 内存管道提交器 ────────────────

func resolveIptablesRestoreBin(name string) string {
	candidates := []string{
		"/system/bin/" + name,
		"/system/xbin/" + name,
		"/vendor/bin/" + name,
		"/usr/sbin/" + name,
		"/sbin/" + name,
		"/usr/bin/" + name,
		"/bin/" + name,
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	return ""
}

var nativePipeRestoreExecFn = defaultPipeRestoreExec

func defaultPipeRestoreExec(binPath string, args []string, payload []byte, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, binPath, args...))
	cmd.Env = subprocEnvWithFallbackPath()
	cmd.Stdin = bytes.NewReader(payload)
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() == context.DeadlineExceeded {
			return fmt.Errorf("%s timeout: %w", filepath.Base(binPath), ctx.Err())
		}
		return fmt.Errorf("%s %v failed: %w (%s)", filepath.Base(binPath), args, err, strings.TrimSpace(string(out)))
	}
	return nil
}

var (
	// ifaceHasIPv6AddrFn 热点接口是否真的有 IPv6 地址(读 /proc/net/if_inet6); 读不到 → known=false。
	ifaceHasIPv6AddrFn = ifaceHasIPv6Addr
	// nlResolveRestoreBinFn restore/iptables 二进制解析替身(HNC-01 测试用)。
	nlResolveRestoreBinFn = resolveIptablesRestoreBin
)

// ifaceHasIPv6Addr 返回 (该接口是否有 IPv6 地址, 是否能确认)。
func ifaceHasIPv6Addr(iface string) (bool, bool) {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false, false
	}
	b, err := os.ReadFile("/proc/net/if_inet6")
	if err != nil {
		return false, false
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) >= 6 && f[5] == iface {
			return true, true
		}
	}
	return false, true
}

// commitDeviceFirewallNative 双栈提交设备防火墙规则, 返回逐表结构化结果(HNC-01)。
func commitDeviceFirewallNative(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock bool) fwCommitResult {
	res := fwCommitResult{V6Stack: ipv6StackStateFn()}
	if res.V6Stack == fwStackDisabled {
		res.V6Skip = "ipv6 stack disabled"
	} else if has, known := ifaceHasIPv6AddrFn(iface); known && !has {
		res.V6Skip = "hotspot iface has no IPv6 address"
	}
	v4Payload, v6Payload, v6Err, err := buildDeviceFirewallPlan(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock, false, res.v6Required())
	if err != nil {
		fail := fwState(actionStepFailed, err.Error())
		res.V4Mangle, res.V4Filter, res.V6Mangle, res.V6Filter = fail, fail, fail, fail
		return res
	}
	v4 := submitVerifiedDeviceStack("iptables", v4Payload)
	res.V4Mangle, res.V4Filter, res.Attempts = v4.Mangle, v4.Filter, v4.Attempts
	if !res.v6Required() {
		na := fwState(actionStepNotApplicable, res.V6Skip)
		res.V6Mangle, res.V6Filter = na, na
	} else if v6Err != nil {
		unknown := fwState(actionStepUnknown, v6Err.Error())
		res.V6Mangle, res.V6Filter = unknown, unknown
	} else {
		v6 := submitVerifiedDeviceStack("ip6tables", v6Payload)
		res.V6Mangle, res.V6Filter = v6.Mangle, v6.Filter
		res.Attempts += v6.Attempts
	}
	return res
}

// synthesizeFirewallResult 旧签名替身只知道整体成败: 成功 → 必需表 applied; 失败 → failed。
func synthesizeFirewallResult(err error, enableMark, enableBlock bool) fwCommitResult {
	res := fwCommitResult{V6Stack: fwStackEnabled}
	st, detail := actionStepApplied, ""
	if err != nil {
		st, detail = actionStepFailed, err.Error()
	}
	res.V4Mangle = fwState(map[bool]string{true: st, false: actionStepNotApplicable}[enableMark], detail)
	res.V4Filter = fwState(st, detail) // 删除过滤规则也要记录提交结果
	res.V6Mangle, res.V6Filter = res.V4Mangle, res.V4Filter
	return res
}

// commitDeviceFirewall 结构化提交入口(测试可替换 nlFirewallCommitFn / nlPipeFirewallOnlyFn)。
func commitDeviceFirewall(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock bool) fwCommitResult {
	if nlFirewallCommitFn != nil {
		return nlFirewallCommitFn(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock)
	}
	if nlPipeFirewallOnlyFn != nil {
		return synthesizeFirewallResult(nlPipeFirewallOnlyFn(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock), enableMark, enableBlock)
	}
	return commitDeviceFirewallNative(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock)
}

// pipeFirewallOnly 兼容旧签名的调用点: 必需步骤未生效才返回错误。
func pipeFirewallOnly(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock bool) error {
	if nlPipeFirewallOnlyFn != nil {
		return nlPipeFirewallOnlyFn(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock)
	}
	return commitDeviceFirewallNative(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock).errFor(enableMark || !enableBlock, enableBlock)
}

func fallbackApplyDeviceRuleScript(hncDir, mac string, mid int, enableMark, enableBlock bool) error {
	dpStats.iptScriptFallback.Add(1)
	scriptPath := filepath.Join(hncDir, "bin", "apply_device_rule.sh")
	if _, err := os.Stat(scriptPath); err != nil {
		return fmt.Errorf("apply_device_rule.sh unavailable for fallback: %w", err)
	}
	if enableBlock {
		if rc, out := runBin(hncDir, "apply_device_rule.sh", "bl_add", mac); rc != 0 {
			return fmt.Errorf("fallback apply_device_rule.sh bl_add rc=%d: %s", rc, strings.TrimSpace(out))
		}
		if !enableMark {
			return nil
		}
	}
	if enableMark && mid > 0 {
		if rc, out := runBin(hncDir, "apply_device_rule.sh", "alloc_mid", mac); rc != 0 {
			return fmt.Errorf("fallback apply_device_rule.sh alloc_mid rc=%d: %s", rc, strings.TrimSpace(out))
		}
		return nil
	}
	// !enableMark && !enableBlock: 依据持久化状态决定走 bl_del 或 clear
	if root, err := rulesStore.ReadAll(hncDir); err == nil {
		if bl, ok := root["blacklist"].([]interface{}); ok {
			for _, v := range bl {
				if strings.EqualFold(strings.TrimSpace(anyToRuleString(v)), mac) {
					if rc, out := runBin(hncDir, "apply_device_rule.sh", "bl_del", mac); rc != 0 {
						return fmt.Errorf("fallback apply_device_rule.sh bl_del rc=%d: %s", rc, strings.TrimSpace(out))
					}
					return nil
				}
			}
		}
	}
	if rc, out := runBin(hncDir, "apply_device_rule.sh", "clear", mac); rc != 0 {
		return fmt.Errorf("fallback apply_device_rule.sh clear rc=%d: %s", rc, strings.TrimSpace(out))
	}
	return nil
}

// applyDeviceFirewallAtomic 通过单次内存管道向 iptables-restore / ip6tables-restore --noflush
// 原子提交 *mangle 与 *filter 设备规则 (<15ms), 失败或处于单测桩环境时自动优雅回退 apply_device_rule.sh。
func applyDeviceFirewallAtomic(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock bool) error {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return fmt.Errorf("applyDeviceFirewallAtomic: invalid mac %q", mac)
	}

	// 单测桩环境 (无 bin/hnc_constants.sh) 直接走既有 apply_device_rule.sh 保证单测断言 100% 兼容
	if !useNativeDataplane(hncDir) {
		return fallbackApplyDeviceRuleScript(hncDir, mac, mid, enableMark, enableBlock)
	}

	unlock, lockErr := acquireNativeDataplaneLock(hncDir, "fw_atomic")
	if lockErr != nil {
		if fbErr := fallbackApplyDeviceRuleScript(hncDir, mac, mid, enableMark, enableBlock); fbErr != nil {
			return fmt.Errorf("applyDeviceFirewallAtomic: lock busy (%v) and fallback failed (%w)", lockErr, fbErr)
		}
		return nil
	}

	// HNC-01: 并行入口同样按「本次操作所需的表 × 协议栈」判定, 不再吞掉 IPv6 的最后一次错误。
	res := commitDeviceFirewallNative(hncDir, iface, mac, ipv4, mid, enableMark, enableBlock)
	if err := res.errFor(enableMark, enableBlock); err != nil {
		unlock()
		if fbErr := fallbackApplyDeviceRuleScript(hncDir, mac, mid, enableMark, enableBlock); fbErr != nil {
			return fmt.Errorf("applyDeviceFirewallAtomic: %v and fallback failed (%w)", err, fbErr)
		}
		return nil
	}
	if enableMark && validStrictIPv4(ipv4) {
		ensureNativeIPv4StatsRule(resolveIptablesRestoreBin("iptables"), ipv4)
	}
	unlock()

	dpStats.iptAtomicCommits.Add(1)
	return nil
}

// ── 跨进程目录锁协同 (等待 run/lock/gate + 获取 run/tc_action.lock, 兼容 tc_manager.sh 协议) ──

var nativeIptCmdRunner = defaultNativeIptCmdRunner

func dpPidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	err := syscall.Kill(pid, 0)
	if err == nil {
		return true
	}
	return !errors.Is(err, syscall.ESRCH)
}

// ── HNC_STATS 幂等补齐 (mangle 表, 先 -C 后 -A, 零重置累计字节计数) ──────────

func defaultNativeIptCmdRunner(binPath string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, binPath, args...))
	cmd.Env = subprocEnvWithFallbackPath()
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// ── 二级子树持有者判定 (delay / sqm / app_qos / app_limits) 与跨层同步钩子 ─────

func syncNativeDataplaneSideEffects(hncDir, mac string) {
	queueNativeSideEffects(hncDir, mac, true)
}

func queueNativeSideEffects(hncDir, mac string, notifyApps bool) {
	hncDir = strings.TrimSpace(hncDir)
	mac = strings.ToLower(strings.TrimSpace(mac))
	if hncDir == "" {
		return
	}
	// HNC-06: 异步副作用接入数据面隔离队列 —— 调用方此时已释放数据面锁, 不阻塞、不自我等待;
	// 队列满 / 熔断时立即降级为就地执行, 副作用幂等(脏标记 + 同步), 滞后执行不会覆盖更新的规则。
	run := func() error {
		finish := laneSideEffects.begin()
		err := syncNativeDataplaneSideEffectsNow(hncDir, mac, notifyApps)
		finish(err)
		return err
	}
	// 只向本实例交付任务。借用别的实例的队列会使任务在当前目录销毁后仍写入。
	if hub := defaultGlobalHub.Load(); hub != nil && !hub.closed.Load() && hub.srv != nil &&
		filepath.Clean(hub.srv.hncDir) == filepath.Clean(hncDir) && hub.DataplaneBulkhead != nil {
		if err := hub.DataplaneBulkhead.TrySubmit(func(context.Context) error {
			return run()
		}); err == nil {
			return
		} else {
			laneSideEffects.markRejected(err)
		}
	}
	run()
}

func syncNativeDataplaneSideEffectsNow(hncDir, mac string, notifyApps bool) error {
	var errs []error
	hncDir = strings.TrimSpace(hncDir)
	mac = strings.ToLower(strings.TrimSpace(mac))
	if hncDir == "" {
		return nil
	}
	if nativeBPFDirPath != "" {
		if _, err := os.Stat(nativeBPFDirPath); err == nil {
			if _, sErr := os.Stat(filepath.Join(hncDir, "bin", "hnc_clsact_sync.sh")); sErr == nil {
				if rc, _ := runBin(hncDir, "hnc_clsact_sync.sh"); rc != 0 {
					errs = append(errs, fmt.Errorf("hnc_clsact_sync.sh rc=%d", rc))
				}
			}
		}
	}
	if macRE.MatchString(mac) && os.Getenv("HNC_TEST_MODE") == "" {
		if _, err := os.Stat(filepath.Join(hncDir, "bin", "v6_sync.sh")); err == nil {
			if err := runBinDetached(hncDir, "v6_sync.sh", "sync_macs", mac); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if notifyApps {
		errs = append(errs, markAppLimitsDirtyIfNeeded(hncDir))
	}
	return errors.Join(errs...)
}

// ── 核心 API 5: action.go 原生数据面快速通道编排器（任何异常即时无损回退脚本） ──

func deviceActiveMarkInStore(hncDir, mac string) (int, bool) {
	dm, ok, err := rulesStore.GetDeviceMap(hncDir, mac)
	if err != nil || !ok || len(dm) == 0 {
		return 0, false
	}
	mid := anyToRuleInt(dm["mark_id"])
	if mid < 1 || mid > 99 {
		return 0, false
	}
	return mid, subtreeDeviceNeedsMark(hncDir, mac, mid, dm)
}

var (
	nlResolveIfaceIndexFn  = nlIfaceIndexByName
	nlDumpClassesForRuleFn = nlDumpHTBClassStats
	nlEnsureFWBaseHooksFn  = ensureFirewallBaseHooksLinked
	nlUpsertDevHTBFn       = nlUpsertDeviceHTBWithDir
	nlDeleteDevHTBFn       = nlDeleteDeviceHTB
	// nlPipeFirewallOnlyFn: 旧签名替身(现有单测覆盖点); nil = 使用真实实现。
	nlPipeFirewallOnlyFn func(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock bool) error
	// nlFirewallCommitFn: 结构化提交替身(HNC-01 新增覆盖点); nil = 使用真实实现。
	nlFirewallCommitFn    func(hncDir, iface, mac, ipv4 string, mid int, enableMark, enableBlock bool) fwCommitResult
	nlOpenRuleSocketFn    = openRTNetlinkSocket
	nlSendSingleRtnlAckFn = rtnlSendAndWaitAck
)

// limitDefaultChildRate 只跟踪已经存在的应用兜底子类。还没有建立子树的首次安装
// 由应用限速重放负责。检查父设备，防止误改同号但不属于此设备的类。
func limitDefaultChildRate(dir, iface, mac string, idx int, minor uint16, mid int, dm map[string]any) (uint64, error) {
	a, err := readAppOwners(dir)
	if err != nil {
		return 0, err
	}
	if !a.limited(iface, mac, mid) || a.priority(iface, mid, dm) {
		return 0, nil
	}
	return readLimitDefaultChild(idx, minor, mid)
}

// 1:9eXX 的编号和原速率不足以证明当前归属。写入、补偿和最终核验都要
// 重新核对父类以及对应的兜底分类器，包括无需调整速率的情况。
func readLimitDefaultChild(idx int, minor uint16, mid int) (uint64, error) {
	classes, err := nlDumpClassesForRuleFn(idx)
	if err != nil {
		return 0, err
	}
	if _, ok := classes["1:1"]; !ok {
		return 0, errors.New("应用队列缺失 HTB 根类")
	}
	childMinor := v6AppLimitDefBase + uint16(mid)
	childID := rtnlHtbRootMaj | uint32(childMinor)
	parent := rtnlHtbRootMaj | uint32(minor)
	id := fmt.Sprintf("1:%x", childMinor)
	child, ok := classes[id]
	if !ok {
		return 0, nil
	}
	if child.HandleRaw != childID || child.ParentRaw != parent || child.CeilBps == 0 {
		return 0, fmt.Errorf("%s: 应用兜底子类的句柄、父类或速率无效", id)
	}
	fd, err := nlOpenRuleSocketFn()
	if err != nil {
		return 0, err
	}
	defer nlCloseSocket(fd)
	filters, err := nlBatchDumpFiltersFn(fd, idx, parent)
	if err != nil {
		return 0, err
	}
	found := false
	for _, f := range filters {
		if f.classID != childID {
			continue
		}
		if !matchesAppChild(mid, childMinor, f) {
			return 0, fmt.Errorf("%s: 应用兜底分类器签名冲突", id)
		}
		found = true
	}
	if !found {
		return 0, fmt.Errorf("%s: 无法核实应用兜底分类器", id)
	}
	return child.CeilBps, nil
}

// 父类改速时原位同步 1:9eXX，失败后也按同一入口恢复旧 ceil 并核验。
func syncLimitDefaultChild(idx int, minor uint16, mid int, ceil uint64) error {
	if idx <= 0 || mid < 1 || mid > 99 || ceil == 0 {
		return errors.New("default child: invalid parameters")
	}
	defMinor := v6AppLimitDefBase + uint16(mid)
	rate, err := readLimitDefaultChild(idx, minor, mid)
	if err != nil {
		return err
	}
	if rate == 0 {
		return fmt.Errorf("class 1:%x missing", defMinor)
	}
	if rate == ceil {
		return nil
	}
	fd, err := nlOpenRuleSocketFn()
	if err != nil {
		return err
	}
	defer nlCloseSocket(fd)
	seq := rtnlNextSeq()
	defRate := min(ceil, max(ceil/2, 125000))
	msg := buildHTBClassUpsertMsg(seq, idx, rtnlHtbRootMaj|uint32(minor), rtnlHtbRootMaj|uint32(defMinor), defRate, ceil, 0, 0, 0, 2, readPschedTickInUsec())
	if err := nlSendSingleRtnlAckFn(fd, msg, seq); err != nil {
		return fmt.Errorf("class 1:%x: %w", defMinor, err)
	}
	actual, err := readLimitDefaultChild(idx, minor, mid)
	if err != nil {
		return err
	}
	if !limitRateMatch(actual, ceil) {
		return fmt.Errorf("class 1:%x: ceil=%d want=%d", defMinor, actual, ceil)
	}
	return nil
}

func isDeviceCurrentlyOnlineForLimit(hncDir, iface, mac string) (string, bool) {
	ip, online, _ := currentLimitClient(hncDir, iface, mac)
	return ip, online
}

// 无在线记录允许按编号撤销旧规则。已有清单过期或不可读时，防火墙不能安全重建。
func currentLimitClient(hncDir, iface, mac string) (string, bool, error) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	if hncDir == "" || !macRE.MatchString(mac) || !isValidHotspotIfaceName(iface) {
		return "", false, nil
	}
	live, err := readLimitLiveDevices(hncDir, iface, time.Now())
	if err != nil && !os.IsNotExist(err) {
		return "", false, err
	}
	if d, found := live[mac]; found && !d.CheckIPv6 {
		return d.IP, d.Online, nil
	}
	return "", len(collectDeviceIPv6Addrs(hncDir, iface, mac)) > 0, nil
}

// 设备仅保留 SQM 或应用策略时，只有双向限速均已解除，才能省去脚本重置。
// 原生路径只作核验。避免只改下行后提前返回，让旧 IFB、police 或子类继续限速。
func (d *delayChange) ratesAlreadyDefault() bool {
	if !useNativeDataplane(d.dir) {
		return false
	}
	minor, err := htbClassMinorForMid(d.mid)
	if err != nil {
		return false
	}
	unlock, err := acquireNativeDataplaneLock(d.dir, "verify_default_rate")
	if err != nil {
		return false
	}
	defer unlock()
	if !d.ownerCurrent() {
		return false
	}
	idx, err := nlResolveIfaceIndexFn(d.iface)
	if err != nil || idx <= 0 || !limitRootLive(d.dir, d.iface, idx) {
		return false
	}
	ifb, err := nlResolveIfaceIndexFn("ifb0")
	if err != nil || ifb <= 0 || !limitRootLive(d.dir, "ifb0", ifb) {
		return false
	}
	d.refreshIP()
	if checkLimitQueues(d.dir, d.iface, d.mac, d.ip, d.mid, idx, ifb, 0, 0, true, false, false) != nil {
		return false
	}
	child, err := limitDefaultChildRate(d.dir, d.iface, d.mac, idx, minor, d.mid, d.before)
	return err == nil && (child == 0 || limitRateMatch(child, DefaultHTBRootRateBps)) && d.ownerCurrent()
}

// ensureFirewallBaseHooksLinked 确认顶层 FORWARD -> HNC_MARK / HNC_CTRL 挂点已由首次建链挂载。
// 若热点刚拉起尚未完成顶层挂点初始化, 返回 false 让首次请求走脚本完成全套挂点建链。
func ensureFirewallBaseHooksLinked() bool {
	bin := nlResolveRestoreBinFn("iptables")
	return bin != "" && nlVerifyDeviceTableFn(bin, "mangle", nil) == nil && nlVerifyDeviceTableFn(bin, "filter", nil) == nil
}

// 原生限速路径返回给 actionRuleSet 的 detail 文案(旧客户端按文案展示, 保持不变)。
const (
	nativeLimitPresetDetail  = "limit preset saved"
	nativeLimitAppliedDetail = "limit applied"
)

// tryNativeBlacklistSet 旧签名: 只看「本次操作所需步骤是否全部生效」。
func tryNativeBlacklistSet(hncDir, mac string, blocked bool) bool {
	return tryNativeBlacklistSetEx(hncDir, mac, blocked).OK
}

// tryNativeBlacklistSetEx 尝试通过双栈 iptables-restore --noflush 原子增删黑名单(完整保留设备限速打标),
// 并在释放数据面锁后立即联动踢除硬件加速快路径与同步 eBPF clsact 黑名单映射。
//
// HNC-01: 拉黑/解封必须看 filter(mangle 只在设备仍需打标时才是必需步骤):
//   - 必需步骤全部生效 → OK;
//   - 部分生效(例如 v4 已阻断、v6 提交失败)→ 保留成功侧的内核保护与持久化状态,
//     报告未完成方向并安排有界补偿(不是静默成功);
//   - 一个必需步骤都没生效 → 回滚持久化状态, 交给调用方回退 Shell。
func tryNativeBlacklistSetEx(hncDir, mac string, blocked bool) blNativeResult {
	cancelFirewallCompensation(hncDir, mac)
	if !useNativeDataplane(hncDir) || !nlEnsureFWBaseHooksFn() {
		return blNativeResult{}
	}
	mac = strings.ToLower(strings.TrimSpace(mac))
	if !macRE.MatchString(mac) {
		return blNativeResult{}
	}
	unlock, lockErr := acquireNativeDataplaneLock(hncDir, "blacklist_set")
	if lockErr != nil {
		return blNativeResult{}
	}
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()

	cancelFirewallCompensation(hncDir, mac) // 等待锁期间可能又有操作入队
	iface := readHotspotIfaceName(hncDir)
	want := currentBlacklistIntent(hncDir, iface, mac, blocked)
	prev, err := storeBlacklistIntent(hncDir, mac, want, nil)
	if err != nil {
		return blNativeResult{Partial: true, Missing: []string{"rules: " + err.Error()}}
	}
	mid, keepMark := deviceActiveMarkInStore(hncDir, mac)
	res := commitDeviceFirewall(hncDir, iface, mac, want.ip, mid, keepMark, blocked)
	// blocked 描述目标，拉黑和解封都必须成功提交 filter。
	missing := res.missingRequired(keepMark, true)
	if len(missing) > 0 {
		if !res.anyRequiredApplied(keepMark, true) {
			// 必需步骤一个都没生效 → 回滚持久化状态(与旧行为一致), 由调用方回退 Shell
			if _, err := storeBlacklistIntent(hncDir, mac, prev, &want); err != nil {
				return blNativeResult{Commit: res, Missing: append(missing, "rules rollback: "+err.Error()), Partial: true}
			}
			return blNativeResult{Commit: res, Missing: missing, RolledBack: true}
		}
		// 部分生效: 保留成功侧的内核保护与持久化状态, 报告未完成方向; 持锁登记任务，补偿执行前会重新拿锁。
		scheduleFirewallCompensation(hncDir, mac, blocked)
		return blNativeResult{Commit: res, Missing: missing, Partial: true}
	}
	locked = false
	unlock()

	if _, sErr := os.Stat(filepath.Join(hncDir, "bin", "hnc_ipc")); sErr == nil {
		if blocked {
			notifyOffloadLimit(hncDir, mac, true)
		} else if !keepMark {
			notifyOffloadLimit(hncDir, mac, false)
		}
	}
	syncNativeDataplaneSideEffects(hncDir, mac)
	triggerOffloadGuardApplyAsync(hncDir)
	return blNativeResult{OK: true, Commit: res}
}

// ── HNC-01: 有界补偿 + 读回核验 ───────────────────────────────────────────

const (
	fwCompensateMaxAttempts = 3
	fwCompensateBaseBackoff = 2 * time.Second
)

var (
	fwCompensatePending sync.Map // fwDeviceKey → 当前任务的唯一取消通道
	fwCompensateActive  atomic.Int32
	// fwCompensateDelayFn 退避时间(单测可改成 0, 避免等待)。
	fwCompensateDelayFn = func(attempt int) time.Duration {
		return time.Duration(attempt) * fwCompensateBaseBackoff
	}
)

type fwDeviceKey struct{ dir, mac string }

func firewallDeviceKey(dir, mac string) fwDeviceKey {
	return fwDeviceKey{filepath.Clean(dir), strings.ToLower(strings.TrimSpace(mac))}
}

func cancelFirewallCompensation(dir, mac string) {
	if old, ok := fwCompensatePending.LoadAndDelete(firewallDeviceKey(dir, mac)); ok {
		close(old.(chan struct{}))
	}
}

// 读取真实文件，避免缺失或损坏的规则被默认空列表解释成解封。
func storedBlacklistIntent(dir, mac string) (bool, error) {
	b, _, err := readBackupRegular(rulesFilePath(dir), controlRulesMaxBytes)
	if err != nil {
		return false, err
	}
	var rules struct {
		Blacklist []string `json:"blacklist"`
	}
	if err = json.Unmarshal(b, &rules); err != nil {
		return false, err
	}
	if rules.Blacklist == nil {
		return false, errors.New("missing blacklist")
	}
	for _, item := range rules.Blacklist {
		if strings.EqualFold(strings.TrimSpace(item), mac) {
			return true, nil
		}
	}
	return false, nil
}

// 登记与前台提交共用数据面锁。同一实例、同一 MAC 的正反操作共用一个任务槽。
// 每次登记都生成新通道作为版本，旧任务退出时只能删除自己的版本。
func scheduleFirewallCompensation(dir, mac string, blocked bool) {
	key := firewallDeviceKey(dir, mac)
	cancel := make(chan struct{})
	if old, ok := fwCompensatePending.Swap(key, cancel); ok {
		close(old.(chan struct{}))
	}
	delay := fwCompensateDelayFn
	fwCompensateActive.Add(1)
	go func() {
		defer fwCompensateActive.Add(-1)
		defer fwCompensatePending.CompareAndDelete(key, cancel)
		for n := 1; n <= fwCompensateMaxAttempts; n++ {
			timer := time.NewTimer(delay(n))
			select {
			case <-cancel:
				timer.Stop()
				return
			case <-timer.C:
			}
			if !useNativeDataplane(dir) {
				return
			}
			unlock, err := acquireNativeDataplaneLock(dir, "fw_compensate")
			if err != nil {
				continue
			}
			current, _ := fwCompensatePending.Load(key)
			if current != cancel {
				unlock()
				return
			}
			want, err := storedBlacklistIntent(dir, mac)
			if err != nil {
				unlock()
				log.Printf("firewall compensation: read intent: %v", err)
				continue
			}
			if want != blocked {
				unlock()
				return
			}
			mid, keepMark := deviceActiveMarkInStore(dir, mac)
			iface := readHotspotIfaceName(dir)
			live := currentBlacklistIntent(dir, iface, mac, blocked)
			res := commitDeviceFirewall(dir, iface, mac, live.ip, mid, keepMark, want)
			missing := res.missingRequired(keepMark, true)
			if len(missing) == 0 {
				if err := refreshBlockedIP(dir, mac, live); err != nil {
					missing = append(missing, "rules: "+err.Error())
				}
			}
			unlock()
			if len(missing) == 0 {
				syncNativeDataplaneSideEffects(dir, mac)
				triggerOffloadGuardApplyAsync(dir)
				return
			}
			log.Printf("firewall compensation: %s attempt %d missing %v", mac, n, missing)
		}
	}()
}

// waitFirewallCompensationIdle 单测用: 等补偿 goroutine 收尾。
func waitFirewallCompensationIdle() {
	for i := 0; i < 300 && fwCompensateActive.Load() > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
}

// fwV6Needed 当前环境是否需要保护 v6 侧(协议栈确认启用, 且热点接口确实有 IPv6 地址或无法确认)。
func fwV6Needed(hncDir string) (bool, string) {
	if ipv6StackStateFn() == fwStackDisabled {
		return false, "ipv6 stack disabled"
	}
	if has, known := ifaceHasIPv6AddrFn(readHotspotIfaceName(hncDir)); known && !has {
		return false, "hotspot iface has no IPv6 address"
	}
	return true, ""
}

// readbackDeviceBlockVerdict 读回内核 filter 表, 逐协议栈判断该 MAC 是否被有效全量阻断。
// 读不到(二进制缺失 / 读取失败)→ known=false, 结论是 unknown, 不能当成「正常」。
func readbackDeviceBlockVerdict(mac string) (v4, v6 fwBlockVerdict, v4Known, v6Known bool) {
	mac = strings.ToLower(strings.TrimSpace(mac))
	read := func(name string) (fwBlockVerdict, bool) {
		bin := nlResolveRestoreBinFn(name)
		if bin == "" {
			return fwBlockVerdict{}, false
		}
		raw, err := runIptWithWaitFallback(bin, "-t", "filter", "-S")
		if err != nil {
			return fwBlockVerdict{}, false
		}
		if _, e := fwParseImage("filter", raw); e != nil {
			return fwBlockVerdict{}, false
		}
		return parseFWBlockVerdict(raw, mac), true
	}
	v4, v4Known = read("iptables")
	v6, v6Known = read("ip6tables")
	return
}

// nlCloseSocket 关闭长连接 AF_NETLINK 描述符。
func nlCloseSocket(fd int) {
	if fd >= 0 {
		_ = syscall.Close(fd)
	}
}

// 全局速率调节发生失败时，仅在已确认归属的根上修复父类和默认类。
func nlEnsureHTBRootOnSocket(profile globalShaperProfile, fd int, ifindex int, defaultMinor uint16, rootRateBps uint64) error {
	return reconcileOwnedHTBRoot(profile, fd, ifindex, defaultMinor, rootRateBps, true)
}

var (
	nlBatchDumpQdiscsFn    = rtnlDumpQdiscsOnSocket
	nlBatchDumpClassesFn   = nlDumpHTBClassStatsOnSocket
	nlBatchEnsureHTBRootFn = ensureMissingHTBClasses
)

// 先对所有接口建立同一批次的根树证据，再允许发送命令。失败时不盲目新建或替换根。
func nlApplyBatchWithFWFallbackOnSocket(fd int, msgs [][]byte) (int, error) {
	return nlApplyOwnedBatchOnSocket(*flagHNCDir, fd, msgs)
}

func nlApplyOwnedBatchOnSocket(dir string, fd int, msgs [][]byte) (int, error) {
	ops, err := decodeTCBatch(msgs)
	if err != nil {
		return 0, err
	}
	if err := ensureBatchHTBRoots(dir, fd, msgs); err != nil {
		return 0, err
	}
	return sendVerifiedTCOps(fd, ops, false)
}

// nlProbeKernelCapabilities 通过只读 AF_NETLINK RTM_GETQDISC 实测内核 RTNetlink、clsact 与 sch_fq 可用性。
func nlProbeKernelCapabilities(ifindex int) (hasRTNetlink bool, hasClsact bool, hasSchFQ bool) {
	if ifindex <= 0 {
		return false, false, false
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return false, false, false
	}
	defer syscall.Close(fd)

	qdiscs, err := rtnlDumpQdiscsOnSocket(fd, ifindex)
	if err != nil {
		return false, false, false
	}
	hasRTNetlink = true
	for _, q := range qdiscs {
		// 普通 ingress 也用句柄 ffff:，但它没有 clsact 的出站挂钩。
		if q.kind == "clsact" {
			hasClsact = true
		}
		if q.kind == "fq" {
			hasSchFQ = true
		}
	}
	return hasRTNetlink, hasClsact, hasSchFQ
}

func rtnlSendtoRetry(fd int, req []byte) error {
	dst := &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}
	for {
		err := syscall.Sendto(fd, req, 0, dst)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		return err
	}
}

// dumpDefaultRouteIfindexesOS 通过原生 AF_NETLINK RTM_GETROUTE 扫描全系统策略路由表(含 Dual-STA 独立 netd 表),
// 返回所有持有 rtm_dst_len == 0 且 RTN_UNICAST 默认路由的出接口 ifindex 集合。
func dumpDefaultRouteIfindexesOS() (map[int]bool, error) {
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return nil, err
	}
	defer func() {
		if fd >= 0 {
			_ = syscall.Close(fd)
		}
	}()

	out := make(map[int]bool)
	buf := make([]byte, 65536)
	for _, family := range []uint8{2, 10} { // AF_INET, AF_INET6
		if fd < 0 {
			fd, err = openRTNetlinkSocket()
			if err != nil {
				return out, nil
			}
		}
		seq := rtnlNextSeq()
		req := buildGetRouteDumpMsg(seq, family)
		if err := rtnlSendtoRetry(fd, req); err != nil {
			_ = syscall.Close(fd)
			fd = -1
			continue
		}
		cleanDone := false
		for chunks := 0; chunks < 512; {
			n, rErr := rtnlRecvKernel(fd, buf)
			if errors.Is(rErr, syscall.EINTR) {
				continue
			}
			if rErr != nil || n <= 0 {
				break
			}
			chunks++
			chunkIfs, done, pErr := parseDefaultRouteIfindexesMsgsWithSeq(buf[:n], seq)
			for idx := range chunkIfs {
				out[idx] = true
			}
			if pErr != nil {
				break
			}
			if done {
				cleanDone = true
				break
			}
		}
		if !cleanDone {
			// 若当前协议族未读到完整 NLMSG_DONE, 重开干净套接字防止残余分片污染下一协议族
			_ = syscall.Close(fd)
			fd = -1
		}
	}
	return out, nil
}

func closeRTNetlinkSocket(fd int) {
	_ = syscall.Close(fd)
}

func sendConntrackDeleteNetlink(tuple ScalpelTuple, seq uint32) error {
	msg, err := buildConntrackDeleteNetlinkMsg(tuple, seq)
	if err != nil {
		return err
	}
	fd, err := syscall.Socket(syscall.AF_NETLINK, syscall.SOCK_RAW|syscall.SOCK_CLOEXEC, nlNetfilter)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)

	if err := syscall.Bind(fd, &syscall.SockaddrNetlink{Family: syscall.AF_NETLINK}); err != nil {
		return err
	}
	tv := syscall.Timeval{Sec: 1}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_SNDTIMEO, &tv)

	if err := rtnlSendtoRetry(fd, msg); err != nil {
		return err
	}
	buf := make([]byte, 8192)
	for tries := 0; tries < rtnlMaxAckTries; {
		n, rErr := rtnlRecvKernel(fd, buf)
		if errors.Is(rErr, syscall.EINTR) {
			continue
		}
		if rErr != nil {
			return rErr
		}
		if n <= 0 {
			return errors.New("ctnetlink delete: empty recv")
		}
		tries++
		matched, ackErr, parseErr := parseConntrackAckMsgs(buf[:n], seq)
		if parseErr != nil {
			return parseErr
		}
		if matched {
			return ackErr
		}
	}
	return fmt.Errorf("ctnetlink delete: unmatched ack seq %d", seq)
}

func parseConntrackAckMsgs(b []byte, wantSeq uint32) (matched bool, ackErr error, parseErr error) {
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlMsgHdrLen {
			return false, nil, errors.New("short netlink response")
		}
		msgLen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		msgType := binary.LittleEndian.Uint16(b[off+4 : off+6])
		msgSeq := binary.LittleEndian.Uint32(b[off+8 : off+12])
		if msgLen < rtnlMsgHdrLen || msgLen > rem {
			return false, nil, errors.New("malformed netlink length")
		}
		msg := b[off : off+msgLen]
		adv := rtnlAlign(msgLen)
		if adv > rem {
			off = len(b)
		} else {
			off += adv
		}
		if wantSeq != 0 && msgSeq != wantSeq {
			continue
		}
		if msgType == rtnlMsgDone {
			return true, nil, nil
		}
		if msgType == rtnlMsgError {
			return true, parseNetlinkAck(msg), nil
		}
	}
	return false, nil, nil
}

func dumpNativeIPv6NeighborsOS(allowedIfindexes map[int]bool) (map[string][]net.IP, error) {
	candidates, err := dumpIPv6Candidates(allowedIfindexes)
	if err != nil {
		return nil, err
	}
	return rankAndCapIPv6Neighbors(candidates, v6IPv6MaxAddrs), nil
}

// 限速宽限判断需要看到其他设备已被去重或排名截掉的地址，避免补回旧设备。
func dumpIPv6Candidates(allowedIfindexes map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)

	seq := rtnlNextSeq()
	req := buildGetNeighIPv6DumpMsg(seq)
	if err := rtnlSendtoRetry(fd, req); err != nil {
		return nil, fmt.Errorf("rtnl neigh dump send: %w", err)
	}

	allCands := make(map[string]map[string]ipv6NeighCandidate)
	orderCounter := 0
	buf := make([]byte, 65536)
	for chunks := 0; chunks < 512; {
		n, err := rtnlRecvKernel(fd, buf)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("rtnl neigh dump recv: %w", err)
		}
		if n <= 0 {
			return nil, errors.New("rtnl neigh dump: empty recv")
		}
		chunks++
		done, pErr := parseIPv6NeighDumpChunkCandidatesWithSeq(buf[:n], seq, allowedIfindexes, allCands, &orderCounter)
		if pErr != nil {
			return nil, pErr
		}
		if done {
			return allCands, nil
		}
	}
	return nil, errors.New("rtnl neigh dump: exceeded max chunks without NLMSG_DONE")
}

// filterActiveSubnetIPv4 过滤离线或跨次重启残留的非当前热点网段旧 IPv4,
// 避免 u32 过滤器误绑过期地址; 若当前接口无可读 IPv4 网段(如单测环境)则原样保留。
func filterActiveSubnetIPv4(iface, ipv4 string) string {
	ipv4 = strings.TrimSpace(ipv4)
	if ipv4 == "" || iface == "" {
		return ipv4
	}
	parsed := net.ParseIP(ipv4)
	if parsed == nil || parsed.To4() == nil {
		return ""
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return ipv4
	}
	addrs, err := ifi.Addrs()
	if err != nil || len(addrs) == 0 {
		return ipv4
	}
	hasV4Sub := false
	for _, a := range addrs {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet == nil || ipNet.IP.To4() == nil {
			continue
		}
		hasV4Sub = true
		if ipNet.Contains(parsed) {
			return ipv4
		}
	}
	if !hasV4Sub {
		return ipv4
	}
	return ""
}

const (
	nativeIngressPolicePrioBase       uint16 = 300
	legacyNativeIngressPolicePrioBase uint16 = 20000
)

var (
	nativeResolveSystemBinFn = resolveSystemBin
	nativeTCExecFn           = defaultRunNativeTC
	nativeTCQdiscShowFn      = defaultShowNativeTCQdisc
	nativeCollectDevIPv6Fn   func(hncDir, iface, mac string) []string
	nativeDumpIPv6NeighFn    = DumpNativeIPv6Neighbors
)

func resolveSystemBin(name string) string {
	for _, dir := range []string{"/system/bin", "/system/xbin", "/vendor/bin", "/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := filepath.Join(dir, name)
		if st, err := os.Stat(cand); err == nil && !st.IsDir() {
			return cand
		}
	}
	p, err := exec.LookPath(name)
	if err == nil {
		return p
	}
	return ""
}

func defaultRunNativeTC(tcBin string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, tcBin, args...))
	cmd.Env = subprocEnvWithFallbackPath()
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("tc: %w", ctx.Err())
	}
	if len(out) > 512 {
		out = out[:512]
	}
	if detail := strings.TrimSpace(string(out)); detail != "" {
		return fmt.Errorf("%w: %s", err, detail)
	}
	return err
}

func runNativeTC(tcBin string, args ...string) error {
	return nativeTCExecFn(tcBin, args...)
}

func defaultShowNativeTCQdisc(tcBin, iface string) string {
	// 优先走原生 RTNetlink RTM_GETQDISC 查询 clsact / ingress ffff:,
	// 既省去 fork tc 子进程, 又绕过 ColorOS /system/bin/tc 对 ingress 队列输出残缺/为空的缺陷。
	if iface != "" {
		if ifidx, err := nlIfaceIndexByName(iface); err == nil && ifidx > 0 {
			if fd, sErr := openRTNetlinkSocket(); sErr == nil {
				qdiscs, dErr := rtnlDumpQdiscsOnSocket(fd, ifidx)
				_ = syscall.Close(fd)
				if dErr == nil {
					var sb strings.Builder
					for _, q := range qdiscs {
						hStr := formatTCHandle(q.handle)
						if q.kind == "ingress" && hStr == "ffff:fff1" {
							hStr = "ffff:"
						}
						fmt.Fprintf(&sb, "qdisc %s %s parent %s\n", q.kind, hStr, formatTCHandle(q.parent))
					}
					return sb.String()
				}
			}
		}
	}
	if tcBin == "" {
		return ""
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := hardenCmd(exec.CommandContext(ctx, tcBin, "qdisc", "show", "dev", iface))
	cmd.Env = subprocEnvWithFallbackPath()
	out, _ := cmd.CombinedOutput()
	return string(out)
}

func isGlobalUnicastOrULAIPv6(ip net.IP) bool { return isSubtreeGlobalOrULAIPv6(ip) }

func collectDeviceIPv6Addrs(hncDir, iface, mac string) []string {
	if nativeCollectDevIPv6Fn != nil {
		return nativeCollectDevIPv6Fn(hncDir, iface, mac)
	}
	cm := canonMAC(mac)
	if cm == "" || nativeDumpIPv6NeighFn == nil {
		return nil
	}
	var allow map[int]bool
	if iface != "" {
		idx, err := v6ResolveIfaceIndexFn(iface)
		if err != nil || idx <= 0 {
			return nil
		}
		allow = map[int]bool{idx: true}
	}
	nm, err := nativeDumpIPv6NeighFn(allow)
	if err != nil {
		return nil
	}
	if iface != "" {
		if current, e := v6ResolveIfaceIndexFn(iface); e != nil || !allow[current] {
			return nil
		}
	}
	live := firewallIPv6FromNeighbors(nm)
	out := live[cm]
	// 接口上的限速和在线判定只采信当前邻居。无接口查询用于离线诊断，
	// 可查看历史快照，但不能归入其它设备已持有的地址。
	if iface != "" || hncDir == "" || len(out) >= v6IPv6MaxAddrs {
		return out
	}
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "v6", cm), 16<<10)
	if err != nil {
		return out
	}
	seen := make(map[string]bool)
	for _, ips := range nm {
		for _, ip := range ips {
			seen[ip.String()] = true
		}
	}
	type sample struct {
		ip string
		ts int64
	}
	var saved []sample
	for _, ln := range strings.Split(string(b), "\n") {
		fields := strings.Fields(ln)
		if len(fields) != 2 {
			continue
		}
		ip := net.ParseIP(fields[0])
		ts, err := strconv.ParseInt(fields[1], 10, 64)
		if err == nil && ts >= 0 && isGlobalUnicastOrULAIPv6(ip) {
			saved = append(saved, sample{ip.String(), ts})
		}
	}
	sort.SliceStable(saved, func(i, j int) bool { return saved[i].ts > saved[j].ts })
	for _, v := range saved {
		if !seen[v.ip] {
			seen[v.ip] = true
			out = append(out, v.ip)
		}
		if len(out) >= v6IPv6MaxAddrs {
			break
		}
	}
	return out
}

// nativeIngressFilterHookState 探测热点口入口队列是 clsact 还是传统 ingress ffff:,
// 若已挂载 clsact 则返回 (["ingress"], true, true), 否则返回 (["parent", "ffff:"], hasFFFF, false)。
func nativeIngressFilterHookState(tcBin, iface string) (hookArgs []string, hasQdisc bool, clsactQdisc bool) {
	s := nativeTCQdiscShowFn(tcBin, iface)
	if strings.Contains(s, "clsact") {
		return []string{"ingress"}, true, true
	}
	return []string{"parent", "ffff:"}, strings.Contains(s, "ffff:"), false
}

func init() {
	v6UpsertDeviceHTBWithDirFn = nlUpsertDeviceHTBWithDir
	v6DumpHTBClassStatsOnSockFn = func(fd, ifindex int) (map[string]HTBClassStat, error) {
		return nlBatchDumpClassesFn(fd, ifindex)
	}
	v6ClearIngressPoliceFn = clearNativeIngressPolice
}
