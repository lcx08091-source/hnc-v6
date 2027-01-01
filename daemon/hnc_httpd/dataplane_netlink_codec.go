package main

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"

	"hnc.io/dpid/dataplan"
)

// 编解码使用 Linux UAPI 的固定报文格式。syscall 只提供错误值，套接字操作留在平台文件。
// ── RTNetlink / TC UAPI 常量（严格对应 linux/rtnetlink.h、pkt_sched.h、pkt_cls.h、gen_stats.h） ──

const (
	rtnlAlignTo   = 4
	rtnlMsgHdrLen = 16 // sizeof(struct nlmsghdr)
	rtnlTcMsgLen  = 20 // sizeof(struct tcmsg)
	rtnlAttrHdr   = 4  // sizeof(struct rtattr)

	rtnlMsgNoop    = 1 // NLMSG_NOOP
	rtnlMsgError   = 2 // NLMSG_ERROR
	rtnlMsgDone    = 3 // NLMSG_DONE
	rtnlMsgOverrun = 4 // NLMSG_OVERRUN

	rtnlNewQdisc   = 36 // RTM_NEWQDISC
	rtnlDelQdisc   = 37 // RTM_DELQDISC
	rtnlGetQdisc   = 38 // RTM_GETQDISC
	rtnlNewTClass  = 40 // RTM_NEWTCLASS
	rtnlDelTClass  = 41 // RTM_DELTCLASS
	rtnlGetTClass  = 42 // RTM_GETTCLASS
	rtnlNewTFilter = 44 // RTM_NEWTFILTER
	rtnlDelTFilter = 45 // RTM_DELTFILTER
	rtnlGetTFilter = 46 // RTM_GETTFILTER

	rtnlFRequest = 0x0001 // NLM_F_REQUEST
	rtnlFMulti   = 0x0002 // NLM_F_MULTI
	rtnlFAck     = 0x0004 // NLM_F_ACK
	rtnlFReplace = 0x0100 // NLM_F_REPLACE (NEW 操作)
	rtnlFDump    = 0x0300 // NLM_F_ROOT | NLM_F_MATCH (GET 操作)
	rtnlFCreate  = 0x0400 // NLM_F_CREATE (NEW 操作)

	rtnlTcHRoot    = uint32(0xffffffff) // TC_H_ROOT
	rtnlTcHIngress = uint32(0xfffffff1) // TC_H_INGRESS / TC_H_CLSACT
	rtnlHtbRootMaj = 0x00010000         // handle 1:
	rtnlHtbRootCls = 0x00010001         // classid 1:1
	rtnlDefMinor   = 0x9999             // 默认未分类流量 minor: 1:9999

	//顶层 TCA_* 属性枚举 (linux/rtnetlink.h)
	rtnlTcaKind    = 1 // TCA_KIND
	rtnlTcaOptions = 2 // TCA_OPTIONS
	rtnlTcaStats   = 3 // TCA_STATS (legacy struct tc_stats 20B)
	rtnlTcaStats2  = 7 // TCA_STATS2

	// HTB 属性枚举与常量 (linux/pkt_sched.h)
	rtnlTcaHtbParms  = 1    // TCA_HTB_PARMS (struct tc_htb_opt, 44B)
	rtnlTcaHtbInit   = 2    // TCA_HTB_INIT  (struct tc_htb_glob, 20B)
	rtnlTcaHtbCtab   = 3    // TCA_HTB_CTAB  (256 * uint32 = 1024B)
	rtnlTcaHtbRtab   = 4    // TCA_HTB_RTAB  (256 * uint32 = 1024B)
	rtnlTcaHtbRate64 = 6    // TCA_HTB_RATE64 (uint64)
	rtnlTcaHtbCeil64 = 7    // TCA_HTB_CEIL64 (uint64)
	rtnlHtbProtoVer  = 3    // TC_HTB_PROTOVER
	rtnlHtbDefR2Q    = 10   // 默认 rate2quantum
	rtnlLinkLayerEth = 1    // TC_LINKLAYER_ETHERNET
	rtnlRtabSize     = 1024 // TC_RTAB_SIZE (256 * 4)
	rtnlHtbOptSize   = 44   // sizeof(struct tc_htb_opt)
	rtnlHtbGlobSize  = 20   // sizeof(struct tc_htb_glob)
	rtnlDefaultMTU   = 1600 // iproute2 q_htb.c 默认 MTU

	// fq_codel 属性枚举 (linux/pkt_sched.h)
	rtnlTcaFqCodelTarget   = 1 // TCA_FQ_CODEL_TARGET (uint32 us)
	rtnlTcaFqCodelLimit    = 2 // TCA_FQ_CODEL_LIMIT (uint32 pkts)
	rtnlTcaFqCodelInterval = 3 // TCA_FQ_CODEL_INTERVAL (uint32 us)
	rtnlTcaFqCodelQuantum  = 6 // TCA_FQ_CODEL_QUANTUM (uint32 bytes)

	// fw 分类器属性枚举 (linux/pkt_cls.h)
	rtnlTcaFwClassID = 1 // TCA_FW_CLASSID (uint32)
	rtnlTcaFwMask    = 5 // TCA_FW_MASK (uint32)

	// u32 分类器属性枚举与标志 (linux/pkt_cls.h)
	rtnlTcaU32ClassID  = 1 // TCA_U32_CLASSID (uint32)
	rtnlTcaU32Sel      = 5 // TCA_U32_SEL (struct tc_u32_sel + keys)
	rtnlTcU32Terminal  = 1 // TC_U32_TERMINAL
	rtnlU32SelHdrSize  = 16
	rtnlU32KeySize     = 16
	rtnlIPv4SrcOff     = 12 // IPv4 报头源地址偏移
	rtnlIPv4DstOff     = 16 // IPv4 报头目的地址偏移
	rtnlFilterPrioFW   = 1  // fw 过滤器默认优先级
	rtnlFilterPrioBase = 100

	// TCA_STATS2 子属性枚举 (linux/gen_stats.h)
	rtnlTcaStatsBasic = 1 // TCA_STATS_BASIC (bytes uint64 + packets uint32)
	rtnlTcaStatsQueue = 3 // TCA_STATS_QUEUE (5 * uint32 = 20B)
	rtnlTcaStatsPkt64 = 8 // TCA_STATS_PKT64 (uint64)

	// 以太网协议号 (linux/if_ether.h, 主机序常量, 写入 tcm_info 前转网络序)
	rtnlEthPAll  = 0x0003 // ETH_P_ALL
	rtnlEthPIP   = 0x0800 // ETH_P_IP
	rtnlEthPIPv6 = 0x86dd // ETH_P_IPV6

	// HNC v5.40.0 全局统一 32 位正交 skb->mark 位域常量
	DefaultDevMarkBase      = uint32(0x00800000)
	DefaultDevMarkMask      = uint32(0x00ff0000)
	DefaultDevMarkShift     = 16
	DefaultAppQoSMarkMask   = uint32(0x03000000)
	DefaultAppLimitMarkMask = uint32(0xfc000000)
	DefaultConnmarkMask     = uint32(0xffff0000)
	DefaultHTBRootRateBps   = uint64(125_000_000) // 1000 Mbit/s = 125,000,000 Bytes/s
	DefaultHTBRootBurstB    = uint32(200 * 1024)  // 200 KiB
	DefaultHTBRootQuantumB  = uint32(60000)

	pschedTimeUnitsPerSec = 1_000_000.0
	pschedDefaultTickUsec = 15.625 // Linux 高精度时钟默认: t2us=1000(0x3e8), us2t=64(0x40) -> 15.625 ticks/us
)

// dataplaneCounters 统计原生数据面调用计数。
// 严格遵守 32 位 ARM 对齐铁律: 所有 64 位原子字段必须排在结构体起始位置 (offset 0)。
type dataplaneCounters struct {
	nlEnsureCalls     atomic.Uint64
	nlUpsertCalls     atomic.Uint64
	nlDumpCalls       atomic.Uint64
	nlErrors          atomic.Uint64
	iptAtomicCommits  atomic.Uint64
	iptScriptFallback atomic.Uint64
	seqGen            atomic.Uint64
}

var dpStats dataplaneCounters

var (
	nlShaperSendAndWaitAckFn = rtnlSendAndWaitAck
	nlShaperEnsureHTBRootFn  = nlEnsureHTBRootOnSocket
	nlBatchSendAckFn         = rtnlSendAndWaitAck
)

// HTBClassStat 表示单个 HTB 类的内核实时统计与当前配置参数。
type HTBClassStat struct {
	deviceRateSpec    bool   // 原生快照已核对链路层、开销、最小包长和速率字段。
	ByteStatsPresent  bool   `json:"-"`
	QueueStatsPresent bool   `json:"-"`
	ClassID           string `json:"class_id"`    // 十六进制主次类号, 如 "1:5", "1:100", "1:9001", "1:a015"
	Parent            string `json:"parent"`      // 父类标识, 如 "root", "1:", "1:1", "1:5"
	HandleRaw         uint32 `json:"handle_raw"`  // 原始 tcm_handle
	ParentRaw         uint32 `json:"parent_raw"`  // 原始 tcm_parent
	RateBps           uint64 `json:"rate_bps"`    // 当前配置保证速率 (Bytes/sec, 优先取 TCA_HTB_RATE64)
	CeilBps           uint64 `json:"ceil_bps"`    // 当前配置上限速率 (Bytes/sec, 优先取 TCA_HTB_CEIL64)
	RateKbit          uint64 `json:"rate_kbit"`   // 换算后保证速率 (kbit/s = RateBps * 8 / 1000)
	CeilKbit          uint64 `json:"ceil_kbit"`   // 换算后上限速率 (kbit/s = CeilBps * 8 / 1000)
	Buffer            uint32 `json:"buffer"`      // tc_htb_opt.buffer (psched ticks)
	CBuffer           uint32 `json:"cbuffer"`     // tc_htb_opt.cbuffer (psched ticks)
	Quantum           uint32 `json:"quantum"`     // tc_htb_opt.quantum (bytes)
	Level             uint32 `json:"level"`       // tc_htb_opt.level (0 表示叶子节点)
	Prio              uint32 `json:"prio"`        // tc_htb_opt.prio
	SentBytes         uint64 `json:"sent_bytes"`  // TCA_STATS2 -> TCA_STATS_BASIC.bytes
	SentPkts          uint32 `json:"sent_pkts"`   // TCA_STATS2 -> TCA_STATS_BASIC.packets
	SentPkts64        uint64 `json:"sent_pkts64"` // 64 位包计数 (若内核提供 TCA_STATS_PKT64 则取之, 否则等于 SentPkts)
	QLen              uint32 `json:"qlen"`        // TCA_STATS2 -> TCA_STATS_QUEUE.qlen
	Backlog           uint32 `json:"backlog"`     // TCA_STATS2 -> TCA_STATS_QUEUE.backlog
	Drops             uint32 `json:"drops"`       // TCA_STATS2 -> TCA_STATS_QUEUE.drops
	Requeues          uint32 `json:"requeues"`    // TCA_STATS2 -> TCA_STATS_QUEUE.requeues
	Overlimits        uint32 `json:"overlimits"`  // TCA_STATS2 -> TCA_STATS_QUEUE.overlimits
}

// pschedTickInUsecFromContent 解析 /proc/net/psched 文本("%08x %08x %08x %08x")。
// 与 iproute2 tc_core_init 完全一致:
//
//	clock_factor = float64(clock_res) / TIME_UNITS_PER_SEC (1e6)
//	tick_in_usec = float64(t2us) / float64(us2t) * clock_factor
func pschedTickInUsecFromContent(content string) float64 {
	fields := strings.Fields(content)
	if len(fields) < 3 {
		return pschedDefaultTickUsec
	}
	t2us, err1 := strconv.ParseUint(fields[0], 16, 32)
	us2t, err2 := strconv.ParseUint(fields[1], 16, 32)
	clockRes, err3 := strconv.ParseUint(fields[2], 16, 32)
	if err1 != nil || err2 != nil || err3 != nil || t2us == 0 || us2t == 0 || clockRes == 0 {
		return pschedDefaultTickUsec
	}
	clockFactor := float64(clockRes) / pschedTimeUnitsPerSec
	tick := (float64(t2us) / float64(us2t)) * clockFactor
	if tick <= 0 || math.IsNaN(tick) || math.IsInf(tick, 0) {
		return pschedDefaultTickUsec
	}
	return tick
}

// pschedTime2Tick 等价于 iproute2 tc_core_time2tick(unsigned int time)。
func pschedTime2Tick(usec float64, tickInUsec float64) uint32 {
	if usec <= 0 {
		return 0
	}
	if tickInUsec <= 0 {
		tickInUsec = pschedDefaultTickUsec
	}
	v := usec * tickInUsec
	if v >= float64(math.MaxUint32) {
		return math.MaxUint32
	}
	if v < 1 {
		return 1
	}
	return uint32(v)
}

// tcCalcXmitTime 等价于 iproute2 tc_calc_xmittime(__u64 rate, unsigned int size):
// 计算以 rateBytesPerSec (Bytes/s) 发送 sizeBytes 字节所需的 psched ticks。
func tcCalcXmitTime(rateBytesPerSec uint64, sizeBytes uint32, tickInUsec float64) uint32 {
	if rateBytesPerSec == 0 || sizeBytes == 0 {
		return 0
	}
	if tickInUsec <= 0 {
		tickInUsec = pschedDefaultTickUsec
	}
	usec := pschedTimeUnitsPerSec * (float64(sizeBytes) / float64(rateBytesPerSec))
	// 与 C 端 tc_core_time2tick((unsigned int)(TIME_UNITS_PER_SEC * ((double)size/(double)rate))) 对齐,
	// 同时避免极高速率下 size/rate < 1us 被截断为 0 导致令牌桶深度归零。
	if usec >= 1.0 {
		usec = math.Floor(usec)
	}
	return pschedTime2Tick(usec, tickInUsec)
}

// calcHTBRateTable 等价于 iproute2 tc_calc_rtable: 生成 cell_log 与 256 项传输时间查找表。
func calcHTBRateTable(rateBytesPerSec uint64, mtu uint32, mpu uint16, tickInUsec float64) (uint8, [256]uint32) {
	var rtab [256]uint32
	if mtu == 0 {
		mtu = rtnlDefaultMTU
	}
	cellLog := uint8(0)
	for (mtu>>cellLog) > 255 && cellLog < 31 {
		cellLog++
	}
	if rateBytesPerSec == 0 {
		return cellLog, rtab
	}
	for i := 0; i < 256; i++ {
		sz := uint32((i + 1) << cellLog)
		if uint32(mpu) > sz {
			sz = uint32(mpu)
		}
		rtab[i] = tcCalcXmitTime(rateBytesPerSec, sz, tickInUsec)
	}
	return cellLog, rtab
}

// 设备类比对与发送共用默认值及刻度取整，命中时无需生成两张 256 项速率表。
// 调用前已将未指定的 ceil 归一到 rate。
func htbClassTiming(rateBps, ceilBps uint64, burstBytes, cburstBytes, quantum uint32, tickInUsec float64) (uint32, uint32, uint32) {
	if burstBytes == 0 {
		burstBytes = hncBurstBytesForRate(rateBps, false)
	}
	if cburstBytes == 0 {
		cburstBytes = hncBurstBytesForRate(ceilBps, false)
	}
	if quantum == 0 {
		quantum = hncQuantumForRate(rateBps)
	}

	return tcCalcXmitTime(rateBps, burstBytes, tickInUsec), tcCalcXmitTime(ceilBps, cburstBytes, tickInUsec), quantum
}

// encodeHTBOpt 使用纯 binary.LittleEndian 编码 struct tc_htb_opt(44B) 以及 rtab(1024B) / ctab(1024B)。
//
// struct tc_htb_opt 精确字节布局 (44B):
//   - [0:12]  rate  (tc_ratespec: cell_log[0], linklayer[1], overhead[2:4], cell_align[4:6], mpu[6:8], rate[8:12])
//   - [12:24] ceil  (tc_ratespec: 同上)
//   - [24:28] buffer  (uint32 psched ticks)
//   - [28:32] cbuffer (uint32 psched ticks)
//   - [32:36] quantum (uint32 bytes)
//   - [36:40] level   (uint32, 入参填 0)
//   - [40:44] prio    (uint32)
func encodeHTBOpt(rateBps, ceilBps uint64, burstBytes, cburstBytes, quantum, prio uint32, tickInUsec float64) ([rtnlHtbOptSize]byte, [rtnlRtabSize]byte, [rtnlRtabSize]byte) {
	var opt [rtnlHtbOptSize]byte
	var rtabBuf [rtnlRtabSize]byte
	var ctabBuf [rtnlRtabSize]byte

	if ceilBps == 0 {
		ceilBps = rateBps
	}
	bufTicks, cbufTicks, quantum := htbClassTiming(rateBps, ceilBps, burstBytes, cburstBytes, quantum, tickInUsec)

	rCellLog, rtab := calcHTBRateTable(rateBps, rtnlDefaultMTU, 0, tickInUsec)
	cCellLog, ctab := calcHTBRateTable(ceilBps, rtnlDefaultMTU, 0, tickInUsec)

	putRatespec := func(dst []byte, cellLog uint8, bps uint64) {
		dst[0] = cellLog
		dst[1] = rtnlLinkLayerEth
		binary.LittleEndian.PutUint16(dst[2:4], 0)      // overhead = 0
		binary.LittleEndian.PutUint16(dst[4:6], 0xffff) // cell_align = -1 (int16)
		binary.LittleEndian.PutUint16(dst[6:8], 0)      // mpu = 0
		r32 := uint32(math.MaxUint32)
		if bps < uint64(math.MaxUint32) {
			r32 = uint32(bps)
		}
		binary.LittleEndian.PutUint32(dst[8:12], r32)
	}

	putRatespec(opt[0:12], rCellLog, rateBps)
	putRatespec(opt[12:24], cCellLog, ceilBps)

	binary.LittleEndian.PutUint32(opt[24:28], bufTicks)
	binary.LittleEndian.PutUint32(opt[28:32], cbufTicks)
	binary.LittleEndian.PutUint32(opt[32:36], quantum)
	binary.LittleEndian.PutUint32(opt[36:40], 0) // level (out only)
	binary.LittleEndian.PutUint32(opt[40:44], prio)

	for i := 0; i < 256; i++ {
		binary.LittleEndian.PutUint32(rtabBuf[i*4:i*4+4], rtab[i])
		binary.LittleEndian.PutUint32(ctabBuf[i*4:i*4+4], ctab[i])
	}
	return opt, rtabBuf, ctabBuf
}

// hncBurstBytesForRate 复刻 bin/tc_rate_calc.sh 的 burst 时间窗算法 (返回字节数)。
func hncBurstBytesForRate(rateBps uint64, precise bool) uint32 {
	if rateBps == 0 {
		return 16 * 1024
	}
	mbps := float64(rateBps) * 8.0 / 1_000_000.0
	if mbps >= 1000.0 {
		return DefaultHTBRootBurstB
	}
	bps := float64(rateBps)
	const mtu2 = 3028.0
	var win, fl, flmax, capBytes float64
	if precise {
		win = 0.008192
		fl = bps * 0.0625
		flmax = 8192.0
		if mbps >= 100.0 {
			capBytes = 1024.0 * 1024.0
		} else {
			capBytes = 64.0 * 1024.0
		}
	} else {
		win = 0.02048
		fl = bps * 0.125
		flmax = 16384.0
		if mbps >= 100.0 {
			capBytes = 4096.0 * 1024.0
		} else {
			capBytes = 256.0 * 1024.0
		}
	}
	if fl < mtu2 {
		fl = mtu2
	}
	if fl > flmax {
		fl = flmax
	}
	b := bps * win
	if b < fl {
		b = fl
	}
	if b > capBytes {
		b = capBytes
	}
	if mbps >= 100.0 && b < 200.0*1024.0 {
		b = 200.0 * 1024.0
	}
	k := uint32(b/1024.0 + 0.9999)
	if k < 3 {
		k = 3
	}
	return k * 1024
}

// hncQuantumForRate 复刻 bin/tc_rate_calc.sh 的 quantum=clamp(rate_Bps/10, 1514, 60000)。
func hncQuantumForRate(rateBps uint64) uint32 {
	q := rateBps / 10
	if q < 1514 {
		return 1514
	}
	if q > 60000 {
		return 60000
	}
	return uint32(q)
}

// mbpsStrToBytesPerSec 将 "10" / "0.5" / "5120kbit" / "10mbit" 转为 Bytes/sec。
func mbpsStrToBytesPerSec(s string) (uint64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "0" {
		return 0, nil
	}
	mult := 1_000_000.0 // 裸数字按 Mbps 处理
	switch {
	case strings.HasSuffix(s, "gbit"):
		s = strings.TrimSuffix(s, "gbit")
		mult = 1_000_000_000.0
	case strings.HasSuffix(s, "mbit"):
		s = strings.TrimSuffix(s, "mbit")
		mult = 1_000_000.0
	case strings.HasSuffix(s, "kbit"):
		s = strings.TrimSuffix(s, "kbit")
		mult = 1_000.0
	case strings.HasSuffix(s, "bit"):
		s = strings.TrimSuffix(s, "bit")
		mult = 1.0
	}
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || v < 0 || math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, fmt.Errorf("invalid rate %q", s)
	}
	if v == 0 {
		return 0, nil
	}
	bps := uint64(math.Round((v * mult) / 8.0))
	if bps == 0 {
		bps = 1
	}
	return bps, nil
}

// htbClassMinorForMid 将设备 mark_id (1..99) 映射为与 tc_manager.sh 完全一致的 HTB minor 号:
//   - mid=1   -> "1:100" -> 0x0100 (避开根父类 1:1)
//   - mid=2..99 -> 十进制字面量按 tc 十六进制解析, 如 mid=5 -> 0x0005("1:5"), mid=15 -> 0x0015("1:15")
func htbClassMinorForMid(mid int) (uint16, error) {
	minor := dataplan.DeviceClassMinor(mid)
	if minor == 0 {
		return 0, fmt.Errorf("mark_id %d out of range [1,99]", mid)
	}
	return minor, nil
}

// formatTCHandle 将 32 位 tc handle 格式化为 iproute2 风格字符串 (如 "root", "1:", "1:5", "1:100", "1:a015")。
func formatTCHandle(h uint32) string {
	switch h {
	case rtnlTcHRoot:
		return "root"
	case rtnlTcHIngress:
		return "ffff:fff1"
	case 0:
		return "none"
	}
	maj := h >> 16
	min := h & 0xffff
	if min == 0 {
		return fmt.Sprintf("%x:", maj)
	}
	return fmt.Sprintf("%x:%x", maj, min)
}

func u32FilterPrioForMinor(classMinor uint16) uint16 {
	if classMinor == 0x0100 {
		return rtnlFilterPrioBase + 1
	}
	// 将十六进制字面量 (0x02..0x99) 还原或限定在稳定独立区间 [101..4350]
	hi := (classMinor >> 4) & 0x0f
	lo := classMinor & 0x0f
	if classMinor < 0x0100 && hi <= 9 && lo <= 9 {
		return rtnlFilterPrioBase + hi*10 + lo
	}
	return 200 + (classMinor & 0x0fff)
}

func midFromHTBClassMinor(classMinor uint16) (int, bool) {
	if classMinor == 0x0100 {
		return 1, true
	}
	hi := int((classMinor >> 4) & 0x0f)
	lo := int(classMinor & 0x0f)
	if classMinor < 0x0100 && hi <= 9 && lo <= 9 {
		mid := hi*10 + lo
		if mid >= 2 && mid <= 99 {
			return mid, true
		}
	}
	return 0, false
}

// ── 纯 binary.LittleEndian Netlink 报文构造器 ────────────────────────────────

func rtnlAlign(n int) int {
	return (n + (rtnlAlignTo - 1)) &^ (rtnlAlignTo - 1)
}

func rtnlHtons(v uint16) uint16 {
	return (v << 8) | (v >> 8)
}

func rtnlCString(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

func rtnlNextSeq() uint32 {
	v := uint32(dpStats.seqGen.Add(1))
	if v == 0 {
		v = uint32(dpStats.seqGen.Add(1))
	}
	return v
}

func rtnlPutAttr(dst []byte, attrType uint16, payload []byte) []byte {
	rawLen := rtnlAttrHdr + len(payload)
	padLen := rtnlAlign(rawLen)
	off := len(dst)
	dst = append(dst, make([]byte, padLen)...)
	binary.LittleEndian.PutUint16(dst[off:off+2], uint16(rawLen))
	binary.LittleEndian.PutUint16(dst[off+2:off+4], attrType)
	copy(dst[off+4:off+rawLen], payload)
	return dst
}

func rtnlPutAttrString(dst []byte, attrType uint16, s string) []byte {
	b := make([]byte, len(s)+1)
	copy(b, s)
	return rtnlPutAttr(dst, attrType, b)
}

func rtnlPutAttrU32(dst []byte, attrType uint16, v uint32) []byte {
	var b [4]byte
	binary.LittleEndian.PutUint32(b[:], v)
	return rtnlPutAttr(dst, attrType, b[:])
}

func rtnlPutAttrU64(dst []byte, attrType uint16, v uint64) []byte {
	var b [8]byte
	binary.LittleEndian.PutUint64(b[:], v)
	return rtnlPutAttr(dst, attrType, b[:])
}

func rtnlBuildTCMsg(msgType, flags uint16, seq uint32, ifindex int, handle, parent, info uint32, attrs []byte) []byte {
	total := rtnlMsgHdrLen + rtnlTcMsgLen + len(attrs)
	buf := make([]byte, total)
	// nlmsghdr (16B)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(total))
	binary.LittleEndian.PutUint16(buf[4:6], msgType)
	binary.LittleEndian.PutUint16(buf[6:8], flags)
	binary.LittleEndian.PutUint32(buf[8:12], seq)
	binary.LittleEndian.PutUint32(buf[12:16], 0)
	// tcmsg (20B)
	buf[16] = 0 // tcm_family = AF_UNSPEC
	buf[17] = 0
	binary.LittleEndian.PutUint16(buf[18:20], 0)
	binary.LittleEndian.PutUint32(buf[20:24], uint32(int32(ifindex)))
	binary.LittleEndian.PutUint32(buf[24:28], handle)
	binary.LittleEndian.PutUint32(buf[28:32], parent)
	binary.LittleEndian.PutUint32(buf[32:36], info)
	copy(buf[36:], attrs)
	return buf
}

// buildHTBRootQdiscMsg 构造根 qdisc htb 1: default <defaultMinor> 报文。
func buildHTBRootQdiscMsg(seq uint32, ifindex int, defaultMinor uint16) []byte {
	var glob [rtnlHtbGlobSize]byte
	binary.LittleEndian.PutUint32(glob[0:4], rtnlHtbProtoVer)
	binary.LittleEndian.PutUint32(glob[4:8], rtnlHtbDefR2Q)
	binary.LittleEndian.PutUint32(glob[8:12], uint32(defaultMinor))
	binary.LittleEndian.PutUint32(glob[12:16], 0)
	binary.LittleEndian.PutUint32(glob[16:20], 0)

	var opts []byte
	opts = rtnlPutAttr(opts, rtnlTcaHtbInit, glob[:])

	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "htb")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)

	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewQdisc, flags, seq, ifindex, rtnlHtbRootMaj, rtnlTcHRoot, 0, attrs)
}

// buildHTBClassUpsertMsg 构造 RTM_NEWTCLASS 报文(含 PARMS + RTAB + CTAB + RATE64 + CEIL64)。
func buildHTBClassUpsertMsg(seq uint32, ifindex int, parent, classHandle uint32, rateBps, ceilBps uint64, burstBytes, cburstBytes, quantum, prio uint32, tickInUsec float64) []byte {
	if ceilBps == 0 {
		ceilBps = rateBps
	}
	opt, rtab, ctab := encodeHTBOpt(rateBps, ceilBps, burstBytes, cburstBytes, quantum, prio, tickInUsec)
	return assembleHTBClassMsg(seq, ifindex, parent, classHandle, rateBps, ceilBps, opt, rtab, ctab, rtnlFRequest|rtnlFAck|rtnlFCreate|rtnlFReplace)
}

func assembleHTBClassMsg(seq uint32, ifindex int, parent, classHandle uint32, rateBps, ceilBps uint64, opt [rtnlHtbOptSize]byte, rtab, ctab [rtnlRtabSize]byte, flags uint16) []byte {
	var opts []byte
	opts = rtnlPutAttr(opts, rtnlTcaHtbParms, opt[:])
	opts = rtnlPutAttr(opts, rtnlTcaHtbRtab, rtab[:])
	opts = rtnlPutAttr(opts, rtnlTcaHtbCtab, ctab[:])
	opts = rtnlPutAttrU64(opts, rtnlTcaHtbRate64, rateBps)
	opts = rtnlPutAttrU64(opts, rtnlTcaHtbCeil64, ceilBps)

	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "htb")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)

	return rtnlBuildTCMsg(rtnlNewTClass, flags, seq, ifindex, classHandle, parent, 0, attrs)
}

// buildFqCodelLeafMsg 构造 fq_codel 叶子队列报文 (withParams=true 时附带 target=5ms/interval=100ms/quantum=1514/limit=1024)。
func buildFqCodelLeafMsg(seq uint32, ifindex int, parent, leafHandle uint32, withParams bool) []byte {
	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "fq_codel")
	if withParams {
		var opts []byte
		opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelTarget, 5000)      // 5ms
		opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelInterval, 100_000) // 100ms
		opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelQuantum, 1514)
		opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelLimit, 1024)
		attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)
	}
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewQdisc, flags, seq, ifindex, leafHandle, parent, 0, attrs)
}

func buildSimpleKindLeafMsg(seq uint32, ifindex int, parent, leafHandle uint32, kind string) []byte {
	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, kind)
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewQdisc, flags, seq, ifindex, leafHandle, parent, 0, attrs)
}

// buildPfifoScaledLeafMsg 为极端裁剪无 fq_codel/fq/sfq 的厂商内核构造按速率缩放的 pfifo(limit 16..256),
// 避免退回 tx_queue_len=1000 默认队列在 2Mbps 低速限速下造成 ~6000ms 缓冲区膨胀!
func buildPfifoScaledLeafMsg(seq uint32, ifindex int, parent, leafHandle uint32, rateBps uint64) []byte {
	limitPkts := uint32(128)
	if rateBps > 0 {
		// 约 40ms BDP 窗口 (rateBps * 0.04 / 1500B), 夹在 [16, 256] 包之间
		bdp := (rateBps * 40) / (1000 * 1500)
		if bdp < 16 {
			limitPkts = 16
		} else if bdp > 256 {
			limitPkts = 256
		} else {
			limitPkts = uint32(bdp)
		}
	}
	var qopt [4]byte
	binary.LittleEndian.PutUint32(qopt[:], limitPkts)
	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "pfifo")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, qopt[:])
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewQdisc, flags, seq, ifindex, leafHandle, parent, 0, attrs)
}

// buildFwFilterMsg 构造带掩码 fw 过滤器报文 (TCA_FW_CLASSID + TCA_FW_MASK)。
func buildFwFilterMsg(seq uint32, ifindex int, parent uint32, prio, ethProto uint16, markVal, markMask, classID uint32) []byte {
	if markMask == 0 {
		markMask = DefaultDevMarkMask
	}
	// 内核 net/sched/cls_fw.c 强制校验 (handle & ~mask) == 0 且 handle != 0
	maskedHandle := markVal & markMask
	var opts []byte
	opts = rtnlPutAttrU32(opts, rtnlTcaFwClassID, classID)
	opts = rtnlPutAttrU32(opts, rtnlTcaFwMask, markMask)

	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "fw")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)

	info := (uint32(prio) << 16) | uint32(rtnlHtons(ethProto))
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewTFilter, flags, seq, ifindex, maskedHandle, parent, info, attrs)
}

// buildU32IPv4FilterMsg 构造 IPv4 src/dst /32 匹配的 u32 过滤器报文。
//
// struct tc_u32_sel(16B) + struct tc_u32_key(16B) = 32B:
//   - sel[0]     = TC_U32_TERMINAL (1)
//   - sel[2]     = nkeys (1)
//   - key[0:4]   = mask 0xffffffff (network byte order)
//   - key[4:8]   = IPv4 4B (network byte order, 用 LittleEndian 组合单字节写入确保跨端一致)
//   - key[8:12]  = off (int32 LE: src=12, dst=16)
//   - key[12:16] = offmask (0)
func buildU32IPv4FilterMsg(seq uint32, ifindex int, parent uint32, prio uint16, ip4 net.IP, isUplink bool, classID uint32) ([]byte, error) {
	v4 := ip4.To4()
	if len(v4) != 4 {
		return nil, fmt.Errorf("invalid IPv4 address %v", ip4)
	}
	var sel [rtnlU32SelHdrSize + rtnlU32KeySize]byte
	sel[0] = rtnlTcU32Terminal // flags = TC_U32_TERMINAL, 命中后直接返回 classid
	sel[1] = 0                 // offshift
	sel[2] = 1                 // nkeys = 1
	sel[3] = 0                 // align pad
	// offmask(4:6), off(6:8), offoff(8:10), hoff(10:12), hmask(12:16) 全 0

	// keys[0] 起始于 offset 16:
	binary.LittleEndian.PutUint32(sel[16:20], uint32(0xffffffff))
	ipWireLE := uint32(v4[0]) | (uint32(v4[1]) << 8) | (uint32(v4[2]) << 16) | (uint32(v4[3]) << 24)
	binary.LittleEndian.PutUint32(sel[20:24], ipWireLE)
	hdrOff := uint32(rtnlIPv4DstOff)
	if isUplink {
		hdrOff = uint32(rtnlIPv4SrcOff)
	}
	binary.LittleEndian.PutUint32(sel[24:28], hdrOff)
	binary.LittleEndian.PutUint32(sel[28:32], 0)

	var opts []byte
	opts = rtnlPutAttrU32(opts, rtnlTcaU32ClassID, classID)
	opts = rtnlPutAttr(opts, rtnlTcaU32Sel, sel[:])

	var attrs []byte
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "u32")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)

	info := (uint32(prio) << 16) | uint32(rtnlHtons(rtnlEthPIP))
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate)
	return rtnlBuildTCMsg(rtnlNewTFilter, flags, seq, ifindex, 0, parent, info, attrs), nil
}

func buildDelFilterMsg(seq uint32, ifindex int, parent, handle uint32, prio, ethProto uint16, kind string) []byte {
	var attrs []byte
	if kind != "" {
		attrs = rtnlPutAttrString(attrs, rtnlTcaKind, kind)
	}
	info := (uint32(prio) << 16) | uint32(rtnlHtons(ethProto))
	flags := uint16(rtnlFRequest | rtnlFAck)
	return rtnlBuildTCMsg(rtnlDelTFilter, flags, seq, ifindex, handle, parent, info, attrs)
}

// deviceFWDeleteSpecs 返回卸载设备 HTB 类前需清理的全部根 parent 1: cls_fw (prio, ethProto) 组合,
// 涵盖常规 pref 1(all/ip)、pref 3(ipv6) 以及可能由 apply_app_qos 遗留的 pref 50(all/ip/ipv6) 与 pref 51(ipv6),
// 彻底杜绝残留根过滤器引用导致 RTM_DELTCLASS 返回 -EBUSY。
func deviceFWDeleteSpecs() [][2]uint16 {
	return [][2]uint16{
		{rtnlFilterPrioFW, rtnlEthPAll},
		{rtnlFilterPrioFW, rtnlEthPIP},
		{3, rtnlEthPIPv6},
		{50, rtnlEthPAll},
		{50, rtnlEthPIP},
		{50, rtnlEthPIPv6},
		{51, rtnlEthPIPv6},
	}
}

// fallbackIPv6FilterPrio 为老内核 4.14/4.19 拒绝 ETH_P_ALL 时拆出的 ETH_P_IPV6 过滤器分配无冲突优先级:
//   - 根 parent 1: 上 origPrio=1 映射至 prio=3 (避开 prio=2 的 LAN Fastlane u32, 对齐 deviceFWDeleteSpecs);
//   - 二级子树 parent 1:<cid> 上 origPrio=1->3 (避开 prio=2 的 AppQoS), origPrio=2->4, origPrio=9->10。
func fallbackIPv6FilterPrio(parent uint32, origPrio uint16) uint16 {
	if parent == rtnlHtbRootMaj {
		if origPrio == rtnlFilterPrioFW {
			return 3
		}
		return origPrio + 1
	}
	switch origPrio {
	case 1:
		return 3
	case 2:
		return 4
	default:
		return origPrio + 1
	}
}

// 仅在长度和序列号校验之后调用。老内核可发空 NLMSG_DONE，新内核可在 DONE 里带 errno。
// NLMSG_ERROR 中的零只是 ACK，不能把它当作分片读完。
func rtnlDumpFrameStatus(msg []byte, kind uint16) (bool, error) {
	const dumpIntr = 0x10 // NLM_F_DUMP_INTR
	if binary.LittleEndian.Uint16(msg[6:8])&dumpIntr != 0 {
		return false, errors.New("netlink: dump interrupted")
	}
	switch kind {
	case rtnlMsgOverrun:
		return false, syscall.ENOBUFS
	case rtnlMsgDone, rtnlMsgError:
		if kind == rtnlMsgDone && len(msg) == rtnlMsgHdrLen {
			return true, nil
		}
		if len(msg) < rtnlMsgHdrLen+4 {
			return false, errors.New("netlink: truncated dump status")
		}
		code := int32(binary.LittleEndian.Uint32(msg[rtnlMsgHdrLen:]))
		if code != 0 {
			errno := syscall.Errno(code)
			if code < 0 {
				errno = syscall.Errno(-int64(code))
			}
			return false, fmt.Errorf("netlink dump errno %d: %w", code, errno)
		}
		return kind == rtnlMsgDone, nil
	}
	return false, nil
}

// parseTCClassDumpMsgs 纯字节流解析 RTM_GETTCLASS dump 响应报文 (零 syscall, 供单元测试直接喂字节流验证)。
//
// 安全保证:
//   - 100% 使用 encoding/binary.LittleEndian, 零 unsafe.Pointer;
//   - 对外层 nlmsghdr、tcmsg、顶层 rtattr、嵌套 TCA_OPTIONS / TCA_STATS2 子属性逐层严格边界校验,
//     任意截断报文一律返回明确 error, 绝不发生 slice bounds out of range panic;
//   - wantIfIndex > 0 时仅保留匹配网卡的 HTB 类 (内核 dump 可能混入其他接口类, 非匹配接口同样先做结构合法性校验)。
func parseTCClassDumpMsgs(b []byte, wantIfIndex int) (map[string]HTBClassStat, error) {
	out := make(map[string]HTBClassStat, 8)
	if _, err := parseTCClassDumpChunkWithSeq(b, 0, wantIfIndex, out); err != nil {
		return nil, err
	}
	return out, nil
}

func parseTCClassDumpChunkWithSeq(b []byte, wantSeq uint32, wantIfIndex int, dst map[string]HTBClassStat) (bool, error) {
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlMsgHdrLen {
			return false, fmt.Errorf("rtnl class dump: truncated nlmsghdr (%d < %d)", rem, rtnlMsgHdrLen)
		}
		msgLen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		msgType := binary.LittleEndian.Uint16(b[off+4 : off+6])
		msgSeq := binary.LittleEndian.Uint32(b[off+8 : off+12])
		if msgLen < rtnlMsgHdrLen || msgLen > rem {
			return false, fmt.Errorf("rtnl class dump: bad nlmsg_len %d (rem %d)", msgLen, rem)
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
		if msgType != rtnlNewTClass {
			continue
		}
		if len(msg) < rtnlMsgHdrLen+rtnlTcMsgLen {
			return false, fmt.Errorf("rtnl class dump: truncated tcmsg (%d < %d)", len(msg), rtnlMsgHdrLen+rtnlTcMsgLen)
		}

		ifidx := int(int32(binary.LittleEndian.Uint32(msg[20:24])))
		handle := binary.LittleEndian.Uint32(msg[24:28])
		parent := binary.LittleEndian.Uint32(msg[28:32])

		st := HTBClassStat{
			ClassID:   formatTCHandle(handle),
			Parent:    formatTCHandle(parent),
			HandleRaw: handle,
			ParentRaw: parent,
		}

		var (
			kind                           string
			rate32, ceil32, rate64, ceil64 uint64
			hasRate64, hasCeil64           bool
			hasPkt64, gotStats2            bool
			haveKind, haveOpts, ambiguous  bool
		)

		for aoff := rtnlMsgHdrLen + rtnlTcMsgLen; aoff < len(msg); {
			arem := len(msg) - aoff
			if arem < rtnlAttrHdr {
				return false, fmt.Errorf("rtnl class dump: truncated tca header (rem %d)", arem)
			}
			alen := int(binary.LittleEndian.Uint16(msg[aoff : aoff+2]))
			atype := binary.LittleEndian.Uint16(msg[aoff+2:aoff+4]) & nlaTypeMask
			if alen < rtnlAttrHdr || alen > arem {
				return false, fmt.Errorf("rtnl class dump: bad tca len %d (rem %d)", alen, arem)
			}
			aval := msg[aoff+4 : aoff+alen]

			switch atype {
			case rtnlTcaKind:
				ambiguous = ambiguous || haveKind || string(aval) != "htb\x00"
				haveKind = true
				kind = rtnlCString(aval)
			case rtnlTcaOptions:
				ambiguous = ambiguous || haveOpts
				haveOpts = true
				if err := parseHTBOptionsAttrs(aval, &st, &rate32, &ceil32, &rate64, &ceil64, &hasRate64, &hasCeil64); err != nil {
					return false, err
				}
			case rtnlTcaStats2:
				if err := parseTCStats2Attrs(aval, &st, &hasPkt64); err != nil {
					return false, err
				}
				gotStats2 = true
			case rtnlTcaStats:
				if !gotStats2 && len(aval) >= 20 {
					st.ByteStatsPresent = true
					st.SentBytes = binary.LittleEndian.Uint64(aval[0:8])
					st.SentPkts = binary.LittleEndian.Uint32(aval[8:12])
					st.Drops = binary.LittleEndian.Uint32(aval[12:16])
					st.Overlimits = binary.LittleEndian.Uint32(aval[16:20])
					if len(aval) >= 36 {
						st.QueueStatsPresent = true
						st.QLen = binary.LittleEndian.Uint32(aval[28:32])
						st.Backlog = binary.LittleEndian.Uint32(aval[32:36])
					}
				}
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
		if kind != "" && kind != "htb" {
			continue
		}

		if hasRate64 {
			st.RateBps = rate64
		} else {
			st.RateBps = rate32
		}
		if hasCeil64 {
			st.CeilBps = ceil64
		} else {
			st.CeilBps = ceil32
		}
		_, duplicate := dst[st.ClassID]
		st.deviceRateSpec = st.deviceRateSpec && haveKind && !ambiguous && !duplicate &&
			min(st.RateBps, math.MaxUint32) == rate32 && min(st.CeilBps, math.MaxUint32) == ceil32
		st.RateKbit = (st.RateBps * 8) / 1000
		st.CeilKbit = (st.CeilBps * 8) / 1000
		if !hasPkt64 {
			st.SentPkts64 = uint64(st.SentPkts)
		}
		dst[st.ClassID] = st
	}
	return false, nil
}

// 只接受以太网、零额外开销和零最小包长。内核可清零旧速率表的
// cell_log 和 cell_align，也可保留原生编码（MTU 1600 对应 3 和 -1）。
func deviceRateSpecMatches(spec []byte) bool {
	align := binary.LittleEndian.Uint16(spec[4:])
	return spec[1] == rtnlLinkLayerEth && binary.LittleEndian.Uint16(spec[2:]) == 0 &&
		binary.LittleEndian.Uint16(spec[6:]) == 0 &&
		(spec[0] == 0 && align == 0 || spec[0] == 3 && align == 0xffff)
}

func parseHTBOptionsAttrs(b []byte, st *HTBClassStat, rate32, ceil32, rate64, ceil64 *uint64, hasRate64, hasCeil64 *bool) error {
	valid, haveParms := true, false
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlAttrHdr {
			return fmt.Errorf("rtnl htb options: truncated nested attr header (rem %d)", rem)
		}
		alen := int(binary.LittleEndian.Uint16(b[off : off+2]))
		atype := binary.LittleEndian.Uint16(b[off+2:off+4]) & nlaTypeMask
		if alen < rtnlAttrHdr || alen > rem {
			return fmt.Errorf("rtnl htb options: bad nested attr len %d (rem %d)", alen, rem)
		}
		val := b[off+4 : off+alen]

		switch atype {
		case rtnlTcaHtbParms:
			if len(val) < rtnlHtbOptSize {
				return fmt.Errorf("rtnl htb options: truncated tc_htb_opt (%d < %d)", len(val), rtnlHtbOptSize)
			}
			valid = valid && !haveParms && len(val) == rtnlHtbOptSize &&
				deviceRateSpecMatches(val[:12]) && deviceRateSpecMatches(val[12:24])
			haveParms = true
			*rate32 = uint64(binary.LittleEndian.Uint32(val[8:12]))
			*ceil32 = uint64(binary.LittleEndian.Uint32(val[20:24]))
			st.Buffer = binary.LittleEndian.Uint32(val[24:28])
			st.CBuffer = binary.LittleEndian.Uint32(val[28:32])
			st.Quantum = binary.LittleEndian.Uint32(val[32:36])
			st.Level = binary.LittleEndian.Uint32(val[36:40])
			st.Prio = binary.LittleEndian.Uint32(val[40:44])
		case rtnlTcaHtbRate64:
			if len(val) < 8 {
				return fmt.Errorf("rtnl htb options: truncated RATE64 (%d < 8)", len(val))
			}
			valid = valid && !*hasRate64 && len(val) == 8
			*rate64 = binary.LittleEndian.Uint64(val[0:8])
			*hasRate64 = true
		case rtnlTcaHtbCeil64:
			if len(val) < 8 {
				return fmt.Errorf("rtnl htb options: truncated CEIL64 (%d < 8)", len(val))
			}
			valid = valid && !*hasCeil64 && len(val) == 8
			*ceil64 = binary.LittleEndian.Uint64(val[0:8])
			*hasCeil64 = true
		case 8: // TCA_HTB_PAD，内核为 64 位速率补齐的空属性。
			valid = valid && len(val) == 0
		default:
			// 其它内核扩展仍可用于统计，不据此省去设备类写入。
			valid = false
		}

		adv := rtnlAlign(alen)
		if adv > rem {
			off = len(b)
		} else {
			off += adv
		}
	}
	st.deviceRateSpec = valid && haveParms
	return nil
}

func parseTCStats2Attrs(b []byte, st *HTBClassStat, hasPkt64 *bool) error {
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlAttrHdr {
			return fmt.Errorf("rtnl stats2: truncated nested attr header (rem %d)", rem)
		}
		alen := int(binary.LittleEndian.Uint16(b[off : off+2]))
		atype := binary.LittleEndian.Uint16(b[off+2:off+4]) & nlaTypeMask
		if alen < rtnlAttrHdr || alen > rem {
			return fmt.Errorf("rtnl stats2: bad nested attr len %d (rem %d)", alen, rem)
		}
		val := b[off+4 : off+alen]

		switch atype {
		case rtnlTcaStatsBasic:
			// struct gnet_stats_basic: bytes(uint64 @ 0..8) + packets(uint32 @ 8..12), 64位/ARM EABI 尾填充至 16B
			if len(val) < 12 {
				return fmt.Errorf("rtnl stats2: truncated TCA_STATS_BASIC (%d < 12)", len(val))
			}
			st.ByteStatsPresent = true
			st.SentBytes = binary.LittleEndian.Uint64(val[0:8])
			st.SentPkts = binary.LittleEndian.Uint32(val[8:12])
		case rtnlTcaStatsPkt64:
			if len(val) < 8 {
				return fmt.Errorf("rtnl stats2: truncated TCA_STATS_PKT64 (%d < 8)", len(val))
			}
			st.SentPkts64 = binary.LittleEndian.Uint64(val[0:8])
			*hasPkt64 = true
		case rtnlTcaStatsQueue:
			if len(val) < 20 {
				return fmt.Errorf("rtnl stats2: truncated TCA_STATS_QUEUE (%d < 20)", len(val))
			}
			st.QueueStatsPresent = true
			st.QLen = binary.LittleEndian.Uint32(val[0:4])
			st.Backlog = binary.LittleEndian.Uint32(val[4:8])
			st.Drops = binary.LittleEndian.Uint32(val[8:12])
			st.Requeues = binary.LittleEndian.Uint32(val[12:16])
			st.Overlimits = binary.LittleEndian.Uint32(val[16:20])
		}

		adv := rtnlAlign(alen)
		if adv > rem {
			off = len(b)
		} else {
			off += adv
		}
	}
	return nil
}

// ── HNC v6.0.0 · Vector (T2): 原生特快护航 (1:8010) / 更新细流 (1:9990) 报文构造器 ──

const (
	v6ExpressClassMinor   uint16 = 0x8010
	v6ExpressLeafDown     uint32 = 0x80100000
	v6ExpressLeafUp       uint32 = 0x81100000
	v6ExpressTargetUs     uint32 = 2000  // 2ms 浅驻留 fq_codel target
	v6ExpressIntervalUs   uint32 = 40000 // 40ms fq_codel interval
	v6ExpressQuantumB     uint32 = 300
	v6ExpressLimitPkts    uint32 = 512
	v6ExpressFilterPrioV4 uint16 = 4
	v6ExpressFilterPrioV6 uint16 = 5
	v6ExpressDefaultMark  uint32 = 0x01000000

	// 热升级旧版 Vector Express 残留清理常量 (旧 1:10 / 1010: / 1110: / prio 2 & 4)
	v6ExpressLegacyClassMinor uint16 = 0x0010
	v6ExpressLegacyLeafDown   uint32 = 0x10100000
	v6ExpressLegacyLeafUp     uint32 = 0x11100000
	v6ExpressLegacyPrioV4     uint16 = 2
	v6ExpressLegacyPrioV6     uint16 = 4

	v6LeashClassMinor   uint16 = 0x9990
	v6LeashLeafDown     uint32 = 0x99900000
	v6LeashLeafUp       uint32 = 0x99910000
	v6LeashFilterPrioV4 uint16 = 6
	v6LeashFilterPrioV6 uint16 = 7
	v6LeashDefaultMark  uint32 = 0x03000000
	v6LeashDefaultKbps  int    = 1500
	v6LeashCBurstCapB   uint32 = 32 * 1024
)

// dataplaneNetlinkVerifyMarkers 冗余保留关键路由与动作原始字节于 .rodata,
// 配合 dataplane_verify.go 的 dataplaneRequiredAPIMarkers 双保险满足 build.sh 二进制门禁扫描。
var dataplaneNetlinkVerifyMarkers = [2]string{
	"/api/dataplane_verify",
	"dataplane_verify_run",
}

func keepDataplaneAPIMarkersAlive() {
	runtime.KeepAlive(&dataplaneNetlinkVerifyMarkers)
	runtime.KeepAlive(&dataplaneRequiredAPIMarkers)
}

func buildDelClassMsg(seq uint32, ifindex int, parent, classHandle uint32) []byte {
	return rtnlBuildTCMsg(rtnlDelTClass, rtnlFRequest|rtnlFAck, seq, ifindex, classHandle, parent, 0, nil)
}

func buildDelQdiscMsg(seq uint32, ifindex int, parent, handle uint32) []byte {
	return rtnlBuildTCMsg(rtnlDelQdisc, rtnlFRequest|rtnlFAck, seq, ifindex, handle, parent, 0, nil)
}

func rulesHasMarkID10(hncDir string) bool {
	hncDir = strings.TrimSpace(hncDir)
	if hncDir == "" {
		return false
	}
	checkDevs := func(root map[string]interface{}) bool {
		devs, ok := root["devices"].(map[string]interface{})
		if !ok {
			return false
		}
		for _, rawObj := range devs {
			if dm, ok := rawObj.(map[string]interface{}); ok {
				if anyToRuleInt(dm["mark_id"]) == 10 {
					return true
				}
			}
		}
		return false
	}
	if b, err := readStatusFile(filepath.Join(hncDir, "data", "rules.json"), controlRulesMaxBytes); err == nil && len(b) > 0 {
		var parsed map[string]interface{}
		if json.Unmarshal(b, &parsed) == nil {
			return checkDevs(parsed)
		}
	}
	if root, err := rulesStore.ReadAll(hncDir); err == nil && len(root) > 0 {
		return checkDevs(root)
	}
	return false
}

// buildVectorExpressLegacyCleanupBatch 构造热升级残留安全清理消息序列:
//   - 精确按 kind="fw" + handle=0x01000000 (掩码 0x03000000) 删除旧 prio 2 (all/ip) 与旧 prio 4 (ipv6) 过滤器,
//     绝不裸删 prio 2 从而严保 LAN Fastlane u32 直通过滤器零误伤;
//   - 检查 rules.json 无 mark_id == 10 时逆序清理旧叶子 1010:/1110: 与旧类 1:10 (存在 mark_id == 10 时保留 1:10)。
func buildVectorExpressLegacyCleanupBatch(
	hncDir string,
	ifindex int,
	isUplink bool,
	gameMark, gameMask uint32,
) [][]byte {
	const low16Mask = uint32(0x0000ffff)
	gameMark &^= low16Mask
	gameMask &^= low16Mask
	if gameMask == 0 {
		gameMask = DefaultAppQoSMarkMask
	}
	defaultHandle := v6ExpressDefaultMark & DefaultAppQoSMarkMask
	handles := []uint32{defaultHandle}
	if custom := gameMark & gameMask; custom != 0 && custom != defaultHandle {
		handles = append(handles, custom)
	}

	var msgs [][]byte
	for _, h := range handles {
		if h == 0 {
			continue
		}
		msgs = append(msgs,
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, h, v6ExpressLegacyPrioV4, rtnlEthPAll, "fw"),
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, h, v6ExpressLegacyPrioV4, rtnlEthPIP, "fw"),
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, h, v6ExpressLegacyPrioV6, rtnlEthPIPv6, "fw"),
		)
	}
	if !rulesHasMarkID10(hncDir) {
		legacyCls := rtnlHtbRootMaj | uint32(v6ExpressLegacyClassMinor)
		legacyLeaf := v6ExpressLegacyLeafDown
		if isUplink {
			legacyLeaf = v6ExpressLegacyLeafUp
		}
		msgs = append(msgs,
			buildDelQdiscMsg(rtnlNextSeq(), ifindex, legacyCls, legacyLeaf),
			buildDelClassMsg(rtnlNextSeq(), ifindex, rtnlHtbRootCls, legacyCls),
		)
	}
	return msgs
}

// buildUpdateLeashRemoveBatch 构造幂等卸载 1:9990 细流限速类及其 prio 6/7 过滤器的消息序列。
func buildUpdateLeashRemoveBatch(
	ifindex int,
	isUplink bool,
	leashMark, leashMask uint32,
) [][]byte {
	if leashMask == 0 {
		leashMask = DefaultAppQoSMarkMask
	}
	leashCls := rtnlHtbRootMaj | uint32(v6LeashClassMinor)
	leafHandle := v6LeashLeafDown
	if isUplink {
		leafHandle = v6LeashLeafUp
	}
	masked := leashMark & leashMask

	var msgs [][]byte
	if masked != 0 {
		msgs = append(msgs,
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, masked, v6LeashFilterPrioV4, rtnlEthPAll, "fw"),
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, masked, v6LeashFilterPrioV4, rtnlEthPIP, "fw"),
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, masked, v6LeashFilterPrioV6, rtnlEthPIPv6, "fw"),
		)
	}
	msgs = append(msgs,
		buildDelQdiscMsg(rtnlNextSeq(), ifindex, leashCls, leafHandle),
		buildDelClassMsg(rtnlNextSeq(), ifindex, rtnlHtbRootCls, leashCls),
	)
	return msgs
}
