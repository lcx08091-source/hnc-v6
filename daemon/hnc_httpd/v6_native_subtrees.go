// v6_native_subtrees.go — HNC v6.0.0 · Vector (M8 全原生数据面收官):
//  1. 单应用限速二级子树 1:9001..1:9998 + 1:9eXX 防逃逸默认兜底子类 + POSTROUTING CONNMARK 顺序保护;
//  2. 三档动态延迟联动应用 QoS 子树 1:a0XX (根据实时 RTT/抖动在常规 50/35/15 与团战抗抖 70/20/10 之间平滑自适应调节);
//  3. 开机冷启全量原生恢复 NativeFullRestoreV6 (多口并发同步设备类 + 二级子树 + 双栈防火墙);
//  4. 原生 AF_NETLINK RTM_GETNEIGH IPv6 邻居探测与 128-bit u32 动态过滤器同步。
//
// 100% 标准库 syscall + encoding/binary.LittleEndian, 零第三方依赖, 零 unsafe.Pointer, 32 位 ARM 安全。

package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"hnc.io/dpid/dataplan"
)

const (
	// 单应用限速二级子树 minor 段: 1:9001 .. 1:9998 (避开默认类 1:9999)
	v6AppLimitMinorStart uint16 = 0x9001
	v6AppLimitMinorEnd   uint16 = 0x9998
	v6AppLimitMaxSlots   int    = 63 // 6-bit [31:26] 0xfc000000 -> slot 1..63
	v6AppLimitDefBase    uint16 = 0x9e00
	v6AppLimitCBurstCapB uint32 = 32 * 1024 // 32 KiB cburst 上限, 抑制突发视频流穿透限速桶

	// 三档应用感知 QoS 二级子树基址: minor = 0xa000 + mid*4 + tier(1..3), 叶子 major = 0xb000 + mid*4 + tier
	v6AppQoSMinorBase uint16 = 0xa000
	v6AppQoSLeafBase  uint16 = 0xb000
	v6AppQoSTier1Mark uint32 = uint32(0x01000000)
	v6AppQoSTier3Mark uint32 = uint32(0x03000000)
	v6InnerPrioAppLim uint16 = 1
	v6InnerPrioAppQoS uint16 = 2
	v6InnerPrioDefAll uint16 = 9

	// 动态 QoS 延迟联动阈值 (毫秒)
	v6QoSCalmJitterMs   = 12.0
	v6QoSCombatJitterMs = 35.0
	v6QoSCalmDeltaRTTMs = 15.0
	v6QoSCombatDeltaMs  = 45.0
	v6QoSRatioDeadband  = 3 // 档位变化 >= 3% 才触发内核 RTM_NEWTCLASS 原地更新, 消除微幅振荡

	// IPv6 原生邻居同步常量
	v6IPv6SrcHdrOff int = 8  // IPv6 报头源地址偏移 (8..24)
	v6IPv6DstHdrOff int = 24 // IPv6 报头目的地址偏移 (24..40)
	v6IPv6MaxAddrs  int = 16
)

// QoSDynamicRatios 表示三档应用 QoS 的实时保证带宽比例 (严格满足 Tier1Pct + Tier2Pct + Tier3Pct == 100)。
type QoSDynamicRatios struct {
	Tier1Pct      int     `json:"tier1_pct"`      // 实时游戏/语音档: 常规 50% -> 团战抗抖 70%
	Tier2Pct      int     `json:"tier2_pct"`      // 交互浏览默认档: 常规 35% -> 团战抗抖 20%
	Tier3Pct      int     `json:"tier3_pct"`      // 后台下载大流档: 常规 15% -> 团战抗抖 10%
	Mode          string  `json:"mode"`           // "normal_50_35_15" | "adaptive_blend" | "combat_70_20_10"
	StressFactor  float64 `json:"stress_factor"`  // 0.0 .. 1.0
	TriggerJitter float64 `json:"trigger_jitter"` // ms
	TriggerDelta  float64 `json:"trigger_delta"`  // ms
}

// V6AppLimitSlotAssignment 描述单条 (设备, 应用) 限速分配到的正交槽位、子类号与目的 IP 列表。
type V6AppLimitSlotAssignment struct {
	Slot        int      `json:"slot"` // 1..63 -> mark (slot << 26) / 0xfc000000
	MAC         string   `json:"mac"`
	Mid         int      `json:"mid"`
	ParentMinor uint16   `json:"parent_minor"`
	ClassMinor  uint16   `json:"class_minor"` // 0x9001 + slot - 1
	ClassID     string   `json:"class_id"`
	MarkVal     uint32   `json:"mark_val"`
	AppID       string   `json:"app_id"`
	RateBps     uint64   `json:"rate_bps"`
	CeilBps     uint64   `json:"ceil_bps"`
	IPv4Targets []string `json:"ipv4_targets,omitempty"`
	IPv6Targets []string `json:"ipv6_targets,omitempty"`
}

var errNativeIPv6Partial = errors.New("部分设备的 IPv6 地址归属冲突或超过上限，仅恢复了可确认的地址")

type V6NativeIPv6Partial struct {
	MarkID       int `json:"mark_id"`
	Selected     int `json:"selected"`
	Conflicts    int `json:"conflicts"`
	OverCapacity int `json:"over_capacity"`
}

// V6NativeRestoreReport 汇总一次 NativeFullRestoreV6 全量原生恢复的执行明细。
type V6NativeRestoreReport struct {
	RestoredAtMs     int64            `json:"restored_at_ms"`
	DurationMs       float64          `json:"duration_ms"`
	DownstreamIfaces []string         `json:"downstream_ifaces"`
	DevicesRestored  int              `json:"devices_restored"`
	AppLimitClasses  int              `json:"app_limit_classes"`
	AppLimitPending  int              `json:"app_limit_pending"`
	AppQoSDevices    int              `json:"app_qos_devices"`
	IPv6AddrsSynced  int              `json:"ipv6_addrs_synced"`
	QoSRatios        QoSDynamicRatios `json:"qos_ratios"`
	NetlinkMessages  int              `json:"netlink_messages"`
	FirewallUpdated  bool             `json:"firewall_updated"`
	Complete         bool             `json:"complete"`
	IPv6Skipped      string           `json:"ipv6_skipped,omitempty"`
	Warnings         []string         `json:"warnings,omitempty"`

	IPv6Partial map[string]V6NativeIPv6Partial `json:"ipv6_partial,omitempty"`
}

// v6SubtreeController 维护 M8 二级子树与动态 QoS 平滑调节状态。
// 严格遵守 32 位 ARM 对齐铁律: 所有 64 位原子计数器位于结构体顶部 offset 0。
type v6SubtreeController struct {
	appLimitApplies atomic.Uint64
	appQoSApplies   atomic.Uint64
	dynamicTunes    atomic.Uint64
	fullRestores    atomic.Uint64
	v6NeighSyncs    atomic.Uint64

	mu          sync.RWMutex
	ewmaStress  float64
	ewmaInit    bool
	lastRatios  QoSDynamicRatios
	lastRestore V6NativeRestoreReport
}

var globalV6Subtrees = &v6SubtreeController{
	lastRatios: QoSDynamicRatios{
		Tier1Pct: 50,
		Tier2Pct: 35,
		Tier3Pct: 15,
		Mode:     "normal_50_35_15",
	},
}

// ── 1. 三档动态延迟联动算法 (50/35/15 <-> 70/20/10 平滑无振荡调节) ─────────

// ComputeDynamicQoSRatios 根据实时 RTT 抖动(jitterMs)与排队延迟增量(deltaRTTMs)计算三档比例:
//   - 平稳期 (jitter <= 12ms 且 deltaRTT <= 15ms): 常规 50 / 35 / 15;
//   - 拥塞/团战期 (jitter >= 35ms 或 deltaRTT >= 45ms): 团战抗抖 70 / 20 / 10;
//   - 过渡期: 按最大归一化压力因子线性插值并保证三档严格闭合为 100%。
func ComputeDynamicQoSRatios(jitterMs, deltaRTTMs float64) QoSDynamicRatios {
	if math.IsNaN(jitterMs) || math.IsInf(jitterMs, 0) || jitterMs < 0 {
		jitterMs = 0
	}
	if math.IsNaN(deltaRTTMs) || math.IsInf(deltaRTTMs, 0) || deltaRTTMs < 0 {
		deltaRTTMs = 0
	}

	sJitter := 0.0
	if jitterMs > v6QoSCalmJitterMs {
		sJitter = (jitterMs - v6QoSCalmJitterMs) / (v6QoSCombatJitterMs - v6QoSCalmJitterMs)
	}
	sDelta := 0.0
	if deltaRTTMs > v6QoSCalmDeltaRTTMs {
		sDelta = (deltaRTTMs - v6QoSCalmDeltaRTTMs) / (v6QoSCombatDeltaMs - v6QoSCalmDeltaRTTMs)
	}
	stress := math.Max(sJitter, sDelta)
	if stress < 0 {
		stress = 0
	}
	if stress > 1 {
		stress = 1
	}

	return ratiosFromStress(stress, jitterMs, deltaRTTMs)
}

func ratiosFromStress(stress, jitterMs, deltaRTTMs float64) QoSDynamicRatios {
	t1 := 50 + int(math.Round(20.0*stress)) // 50 -> 70
	t3 := 15 - int(math.Round(5.0*stress))  // 15 -> 10
	if t1 < 50 {
		t1 = 50
	}
	if t1 > 70 {
		t1 = 70
	}
	if t3 < 10 {
		t3 = 10
	}
	if t3 > 15 {
		t3 = 15
	}
	t2 := 100 - t1 - t3 // 35 -> 20, 恒定闭合 100%

	mode := "adaptive_blend"
	switch {
	case t1 <= 50 && t2 >= 35:
		mode = "normal_50_35_15"
	case t1 >= 70 && t3 <= 10:
		mode = "combat_70_20_10"
	}
	return QoSDynamicRatios{
		Tier1Pct:      t1,
		Tier2Pct:      t2,
		Tier3Pct:      t3,
		Mode:          mode,
		StressFactor:  math.Round(stress*1000) / 1000,
		TriggerJitter: math.Round(jitterMs*100) / 100,
		TriggerDelta:  math.Round(deltaRTTMs*100) / 100,
	}
}

// SmoothStepDynamicQoS 带快攻慢放 EWMA 滤波与死区抑制的平滑比例步进器:
//   - 延迟突刺上升时快速响应 (alphaUp = 0.65), 迅速切入 70/20/10 护航实时包;
//   - 抖动消退时缓慢回落 (alphaDown = 0.25), 防止刚退回 50/35/15 立刻二次抖动。
func (c *v6SubtreeController) SmoothStepDynamicQoS(jitterMs, deltaRTTMs float64) (ratios QoSDynamicRatios, changed bool) {
	inst := ComputeDynamicQoSRatios(jitterMs, deltaRTTMs)

	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.ewmaInit {
		c.ewmaStress = inst.StressFactor
		c.ewmaInit = true
	} else if inst.StressFactor >= c.ewmaStress {
		c.ewmaStress = 0.65*inst.StressFactor + 0.35*c.ewmaStress
	} else {
		c.ewmaStress = 0.25*inst.StressFactor + 0.75*c.ewmaStress
	}
	if c.ewmaStress < 0.02 {
		c.ewmaStress = 0
	} else if c.ewmaStress > 0.98 {
		c.ewmaStress = 1
	}

	cand := ratiosFromStress(c.ewmaStress, jitterMs, deltaRTTMs)
	diff1 := cand.Tier1Pct - c.lastRatios.Tier1Pct
	if diff1 < 0 {
		diff1 = -diff1
	}
	// 精确到达两端极值 (50/35/15 或 70/20/10) 或比例变动达到死区阈值时才发布更新
	endpointSwitch := (cand.Mode != c.lastRatios.Mode) && (cand.Mode == "normal_50_35_15" || cand.Mode == "combat_70_20_10")
	if diff1 >= v6QoSRatioDeadband || endpointSwitch {
		c.lastRatios = cand
		c.dynamicTunes.Add(1)
		return cand, true
	}
	return c.lastRatios, false
}

// ── 2. 通用 u32 全通兜底过滤器 & 128-bit IPv6 u32 过滤器报文构造器 ──────────

// buildU32CatchAllFilterMsg 构造 `tc filter ... prio <prio> u32 match u32 0 0 flowid <classID>` 报文。
// 用于 parent 1:<cid> 下的 prio 9 默认兜底路由(将未命中单应用限速/Tier1/Tier3 的流量兜底至 1:9eXX 或 Tier2 1:a0XX)。
func buildU32CatchAllFilterMsg(seq uint32, ifindex int, parent uint32, prio, ethProto uint16, classID uint32) []byte {
	var sel [rtnlU32SelHdrSize + rtnlU32KeySize]byte
	sel[0] = rtnlTcU32Terminal // flags = TC_U32_TERMINAL
	sel[2] = 1                 // nkeys = 1 (mask=0, val=0, off=0 全零即匹配任意报文)

	var opts, attrs []byte
	opts = rtnlPutAttrU32(opts, rtnlTcaU32ClassID, classID)
	opts = rtnlPutAttr(opts, rtnlTcaU32Sel, sel[:])
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "u32")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)

	info := (uint32(prio) << 16) | uint32(rtnlHtons(ethProto))
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewTFilter, flags, seq, ifindex, 0, parent, info, attrs)
}

// buildFqCodelCustomMsg 构造可自定义 target/interval/quantum/limit 的 fq_codel 叶子队列报文。
func buildFqCodelCustomMsg(seq uint32, ifindex int, parent, leafHandle, targetUs, intervalUs, quantum, limit uint32) []byte {
	var opts, attrs []byte
	opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelTarget, targetUs)
	opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelInterval, intervalUs)
	opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelQuantum, quantum)
	opts = rtnlPutAttrU32(opts, rtnlTcaFqCodelLimit, limit)
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "fq_codel")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | rtnlFReplace)
	return rtnlBuildTCMsg(rtnlNewQdisc, flags, seq, ifindex, leafHandle, parent, 0, attrs)
}

// BuildU32IPv6FilterMsg 使用纯 binary.LittleEndian 编码 128-bit IPv6 /128 匹配的 u32 过滤器报文:
//   - struct tc_u32_sel(16B) + 4 * struct tc_u32_key(64B) = 80B;
//   - isUplink=false (下行热点口): 匹配 IPv6 目的地址 dst (offset 24, 28, 32, 36);
//   - isUplink=true  (上行 ifb0):   匹配 IPv6 源地址 src   (offset 8, 12, 16, 20)。
func BuildU32IPv6FilterMsg(seq uint32, ifindex int, parent uint32, prio uint16, ip6 net.IP, isUplink bool, classID uint32) ([]byte, error) {
	if ip6 == nil || ip6.To4() != nil {
		return nil, fmt.Errorf("invalid IPv6 address %v", ip6)
	}
	v6 := ip6.To16()
	if len(v6) != 16 {
		return nil, fmt.Errorf("invalid IPv6 16-byte form %v", ip6)
	}

	var sel [rtnlU32SelHdrSize + 4*rtnlU32KeySize]byte
	sel[0] = rtnlTcU32Terminal // flags = TC_U32_TERMINAL
	sel[2] = 4                 // nkeys = 4 (4 * 32-bit = 128-bit)

	baseOff := v6IPv6DstHdrOff
	if isUplink {
		baseOff = v6IPv6SrcHdrOff
	}
	for k := 0; k < 4; k++ {
		kOff := rtnlU32SelHdrSize + k*rtnlU32KeySize
		word := v6IPv4BytesToWireLE32(v6[k*4 : k*4+4])
		binary.LittleEndian.PutUint32(sel[kOff:kOff+4], uint32(0xffffffff))
		binary.LittleEndian.PutUint32(sel[kOff+4:kOff+8], word)
		binary.LittleEndian.PutUint32(sel[kOff+8:kOff+12], uint32(baseOff+k*4))
		binary.LittleEndian.PutUint32(sel[kOff+12:kOff+16], 0)
	}

	var opts, attrs []byte
	opts = rtnlPutAttrU32(opts, rtnlTcaU32ClassID, classID)
	opts = rtnlPutAttr(opts, rtnlTcaU32Sel, sel[:])
	attrs = rtnlPutAttrString(attrs, rtnlTcaKind, "u32")
	attrs = rtnlPutAttr(attrs, rtnlTcaOptions, opts)

	info := (uint32(prio) << 16) | uint32(rtnlHtons(rtnlEthPIPv6))
	flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate)
	return rtnlBuildTCMsg(rtnlNewTFilter, flags, seq, ifindex, 0, parent, info, attrs), nil
}

// ── 3. 三档应用感知 QoS 二级子树 (1:a0XX) 报文构造器 ────────────────────────

func appQoSChildMinor(mid, tier int) (uint16, error) {
	if mid < 1 || mid > 99 || tier < 1 || tier > 3 {
		return 0, fmt.Errorf("invalid app_qos (mid=%d, tier=%d)", mid, tier)
	}
	return v6AppQoSMinorBase + uint16(mid*4+tier), nil
}

func appQoSLeafMajor(mid, tier int) uint32 {
	return uint32(v6AppQoSLeafBase+uint16(mid*4+tier)) << 16
}

// BuildAppQoSSubtreeNetlinkBatch 为单台设备(mid 1..99)构造完整的三档动态应用 QoS 二级子树 Netlink 报文批次:
//   - 父节点: 1:<cid> (rate=parentRateBps, ceil=parentCeilBps);
//   - 子节点:
//     Tier 1 (1:a0X1, prio 0): rate = parentRate * Tier1Pct%, ceil = parentCeil, 微秒级紧凑 fq_codel(target=2.5ms, quantum=300);
//     Tier 2 (1:a0X2, prio 1): rate = parentRate * Tier2Pct%, ceil = parentCeil, 标准 fq_codel(target=5ms, quantum=1514);
//     Tier 3 (1:a0X3, prio 2): rate = parentRate * Tier3Pct%, ceil = parentCeil, 后台 fq_codel(target=8ms, quantum=1514);
//   - 二级过滤器(挂在 parent 1:<cid> prio 2 & prio 9, 让位 prio 1 单应用限速 1:9001+ 无损共存!):
//     prio 2 handle 0x01000000/0x03000000 fw -> Tier 1;
//     prio 2 handle 0x03000000/0x03000000 fw -> Tier 3;
//     prio 9 u32 match u32 0 0               -> Tier 2。
func BuildAppQoSSubtreeNetlinkBatch(
	ifindex, mid int,
	parentRateBps, parentCeilBps uint64,
	devMarkVal, devMarkMask uint32,
	ratios QoSDynamicRatios,
	tickInUsec float64,
) ([][]byte, error) {
	if ifindex <= 0 {
		return nil, fmt.Errorf("BuildAppQoSSubtreeNetlinkBatch: invalid ifindex %d", ifindex)
	}
	parentMinor, err := htbClassMinorForMid(mid)
	if err != nil {
		return nil, err
	}
	if parentRateBps == 0 {
		parentRateBps = DefaultHTBRootRateBps
	}
	if parentCeilBps == 0 {
		parentCeilBps = parentRateBps
	}
	if devMarkMask == 0 {
		devMarkMask = DefaultDevMarkMask
	}
	if tickInUsec <= 0 {
		tickInUsec = pschedDefaultTickUsec
	}

	parentHandle := rtnlHtbRootMaj | uint32(parentMinor)
	var msgs [][]byte

	// 1. 确保父设备类 1:<cid> 就位 + 根 fw 过滤器指向 1:<cid>
	msgs = append(msgs, buildHTBClassUpsertMsg(
		rtnlNextSeq(), ifindex, rtnlHtbRootCls, parentHandle,
		parentRateBps, parentCeilBps, 0, 0, 0, 3, tickInUsec,
	))
	if (devMarkVal & devMarkMask) != 0 {
		msgs = append(msgs, buildFwFilterMsg(
			rtnlNextSeq(), ifindex, rtnlHtbRootMaj,
			rtnlFilterPrioFW, rtnlEthPAll, devMarkVal, devMarkMask, parentHandle,
		))
	}

	// 2. 旧 1:9eXX 及其过滤器由 cleanupOwnedHTB 根据现场签名回收。
	// 这里没有现场句柄，禁止按 pref 9 整段删除或按推测的 classid 回收。
	tiers, err := appTierBudget(min(parentRateBps, parentCeilBps), ratios)
	if err != nil {
		return nil, err
	}
	var tierHandles [3]uint32
	for t := 1; t <= 3; t++ {
		cMinor, mErr := appQoSChildMinor(mid, t)
		if mErr != nil {
			return nil, mErr
		}
		cHandle := rtnlHtbRootMaj | uint32(cMinor)
		tierHandles[t-1] = cHandle

		rBps := tiers[t-1]
		burst, err := appReserveBurst(rBps, tickInUsec)
		if err != nil {
			return nil, err
		}
		prio := uint32(t - 1) // Tier1->0, Tier2->1, Tier3->2
		msgs = append(msgs, buildHTBClassUpsertMsg(
			rtnlNextSeq(), ifindex, parentHandle, cHandle,
			rBps, parentCeilBps, burst, 0, hncQuantumForRate(parentCeilBps), prio, tickInUsec,
		))

		leafMaj := appQoSLeafMajor(mid, t)
		switch t {
		case 1:
			// Tier 1 游戏/VoIP 专属低目标延迟 fq_codel (target=2.5ms, interval=50ms, quantum=300)
			msgs = append(msgs, buildFqCodelCustomMsg(rtnlNextSeq(), ifindex, cHandle, leafMaj, 2500, 50_000, 300, 512))
		case 2:
			msgs = append(msgs, buildFqCodelCustomMsg(rtnlNextSeq(), ifindex, cHandle, leafMaj, 5000, 100_000, 1514, 1024))
		default:
			msgs = append(msgs, buildFqCodelCustomMsg(rtnlNextSeq(), ifindex, cHandle, leafMaj, 8000, 100_000, 1514, 1024))
		}
	}

	// 3. 挂载二级分类器: prio 2 fw (Tier 1 & Tier 3) + prio 9 u32 全通兜底 (Tier 2)
	msgs = append(msgs, buildFwFilterMsg(
		rtnlNextSeq(), ifindex, parentHandle,
		v6InnerPrioAppQoS, rtnlEthPAll, v6AppQoSTier1Mark, DefaultAppQoSMarkMask, tierHandles[0],
	))
	msgs = append(msgs, buildFwFilterMsg(
		rtnlNextSeq(), ifindex, parentHandle,
		v6InnerPrioAppQoS, rtnlEthPAll, v6AppQoSTier3Mark, DefaultAppQoSMarkMask, tierHandles[2],
	))
	msgs = append(msgs, buildU32CatchAllFilterMsg(
		rtnlNextSeq(), ifindex, parentHandle,
		v6InnerPrioDefAll, rtnlEthPAll, tierHandles[1],
	))

	return msgs, nil
}

// ── 4. 单应用限速二级子树 (1:9001..1:9998 + 1:9eXX) 报文与防火墙构造器 ──────

// BuildAppLimitSubtreeNetlinkBatch 为单台设备下的一组受限应用构造二级 HTB 子树报文批次:
//   - 每个应用子类 1:9001+ 严格挂在对应设备的 1:<cid> 下, ceil 严格钳制 <= parentCeilBps,
//     cburst 独立收紧至 <= 32KiB;
//   - 在 parent 1:<cid> 挂载 prio 1 handle <slot<<26>/0xfc000000 fw -> 1:<appMinor>;
//   - 当 hasAppQoS=false 时, 自动补齐 1:9eXX 默认兜底子类 + prio 9 u32 兜底过滤器, 根绝未限速流量逃逸至 1:9999!
func BuildAppLimitSubtreeNetlinkBatch(
	ifindex, mid int,
	parentRateBps, parentCeilBps uint64,
	devMarkVal, devMarkMask uint32,
	assignments []V6AppLimitSlotAssignment,
	hasAppQoS bool,
	tickInUsec float64,
) ([][]byte, error) {
	return buildAppLimitSubtreeNetlinkBatchWithAQM(ifindex, mid, parentRateBps, parentCeilBps, devMarkVal, devMarkMask, assignments, hasAppQoS, tickInUsec, "auto")
}

func buildAppLimitSubtreeNetlinkBatchWithAQM(
	ifindex, mid int,
	parentRateBps, parentCeilBps uint64,
	devMarkVal, devMarkMask uint32,
	assignments []V6AppLimitSlotAssignment,
	hasAppQoS bool,
	tickInUsec float64,
	aqmMode string,
) ([][]byte, error) {
	if ifindex <= 0 {
		return nil, fmt.Errorf("BuildAppLimitSubtreeNetlinkBatch: invalid ifindex %d", ifindex)
	}
	parentMinor, err := htbClassMinorForMid(mid)
	if err != nil {
		return nil, err
	}
	if parentRateBps == 0 {
		parentRateBps = DefaultHTBRootRateBps
	}
	if parentCeilBps == 0 {
		parentCeilBps = parentRateBps
	}
	if devMarkMask == 0 {
		devMarkMask = DefaultDevMarkMask
	}
	if tickInUsec <= 0 {
		tickInUsec = pschedDefaultTickUsec
	}

	parentHandle := rtnlHtbRootMaj | uint32(parentMinor)
	var msgs [][]byte

	// 1. 确保父设备类 1:<cid> 存在
	msgs = append(msgs, buildHTBClassUpsertMsg(
		rtnlNextSeq(), ifindex, rtnlHtbRootCls, parentHandle,
		parentRateBps, parentCeilBps, 0, 0, 0, 3, tickInUsec,
	))
	if (devMarkVal & devMarkMask) != 0 {
		msgs = append(msgs, buildFwFilterMsg(
			rtnlNextSeq(), ifindex, rtnlHtbRootMaj,
			rtnlFilterPrioFW, rtnlEthPAll, devMarkVal, devMarkMask, parentHandle,
		))
	}

	// 2. 逐条创建 1:9001+ 应用限速子类 + 叶子队列(tc_leaf_aqm=off 时挂缩放 pfifo) + prio 1 正交高位 fw 过滤器
	var selected []V6AppLimitSlotAssignment
	var ceilings []uint64
	var slots [v6AppLimitMaxSlots + 1]bool
	for _, asg := range assignments {
		if asg.Mid != mid {
			continue
		}
		if asg.Slot < 1 || asg.Slot > v6AppLimitMaxSlots || slots[asg.Slot] {
			return nil, errors.New("应用限速槽位重复或越界")
		}
		slots[asg.Slot] = true
		minor := v6AppLimitMinorStart + uint16(asg.Slot-1)
		if asg.ClassMinor != 0 && asg.ClassMinor != minor {
			return nil, errors.New("应用限速槽位与类号不符")
		}
		if asg.CeilBps == 0 {
			asg.CeilBps = asg.RateBps
		}
		asg.ClassMinor = minor
		ceilings = append(ceilings, min(parentCeilBps, asg.CeilBps))
		selected = append(selected, asg)
	}
	per, defRate, err := appBudget(parentRateBps, parentCeilBps, parentRateBps == htbSharedRate, ceilings)
	if err != nil {
		return nil, err
	}
	for i, asg := range selected {
		appMinor := asg.ClassMinor
		appHandle := rtnlHtbRootMaj | uint32(appMinor)
		ceilBps := ceilings[i]
		rateBps := min(per, ceilBps)
		burst, err := appReserveBurst(rateBps, tickInUsec)
		if err != nil {
			return nil, err
		}
		if burst == 0 {
			burst = hncBurstBytesForRate(rateBps, true)
		}
		cburst := hncBurstBytesForRate(ceilBps, true)
		if cburst > v6AppLimitCBurstCapB {
			cburst = v6AppLimitCBurstCapB
		}
		if burst > cburst {
			burst = cburst
		}

		msgs = append(msgs, buildHTBClassUpsertMsg(
			rtnlNextSeq(), ifindex, parentHandle, appHandle,
			rateBps, ceilBps, burst, cburst, hncQuantumForRate(ceilBps), 0, tickInUsec,
		))
		leafMaj := uint32(appMinor) << 16
		if aqmMode == "off" {
			msgs = append(msgs, buildPfifoScaledLeafMsg(rtnlNextSeq(), ifindex, appHandle, leafMaj, ceilBps))
		} else {
			msgs = append(msgs, buildFqCodelLeafMsg(rtnlNextSeq(), ifindex, appHandle, leafMaj, true))
		}

		markVal := (uint32(asg.Slot) << 26) & DefaultAppLimitMarkMask
		msgs = append(msgs, buildFwFilterMsg(
			rtnlNextSeq(), ifindex, parentHandle,
			v6InnerPrioAppLim, rtnlEthPAll, markVal, DefaultAppLimitMarkMask, appHandle,
		))
	}

	// 3. 若该设备未开 app_qos, 建立 1:9eXX 默认兜底子类 + prio 9 u32 兜底过滤器防逃逸至 1:9999
	if !hasAppQoS {
		defMinor := v6AppLimitDefBase + uint16(mid)
		defHandle := rtnlHtbRootMaj | uint32(defMinor)
		burst, err := appReserveBurst(defRate, tickInUsec)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, buildHTBClassUpsertMsg(
			rtnlNextSeq(), ifindex, parentHandle, defHandle,
			defRate, parentCeilBps, burst, 0, hncQuantumForRate(parentCeilBps), 2, tickInUsec,
		))
		if aqmMode == "off" {
			msgs = append(msgs, buildPfifoScaledLeafMsg(rtnlNextSeq(), ifindex, defHandle, uint32(defMinor)<<16, parentCeilBps))
		} else {
			msgs = append(msgs, buildFqCodelLeafMsg(rtnlNextSeq(), ifindex, defHandle, uint32(defMinor)<<16, true))
		}
		msgs = append(msgs, buildU32CatchAllFilterMsg(
			rtnlNextSeq(), ifindex, parentHandle,
			v6InnerPrioDefAll, rtnlEthPAll, defHandle,
		))
	}

	return msgs, nil
}

// BuildAppLimitFirewallPayloads 构造双栈 iptables-restore / ip6tables-restore --noflush 载荷:
//   - HNC_APP_LIMIT_UP / HNC_APP_LIMIT_DOWN: 对 [31:26] 0xfc000000 正交打标并即时写入 CONNMARK --save-mark
//     (确保在 POSTROUTING HNC_EGRESS_FIX 清除高 8 位前持久化进 conntrack, 后续下行包零漏标!);
//   - HNC_QUIC_APPLIM: 对受限应用目的 IP 的 UDP 443 返回 REJECT, 引导 HTTP/3 平滑回落 TCP 精确控速。
func BuildAppLimitFirewallPayloads(assignments []V6AppLimitSlotAssignment, devIPv4ByMAC map[string]string, devIPv6ByMAC map[string][]string) ([]byte, []byte) {
	var normalized []V6AppLimitSlotAssignment
	for _, a := range assignments {
		if a.Slot < 1 || a.Slot > v6AppLimitMaxSlots || !macRE.MatchString(strings.ToLower(a.MAC)) {
			continue
		}
		a.MAC = strings.ToLower(a.MAC)
		a.IPv4Targets = appFirewallIPs(a.IPv4Targets, false)
		a.IPv6Targets = appFirewallIPs(a.IPv6Targets, true)
		normalized = append(normalized, a)
	}
	assignments = normalized
	devIPv4ByMAC = exclusiveFirewallIPv4(devIPv4ByMAC)
	devIPv6ByMAC = exclusiveFirewallIPv6(devIPv6ByMAC)
	var v4, v6 bytes.Buffer

	v4.WriteString("*mangle\n:HNC_APP_LIMIT_UP - [0:0]\n:HNC_APP_LIMIT_DOWN - [0:0]\n")
	v6.WriteString("*mangle\n:HNC_APP_LIMIT_UP - [0:0]\n:HNC_APP_LIMIT_DOWN - [0:0]\n")

	// 先由 CONNMARK 恢复已建立流的高 6 位 [31:26] 应用限速标记(严守低 26 位不动)
	fmt.Fprintf(&v4, "-A HNC_APP_LIMIT_DOWN -m connmark ! --mark 0x0/0x%08x -j CONNMARK --restore-mark --nfmask 0x%08x --ctmask 0x%08x\n",
		DefaultAppLimitMarkMask, DefaultAppLimitMarkMask, DefaultAppLimitMarkMask)
	fmt.Fprintf(&v6, "-A HNC_APP_LIMIT_DOWN -m connmark ! --mark 0x0/0x%08x -j CONNMARK --restore-mark --nfmask 0x%08x --ctmask 0x%08x\n",
		DefaultAppLimitMarkMask, DefaultAppLimitMarkMask, DefaultAppLimitMarkMask)

	for _, asg := range assignments {
		if asg.Slot < 1 || asg.Slot > v6AppLimitMaxSlots {
			continue
		}
		markVal := (uint32(asg.Slot) << 26) & DefaultAppLimitMarkMask
		xmark := fmt.Sprintf("0x%08x/0x%08x", markVal, DefaultAppLimitMarkMask)
		clientV4 := strings.TrimSpace(devIPv4ByMAC[asg.MAC])

		for _, dstIP := range asg.IPv4Targets {
			fmt.Fprintf(&v4, "-A HNC_APP_LIMIT_UP -m mac --mac-source %s -d %s/32 -j MARK --set-xmark %s\n", asg.MAC, dstIP, xmark)
			if clientV4 != "" {
				fmt.Fprintf(&v4, "-A HNC_APP_LIMIT_DOWN -s %s/32 -d %s/32 -j MARK --set-xmark %s\n", dstIP, clientV4, xmark)
			}
		}
		for _, dstV6 := range asg.IPv6Targets {
			fmt.Fprintf(&v6, "-A HNC_APP_LIMIT_UP -m mac --mac-source %s -d %s/128 -j MARK --set-xmark %s\n", asg.MAC, dstV6, xmark)
			for _, cliV6 := range devIPv6ByMAC[asg.MAC] {
				fmt.Fprintf(&v6, "-A HNC_APP_LIMIT_DOWN -s %s/128 -d %s/128 -j MARK --set-xmark %s\n", dstV6, cliV6, xmark)
			}
		}
	}

	// 将新打上的 [31:26] 应用标记即时锁入 CONNMARK (先于 POSTROUTING HNC_EGRESS_FIX!)
	fmt.Fprintf(&v4, "-A HNC_APP_LIMIT_UP -m mark ! --mark 0x0/0x%08x -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
		DefaultAppLimitMarkMask, DefaultAppLimitMarkMask, DefaultAppLimitMarkMask)
	fmt.Fprintf(&v4, "-A HNC_APP_LIMIT_DOWN -m mark ! --mark 0x0/0x%08x -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
		DefaultAppLimitMarkMask, DefaultAppLimitMarkMask, DefaultAppLimitMarkMask)
	fmt.Fprintf(&v6, "-A HNC_APP_LIMIT_UP -m mark ! --mark 0x0/0x%08x -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
		DefaultAppLimitMarkMask, DefaultAppLimitMarkMask, DefaultAppLimitMarkMask)
	fmt.Fprintf(&v6, "-A HNC_APP_LIMIT_DOWN -m mark ! --mark 0x0/0x%08x -j CONNMARK --save-mark --nfmask 0x%08x --ctmask 0x%08x\n",
		DefaultAppLimitMarkMask, DefaultAppLimitMarkMask, DefaultAppLimitMarkMask)
	v4.WriteString("COMMIT\n")
	v6.WriteString("COMMIT\n")

	// *filter 表: 受限应用 UDP/443 QUIC 平滑回落 TCP
	v4.WriteString("*filter\n:HNC_QUIC_APPLIM - [0:0]\n")
	v6.WriteString("*filter\n:HNC_QUIC_APPLIM - [0:0]\n")
	for _, asg := range assignments {
		for _, dstIP := range asg.IPv4Targets {
			fmt.Fprintf(&v4, "-A HNC_QUIC_APPLIM -m mac --mac-source %s -p udp --dport 443 -d %s/32 -j REJECT --reject-with icmp-port-unreachable\n", asg.MAC, dstIP)
		}
		for _, dstV6 := range asg.IPv6Targets {
			fmt.Fprintf(&v6, "-A HNC_QUIC_APPLIM -m mac --mac-source %s -p udp --dport 443 -d %s/128 -j REJECT --reject-with icmp6-port-unreachable\n", asg.MAC, dstV6)
		}
	}
	v4.WriteString("COMMIT\n")
	v6.WriteString("COMMIT\n")

	return v4.Bytes(), v6.Bytes()
}

// PlanAppLimitSlotAssignments 从 data/app_limits.json + run/ip_app_map.flat + run/dpi_ipname.json
// 规划最多 63 个正交单应用限速槽位(自动过滤多应用共享 CDN IP)。
func (s *server) PlanAppLimitSlotAssignments(midByMAC map[string]int) []V6AppLimitSlotAssignment {
	if s == nil || s.hncDir == "" {
		return nil
	}
	af := loadAppLimits(s.hncDir)
	return s.planAppLimitFile(af, midByMAC)
}

func (s *server) planAppLimitFile(af AppLimitFile, midByMAC map[string]int) []V6AppLimitSlotAssignment {
	if len(af.Items) == 0 {
		return nil
	}
	appIPs, nameApp := loadAppLimitMapsWithUserRules(s.hncDir, s.loadIPNames(), time.Now())
	includeShared := appLimitIncludeShared(s.hncDir)

	out := make([]V6AppLimitSlotAssignment, 0, len(af.Items))
	slot := 1
	for _, it := range af.Items {
		if slot > v6AppLimitMaxSlots {
			break
		}
		mac := strings.ToLower(strings.TrimSpace(it.MAC))
		if !macRE.MatchString(mac) || it.DownMbps <= 0 || math.IsNaN(it.DownMbps) || math.IsInf(it.DownMbps, 0) {
			continue
		}
		mid := 0
		if midByMAC != nil {
			mid = midByMAC[mac]
		}
		if mid < 1 || mid > 99 {
			if dm, ok, gErr := rulesStore.GetDeviceMap(s.hncDir, mac); gErr == nil && ok {
				mid = anyToRuleInt(dm["mark_id"])
			}
			if mid < 1 || mid > 99 {
				if allocMid, aErr := rulesStore.AllocMarkID(s.hncDir, mac); aErr == nil && allocMid >= 1 && allocMid <= 99 {
					mid = allocMid
				}
			}
			if mid >= 1 && mid <= 99 && midByMAC != nil {
				midByMAC[mac] = mid
			}
		}
		if mid < 1 || mid > 99 {
			continue
		}
		pMinor, err := htbClassMinorForMid(mid)
		if err != nil {
			continue
		}
		// 与 Shell 限速相同，应用上限按整数 kbit/s 下发，最小 1 kbit/s。
		bps := max(uint64(1), uint64(math.Round(it.DownMbps*1000))) * 125
		kept, _ := appLimitSplitShared(it.AppID, appLimitIPs(appIPs, mac, it.AppID), nameApp, includeShared)
		var v4s, v6s []string
		for _, rawIP := range kept {
			ip := net.ParseIP(strings.TrimSpace(rawIP))
			if ip == nil || ip.IsLoopback() || ip.IsUnspecified() {
				continue
			}
			if ip.To4() != nil {
				v4s = append(v4s, ip.To4().String())
			} else {
				v6s = append(v6s, ip.String())
			}
		}
		sort.Strings(v4s)
		sort.Strings(v6s)
		cMinor := v6AppLimitMinorStart + uint16(slot-1)
		out = append(out, V6AppLimitSlotAssignment{
			Slot:        slot,
			MAC:         mac,
			Mid:         mid,
			ParentMinor: pMinor,
			ClassMinor:  cMinor,
			ClassID:     fmt.Sprintf("1:%x", cMinor),
			MarkVal:     (uint32(slot) << 26) & DefaultAppLimitMarkMask,
			AppID:       it.AppID,
			RateBps:     bps,
			CeilBps:     bps,
			IPv4Targets: v4s,
			IPv6Targets: v6s,
		})
		slot++
	}
	return out
}

// ── 5. 原生 AF_NETLINK RTM_GETNEIGH IPv6 邻居采集与动态过滤器同步 ──────────

// buildGetNeighIPv6DumpMsg 构造 RTM_GETNEIGH (AF_INET6, NLM_F_REQUEST|NLM_F_DUMP) 报文:
// nlmsghdr(16B) + struct ndmsg(12B)。
const (
	rtnlNewNeigh uint16 = 28   // RTM_NEWNEIGH
	rtnlGetNeigh uint16 = 30   // RTM_GETNEIGH
	rtnlAfInet6  uint8  = 10   // AF_INET6
	ndaCacheInfo uint16 = 3    // NDA_CACHEINFO (struct nda_cacheinfo: confirmed/used/updated/refcnt u32)
	nudProbe     uint16 = 0x10 // NUD_PROBE
	nudPermanent uint16 = 0x80 // NUD_PERMANENT
)

type ipv6NeighCandidate struct {
	ip           net.IP
	ipStr        string
	stateRank    int // 3=REACHABLE, 2=DELAY/PROBE/PERMANENT, 1=STALE
	hasCacheInfo bool
	confirmedAge uint32 // NDA_CACHEINFO.ndm_confirmed (ticks since last confirm, smaller = fresher)
	updatedAge   uint32 // NDA_CACHEINFO.ndm_updated (ticks since last update, smaller = fresher)
	orderIdx     int
}

func ipv6NeighStateRank(state uint16) int {
	switch {
	case (state & nudReachable) != 0:
		return 3
	case (state & (nudDelay | nudProbe | nudPermanent)) != 0:
		return 2
	case (state & nudStale) != 0:
		return 1
	default:
		return 0
	}
}

func ipv6NeighCandidateBetter(a, b ipv6NeighCandidate) bool {
	if a.stateRank != b.stateRank {
		return a.stateRank > b.stateRank
	}
	if a.hasCacheInfo && b.hasCacheInfo {
		if a.confirmedAge != b.confirmedAge {
			return a.confirmedAge < b.confirmedAge
		}
		if a.updatedAge != b.updatedAge {
			return a.updatedAge < b.updatedAge
		}
	} else if a.hasCacheInfo != b.hasCacheInfo {
		return a.hasCacheInfo
	}
	return a.orderIdx < b.orderIdx
}

func buildGetNeighIPv6DumpMsg(seq uint32) []byte {
	const ndmsgLen = 12
	total := rtnlMsgHdrLen + ndmsgLen
	buf := make([]byte, total)
	binary.LittleEndian.PutUint32(buf[0:4], uint32(total))
	binary.LittleEndian.PutUint16(buf[4:6], rtnlGetNeigh)
	binary.LittleEndian.PutUint16(buf[6:8], uint16(rtnlFRequest|rtnlFDump))
	binary.LittleEndian.PutUint32(buf[8:12], seq)
	buf[16] = rtnlAfInet6 // ndm_family = AF_INET6
	return buf
}

func parseIPv6NeighDumpChunkCandidates(
	b []byte,
	allowedIfindexes map[int]bool,
	byMAC map[string]map[string]ipv6NeighCandidate,
	orderCounter *int,
) (bool, error) {
	return parseIPv6NeighDumpChunkCandidatesWithSeq(b, 0, allowedIfindexes, byMAC, orderCounter)
}

func parseIPv6NeighDumpChunkCandidatesWithSeq(
	b []byte,
	wantSeq uint32,
	allowedIfindexes map[int]bool,
	byMAC map[string]map[string]ipv6NeighCandidate,
	orderCounter *int,
) (bool, error) {
	const ndmsgLen = 12
	for off := 0; off < len(b); {
		rem := len(b) - off
		if rem < rtnlMsgHdrLen {
			return false, errors.New("rtnl neigh dump: truncated nlmsghdr")
		}
		msgLen := int(binary.LittleEndian.Uint32(b[off : off+4]))
		msgType := binary.LittleEndian.Uint16(b[off+4 : off+6])
		msgSeq := binary.LittleEndian.Uint32(b[off+8 : off+12])
		if msgLen < rtnlMsgHdrLen || msgLen > rem {
			return false, fmt.Errorf("rtnl neigh dump: bad nlmsg_len %d", msgLen)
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

		if binary.LittleEndian.Uint16(msg[6:8])&0x10 != 0 {
			return false, errors.New("rtnl neigh dump interrupted")
		}
		switch msgType {
		case 4: // NLMSG_OVERRUN
			return false, errors.New("rtnl neigh dump overrun")
		case rtnlMsgDone:
			if len(msg) > rtnlMsgHdrLen && (len(msg) < rtnlMsgHdrLen+4 || binary.LittleEndian.Uint32(msg[rtnlMsgHdrLen:]) != 0) {
				return false, errors.New("rtnl neigh dump incomplete")
			}
			return true, nil
		case rtnlMsgError:
			if len(msg) < rtnlMsgHdrLen+4 {
				return false, errors.New("rtnl neigh dump: truncated nlmsgerr")
			}
			code := int32(binary.LittleEndian.Uint32(msg[rtnlMsgHdrLen : rtnlMsgHdrLen+4]))
			if code != 0 {
				return false, fmt.Errorf("rtnl neigh dump errno %d", code)
			}
			continue
		case rtnlMsgNoop:
			continue
		}

		if msgType != rtnlNewNeigh {
			continue
		}
		if len(msg) < rtnlMsgHdrLen+ndmsgLen {
			return false, errors.New("short ndmsg")
		}
		body := msg[rtnlMsgHdrLen:]
		if body[0] != rtnlAfInet6 {
			continue
		}
		ifidx := int(int32(binary.LittleEndian.Uint32(body[4:8])))
		if len(allowedIfindexes) > 0 && !allowedIfindexes[ifidx] {
			continue
		}
		state := binary.LittleEndian.Uint16(body[8:10])
		rank := ipv6NeighStateRank(state)
		if rank <= 0 {
			continue
		}

		var (
			ip           net.IP
			mac          string
			hasCacheInfo bool
			confirmedAge uint32
			updatedAge   uint32
		)
		attrs := body[ndmsgLen:]
		for aoff := 0; aoff < len(attrs); {
			arem := len(attrs) - aoff
			if arem < rtnlAttrHdr {
				return false, errors.New("rtnl neigh: truncated attribute header")
			}
			alen := int(binary.LittleEndian.Uint16(attrs[aoff : aoff+2]))
			atype := binary.LittleEndian.Uint16(attrs[aoff+2:aoff+4]) & 0x3fff
			if alen < rtnlAttrHdr || alen > arem {
				return false, errors.New("rtnl neigh: invalid attribute size")
			}
			aval := attrs[aoff+4 : aoff+alen]
			switch {
			case atype == ndaDst && len(aval) == 16:
				ip = net.IP(append([]byte(nil), aval...))
			case atype == ndaLLAddr && len(aval) == 6:
				mac = strings.ToLower(net.HardwareAddr(aval).String())
			case atype == ndaCacheInfo && len(aval) >= 12:
				confirmedAge = binary.LittleEndian.Uint32(aval[0:4])
				updatedAge = binary.LittleEndian.Uint32(aval[8:12])
				hasCacheInfo = true
			}
			nadv := rtnlAlign(alen)
			if nadv > arem {
				break
			}
			aoff += nadv
		}

		if mac == "" || ip == nil || ip.To4() != nil ||
			ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLoopback() {
			continue
		}
		ipStr := ip.String()
		idxVal := 0
		if orderCounter != nil {
			idxVal = *orderCounter
			*orderCounter++
		}
		cand := ipv6NeighCandidate{
			ip:           ip,
			ipStr:        ipStr,
			stateRank:    rank,
			hasCacheInfo: hasCacheInfo,
			confirmedAge: confirmedAge,
			updatedAge:   updatedAge,
			orderIdx:     idxVal,
		}
		mMap := byMAC[mac]
		if mMap == nil {
			mMap = make(map[string]ipv6NeighCandidate, 4)
			byMAC[mac] = mMap
		}
		if prev, exists := mMap[ipStr]; !exists || ipv6NeighCandidateBetter(cand, prev) {
			if !exists && len(mMap) >= 4096 {
				return false, errors.New("too many IPv6 neighbors for device")
			}
			mMap[ipStr] = cand
		}
	}
	return false, nil
}

func rankAndCapIPv6Neighbors(byMAC map[string]map[string]ipv6NeighCandidate, maxPerMAC int) map[string][]net.IP {
	return selectIPv6Neighbors(byMAC, maxPerMAC, nil)
}

func selectIPv6Neighbors(byMAC map[string]map[string]ipv6NeighCandidate, maxPerMAC int, partial map[string]V6NativeIPv6Partial) map[string][]net.IP {
	out := make(map[string][]net.IP, len(byMAC))
	// 先排除跨接口重复归属，再为每个设备截断到上限，避免较低优先级的证据被隐藏。
	owner := make(map[string]string)
	for mac, entries := range byMAC {
		for ip := range entries {
			if prev, ok := owner[ip]; ok && prev != mac {
				owner[ip] = ""
			} else {
				owner[ip] = mac
			}
		}
	}
	for mac, mMap := range byMAC {
		if len(mMap) == 0 {
			continue
		}
		cands := make([]ipv6NeighCandidate, 0, len(mMap))
		for ip, c := range mMap {
			if owner[ip] == mac {
				cands = append(cands, c)
			}
		}
		limit := len(cands)
		if maxPerMAC > 0 && limit > maxPerMAC {
			limit = maxPerMAC
		}
		if partial != nil && limit < len(mMap) {
			partial[mac] = V6NativeIPv6Partial{
				Selected: limit, Conflicts: len(mMap) - len(cands), OverCapacity: len(cands) - limit,
			}
		}
		if limit == 0 {
			continue
		}
		sort.Slice(cands, func(i, j int) bool {
			return ipv6NeighCandidateBetter(cands[i], cands[j])
		})
		ips := make([]net.IP, 0, limit)
		for i := 0; i < limit; i++ {
			ips = append(ips, cands[i].ip)
		}
		out[mac] = ips
	}
	return out
}

// parseIPv6NeighDumpMsgs 纯字节流解析 RTM_NEWNEIGH dump 响应报文:
// 收集全部全局 IPv6 邻居后按状态优先级(REACHABLE > DELAY/PROBE/PERMANENT > STALE)与确认时间排序再截断前 16 条。
func parseIPv6NeighDumpMsgs(b []byte, allowedIfindexes map[int]bool) (map[string][]net.IP, bool, error) {
	allCands := make(map[string]map[string]ipv6NeighCandidate)
	orderCounter := 0
	done, err := parseIPv6NeighDumpChunkCandidates(b, allowedIfindexes, allCands, &orderCounter)
	return rankAndCapIPv6Neighbors(allCands, v6IPv6MaxAddrs), done, err
}

func DumpNativeIPv6Neighbors(allowedIfindexes map[int]bool) (map[string][]net.IP, error) {
	return dumpNativeIPv6NeighborsOS(allowedIfindexes)
}

func v6NeighborsForSelectors(allowed map[int]bool) (map[string][]net.IP, error) {
	if v6DumpIPv6NeighborsFn != nil {
		return v6DumpIPv6NeighborsFn(allowed)
	}
	return DumpNativeIPv6Neighbors(allowed)
}

// 恢复必须在去重和裁剪前看到所有候选。兼容已有的有序地址清单注入点，
// 同一设备的等价地址只计一次，不能把重复行算作超额地址。
func restoreIPv6Candidates(allowed map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
	if v6DumpIPv6NeighborsFn == nil {
		return v6RestoreCandidatesFn(allowed)
	}
	rows, err := v6DumpIPv6NeighborsFn(allowed)
	if err != nil {
		return nil, err
	}
	all := make(map[string]map[string]ipv6NeighCandidate, len(rows))
	for raw, ips := range rows {
		mac := strings.ToLower(strings.TrimSpace(raw))
		if !macRE.MatchString(mac) {
			continue
		}
		if all[mac] == nil {
			all[mac] = make(map[string]ipv6NeighCandidate)
		}
		for _, ip := range ips {
			if !isSubtreeGlobalOrULAIPv6(ip) {
				continue
			}
			key := ip.String()
			if _, ok := all[mac][key]; !ok {
				all[mac][key] = ipv6NeighCandidate{ip: ip, ipStr: key, orderIdx: len(all[mac])}
			}
		}
	}
	return all, nil
}

// NativeSyncIPv6FiltersWithDirV6 在持有 run/v6_sync.lock 互斥锁保护下同步受控设备的 128-bit IPv6 u32 过滤器,
// 并原子更新 run/v6/<mac> 快照防止后续 ./bin/v6_sync.sh 增量分支重复追加相同 u32 规则。
func NativeSyncIPv6FiltersWithDirV6(hncDir string, downIfindexes []int, ifbIfindex int, midByMAC map[string]int, upLimitedMAC map[string]bool) (int, error) {
	return nativeSyncIPv6FiltersCore(hncDir, downIfindexes, ifbIfindex, midByMAC, upLimitedMAC, nil)
}

// NativeSyncIPv6FiltersV6 在所有并管下游接口与上行 ifb0 上原生同步受控设备的 128-bit IPv6 u32 过滤器。
func NativeSyncIPv6FiltersV6(downIfindexes []int, ifbIfindex int, midByMAC map[string]int, upLimitedMAC map[string]bool) (int, error) {
	return nativeSyncIPv6FiltersCore("", downIfindexes, ifbIfindex, midByMAC, upLimitedMAC, nil)
}

// 与 ./bin/v6_sync.sh 的单调时钟一致。可选 ifindex 只在已知设备代次时写入，
// 未包含代次的历史快照仍由脚本结合 HTB 归属和真实过滤器核验。
func writeNativeV6SyncSnapshot(hncDir, iface, mac string, mid int, hasIngress bool, addrs []string, seen int64, indices ...int) error {
	hncDir = strings.TrimSpace(hncDir)
	mac = strings.ToLower(strings.TrimSpace(mac))
	if hncDir == "" || !macRE.MatchString(mac) || mid < 1 || mid > 99 || !isValidHotspotIfaceName(iface) || seen < 0 {
		return errors.New("invalid IPv6 snapshot owner")
	}
	var sb strings.Builder
	ingress := 0
	if hasIngress {
		ingress = 1
	}
	fmt.Fprintf(&sb, "#hnc_v6 iface=%s mark=%d ing=%d", iface, mid, ingress)
	if len(indices) > 0 {
		if len(indices) != 2 || indices[0] <= 0 || hasIngress && indices[1] <= 0 {
			return errors.New("invalid IPv6 snapshot ifindex")
		}
		ifb := 0
		if hasIngress {
			ifb = indices[1]
		}
		fmt.Fprintf(&sb, " ifindex=%d ifbindex=%d", indices[0], ifb)
	}
	sb.WriteByte('\n')
	saved := make(map[string]bool)
	for _, raw := range addrs {
		ip := net.ParseIP(raw)
		if ip == nil || ip.To4() != nil || !ip.IsGlobalUnicast() {
			return fmt.Errorf("invalid IPv6 snapshot address %q", raw)
		}
		if !saved[ip.String()] {
			saved[ip.String()] = true
			fmt.Fprintf(&sb, "%s %d\n", ip.String(), seen)
		}
	}
	snapDir := filepath.Join(hncDir, "run", "v6")
	if err := os.MkdirAll(snapDir, 0700); err != nil {
		return err
	}
	return writeFileAtomicWithPerm(filepath.Join(snapDir, mac), []byte(sb.String()), 0600)
}

func nativeSyncIPv6FiltersCore(hncDir string, downIfindexes []int, ifbIfindex int, midByMAC map[string]int, upLimitedMAC map[string]bool, addresses map[string][]string) (int, error) {
	globalV6Subtrees.v6NeighSyncs.Add(1)
	if len(downIfindexes) == 0 || len(midByMAC) == 0 {
		return 0, nil
	}
	allow := make(map[int]bool, len(downIfindexes))
	for _, idx := range downIfindexes {
		if idx > 0 {
			allow[idx] = true
		}
	}
	if len(allow) != len(downIfindexes) {
		return 0, errors.New("invalid IPv6 downstream set")
	}
	unlock, err := acquireV6SyncLock(hncDir)
	if err != nil {
		return 0, err
	}
	defer unlock()
	if addresses == nil {
		rows, err := v6NeighborsForSelectors(allow)
		if err != nil {
			return 0, err
		}
		addresses = firewallIPv6FromNeighbors(rows)
	}

	fd, err := openRTNetlinkSocket()
	if err != nil {
		return 0, err
	}
	defer closeRTNetlinkSocket(fd)

	primaryIface := ""
	primaryIdx := 0
	if hncDir != "" {
		primaryIface = readHotspotIfaceName(hncDir)
		if primaryIface != "" {
			primaryIdx, _ = v6ResolveIfaceIndexFn(primaryIface)
		}
		if !allow[primaryIdx] {
			ifi, err := net.InterfaceByIndex(downIfindexes[0])
			if err != nil {
				return 0, fmt.Errorf("IPv6 快照接口不可用: %w", err)
			}
			primaryIface, primaryIdx = ifi.Name, ifi.Index
		}
	}
	seenAt := int64(bootUptime() / time.Second)

	totalSynced := 0
	for mac, mid := range midByMAC {
		macKey := strings.ToLower(strings.TrimSpace(mac))
		if mid < 1 || mid > 99 || !macRE.MatchString(macKey) {
			return totalSynced, errors.New("invalid IPv6 filter owner")
		}
		// 空表也要核验，只有这样才能删除已经换绑的旧 u32。转储失败在上游单独返回。
		ips := make([]net.IP, 0, len(addresses[macKey]))
		for _, raw := range addresses[macKey] {
			ips = append(ips, net.ParseIP(raw))
		}
		hasIngress := ifbIfindex > 0 && upLimitedMAC[macKey]
		for _, idx := range downIfindexes {
			count, err := v6SyncOwnedDeviceFn(hncDir, fd, idx, mid, ips, false)
			if err != nil {
				return totalSynced, fmt.Errorf("IPv6 下行 %s/%d: %w", macKey, idx, err)
			}
			totalSynced += count
		}
		if hasIngress {
			if _, err := v6SyncOwnedDeviceFn(hncDir, fd, ifbIfindex, mid, ips, true); err != nil {
				return totalSynced, fmt.Errorf("IPv6 上行 %s: %w", macKey, err)
			}
		}
		if hncDir != "" {
			curIdx, indexErr := v6ResolveIfaceIndexFn(primaryIface)
			if indexErr != nil || curIdx != primaryIdx {
				return totalSynced, errors.New("IPv6 快照接口在同步期间改变")
			}
			if hasIngress {
				if idx, err := v6ResolveIfaceIndexFn("ifb0"); err != nil || idx != ifbIfindex {
					return totalSynced, errors.New("IPv6 上传接口在同步期间改变")
				}
			}
			syncedAddrs := addresses[macKey]
			if err := writeNativeV6SyncSnapshot(hncDir, primaryIface, macKey, mid, hasIngress, syncedAddrs, seenAt, primaryIdx, ifbIfindex); err != nil {
				return totalSynced, fmt.Errorf("IPv6 快照写入失败: %w", err)
			}
		}
	}
	return totalSynced, nil
}

// ── 6. 开机冷启全量原生恢复 NativeFullRestoreV6 (<25ms 替代 18+ 次 shell 拉起) ──

func sendNetlinkBatchBestEffort(fd int, msgs [][]byte) (sent int, hardErr error) {
	return nlSendBatchWithCompatFallback(fd, msgs, true)
}

// CurrentDynamicQoSRatios 从 autorate 与黑匣子实时读取当前 RTT/抖动并平滑计算最新三档比例。
func (s *server) CurrentDynamicQoSRatios() QoSDynamicRatios {
	var jitterMs, deltaRTTMs float64
	if s != nil && s.autorate != nil {
		ar := s.autorate.Snapshot()
		if ar.DeltaRTTMs > 0 {
			deltaRTTMs = ar.DeltaRTTMs
		}
	}
	if bbJitter := globalJitterBlackbox.LatestJitterMs(); bbJitter > jitterMs {
		jitterMs = bbJitter
	}
	ratios, _ := globalV6Subtrees.SmoothStepDynamicQoS(jitterMs, deltaRTTMs)
	return ratios
}

var (
	v6ResolveIfaceIndexFn      = nlIfaceIndexByName
	v6DumpIPv6NeighborsFn      func(map[int]bool) (map[string][]net.IP, error)
	v6RestoreCandidatesFn      = dumpIPv6Candidates
	v6SyncOwnedDeviceFn        = syncOwnedDeviceV6
	v6ResolveRestoreBinFn      = resolveIptablesRestoreBin
	v6RestoreAppQoSFn          = syncNativeAppQoS
	v6AppQoSSyncInFlight       atomic.Bool
	v6UpsertDeviceHTBWithDirFn = func(_ string, ifindex int, classMinor uint16, rateBps, ceilBps uint64, burstBytes, cburstBytes, quantum, markVal, markMask uint32, ipv4 string, isUplink bool) error {
		return nlUpsertDeviceHTB(ifindex, classMinor, rateBps, ceilBps, burstBytes, cburstBytes, quantum, markVal, markMask, ipv4, isUplink)
	}
	v6DumpHTBClassStatsOnSockFn = func(_, _ int) (map[string]HTBClassStat, error) {
		return nil, nil
	}
	v6ClearIngressPoliceFn = func(_, _ string, _ int) error { return nil }
)

// BuildFirewallPayloads 从 rules.json 快照(root)与在线 IPv4 映射(liveIPv4)全量构造设备级
// 双栈 iptables-restore / ip6tables-restore --noflush 载荷(:HNC_MARK - [0:0] 与 :HNC_CTRL - [0:0])。
func BuildFirewallPayloads(hncDir string, root map[string]any, liveIPv4 map[string]string, rejectDropFallback bool) ([]byte, []byte) {
	return buildFirewallPayloadsWithIPv6(hncDir, root, liveIPv4, nil, rejectDropFallback)
}

func buildFirewallPayloadsWithIPv6(hncDir string, root map[string]any, liveIPv4 map[string]string, liveIPv6 map[string][]string, rejectDropFallback bool) ([]byte, []byte) {
	if root == nil && hncDir != "" {
		var err error
		root, err = rulesStore.ReadAll(hncDir)
		if err != nil {
			return nil, nil
		}
	}
	if liveIPv4 == nil && hncDir != "" {
		var err error
		liveIPv4, err = currentFirewallAddresses(hncDir, readHotspotIfaceName(hncDir), "", "")
		if err != nil {
			return nil, nil
		}
	}
	marked, blocked, err := desiredFirewallDevices(hncDir, root, liveIPv4, "", 0, false, false)
	if err != nil {
		return nil, nil
	}
	if liveIPv6 == nil && (len(marked) > 0 || len(blocked) > 0) {
		if iface := readHotspotIfaceName(hncDir); iface != "" {
			if idx, err := v6ResolveIfaceIndexFn(iface); err == nil && idx > 0 {
				if nm, err := v6NeighborsForSelectors(map[int]bool{idx: true}); err == nil {
					liveIPv6 = firewallIPv6FromNeighbors(nm)
				}
			}
		}
	}
	return renderDeviceFirewall(hncDir, marked, blocked, exclusiveFirewallIPv6(liveIPv6), rejectDropFallback)
}

func writeNativeRestoreAppQoSPlan(hncDir, iface string, root map[string]any, liveIPv4 map[string]string) error {
	iface = strings.TrimSpace(iface)
	if hncDir == "" || iface == "" || !ifaceNameOK(iface) {
		return errors.New("invalid QoS directory or interface")
	}
	type qosDev struct {
		mid int
		mac string
		ip  string
	}
	var ds []qosDev
	seenMid := map[int]int{}
	if devs, ok := root["devices"].(map[string]any); ok {
		for rawMAC, rawObj := range devs {
			mac := strings.ToLower(strings.TrimSpace(rawMAC))
			dm, ok := rawObj.(map[string]any)
			if !ok || !macRE.MatchString(mac) || !anyToRuleBool(dm["app_qos"]) || anyToRuleBool(dm["sqm_enabled"]) || dataplan.DelayActive(dm) {
				continue
			}
			mid := anyToRuleInt(dm["mark_id"])
			if mid < 1 || mid > 99 || !appLimitOwnerValid(mac) {
				continue
			}
			seenMid[mid]++
			ip := strings.TrimSpace(liveIPv4[mac])
			if !validStrictIPv4(ip) {
				ip = ""
			}
			ds = append(ds, qosDev{mid: mid, mac: mac, ip: ip})
		}
	}
	unique := ds[:0]
	for _, d := range ds {
		if seenMid[d.mid] == 1 {
			unique = append(unique, d)
		}
	}
	ds = unique
	if len(ds) == 0 {
		// 防止无合法设备时恢复任务误重放旧计划。空计划由脚本清理已有子树。
		return discoverWriteAtomic(filepath.Join(hncDir, "run", "app_qos.plan"), nil)
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i].mid < ds[j].mid })

	var sb strings.Builder
	fmt.Fprintf(&sb, "iface %s\n", iface)
	for _, d := range ds {
		if d.ip != "" {
			fmt.Fprintf(&sb, "dev %d %s %s\n", d.mid, d.mac, d.ip)
		} else {
			fmt.Fprintf(&sb, "dev %d %s\n", d.mid, d.mac)
		}
	}

	sb.WriteString(dataplan.CurrentAppQoSIPLines(filepath.Join(hncDir, "run"), time.Now().Unix()))
	return discoverWriteAtomic(filepath.Join(hncDir, "run", "app_qos.plan"), []byte(sb.String()))
}

// 控制面只在可验证的当前设备上展开 IPv4，避免恢复存档的旧租约。
func (s *server) currentAppQoSIPv4() map[string]string {
	out := make(map[string]string)
	for mac, ips := range s.currentDeviceIPs(time.Now()) {
		for _, ip := range ips {
			if validStrictIPv4(ip) {
				out[mac] = ip
				break
			}
		}
	}
	return out
}

func defaultTriggerAppQoSScript(hncDir string) {
	if hncDir == "" {
		return
	}
	if !v6AppQoSSyncInFlight.CompareAndSwap(false, true) {
		// 在执行中到达的新计划仍要交给看门狗，避免旧脚本返回时覆盖新请求。
		if err := triggerAppLimitApply(hncDir); err != nil {
			auditLog(hncDir, "native", "app_qos_sync", nil, "error", err.Error())
		}
		return
	}
	go func() {
		defer v6AppQoSSyncInFlight.Store(false)
		if err := syncNativeAppQoS(hncDir); err != nil {
			auditLog(hncDir, "native", "app_qos_sync", nil, "error", err.Error())
		}
	}()
}

func syncNativeAppQoS(dir string) error {
	path := filepath.Join(dir, "bin", "apply_app_qos.sh")
	st, err := os.Lstat(path)
	if err == nil {
		if !st.Mode().IsRegular() {
			err = errors.New("invalid app QoS script")
		} else if rc, _ := runBin(dir, "apply_app_qos.sh"); rc != 0 {
			err = fmt.Errorf("apply_app_qos.sh exit %d", rc)
		}
	}
	if err != nil {
		return errors.Join(err, triggerAppLimitApply(dir))
	}
	return nil
}

// 原生 HTB 更新只会保留现有 netem，不会在新接口上创建它。必须释放
// tc_action.lock 后再交给与手动设置相同的脚本，并检查当前规则是否仍属于本设备。
var (
	errDelayReplayDownOnly     = errors.New("仅恢复下行，当前上行队列不可用")
	errDelayReplayUnobservable = errors.New("已下发弱网模拟，内核未提供完整的抖动回读")
	errSQMReplayDownOnly       = errors.New("设备低延迟仅恢复下行")
)

// 仅对明确已下发、能力受限的回执抑制整树重建。错误命令、未知回执或
// 任何其他设备的独立故障仍保留恢复通知，能力变化由新一轮接口探测处理。
func queueReplayNeedsRetry(err error) bool {
	return err != nil && err != errDelayReplayDownOnly && err != errDelayReplayUnobservable && err != errSQMReplayDownOnly
}

// 单口、双向分类器已核验，且本次只能覆盖部分实时地址。保留原始接口
// 代次，避免 TC 锁交接期间沿用另一个热点的快照。
type nativeIPv6Leaf struct {
	ap, ifb, limit int
}

func replayNativeDelay(hncDir string, ifaces []string, mac, ip string, mid int, leaf ...*nativeIPv6Leaf) error {
	dm, ok, err := rulesStore.GetDeviceMap(hncDir, mac)
	if err != nil || !ok || anyToRuleInt(dm["mark_id"]) != mid || mid < 1 || mid > 99 {
		return errors.New("设备标记已变化，请重试")
	}
	target, err := savedDelayTarget(dm)
	if err != nil {
		return err
	}
	if !target.active() {
		return nil
	}
	if len(ifaces) == 0 {
		return errors.New("热点未开启，弱网模拟待恢复")
	}
	change := &delayChange{dir: hncDir, mac: mac, mid: mid, before: dm, old: target, iface: ifaces[0]}
	if len(leaf) == 1 {
		change.restoreIPv6 = leaf[0]
	}
	if res := change.pinState(ifaces[0]); res.Error != "" {
		return errors.New(res.Detail)
	}
	if validStrictIPv4(ip) {
		change.plannedIP = ip
	}
	for _, iface := range ifaces {
		if !isValidHotspotIfaceName(iface) {
			return errors.New("热点接口无效")
		}
		if conflict := delayLeafConflict(hncDir, iface, mac, mid); conflict.Error != "" {
			return errors.New(conflict.Detail)
		}
	}
	// 多个下游共用同一 IFB 类。任一接口缺重定向时需要把前面已下发的
	// 半程 RTT 一并改成全程，避免后一个接口清空上行后前面只剩半程。
	policy := "strict"
	unverified := false
	for i := 0; i < len(ifaces); i++ {
		iface := ifaces[i]
		change.bindPort(iface)
		rc, out := change.runTC("set_delay", strconv.Itoa(target.delay), strconv.Itoa(target.jitter), target.lossString(), policy)
		if rc != 0 {
			return fmt.Errorf("%s: %s", iface, delayTCFailure("netem apply failed", rc, out).Detail)
		}
		mode, verified := delayReceipt(out)
		unverified = unverified || !verified
		switch mode {
		case "full":
			if policy != "strict" {
				return errors.New("多接口弱网回退未生效")
			}
		case "egress_only":
			if policy == "strict" {
				policy = "strict_egress"
				if i > 0 {
					i = -1
				}
			}
		default:
			return fmt.Errorf("%s: 弱网脚本未返回有效的下发方向", iface)
		}
	}
	notifyOffloadLimit(hncDir, mac, true)
	if policy == "strict_egress" {
		return errDelayReplayDownOnly
	}
	if unverified {
		return errDelayReplayUnobservable
	}
	return nil
}

// 复用手动设备 SQM 的实际下发与收据校验。旧版同时配置了弱网时由
// replayNativeDelay 接管叶子，直到 delay_clear 才恢复低延迟配置。
func replayNativeSQM(dir string, ifaces []string, mac, ip string, mid int, leaf ...*nativeIPv6Leaf) error {
	d, r := startDelayChange(dir, mac)
	if d == nil {
		return errors.New(r.Detail)
	}
	if d.mid != mid || mid < 1 || !anyToRuleBool(d.before["sqm_enabled"]) || d.old.active() {
		return errors.New("设备队列策略已变化，请重试")
	}
	if len(ifaces) == 0 {
		return errors.New("热点未开启，设备低延迟待恢复")
	}
	d.iface = ifaces[0]
	if len(leaf) == 1 {
		d.restoreIPv6 = leaf[0]
	}
	if res := d.pinState(ifaces[0]); res.Error != "" {
		return errors.New(res.Detail)
	}
	if validStrictIPv4(ip) {
		d.plannedIP = ip
	}
	partial := false
	for _, iface := range ifaces {
		if !isValidHotspotIfaceName(iface) || delayLeafConflict(dir, iface, mac, mid).Error != "" {
			return errors.New("热点接口无效或单应用策略占用队列")
		}
		d.bindPort(iface)
		resp := d.applySQM(true)
		if !resp.OK {
			return fmt.Errorf("%s: %s", iface, resp.Detail)
		}
		partial = partial || resp.Status == actionStatusPartial
	}
	notifyOffloadLimit(dir, mac, true)
	if partial {
		return errSQMReplayDownOnly
	}
	return nil
}

// NativeFullRestoreV6 执行全量 Go 原生数据面冷启/热恢复:
//   - 多下游接口自动发现 + HTB 根队列 + 1:fffe 2.5Gbps 局域网互传直通类;
//   - 全量设备下行/上行 HTB 限速类 + 双栈 HNC_MARK / HNC_CTRL 原子提交;
//   - 单应用限速 1:9001+ 二级子树 + 双栈 CONNMARK / QUIC 降级规则;
//   - 三档动态延迟联动应用 QoS 1:a0XX 二级子树;
//   - 原生 IPv6 邻居探测与 128-bit u32 过滤器同步。
func (s *server) NativeFullRestoreV6() (rep V6NativeRestoreReport, retErr error) {
	t0 := time.Now()
	globalV6Subtrees.fullRestores.Add(1)
	rep = V6NativeRestoreReport{
		RestoredAtMs: t0.UnixMilli(),
		QoSRatios:    s.CurrentDynamicQoSRatios(),
	}
	if s == nil || s.hncDir == "" {
		return rep, errors.New("NativeFullRestoreV6: nil server or empty hncDir")
	}

	// 包括锁冲突与输入缺失的早退也必须替换上一次「成功」摘要。
	defer func() {
		// 这是最后执行的收尾。只在不存在其它错误时报告无需整树重试的覆盖缺口。
		if retErr == nil && len(rep.IPv6Partial) != 0 {
			retErr = errNativeIPv6Partial
		}
		rep.Complete = retErr == nil
		if retErr != nil {
			// VPN 警告可能已经存在，仍要保留其后发生的独立错误。
			reported := strings.Join(rep.Warnings, "\n")
			for _, line := range strings.Split(retErr.Error(), "\n") {
				if line != "" && !strings.Contains(reported, line) {
					rep.Warnings = append(rep.Warnings, line)
				}
			}
		}
		rep.DurationMs = math.Round(float64(time.Since(t0).Microseconds())/10.0) / 100.0
		globalV6Subtrees.mu.Lock()
		globalV6Subtrees.lastRestore = rep
		globalV6Subtrees.mu.Unlock()

		// 落盘轻量运行态摘要供诊断页查阅
		if b, mErr := json.Marshal(rep); mErr == nil {
			_ = os.MkdirAll(filepath.Join(s.hncDir, "run"), 0o755)
			_ = discoverWriteAtomic(filepath.Join(s.hncDir, "run", "v6_native_restore.json"), append(b, '\n'))
		}

	}()

	// 持 TC 锁时不调用 actor。动态策略在所有设备的根恢复后统一核验和重放。
	lease, lockErr := acquireNativeDataplaneLease(s.hncDir, "v6_full_restore")
	if lockErr != nil {
		return rep, lockErr
	}
	unlock := lease.release
	locked := true
	defer func() {
		if locked {
			unlock()
		}
	}()

	// 只统计各接口均已核验的设备。全局错误使整轮结果不可核实，单设备错误只影响该设备。
	var deviceErr error
	failed := make(map[string]bool)
	deviceFailure := func(mac string, err error) {
		if err == nil {
			return
		}
		failed[mac] = true
		if mac != "" {
			err = fmt.Errorf("%s: %w", mac, err)
		}
		rep.Warnings = append(rep.Warnings, err.Error())
		if deviceErr == nil {
			deviceErr = err
		}
	}
	// 1. 先校验配置、地址与设备策略。接口协调可能实际写入 LAN/VPN 规则。
	root, appFile, appMACs, err := readRestoreInputs(s.hncDir)
	if err != nil {
		return rep, errors.Join(err, markLimitRepair(s.hncDir))
	}
	liveIPv4, err := currentFirewallAddresses(s.hncDir, readHotspotIfaceName(s.hncDir), "", "")
	if err != nil {
		return rep, errors.Join(err, markLimitRepair(s.hncDir))
	}

	type devRestoreSpec struct {
		mac         string
		ipv4        string
		mid         int
		dnBps       uint64
		upBps       uint64
		hasDelay    bool
		hasSQM      bool
		appQoSOn    bool
		pendingSync bool
	}
	var devSpecs []devRestoreSpec
	midByMAC := make(map[string]int)
	upLimitedMAC := make(map[string]bool)
	var upInactiveMids []int
	seenUpInactiveMid := make(map[int]bool)
	seenDeviceMid := make(map[int]string)

	if devs, ok := root["devices"].(map[string]any); ok {
		for rawMAC, rawObj := range devs {
			mac := strings.ToLower(strings.TrimSpace(rawMAC))
			dm, ok := rawObj.(map[string]any)
			if !ok || !macRE.MatchString(mac) {
				continue
			}
			mid := anyToRuleInt(dm["mark_id"])
			if mid < 1 || mid > 99 {
				if anyToRuleBool(dm["limit_enabled"]) || anyToRuleBool(dm["app_qos"]) || anyToRuleBool(dm["sqm_enabled"]) || deviceHasDelayOwner(dm) {
					deviceFailure("", fmt.Errorf("设备 %s 的 mark_id 无效", mac))
				}
				continue
			}
			if prior, ok := seenDeviceMid[mid]; ok && prior != mac {
				deviceFailure("", fmt.Errorf("设备 %s 与 %s 的 mark_id 重复", mac, prior))
				continue
			}
			seenDeviceMid[mid] = mac
			ip := liveIPv4[mac]
			var dnBps, upBps uint64
			if (anyToRuleBool(dm["limit_enabled"]) || legacyDeviceLimit(dm)) && !anyToRuleBool(dm["limit_pending_sync"]) {
				var de, ue error
				dnBps, de = mbpsStrToBytesPerSec(anyToRuleString(dm["down_mbps"]))
				upBps, ue = mbpsStrToBytesPerSec(anyToRuleString(dm["up_mbps"]))
				if de != nil || ue != nil {
					deviceFailure("", fmt.Errorf("设备 %s 的限速配置无效", mac))
					continue
				}
			}
			hasDelay := deviceHasDelayOwner(dm)
			hasSQM := anyToRuleBool(dm["sqm_enabled"]) && !hasDelay
			appQoS := anyToRuleBool(dm["app_qos"]) && !hasDelay
			hasAppLim := appMACs[mac]
			if hasAppLim && (hasDelay || hasSQM) {
				deviceFailure("", fmt.Errorf("设备 %s 的应用限速与独占队列冲突", mac))
				continue
			}
			if upBps == 0 && !seenUpInactiveMid[mid] {
				seenUpInactiveMid[mid] = true
				upInactiveMids = append(upInactiveMids, mid)
			}
			if dnBps == 0 && upBps == 0 && !appQoS && !hasAppLim && !hasDelay && !hasSQM {
				continue
			}
			midByMAC[mac] = mid
			if upBps > 0 || hasDelay || hasSQM {
				upLimitedMAC[mac] = true
			}
			devSpecs = append(devSpecs, devRestoreSpec{
				mac:         mac,
				ipv4:        ip,
				mid:         mid,
				dnBps:       dnBps,
				upBps:       upBps,
				hasDelay:    hasDelay,
				hasSQM:      hasSQM,
				appQoSOn:    appQoS,
				pendingSync: anyToRuleBool(dm["limit_pending_sync"]),
			})
		}
	}
	sort.Ints(upInactiveMids)
	sort.Slice(devSpecs, func(i, j int) bool { return devSpecs[i].mac < devSpecs[j].mac })

	if deviceErr != nil {
		return rep, errors.Join(deviceErr, markLimitRepair(s.hncDir))
	}
	// 配置错误在拓扑变更前拒绝。原生匹配和防火墙最多共同保证 16 个，
	// 更小的显式上限必须同时约束原生过滤器和随后交给脚本的已确认子集。
	v6Limit := v6IPv6MaxAddrs
	if raw := os.Getenv("HNC_V6_MAX_ADDRS"); raw != "" && ipv6StackStateFn() != fwStackDisabled {
		n, err := strconv.ParseUint(raw, 10, 16)
		if err != nil || n < 1 || n > 256 {
			return rep, errors.New("IPv6 地址上限无效")
		}
		v6Limit = min(int(n), v6Limit)
	}
	// 2. 独立的 VPN 失败不应阻断限速恢复，但整轮仍须报告部分失败。
	miSnap, miErr := v6ReconcileRestoreFn(s)
	if miErr != nil {
		if !errors.Is(miErr, errTun0Partial) {
			return rep, errors.Join(miErr, markLimitRepair(s.hncDir))
		}
		rep.Warnings = append(rep.Warnings, miErr.Error())
		defer func() { retErr = errors.Join(retErr, miErr) }()
	}
	var downIfindexes []int
	seenTargets := make(map[int]bool)
	for _, ds := range miSnap.ManagedDownstreams {
		if !ds.ShapeEnabled {
			continue
		}
		if !isValidHotspotIfaceName(ds.Name) || ds.Ifindex <= 0 || seenTargets[ds.Ifindex] || !limitRootLive(s.hncDir, ds.Name, ds.Ifindex) {
			return rep, errors.Join(fmt.Errorf("恢复前无法核验接口或 HNC 队列归属: %s (%d)", ds.Name, ds.Ifindex), markLimitRepair(s.hncDir))
		}
		seenTargets[ds.Ifindex] = true
		rep.DownstreamIfaces = append(rep.DownstreamIfaces, ds.Name)
		downIfindexes = append(downIfindexes, ds.Ifindex)
	}
	ifbIdx, _ := v6ResolveIfaceIndexFn("ifb0")
	if ifbIdx > 0 && !limitRootLive(s.hncDir, "ifb0", ifbIdx) {
		return rep, errors.Join(errors.New("ifb0 非 HNC 所有，停止写入"), markLimitRepair(s.hncDir))
	}

	byDevAsg := make(map[int][]V6AppLimitSlotAssignment)
	var families []fwRestoreFamily
	type pendingUplinkPoliceFallback struct {
		iface  string
		mid    int
		ipv4   string
		mac    string
		upKbit uint64
		idx    int
		upBps  uint64
	}
	var pendingPoliceFallbacks []pendingUplinkPoliceFallback

	// 3. 若处于原生数据面环境且存在活跃下游口, 下发全部 HTB 设备类、二级子树与双栈防火墙, 并拆除已清空的旧类与旧链
	if useNativeDataplane(s.hncDir) && len(downIfindexes) > 0 {
		qos := resolveTCQoS(s.hncDir, root, nil)
		scaleByIndex := make(map[int]int, len(downIfindexes))
		for i, idx := range downIfindexes {
			scaleByIndex[idx] = qos.downScale(s.hncDir, rep.DownstreamIfaces[i], idx, nil)
		}
		allowIfidx := make(map[int]bool, len(downIfindexes))
		for _, idx := range downIfindexes {
			if idx > 0 {
				allowIfidx[idx] = true
			}
		}
		var neighByMAC map[string][]net.IP
		var partial map[string]V6NativeIPv6Partial
		needV6, whyV6 := restoreRequiresIPv6(rep.DownstreamIfaces)
		rep.IPv6Skipped = whyV6
		if needV6 {
			candidates, nErr := restoreIPv6Candidates(allowIfidx)
			if nErr != nil {
				return rep, errors.Join(fmt.Errorf("IPv6 邻居清单不可用: %w", nErr), markLimitRepair(s.hncDir))
			}
			partial = make(map[string]V6NativeIPv6Partial)
			neighByMAC = selectIPv6Neighbors(candidates, v6IPv6MaxAddrs, partial)
		}
		devIPv6ByMAC := firewallIPv6FromNeighbors(neighByMAC)
		// HNC_V6_MAX_ADDRS 只约束设备 TC 分类器。黑名单和防火墙继续
		// 使用原来的地址范围，并与 TC 共享同一份归属和优先级证据。
		tcIPv6 := make(map[string][]string, len(devSpecs))
		for _, ds := range devSpecs {
			ips := devIPv6ByMAC[ds.mac]
			reason := partial[ds.mac]
			if len(ips) > v6Limit {
				reason.OverCapacity += len(ips) - v6Limit
				ips = ips[:v6Limit]
			}
			tcIPv6[ds.mac] = ips
			if reason.Conflicts == 0 && reason.OverCapacity == 0 {
				continue
			}
			if rep.IPv6Partial == nil {
				rep.IPv6Partial = make(map[string]V6NativeIPv6Partial)
			}
			reason.MarkID, reason.Selected = ds.mid, len(ips)
			rep.IPv6Partial[ds.mac] = reason
			rep.Warnings = append(rep.Warnings, fmt.Sprintf("设备 %s IPv6 已选 %d 个地址，归属冲突 %d 个，超过上限 %d 个",
				ds.mac, reason.Selected, reason.Conflicts, reason.OverCapacity))
		}

		// 先完成两族预检，再提交设备和应用链。每次提交都要满足 mangle 和 filter，
		// 清理、重挂和统计挂点操作结束后再次整表读回。
		assignments, pending, aErr := s.restoreActiveAppLimits(appFile, midByMAC, liveIPv4, devIPv6ByMAC)
		if aErr != nil {
			return rep, errors.Join(aErr, markLimitRepair(s.hncDir))
		}
		rep.AppLimitPending = pending
		for _, a := range assignments {
			byDevAsg[a.Mid] = append(byDevAsg[a.Mid], a)
		}
		var app4, app6 []byte
		if len(assignments) > 0 {
			app4, app6 = BuildAppLimitFirewallPayloads(assignments, liveIPv4, devIPv6ByMAC)
		}
		dev4, dev6 := buildFirewallPayloadsWithIPv6(s.hncDir, root, liveIPv4, devIPv6ByMAC, false)
		families, err = prepareFirewallFamilies(dev4, dev6, app4, app6, needV6)
		if err != nil {
			return rep, errors.Join(err, markLimitRepair(s.hncDir))
		}
		appTargets, err := beginNativeAppTargets(s.hncDir, rep.DownstreamIfaces, downIfindexes, len(appMACs) > 0)
		if err != nil {
			return rep, errors.Join(err, markLimitRepair(s.hncDir))
		}
		appIPv6, err := beginNativeAppIPv6(s.hncDir, families, lease.current)
		if err != nil {
			return rep, errors.Join(err, markLimitRepair(s.hncDir), triggerAppLimitApply(s.hncDir))
		}
		if appIPv6.marker != nil {
			// 设备重放和应用专项清理是两个独立入口。即使没有设备规则，
			// 应用脚本仍须在恢复失败时获得可消费的重试通知。
			defer func() {
				if !rep.FirewallUpdated {
					retErr = errors.Join(retErr, triggerAppLimitApply(s.hncDir))
				}
			}()
		}
		for _, f := range families {
			if f.current == nil {
				f.current = lease.current
			}
			if err := f.apply(); err != nil {
				return rep, errors.Join(err, markLimitRepair(s.hncDir))
			}
		}
		for _, ds := range devSpecs {
			if validStrictIPv4(ds.ipv4) {
				ensureNativeIPv4StatsRule(families[0].bin, ds.ipv4)
			}
		}
		for _, f := range families {
			if err := f.verify(); err != nil {
				return rep, errors.Join(err, markLimitRepair(s.hncDir))
			}
		}
		if err := appIPv6.finish(); err != nil {
			return rep, errors.Join(err, markLimitRepair(s.hncDir))
		}
		rep.FirewallUpdated = true

		// 离线预设只能在单设备事务核实在线身份、双向分类及速率后提交。
		// 全量重放不会预先删除 limit_pending_sync，也不会将待同步设备计为成功。
		activeDownMinors := make(map[uint16]bool)
		activeUpMinors := make(map[uint16]bool)
		wantChild := make(map[uint16]uint16)
		for _, ds := range devSpecs {
			minor, _ := htbClassMinorForMid(ds.mid)
			activeDownMinors[minor] = true
			if ds.upBps > 0 || ds.hasDelay || ds.hasSQM {
				activeUpMinors[minor] = true
			}
			for _, asg := range byDevAsg[ds.mid] {
				wantChild[asg.ClassMinor] = minor
			}
			if ds.appQoSOn {
				for tier := 1; tier <= 3; tier++ {
					child, _ := appQoSChildMinor(ds.mid, tier)
					wantChild[child] = minor
				}
			} else if len(byDevAsg[ds.mid]) > 0 {
				wantChild[v6AppLimitDefBase+uint16(ds.mid)] = minor
			}
		}

		fd, sErr := openRTNetlinkSocket()
		if sErr != nil {
			deviceFailure("", sErr)
		} else {
			defer closeRTNetlinkSocket(fd)
			tick := readPschedTickInUsec()
			aqmMode := readTCLeafAQMMode(s.hncDir)

			for i, idx := range downIfindexes {
				if failed[""] {
					break
				}
				sent, err := v6CleanupOwnedHTBFn(s.hncDir, rep.DownstreamIfaces[i], fd, idx, false, activeDownMinors, wantChild)
				rep.NetlinkMessages += sent
				deviceFailure("", err)
			}
			if ifbIdx > 0 && !failed[""] {
				sent, err := v6CleanupOwnedHTBFn(s.hncDir, "ifb0", fd, ifbIdx, true, activeUpMinors, nil)
				rep.NetlinkMessages += sent
				deviceFailure("", err)
			}
			clearPolice := func(iface string, mid int) error {
				if err := v6ClearIngressPoliceFn(s.hncDir, iface, mid); err != nil {
					return err
				}
				return checkDevicePolice(s.hncDir, iface, "", "", mid, 0)
			}
			for _, downName := range rep.DownstreamIfaces {
				if failed[""] {
					break
				}
				for _, mid := range upInactiveMids {
					if err := clearPolice(downName, mid); err != nil {
						deviceFailure("", fmt.Errorf("清理 %s/%d 残留 police: %w", downName, mid, err))
					}
				}
			}

			for _, ds := range devSpecs {
				if failed[""] {
					break
				}
				minor, mErr := htbClassMinorForMid(ds.mid)
				if mErr != nil {
					deviceFailure(ds.mac, mErr)
					continue
				}
				markVal, markMask := readDeviceMarkSpec(s.hncDir, ds.mid)
				needV6 := len(tcIPv6[ds.mac]) != 0
				for i, idx := range downIfindexes {
					name := rep.DownstreamIfaces[i]
					effDn := scaledDownBps(ds.dnBps, scaleByIndex[idx])
					burst := qos.burst(effDn)
					if effDn == 0 {
						effDn = DefaultHTBRootRateBps
					}
					if err := v6UpsertDeviceHTBWithDirFn(s.hncDir, idx, minor, effDn, effDn, burst, burst, 0, markVal, markMask, ds.ipv4, false); err != nil {
						deviceFailure(ds.mac, fmt.Errorf("%s 下行: %w", name, err))
						continue
					}
					// 同一设备的应用限速和三档共用预算，必须在持锁的同一份
					// 父类读回上合并计划，不能先写满额应用再追加整份三档。
					apps := byDevAsg[ds.mid]
					var batch [][]byte
					var buildErr error
					if len(apps) > 0 {
						batch, buildErr = buildAppLimitSubtreeNetlinkBatchWithAQM(idx, ds.mid, effDn, effDn, markVal, markMask, apps, ds.appQoSOn, tick, aqmMode)
					}
					if buildErr == nil && ds.appQoSOn {
						var tiers [][]byte
						tiers, buildErr = BuildAppQoSSubtreeNetlinkBatch(idx, ds.mid, effDn, effDn, markVal, markMask, rep.QoSRatios, tick)
						batch = append(batch, tiers...)
					}
					if buildErr != nil {
						deviceFailure(ds.mac, buildErr)
						continue
					}
					if len(batch) > 0 {
						sent, applyErr := restoreOwnedSubtree(s.hncDir, name, fd, idx, ds.mid, needV6, batch)
						rep.NetlinkMessages += sent
						if applyErr != nil {
							deviceFailure(ds.mac, applyErr)
							continue
						}
						if len(apps) > 0 {
							globalV6Subtrees.appLimitApplies.Add(1)
						}
						if ds.appQoSOn {
							globalV6Subtrees.appQoSApplies.Add(1)
						}
					}
				}
				if failed[ds.mac] {
					continue
				}
				if ifbIdx > 0 && (ds.upBps > 0 || ds.hasDelay || ds.hasSQM) {
					effUp := ds.upBps
					if effUp == 0 {
						effUp = DefaultHTBRootRateBps
					}
					for _, idx := range downIfindexes {
						deviceFailure(ds.mac, limitIFBReady(idx, ifbIdx, needV6))
					}
					if failed[ds.mac] {
						continue
					}
					burst := qos.burst(ds.upBps)
					deviceFailure(ds.mac, v6UpsertDeviceHTBWithDirFn(s.hncDir, ifbIdx, minor, effUp, effUp, burst, burst, 0, markVal, markMask, ds.ipv4, true))
					if !failed[ds.mac] && ds.upBps > 0 {
						for _, name := range rep.DownstreamIfaces {
							deviceFailure(ds.mac, clearPolice(name, ds.mid))
						}
					}
				} else if ds.upBps > 0 {
					for i, name := range rep.DownstreamIfaces {
						err := applyNativeIngressPolice(s.hncDir, name, ds.mid, ds.mac, ds.ipv4, ds.upBps, markVal, markMask)
						if err == nil {
							err = checkDevicePolice(s.hncDir, name, ds.mac, ds.ipv4, ds.mid, ds.upBps)
						}
						if errors.Is(err, errLimitPolicePreflight) {
							if info, e := os.Stat(filepath.Join(s.hncDir, "bin", "tc_manager.sh")); e == nil && info.Mode().IsRegular() {
								pendingPoliceFallbacks = append(pendingPoliceFallbacks, pendingUplinkPoliceFallback{
									iface: name, idx: downIfindexes[i], mac: ds.mac, mid: ds.mid, ipv4: ds.ipv4, upBps: ds.upBps, upKbit: max(uint64(64), ds.upBps/125),
								})
								continue
							}
						}
						deviceFailure(ds.mac, err)
					}
				}
			}
			// 每个接口只批量读回一次设备类。ACK 成功不能替代核对实际父级和 ceil。
			checkTree := func(idx int, up bool) {
				current, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
				if err != nil {
					deviceFailure("", err)
					return
				}
				if _, ok := current["1:1"]; !ok {
					deviceFailure("", errors.New("恢复后未找到 HTB 根类"))
					return
				}
				for _, ds := range devSpecs {
					minor, _ := htbClassMinorForMid(ds.mid)
					id := fmt.Sprintf("1:%x", minor)
					rate := scaledDownBps(ds.dnBps, scaleByIndex[idx])
					if up {
						rate = ds.upBps
					}
					stat, ok := current[id]
					if up && rate == 0 && !ds.hasDelay && !ds.hasSQM {
						if ok {
							deviceFailure(ds.mac, fmt.Errorf("上行类 %s 残留", id))
						}
						continue
					}
					if rate == 0 {
						rate = DefaultHTBRootRateBps
					}
					if !ok || stat.ParentRaw != rtnlHtbRootCls || !limitRateMatch(stat.CeilBps, rate) {
						deviceFailure(ds.mac, fmt.Errorf("ifindex=%d %s 设备类速率或父级读回不一致", idx, id))
					}
				}
			}
			if !failed[""] {
				for _, idx := range downIfindexes {
					checkTree(idx, false)
				}
				if ifbIdx > 0 {
					checkTree(ifbIdx, true)
				}
			}

		}

		if deviceErr == nil {
			err := appTargets.finish(s.hncDir, len(appMACs) > 0, assignments, wantChild, liveIPv4)
			if errors.Is(err, errAppTargetsRetiring) {
				// 已登记应用专项清理，不触发整轮 TC 重放，也不报告完全成功。
				defer func() { retErr = errors.Join(retErr, errAppTargetsRetiring) }()
			} else {
				deviceFailure("", err)
			}
		}
		// 全部邻居确认后才可写已同步快照，避免失败后脚本误判为无需重试。
		if !failed[""] && needV6 {
			for mac := range failed {
				delete(midByMAC, mac)
			}
			synced, nErr := nativeSyncIPv6FiltersCore(s.hncDir, downIfindexes, ifbIdx, midByMAC, upLimitedMAC, tcIPv6)
			rep.IPv6AddrsSynced = synced
			deviceFailure("", nErr)
		}
		// 同一热点切回纯 IPv4 时不再同步 IPv6 分类器，但仍要清除旧的容量告警。
		// 探测未知时仍走邻居核验，读取或恢复失败时保留原记录。
		if deviceErr == nil && len(downIfindexes) == 1 {
			deviceFailure("", syncNativeIPv6Capacity(s.hncDir, rep.DownstreamIfaces[0], downIfindexes[0], rep.IPv6Partial, lease.current))
		}
	} else {
		deviceFailure("", errors.New("无可用的原生下游整形接口"))
	}

	locked = false
	unlock()

	var delayErr error
	var retryQueue bool
	if useNativeDataplane(s.hncDir) {
		for _, ds := range devSpecs {
			if failed[""] || failed[ds.mac] {
				continue
			}
			var leaf *nativeIPv6Leaf
			if coverage, ok := rep.IPv6Partial[ds.mac]; ok && len(downIfindexes) == 1 && ifbIdx > 0 &&
				(coverage.Selected > 0 || validStrictIPv4(ds.ipv4)) {
				leaf = &nativeIPv6Leaf{ap: downIfindexes[0], ifb: ifbIdx, limit: v6Limit}
			}
			var err error
			switch {
			case ds.hasDelay:
				err = replayNativeDelay(s.hncDir, rep.DownstreamIfaces, ds.mac, ds.ipv4, ds.mid, leaf)
			case ds.hasSQM:
				err = replayNativeSQM(s.hncDir, rep.DownstreamIfaces, ds.mac, ds.ipv4, ds.mid, leaf)
			}
			if err != nil {
				retryQueue = retryQueue || queueReplayNeedsRetry(err)
				failed[ds.mac] = true
				msg := fmt.Sprintf("设备队列未完整恢复 (%s): %v", ds.mac, err)
				rep.Warnings = append(rep.Warnings, msg)
				if delayErr == nil {
					delayErr = errors.New(msg)
				}
			}
		}
	}
	for _, pf := range pendingPoliceFallbacks {
		if failed[""] || failed[pf.mac] {
			continue
		}
		dm, ok, err := rulesStore.GetDeviceMap(s.hncDir, pf.mac)
		rate, re := mbpsStrToBytesPerSec(anyToRuleString(dm["up_mbps"]))
		if err != nil || !ok || re != nil || !anyToRuleBool(dm["limit_enabled"]) || rate != pf.upBps ||
			anyToRuleInt(dm["mark_id"]) != pf.mid || !limitRootLive(s.hncDir, pf.iface, pf.idx) {
			deviceFailure(pf.mac, errors.New("兼容路径启动前设备或接口已改变"))
			continue
		}
		rc, _ := runBin(s.hncDir, "tc_manager.sh", "set_uplink_police", pf.iface, strconv.Itoa(pf.mid), pf.ipv4, strconv.FormatUint(pf.upKbit, 10)+"kbit", pf.mac)
		if rc != 0 {
			deviceFailure(pf.mac, fmt.Errorf("set_uplink_police (%s): exit %d", pf.iface, rc))
			continue
		}
		deviceFailure(pf.mac, checkDevicePolice(s.hncDir, pf.iface, pf.mac, pf.ipv4, pf.mid, pf.upBps))
	}

	// 重建 tc 树后立即重放 RootShaperArbiter 当前仲裁生效上限, 防止设备规则刷新冲掉温控/5G 自适应/静态总限速
	primaryIface := ""
	if len(rep.DownstreamIfaces) > 0 {
		primaryIface = rep.DownstreamIfaces[0]
	}
	// HNC-07: 统一恢复收尾 —— 重放动态带宽仲裁结果 + 按依赖重放 Express + 读回核验, 传播每一步错误。
	var primaryIdx int
	if len(downIfindexes) > 0 {
		primaryIdx = downIfindexes[0]
	}
	fin := finishRestoreNow(s, primaryIface, primaryIdx, false)
	if fin.onlyExpressDownstream() {
		// 单独的上行能力限制不改变已核实的限速结果，也不安排整树反复重建。
		defer func() { retErr = errors.Join(retErr, errExpressDownOnly) }()
	} else if !fin.OK {
		deviceFailure("", errors.New("restore finalize: "+fin.Detail))
	}
	if deviceErr != nil || retryQueue {
		if err := markLimitRepair(s.hncDir); err != nil {
			deviceFailure("", fmt.Errorf("无法登记恢复重试: %w", err))
		}
	}
	for _, ds := range devSpecs {
		if failed[""] || failed[ds.mac] || ds.pendingSync {
			continue
		}
		if _, partial := rep.IPv6Partial[ds.mac]; !partial {
			rep.DevicesRestored++
		}
		rep.AppLimitClasses += len(byDevAsg[ds.mid])
		if ds.appQoSOn {
			rep.AppQoSDevices++
		}
	}

	if rep.AppQoSDevices > 0 && !failed[""] {
		if err := writeNativeRestoreAppQoSPlan(s.hncDir, primaryIface, root, s.currentAppQoSIPv4()); err != nil {
			deviceFailure("", errors.Join(fmt.Errorf("app QoS plan: %w", err), triggerAppLimitApply(s.hncDir)))
		} else if err := v6RestoreAppQoSFn(s.hncDir); err != nil {
			deviceFailure("", fmt.Errorf("app QoS sync: %w", err))
		}
		if failed[""] {
			rep.DevicesRestored, rep.AppLimitClasses, rep.AppQoSDevices = 0, 0, 0
			deviceFailure("", markLimitRepair(s.hncDir))
		}
	}

	return rep, errors.Join(deviceErr, delayErr)
}

func restoreRequiresIPv6(ifaces []string) (bool, string) {
	if ipv6StackStateFn() == fwStackDisabled {
		return false, "ipv6 stack disabled"
	}
	for _, name := range ifaces {
		if has, known := ifaceHasIPv6AddrFn(name); !known || has {
			return true, ""
		}
	}
	if len(ifaces) == 0 {
		return true, ""
	}
	return false, "no IPv6 address on downstreams"
}

func isReservedRootHTBMinor(minor uint16) bool {
	switch minor {
	case 0, 0x0001, v6ExpressClassMinor, v6LeashClassMinor, rtnlDefMinor, v6LANFastlaneMinor:
		return true
	default:
		return false
	}
}

func buildEmptyAppLimitFirewallPayloads() ([]byte, []byte) {
	const empty = "*mangle\n:HNC_APP_LIMIT_UP - [0:0]\n:HNC_APP_LIMIT_DOWN - [0:0]\nCOMMIT\n*filter\n:HNC_QUIC_APPLIM - [0:0]\nCOMMIT\n"
	return []byte(empty), []byte(empty)
}

func runSubtreeIptCmd(iptBin string, args ...string) (string, error) {
	return runIptWithWaitFallback(iptBin, args...)
}

func findIptFirstChainRuleLine(listOut, saveOut, target string) int {
	for _, rawLn := range strings.Split(listOut, "\n") {
		fs := strings.Fields(strings.TrimSpace(rawLn))
		if len(fs) < 2 {
			continue
		}
		n, err := strconv.Atoi(fs[0])
		if err != nil || n <= 0 {
			continue
		}
		if fs[1] == target {
			return n
		}
	}
	if strings.TrimSpace(saveOut) == "" {
		return 0
	}
	ruleIdx := 0
	for _, rawLn := range strings.Split(saveOut, "\n") {
		fs := strings.Fields(strings.TrimSpace(rawLn))
		if len(fs) < 4 || fs[0] != "-A" {
			continue
		}
		ruleIdx++
		for i := 2; i+1 < len(fs); i++ {
			if (fs[i] == "-j" || fs[i] == "-g") && fs[i+1] == target {
				return ruleIdx
			}
		}
	}
	return 0
}

func (s *server) apiV6NativeSubtreesGet(w http.ResponseWriter, _ *http.Request) {
	ratios := s.CurrentDynamicQoSRatios()
	globalV6Subtrees.mu.RLock()
	lastRestore := globalV6Subtrees.lastRestore
	globalV6Subtrees.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"qos_ratios":   ratios,
		"last_restore": lastRestore,
		"counters": map[string]uint64{
			"app_limit_applies": globalV6Subtrees.appLimitApplies.Load(),
			"app_qos_applies":   globalV6Subtrees.appQoSApplies.Load(),
			"dynamic_tunes":     globalV6Subtrees.dynamicTunes.Load(),
			"full_restores":     globalV6Subtrees.fullRestores.Load(),
			"v6_neigh_syncs":    globalV6Subtrees.v6NeighSyncs.Load(),
		},
	})
}

func (s *server) apiV6NativeSubtreesPost(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action     string  `json:"action"`
		JitterMs   float64 `json:"jitter_ms"`
		DeltaRTTMs float64 `json:"delta_rtt_ms"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "invalid json"})
		return
	}
	switch strings.TrimSpace(req.Action) {
	case "full_restore", "":
		if !s.lockRepairForHTTP(w, r) {
			return
		}
		rep, err := func() (V6NativeRestoreReport, error) {
			defer s.actionMu.Unlock()
			defer s.manualRepair.Store(false)
			return s.NativeFullRestoreV6()
		}()
		if err == errNativeIPv6Partial {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "status": actionStatusPartial, "detail": err.Error(), "error": err.Error(), "report": rep, "dynamic_qos": rep.QoSRatios})
			return
		}
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error(), "report": rep, "dynamic_qos": rep.QoSRatios})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "report": rep, "dynamic_qos": rep.QoSRatios})
	case "tune_qos":
		ratios, changed := globalV6Subtrees.SmoothStepDynamicQoS(req.JitterMs, req.DeltaRTTMs)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "changed": changed, "qos_ratios": ratios})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "unknown action"})
	}
}
