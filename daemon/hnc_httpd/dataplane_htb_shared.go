package main

import (
	"fmt"
	"strconv"
	"strings"
)

// HTB 允许子类直接消费自己的保底额度，超过 rate 才向父类借用。
// 99 个设备、默认类与两条专用队列合计保底 52.224 kbit/s，剩余额度留给应用子树。
// 保证速率使用字节/秒，ceil、上限桶、队列优先级及叶队列仍分开设置。
const (
	htbSharedRate  = uint64(64)
	htbSharedBurst = uint32(1600)
)

// 仅从同一接口的默认类识别共享状态。1 Gbit/s 既可为显式目标，也可为复位值。
func htbSharedDefault(def HTBClassStat) bool {
	return def.RateBps == htbSharedRate && def.RateBps < def.CeilBps
}

func htbExpressGuarantee(ceil uint64) uint64 {
	return min(ceil, max(ceil/4, uint64(2_500_000)))
}

// 只处理 buildTier3… 生成的固定 class 行，保留现有 cburst、prio 和 quantum。
// 不经过 shell；同一批的过滤器和叶子命令原样传递。
func sharedSpecialClassLine(line string) string {
	fields := strings.Fields(line)
	if len(fields) < 13 || fields[0] != "class" || fields[6] != "classid" || fields[8] != "htb" ||
		(fields[7] != "1:8010" && fields[7] != "1:9990" && fields[7] != "1:9999") {
		return line
	}
	var burst, cburst, quantum bool
	var ceil uint64
	for i := 9; i+1 < len(fields); i += 2 {
		switch fields[i] {
		case "rate":
			fields[i+1] = fmt.Sprintf("%dbit", htbSharedRate*8)
		case "ceil":
			kbps, _ := strconv.Atoi(strings.TrimSuffix(fields[i+1], "kbit"))
			ceil = kbpsToBytesPerSec(kbps)
		case "burst":
			fields[i+1] = fmt.Sprintf("%db", htbSharedBurst)
			burst = true
		case "cburst":
			cburst = true
		case "quantum":
			quantum = true
		}
	}
	if !burst {
		fields = append(fields, "burst", fmt.Sprintf("%db", htbSharedBurst))
	}
	if !cburst {
		fields = append(fields, "cburst", fmt.Sprintf("%db", hncBurstBytesForRate(ceil, false)))
	}
	if !quantum {
		fields = append(fields, "quantum", fmt.Sprint(hncQuantumForRate(ceil)))
	}
	return strings.Join(fields, " ")
}

// buildVectorExpressUpsertBatch 构造 1:8010 (prio 0) + 浅驻留 fq_codel (2ms/40ms/300B) + prio 4/5 fw 过滤器批消息。
func buildVectorExpressUpsertBatch(
	ifindex int,
	isUplink bool,
	rootRateBps, bgCeilBps uint64,
	gameMark, gameMask uint32,
	tickInUsec float64,
	shared ...bool,
) [][]byte {
	keepDataplaneAPIMarkersAlive()
	const low16Mask = uint32(0x0000ffff)
	gameMark &^= low16Mask
	gameMask &^= low16Mask
	if rootRateBps == 0 {
		rootRateBps = DefaultHTBRootRateBps
	}
	if gameMask == 0 {
		gameMask = DefaultAppQoSMarkMask
	}
	expRate, expBurst := htbExpressGuarantee(rootRateBps), uint32(0)
	if len(shared) > 0 && shared[0] {
		expRate, expBurst = htbSharedRate, htbSharedBurst
	}
	expCls := rtnlHtbRootMaj | uint32(v6ExpressClassMinor)
	leafHandle := v6ExpressLeafDown
	if isUplink {
		leafHandle = v6ExpressLeafUp
	}

	var msgs [][]byte
	msgs = append(msgs,
		buildHTBClassUpsertMsg(
			rtnlNextSeq(), ifindex, rtnlHtbRootCls, expCls,
			expRate, rootRateBps, expBurst, 0, 1514, 0, tickInUsec,
		),
		buildFqCodelCustomMsg(
			rtnlNextSeq(), ifindex, expCls, leafHandle,
			v6ExpressTargetUs, v6ExpressIntervalUs, v6ExpressQuantumB, v6ExpressLimitPkts,
		),
	)
	if (gameMark & gameMask) != 0 {
		msgs = append(msgs,
			buildFwFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, v6ExpressFilterPrioV4, rtnlEthPAll, gameMark, gameMask, expCls),
			buildFwFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, v6ExpressFilterPrioV6, rtnlEthPIPv6, gameMark, gameMask, expCls),
		)
	}
	if bgCeilBps > 0 {
		defCls := rtnlHtbRootMaj | uint32(rtnlDefMinor)
		bgBurst := hncBurstBytesForRate(bgCeilBps, false)
		bgRate, burst := bgCeilBps, bgBurst
		if len(shared) > 0 && shared[0] {
			bgRate, burst = htbSharedRate, htbSharedBurst
		}
		msgs = append(msgs, buildHTBClassUpsertMsg(
			rtnlNextSeq(), ifindex, rtnlHtbRootCls, defCls,
			bgRate, bgCeilBps, burst, bgBurst, hncQuantumForRate(bgCeilBps), 7, tickInUsec,
		))
	}
	return msgs
}

// buildVectorExpressRemoveBatch 构造停用 Vector Express 时拆除 prio 4/5 过滤器、叶子与 1:8010 类并恢复 1:9999 的消息序列。
func buildVectorExpressRemoveBatch(
	ifindex int,
	isUplink bool,
	restoreRootRateBps uint64,
	gameMark, gameMask uint32,
	tickInUsec float64,
	shared ...bool,
) [][]byte {
	const low16Mask = uint32(0x0000ffff)
	gameMark &^= low16Mask
	gameMask &^= low16Mask
	if restoreRootRateBps == 0 {
		restoreRootRateBps = DefaultHTBRootRateBps
	}
	if gameMask == 0 {
		gameMask = DefaultAppQoSMarkMask
	}
	expCls := rtnlHtbRootMaj | uint32(v6ExpressClassMinor)
	leafHandle := v6ExpressLeafDown
	if isUplink {
		leafHandle = v6ExpressLeafUp
	}
	masked := gameMark & gameMask

	var msgs [][]byte
	if masked != 0 {
		msgs = append(msgs,
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, masked, v6ExpressFilterPrioV4, rtnlEthPAll, "fw"),
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, masked, v6ExpressFilterPrioV4, rtnlEthPIP, "fw"),
			buildDelFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, masked, v6ExpressFilterPrioV6, rtnlEthPIPv6, "fw"),
		)
	}
	msgs = append(msgs,
		buildDelQdiscMsg(rtnlNextSeq(), ifindex, expCls, leafHandle),
		buildDelClassMsg(rtnlNextSeq(), ifindex, rtnlHtbRootCls, expCls),
	)
	defCls := rtnlHtbRootMaj | uint32(rtnlDefMinor)
	// 撤销护航时只归还背景池。共享总控仍然有效，不能把当前总上限固化为默认类的上限。
	rate, burst := restoreRootRateBps, hncBurstBytesForRate(restoreRootRateBps, false)
	prio, quantum := uint32(0), uint32(200000)
	if len(shared) > 0 && shared[0] {
		rate, burst = htbSharedRate, htbSharedBurst
		restoreRootRateBps = DefaultHTBRootRateBps
		prio, quantum = 3, DefaultHTBRootQuantumB
	}
	msgs = append(msgs, buildHTBClassUpsertMsg(
		rtnlNextSeq(), ifindex, rtnlHtbRootCls, defCls,
		rate, restoreRootRateBps, burst, hncBurstBytesForRate(restoreRootRateBps, false), quantum, prio, tickInUsec,
	))
	return msgs
}

// buildUpdateLeashUpsertBatch 构造 1:9990 (默认 1500 Kbps, prio 7, cburst <= 32KiB) + fq_codel + prio 6/7 fw 过滤器批消息。
func buildUpdateLeashUpsertBatch(
	ifindex int,
	isUplink bool,
	rateBps uint64,
	leashMark, leashMask uint32,
	tickInUsec float64,
	shared ...bool,
) [][]byte {
	if rateBps == 0 {
		rateBps = (uint64(v6LeashDefaultKbps) * 1000) / 8
	}
	if leashMask == 0 {
		leashMask = DefaultAppQoSMarkMask
	}
	leashCls := rtnlHtbRootMaj | uint32(v6LeashClassMinor)
	leafHandle := v6LeashLeafDown
	if isUplink {
		leafHandle = v6LeashLeafUp
	}
	burst := hncBurstBytesForRate(rateBps, true)
	cburst := burst
	guarantee := rateBps
	if len(shared) > 0 && shared[0] {
		guarantee, burst = htbSharedRate, htbSharedBurst
	}
	if cburst > v6LeashCBurstCapB {
		cburst = v6LeashCBurstCapB
	}

	var msgs [][]byte
	msgs = append(msgs,
		buildHTBClassUpsertMsg(
			rtnlNextSeq(), ifindex, rtnlHtbRootCls, leashCls,
			guarantee, rateBps, burst, cburst, hncQuantumForRate(rateBps), 7, tickInUsec,
		),
		buildFqCodelLeafMsg(rtnlNextSeq(), ifindex, leashCls, leafHandle, true),
	)
	if (leashMark & leashMask) != 0 {
		msgs = append(msgs,
			buildFwFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, v6LeashFilterPrioV4, rtnlEthPAll, leashMark, leashMask, leashCls),
			buildFwFilterMsg(rtnlNextSeq(), ifindex, rtnlHtbRootMaj, v6LeashFilterPrioV6, rtnlEthPIPv6, leashMark, leashMask, leashCls),
		)
	}
	return msgs
}
