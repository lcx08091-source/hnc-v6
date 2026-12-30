package main

import (
	"errors"
	"fmt"
	"math"
)

// HTB 只在耗尽本级保底后才向上借用。应用与默认类（或三档 QoS）必须
// 共用设备预算，不能各自把 ceil 作为保底。以下数值一律为字节/秒。
const (
	appSlotReserve = uint64(16) // 全部 63 个应用最多多占 8064 bit/s
	appTierMinimum = uint64(8)  // 1600 字节的桶在 15.625 ticks/us 下可表示
)

// Android 的 tc 文本输出在 1 Mbit 以上丢弃不足 1 kbit 的部分，
// 1 Gbit 以上则按 Mbit 展示。只向下量化保底，避免交接时来回调速。
func appVisibleReserve(rate uint64) uint64 {
	switch {
	case rate >= 125_000_000:
		return rate / 125_000 * 125_000
	case rate >= 125_000:
		return rate / 125 * 125
	default:
		return rate
	}
}

// 独立设备给每个应用至多一份，其余归未分类流量或三档 QoS。共享时设备
// 只占一个极小保底，应用额外预算由全局 63 个槽分摊，仍受本机 ceil 约束。
// 同一算法见 bin/app_tree_ownership.sh。ceil 不随全局开关改动。
func appBudget(rate, ceil uint64, shared bool, ceilings []uint64) (per, rest uint64, err error) {
	if rate == 0 || rate > ceil || len(ceilings) > v6AppLimitMaxSlots {
		return 0, 0, errors.New("应用父类的速率或槽位数量无效")
	}
	rest = rate
	if shared {
		rest = ceil
	}
	per = appVisibleReserve(rest / uint64(len(ceilings)+1))
	if shared {
		per = min(per, appSlotReserve)
	}
	for _, c := range ceilings {
		r := min(per, c)
		if r < appSlotReserve {
			return 0, 0, errors.New("设备上限过低，无法为所有应用分配可核验的保底带宽")
		}
		rest -= r
	}
	if shared {
		rest = min(rest, htbSharedRate)
	}
	if rest < appSlotReserve {
		return 0, 0, errors.New("未分类流量的可用预算不足")
	}
	return per, appVisibleReserve(rest), nil
}

func appTierBudget(rest uint64, ratios QoSDynamicRatios) ([3]uint64, error) {
	if ratios.Tier1Pct+ratios.Tier2Pct+ratios.Tier3Pct != 100 || ratios.Tier1Pct <= 0 || ratios.Tier2Pct <= 0 || ratios.Tier3Pct <= 0 {
		ratios = ComputeDynamicQoSRatios(0, 0)
	}
	return appTierShares(rest, uint64(ratios.Tier1Pct), uint64(ratios.Tier2Pct), 100)
}

func appTierShares(rest, one, two, total uint64) ([3]uint64, error) {
	var r [3]uint64
	if rest < 3*appTierMinimum {
		return r, fmt.Errorf("剩余带宽 %d bit/s 无法分成三个可核验的优先级", rest*8)
	}
	if total == 0 || one > total || two > total-one || max(one, two) > math.MaxUint64/rest {
		return r, errors.New("应用优先级权重无效")
	}
	r[0] = min(rest-2*appTierMinimum, max(appTierMinimum, rest*one/total))
	r[0] = appVisibleReserve(r[0])
	r[1] = min(rest-r[0]-appTierMinimum, max(appTierMinimum, rest*two/total))
	r[1] = appVisibleReserve(r[1])
	r[2] = appVisibleReserve(rest - r[0] - r[1])
	return r, nil
}

func appReserveBurst(rate uint64, tick float64) (uint32, error) {
	if rate >= 125 {
		return 0, nil
	}
	if n := tcCalcXmitTime(rate, htbSharedBurst, tick); n == 0 || n == math.MaxUint32 {
		return 0, errors.New("内核时钟不能表示应用保底桶")
	}
	return htbSharedBurst, nil
}
