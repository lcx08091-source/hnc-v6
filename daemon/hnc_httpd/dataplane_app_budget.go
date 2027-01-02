//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"path/filepath"

	"hnc.io/dpid/dataplan"
)

// 共享保底只有 64 B/s，取整后无法推回原比例。只使用当前出口同代发布的权重。
func appBudgetRatios(dir string, idx int) []QoSDynamicRatios {
	profile, err := dataplan.ReadAppQoSProfile(filepath.Join(dir, "run"), readHotspotIfaceName(dir))
	if err != nil || profile.Ratios == [3]int{} {
		return nil
	}
	for _, target := range profile.Targets {
		if target.Index != idx {
			continue
		}
		if name, err := nlOwnedIfaceName(idx); err == nil && name == target.Iface {
			r := profile.Ratios
			return []QoSDynamicRatios{{Tier1Pct: r[0], Tier2Pct: r[1], Tier3Pct: r[2]}}
		}
	}
	return nil
}

// 只规划现有应用子类的保底变更。父类由总控调用方统一核实。先有完整的
// 父子层级和分流证据，随后才参与总控原位提交、读回与跨方向补偿。
func planHTBAppBudget(dir string, fd, idx int, classes map[string]HTBClassStat, limited bool, tick float64) ([]htbBudgetUpdate, error) {
	groups := make(map[uint32][]HTBClassStat)
	for _, c := range classes {
		if c.ParentRaw>>16 != 1 || c.ParentRaw == rtnlHtbRootCls {
			continue
		}
		if _, ok := midFromHTBClassMinor(uint16(c.ParentRaw)); ok {
			groups[c.ParentRaw] = append(groups[c.ParentRaw], c)
		}
	}
	if len(groups) == 0 {
		return nil, nil
	}
	ratios := appBudgetRatios(dir, idx)
	var plan []htbBudgetUpdate
	var ev staleHTBEvidence
	for id, group := range groups {
		p := classes[formatTCHandle(id)]
		if p.HandleRaw != id || p.ParentRaw != rtnlHtbRootCls {
			return nil, errors.New("应用预算缺少设备父类")
		}
		// 自定义设备保底不归总控改写，外层仍须将整棵子树计入总额。
		if p.RateBps != p.CeilBps && p.RateBps != htbSharedRate {
			continue
		}
		mid, _ := midFromHTBClassMinor(uint16(id))
		changes, err := appGroupChanges(idx, mid, p, group, limited, tick, ratios...)
		if err != nil {
			return nil, fmt.Errorf("tc: %s: %w", formatTCHandle(id), err)
		}
		if len(changes) == 0 {
			continue
		}
		if ev.leaves == nil {
			qs, err := nlBatchDumpQdiscsFn(fd, idx)
			if err != nil {
				return nil, err
			}
			root, err := inspectOwnedHTBRoot(dir, idx, rtnlDefMinor, qs, classes)
			if err != nil || root.iface == "ifb0" {
				return nil, errors.New("应用预算缺少受管下行根队列")
			}
			ev.leaves = make(map[uint32]rtnlQdiscBrief)
			for _, q := range qs {
				if q.parent>>16 != 1 {
					continue
				}
				if _, dup := ev.leaves[q.parent]; dup {
					return nil, fmt.Errorf("重复叶队列 %s", formatTCHandle(q.parent))
				}
				ev.leaves[q.parent] = q
			}
		}
		fs, err := nlBatchDumpFiltersFn(fd, idx, id)
		if err != nil {
			return nil, err
		}
		bound := make(map[uint32]bool)
		for _, f := range fs {
			if f.hash {
				continue
			}
			if classes[formatTCHandle(f.classID)].ParentRaw != id || !matchesAppChild(mid, uint16(f.classID), f) {
				return nil, fmt.Errorf("tc: %s 应用过滤器归属不明", formatTCHandle(id))
			}
			bound[f.classID] = true
		}
		for _, c := range group {
			q := ev.leaves[c.HandleRaw]
			if !bound[c.HandleRaw] || q.handle == 0 || !staleLeafOwned(ev, c.HandleRaw, mid, false, false) {
				return nil, fmt.Errorf("tc: %s 缺少已核验的应用分类器或叶队列", formatTCHandle(c.HandleRaw))
			}
		}
		plan = append(plan, changes...)
	}
	return plan, nil
}

func appGroupChanges(idx, mid int, p HTBClassStat, group []HTBClassStat, limited bool, tick float64, ratios ...QoSDynamicRatios) ([]htbBudgetUpdate, error) {
	var ceilings []uint64
	var tiers [3]uint64
	var def bool
	for _, c := range group {
		minor := uint16(c.HandleRaw)
		tier := int(minor) - int(v6AppQoSMinorBase) - 4*mid
		if c.HandleRaw>>16 != 1 || c.ParentRaw != p.HandleRaw || c.RateBps == 0 || c.RateBps > c.CeilBps {
			return nil, errors.New("无法核验应用子类")
		}
		switch {
		case minor >= v6AppLimitMinorStart && minor < v6AppLimitMinorStart+uint16(v6AppLimitMaxSlots):
			ceilings = append(ceilings, c.CeilBps)
		case minor == v6AppLimitDefBase+uint16(mid):
			def = true
		case tier >= 1 && tier <= 3:
			tiers[tier-1] = c.RateBps
		default:
			return nil, fmt.Errorf("未知子类 %s", formatTCHandle(c.HandleRaw))
		}
	}
	if def && (len(ceilings) == 0 || tiers != [3]uint64{}) || !def && min(tiers[0], tiers[1], tiers[2]) == 0 {
		return nil, errors.New("应用默认类或三档优先级不完整")
	}
	per, rest, err := appBudget(p.RateBps, p.CeilBps, limited, ceilings)
	if err != nil {
		return nil, err
	}
	// 原生恢复以本代目标直接分配剩余预算，避免先按总额取整后再缩放带来的偏差。
	// 仅重调父级限速且没有目标配比时，保留已核实的动态权重。
	if !def && (len(ratios) > 0 || tiers[0]+tiers[1]+tiers[2] != rest || min(tiers[0], tiers[1], tiers[2]) < appTierMinimum) {
		switch total := tiers[0] + tiers[1] + tiers[2]; {
		case len(ratios) > 0:
			tiers, err = appTierBudget(rest, ratios[0])
		case total >= 1000:
			tiers, err = appTierShares(rest, tiers[0], tiers[1], total)
		default:
			tiers, err = appTierBudget(rest, QoSDynamicRatios{})
		}
		if err != nil {
			return nil, err
		}
	}
	var changes []htbBudgetUpdate
	for _, c := range group {
		rate := min(per, c.CeilBps)
		m := uint16(c.HandleRaw)
		if m == v6AppLimitDefBase+uint16(mid) {
			rate = min(rest, c.CeilBps)
		} else if t := int(m) - int(v6AppQoSMinorBase) - 4*mid; t >= 1 && t <= 3 {
			rate = min(tiers[t-1], c.CeilBps)
		}
		if rate == c.RateBps {
			continue
		}
		next := c
		next.RateBps = rate
		burst := hncBurstBytesForRate(rate, false)
		if rate < 125 {
			burst = htbSharedBurst
		}
		next.Buffer = tcCalcXmitTime(rate, burst, tick)
		if next.Buffer == 0 || next.Buffer == math.MaxUint32 {
			return nil, errors.New("内核时钟不能表示应用保底桶")
		}
		changes = append(changes, htbBudgetUpdate{idx, c, next})
	}
	return changes, nil
}

// 根据内核实际设备保底计算子类的令牌桶。恢复批次中父类只作为提示，
// 因为设备创建和上限核验已在相同 TC 锁下完成。
func appRestoreBudget(idx, mid int, parent uint32, classes map[string]HTBClassStat, batch [][]byte, ratios ...QoSDynamicRatios) (map[uint32]HTBClassStat, error) {
	p := classes[formatTCHandle(parent)]
	if p.HandleRaw != parent || p.ParentRaw != rtnlHtbRootCls {
		return nil, errors.New("未找到应用父类")
	}
	def := classes["1:9999"]
	limited := htbSharedDefault(def)
	if def.RateBps == 0 || (!limited && def.RateBps != def.CeilBps) || limited != (p.RateBps == htbSharedRate) {
		return nil, errors.New("默认类与应用父类的共享预算不一致")
	}
	all := make(map[uint32]HTBClassStat)
	for _, c := range classes {
		if c.ParentRaw == parent {
			all[c.HandleRaw] = c
		}
	}
	want := make(map[uint32]HTBClassStat)
	for _, msg := range batch {
		if len(msg) < 36 || binary.LittleEndian.Uint16(msg[4:]) != rtnlNewTClass {
			continue
		}
		op, err := decodeTCBatchOp(msg)
		if err != nil {
			return nil, err
		}
		if op.handle == parent {
			continue
		}
		c := op.class
		if op.idx != idx || op.parent != parent || c.CeilBps > p.CeilBps || want[c.HandleRaw].RateBps != 0 {
			return nil, errors.New("应用子类的接口、父类、上限或槽位无效")
		}
		all[c.HandleRaw], want[c.HandleRaw] = c, c
	}
	group := make([]HTBClassStat, 0, len(all))
	for _, c := range all {
		group = append(group, c)
	}
	tick := readPschedTickInUsec()
	changes, err := appGroupChanges(idx, mid, p, group, limited, tick, ratios...)
	if err != nil {
		return nil, err
	}
	for _, x := range changes {
		if _, ok := want[x.after.HandleRaw]; !ok {
			return nil, errors.New("应用子类需要联合恢复")
		}
		want[x.after.HandleRaw] = x.after
	}
	return want, nil
}
