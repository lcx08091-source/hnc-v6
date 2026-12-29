//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
)

// HTB 允许子类直接消费自己的保底额度，超过 rate 才向父类借用。
// 99 个设备及 1 个默认类合计保底 51.2 kbit/s，低于最低全局档 64 kbit/s。
// 只改内核的保底和它的小桶。设备配置、上限、上限桶及叶队列独立保留。
const (
	htbSharedRate  = uint64(64) // bytes/s
	htbSharedBurst = uint32(1600)
)

func htbChildTerms(root, rate, ceil uint64, burst uint32) (uint64, uint32) {
	if root > 0 && root != DefaultHTBRootRateBps && rate == ceil && rate > htbSharedRate {
		return htbSharedRate, htbSharedBurst
	}
	return rate, burst
}

// 根速率本身不代表已启用共享。既有树可能为默认类另设独立等额带宽。
// 总控在锁内整批纳入已有设备，后续单设备写入沿用默认类的共享状态。
func htbDeviceTerms(root uint64, def HTBClassStat, rate, ceil uint64, burst uint32) (uint64, uint32) {
	if def.RateBps > 0 && (def.RateBps == htbSharedRate || def.RateBps < def.CeilBps) {
		return htbChildTerms(root, rate, ceil, burst)
	}
	return rate, burst
}

func htbBudgetClass(c HTBClassStat, root uint64, tick float64) (HTBClassStat, bool) {
	if c.ParentRaw != rtnlHtbRootCls || c.HandleRaw>>16 != 1 || c.CeilBps <= htbSharedRate || root == 0 {
		return c, false
	}
	minor := uint16(c.HandleRaw)
	if _, ok := midFromHTBClassMinor(minor); !ok && minor != rtnlDefMinor {
		return c, false
	}
	if root != DefaultHTBRootRateBps {
		rate, burst := htbChildTerms(root, c.RateBps, c.CeilBps, 0)
		if rate == c.RateBps {
			return c, false
		}
		// 默认队列原本优先级更高。共享带宽时要与普通设备同级，避免其独占借用额度。
		if minor == rtnlDefMinor && c.Prio == 0 {
			c.Prio = 3
			// 内核自动分配的 200000 字节会让默认类常驻三倍以上份额。
			c.Quantum = min(c.Quantum, hncQuantumForRate(c.CeilBps))
		}
		c.RateBps = rate
		c.Buffer = tcCalcXmitTime(rate, burst, tick)
	} else {
		if c.RateBps != htbSharedRate {
			return c, false
		}
		if minor == rtnlDefMinor && c.Prio == 3 {
			c.Prio = 0
			if c.CeilBps == DefaultHTBRootRateBps && c.Quantum == hncQuantumForRate(DefaultHTBRootRateBps) {
				c.Quantum = 200000
			}
		}
		c.RateBps, c.Buffer = c.CeilBps, c.CBuffer
	}
	return c, true
}

// 特殊调度类和外部子树只计入预算，不改写。只在可保证总额时报告已生效。
func verifyHTBBudget(cs map[string]HTBClassStat, root uint64) error {
	if root == 0 || root == DefaultHTBRootRateBps {
		return nil
	}
	children := make(map[uint32][]HTBClassStat)
	for _, c := range cs {
		if c.HandleRaw != rtnlHtbRootCls {
			children[c.ParentRaw] = append(children[c.ParentRaw], c)
		}
	}
	var sum func(uint32, int) (uint64, error)
	sum = func(parent uint32, depth int) (uint64, error) {
		if depth > 8 {
			return 0, errors.New("tc: invalid HTB class depth")
		}
		var total uint64
		for _, c := range children[parent] {
			guaranteed := c.RateBps
			if len(children[c.HandleRaw]) > 0 {
				sub, err := sum(c.HandleRaw, depth+1)
				if err != nil {
					return 0, err
				}
				guaranteed = max(guaranteed, sub)
			}
			if guaranteed == 0 || guaranteed > root-total {
				return 0, fmt.Errorf("tc: %s 子队列保底带宽超出总上限或数据不完整", formatTCHandle(parent))
			}
			total += guaranteed
		}
		return total, nil
	}
	_, err := sum(rtnlHtbRootCls, 0)
	return err
}

// 仅允许原位变更。沿用内核读到的上限桶时钟值，避免反复开关引入取整漂移。
func htbBudgetMessage(seq uint32, c HTBClassStat, idx int, tick float64) []byte {
	opt, rtab, ctab := encodeHTBOpt(c.RateBps, c.CeilBps, 1, 1, c.Quantum, c.Prio, tick)
	binary.LittleEndian.PutUint32(opt[24:28], c.Buffer)
	binary.LittleEndian.PutUint32(opt[28:32], c.CBuffer)
	return assembleHTBClassMsg(seq, idx, c.ParentRaw, c.HandleRaw, c.RateBps, c.CeilBps, opt, rtab, ctab, rtnlFRequest|rtnlFAck)
}

type htbBudgetUpdate struct {
	idx           int
	before, after HTBClassStat
}

func planHTBBudget(dir string, fd, idx int, tick float64) ([]htbBudgetUpdate, error) {
	cs, err := nlDumpHTBClassStatsOnSocket(fd, idx)
	if err != nil {
		return nil, err
	}
	root, ok := cs["1:1"]
	if !ok || root.RateBps == 0 || root.CeilBps != root.RateBps {
		return nil, errors.New("tc: missing or inconsistent HNC root")
	}
	var plan []htbBudgetUpdate
	for k, c := range cs {
		next, change := htbBudgetClass(c, root.CeilBps, tick)
		if !change {
			continue
		}
		plan = append(plan, htbBudgetUpdate{idx, c, next})
		cs[k] = next
	}
	if err := verifyHTBBudget(cs, root.CeilBps); err != nil {
		return nil, err
	}
	if len(plan) == 0 {
		return nil, nil
	}
	qs, err := rtnlDumpQdiscsOnSocket(fd, idx)
	if err != nil {
		return nil, err
	}
	owner, err := inspectOwnedHTBRoot(dir, idx, rtnlDefMinor, qs, cs)
	if err != nil {
		return nil, err
	}
	if !owner.haveDef {
		return nil, errors.New("tc: no default class")
	}
	var filters []deviceRootFilter
	loaded := false
	for _, item := range plan {
		minor := uint16(item.before.HandleRaw)
		if minor == rtnlDefMinor {
			continue
		}
		if !loaded {
			filters, err = deviceRootFiltersOnSocket(fd, idx)
			if err != nil {
				return nil, err
			}
			loaded = true
		}
		mid, ok := midFromHTBClassMinor(minor)
		if !ok {
			return nil, fmt.Errorf("tc: invalid HNC class 1:%x", minor)
		}
		mark, mask := readDeviceMarkSpec(dir, mid)
		if _, err := inspectDeviceAtRoot(owner, idx, dir, minor, mark, mask, qs, cs, filters); err != nil {
			return nil, err
		}
	}
	sort.Slice(plan, func(i, j int) bool { return plan[i].before.HandleRaw < plan[j].before.HandleRaw })
	return plan, nil
}

// 在同一把 TC 锁内准备双向计划和补偿，失败不提交调度缓存。
func reconcileHTBBudget(dir string, fd, downIdx, ifbIdx int) (err error) {
	if fd < 0 {
		fd, err = openRTNetlinkSocket()
		if err != nil {
			return err
		}
		defer nlCloseSocket(fd)
	}
	tick := readPschedTickInUsec()
	var plan []htbBudgetUpdate
	for _, idx := range []int{downIdx, ifbIdx} {
		if idx <= 0 {
			continue
		}
		changes, e := planHTBBudget(dir, fd, idx, tick)
		if e != nil {
			return e
		}
		plan = append(plan, changes...)
	}
	if len(plan) == 0 {
		return nil
	}
	send := func(idx int, c HTBClassStat) error {
		seq := rtnlNextSeq()
		return rtnlSendAndWaitAck(fd, htbBudgetMessage(seq, c, idx, tick), seq)
	}
	written := 0
	defer func() {
		if err == nil {
			return
		}
		for i := written - 1; i >= 0; i-- {
			item := plan[i]
			if e := send(item.idx, item.before); e != nil {
				err = errors.Join(err, fmt.Errorf("tc: restore child: %w", e))
			}
		}
	}()
	for _, item := range plan {
		if err = send(item.idx, item.after); err != nil {
			return err
		}
		written++
	}
	var idx int
	var cs map[string]HTBClassStat
	for _, item := range plan {
		if item.idx != idx {
			idx = item.idx
			if cs, err = nlDumpHTBClassStatsOnSocket(fd, idx); err != nil {
				return err
			}
			if err = verifyHTBBudget(cs, cs["1:1"].CeilBps); err != nil {
				return err
			}
		}
		want := item.after
		got := cs[formatTCHandle(want.HandleRaw)]
		if got.ParentRaw != want.ParentRaw || got.RateBps != want.RateBps || got.CeilBps != want.CeilBps ||
			got.Prio != want.Prio || got.Quantum != want.Quantum || got.CBuffer != want.CBuffer {
			return fmt.Errorf("tc: %s 子类调整未通过读回", formatTCHandle(want.HandleRaw))
		}
	}
	return nil
}
