//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"maps"
	"sort"
)

func htbChildTerms(limited bool, rate, ceil uint64, burst uint32) (uint64, uint32) {
	if limited && rate == ceil && rate > htbSharedRate {
		return htbSharedRate, htbSharedBurst
	}
	return rate, burst
}

// 同一根速率可能对应两个完全不同的状态，切换依据必须来自本方向的请求。
// 只有默认、设备和两类专用队列可调整，修改前还需由 planHTBBudget 核对归属。
func htbBudgetClass(c HTBClassStat, limited bool, tick float64) (HTBClassStat, bool) {
	if c.ParentRaw != rtnlHtbRootCls || c.HandleRaw>>16 != 1 || c.CeilBps <= htbSharedRate || c.RateBps == 0 {
		return c, false
	}
	minor := uint16(c.HandleRaw)
	_, device := midFromHTBClassMinor(minor)
	if !device && minor != rtnlDefMinor && minor != v6ExpressClassMinor && minor != v6LeashClassMinor {
		return c, false
	}
	if limited {
		if c.RateBps == htbSharedRate || (c.RateBps != c.CeilBps && minor != v6ExpressClassMinor) {
			return c, false
		}
		if minor == rtnlDefMinor && c.Prio == 0 {
			c.Prio = 3
			c.Quantum = min(c.Quantum, hncQuantumForRate(c.CeilBps))
		}
		c.RateBps = htbSharedRate
		c.Buffer = tcCalcXmitTime(c.RateBps, htbSharedBurst, tick)
	} else {
		if c.RateBps != htbSharedRate {
			return c, false
		}
		c.RateBps, c.Buffer = c.CeilBps, c.CBuffer
		switch minor {
		case rtnlDefMinor:
			if c.Prio == 3 {
				c.Prio = 0
				if c.CeilBps == DefaultHTBRootRateBps && c.Quantum == hncQuantumForRate(DefaultHTBRootRateBps) {
					c.Quantum = 200000
				}
			}
		case v6ExpressClassMinor:
			c.RateBps = htbExpressGuarantee(c.CeilBps)
			c.Buffer = tcCalcXmitTime(c.RateBps, hncBurstBytesForRate(c.RateBps, false), tick)
		case v6LeashClassMinor:
			c.Buffer = tcCalcXmitTime(c.RateBps, hncBurstBytesForRate(c.RateBps, true), tick)
		}
	}
	return c, true
}

// 所有普通类都计入预算。应用子树的合计保底也必须适配设备本身的上限。
func verifyHTBBudget(cs map[string]HTBClassStat, root uint64) error {
	if root == 0 {
		return errors.New("tc: no root budget")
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
			if guaranteed == 0 || guaranteed > c.CeilBps || guaranteed > root-total {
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
	if c.HandleRaw == rtnlHtbRootCls && c.ParentRaw == rtnlTcHRoot {
		c.ParentRaw = rtnlHtbRootMaj
	}
	opt, rtab, ctab := encodeHTBOpt(c.RateBps, c.CeilBps, 1, 1, c.Quantum, c.Prio, tick)
	binary.LittleEndian.PutUint32(opt[24:28], c.Buffer)
	binary.LittleEndian.PutUint32(opt[28:32], c.CBuffer)
	return assembleHTBClassMsg(seq, idx, c.ParentRaw, c.HandleRaw, c.RateBps, c.CeilBps, opt, rtab, ctab, rtnlFRequest|rtnlFAck)
}

type htbBudgetUpdate struct {
	idx           int
	before, after HTBClassStat
}

// 1:fffe 只允许模块自己的局域网互传。速率、叶队列、全协议 fw 或双栈拆分
// 签名、每一条双私网选择器均须吻合，不能按编号跳过第三方同号类。
func (s lanFastlaneSnapshot) privateLANOnly() bool {
	if !s.matchesClass() || s.class.ParentRaw != rtnlHtbRootCls ||
		s.class.RateBps != v6LANFastlaneRateBps || s.class.CeilBps != v6LANFastlaneRateBps ||
		s.leaf.handle != v6LANFastlaneLeafMaj || s.leaf.parent != v6LANFastlaneHandle {
		return false
	}
	switch s.leaf.kind {
	case "pfifo", "pfifo_fast", "bfifo", "fq", "fq_codel", "sfq":
	default:
		return false
	}
	var v4, v6 bool
	for _, f := range s.filters {
		if f.hash || f.classID != v6LANFastlaneHandle {
			continue
		}
		if lanFWSignature(f) {
			switch f.protocol {
			case rtnlEthPAll:
				if v4 || v6 {
					return false
				}
				v4, v6 = true, true
			case rtnlEthPIP:
				if v4 {
					return false
				}
				v4 = true
			case rtnlEthPIPv6:
				if v6 {
					return false
				}
				v6 = true
			}
		} else if !lanPairSelector(f, false) || f.handle == 0 {
			return false
		}
	}
	return v4 && v6
}

func verifyHTBLiveBudget(dir string, fd, idx int, cs map[string]HTBClassStat, root uint64) error {
	if def, ok := cs["1:9999"]; ok {
		if def.HandleRaw != rtnlHtbRootMaj|rtnlDefMinor || def.ParentRaw != rtnlHtbRootCls || !htbSharedDefault(def) {
			return errors.New("tc: 1:9999 缺少本方向的共享保底标记")
		}
	} else if cs["1:1"].HandleRaw == rtnlHtbRootCls {
		return errors.New("tc: 1:9999 缺失")
	}
	if c, ok := cs["1:fffe"]; ok {
		if fd < 0 {
			sock, e := nlOpenRuleSocketFn()
			if e != nil {
				return e
			}
			defer nlCloseSocket(sock)
			fd = sock
		}
		s, e := readLANFastlane(dir, fd, idx)
		if e != nil {
			return e
		}
		if !s.privateLANOnly() || !htbTermsMatch(s.class, c) {
			return errors.New("tc: 无法核实局域网直通类 1:fffe")
		}
		cs = maps.Clone(cs)
		delete(cs, "1:fffe")
	}
	if err := verifyHTBBudget(cs, root); err != nil {
		return err
	}
	// 即便单台设备的完整保底尚未超过 1 Gbit/s，再接入一台也可能超出。
	// 永远按该方向的模式核对，不能仅凭这次总和未超额就确认共享转换完成。
	for _, c := range cs {
		if _, wouldChange := htbBudgetClass(c, true, pschedDefaultTickUsec); wouldChange {
			return fmt.Errorf("tc: %s 未切换到共享保底", formatTCHandle(c.HandleRaw))
		}
	}
	return nil
}

// 原生写入与脚本恢复都使用同一份读回判据。仅限有应用子树的设备需要检查
// 三档或单应用分配。即使撤限后总额不再受约束，也不能遗留旧的共享保底。
func verifyHTBTree(dir string, fd, idx int, cs map[string]HTBClassStat, target uint64) error {
	if target > 0 {
		if err := verifyHTBLiveBudget(dir, fd, idx, cs, target); err != nil {
			return err
		}
	} else if err := verifyHTBReset(cs); err != nil {
		return err
	}
	for _, c := range cs {
		if c.ParentRaw>>16 != 1 || c.ParentRaw == rtnlHtbRootCls {
			continue
		}
		if _, ok := midFromHTBClassMinor(uint16(c.ParentRaw)); !ok {
			continue
		}
		if fd < 0 {
			sock, err := nlOpenRuleSocketFn()
			if err != nil {
				return err
			}
			defer nlCloseSocket(sock)
			fd = sock
		}
		changes, err := planHTBAppBudget(dir, fd, idx, cs, target > 0, readPschedTickInUsec())
		if err != nil {
			return err
		}
		if len(changes) > 0 {
			return fmt.Errorf("tc: %s 应用保底与设备预算不符", formatTCHandle(changes[0].before.HandleRaw))
		}
		break
	}
	return nil
}

// 不比较时变的流量计数。两个桶都按内核时钟刻度核对。
func htbTermsMatch(got, want HTBClassStat) bool {
	return got.HandleRaw == want.HandleRaw && got.ParentRaw == want.ParentRaw && got.RateBps == want.RateBps &&
		got.CeilBps == want.CeilBps && got.Prio == want.Prio && got.Quantum == want.Quantum &&
		got.Buffer == want.Buffer && got.CBuffer == want.CBuffer
}

type htbBudgetSide struct {
	idx        int
	iface      string
	generation dpTierSignature
	target     uint64 // 显式目标，为零才表示撤限
	before     HTBClassStat
	changes    []htbBudgetUpdate
	attempted  []htbBudgetUpdate // 含可能已执行但未收到 ACK 的最后一项
}

func (s htbBudgetSide) rootMatches(profile globalShaperProfile, c HTBClassStat) bool {
	rate := s.target
	if rate == 0 {
		rate = DefaultHTBRootRateBps
	}
	return c.HandleRaw == rtnlHtbRootCls && c.RateBps == rate && c.CeilBps == rate && profile.matchesBurst(c, rate)
}

func planHTBBudget(dir string, fd, idx int, target uint64, tick float64) (htbBudgetSide, error) {
	side := htbBudgetSide{idx: idx, target: target}
	snapshot, err := nlBatchDumpClassesFn(fd, idx)
	if err != nil {
		return side, err
	}
	qs, err := nlBatchDumpQdiscsFn(fd, idx)
	if err != nil {
		return side, err
	}
	owner, err := inspectOwnedHTBRoot(dir, idx, rtnlDefMinor, qs, snapshot)
	if err != nil {
		return side, err
	}
	if !owner.haveRoot || !owner.haveDef || owner.root.RateBps != owner.root.CeilBps ||
		owner.root.Buffer == 0 || owner.root.CBuffer == 0 {
		return side, errors.New("tc: missing or inconsistent HNC root")
	}
	if owner.def.RateBps != owner.def.CeilBps && !htbSharedDefault(owner.def) {
		return side, errors.New("tc: 默认类 1:9999 使用未知的自定义保底")
	}
	side.iface, side.before = owner.iface, owner.root
	side.generation, err = expressGeneration(dir, owner.iface)
	if err != nil {
		return side, err
	}
	cs := maps.Clone(snapshot)
	limited := target > 0
	for k, c := range cs {
		next, change := htbBudgetClass(c, limited, tick)
		if !change {
			continue
		}
		side.changes = append(side.changes, htbBudgetUpdate{idx, c, next})
		cs[k] = next
	}
	appChanges, err := planHTBAppBudget(dir, fd, idx, cs, limited, tick)
	if err != nil {
		return side, err
	}
	side.changes = append(side.changes, appChanges...)
	for _, item := range appChanges {
		cs[formatTCHandle(item.after.HandleRaw)] = item.after
	}
	if limited {
		if err := verifyHTBLiveBudget(dir, fd, idx, cs, target); err != nil {
			return side, err
		}
	}
	if len(side.changes) == 0 {
		return side, nil
	}
	raw, err := nlBatchDumpFiltersFn(fd, idx, rtnlHtbRootMaj)
	if err != nil {
		return side, err
	}
	filters := deviceRootFilters(raw)
	verified := make(map[uint16]bool)
	for _, item := range side.changes {
		c := item.before
		minor := uint16(c.HandleRaw)
		if c.ParentRaw != rtnlHtbRootCls {
			minor = uint16(c.ParentRaw)
		}
		if minor == rtnlDefMinor || verified[minor] {
			continue
		}
		verified[minor] = true
		if minor == v6ExpressClassMinor || minor == v6LeashClassMinor {
			spec := newLeashSide(owner.iface, idx, 0).spec
			if minor == v6ExpressClassMinor {
				spec = v6SpecialClassSpec{classID: c.HandleRaw, leafHandle: v6ExpressLeafDown, mark: v6ExpressDefaultMark, mask: v6SpecialFilterMask, prio4: v6ExpressFilterPrioV4, prio6: v6ExpressFilterPrioV6}
				if owner.iface == "ifb0" {
					spec.leafHandle = v6ExpressLeafUp
				}
			}
			st, e := inspectV6SpecialTree(dir, owner.iface, idx, spec, qs, snapshot, raw)
			if e != nil {
				return side, e
			}
			inner, e := nlBatchDumpFiltersFn(fd, idx, c.HandleRaw)
			if e != nil {
				return side, e
			}
			if len(inner) > 0 {
				return side, fmt.Errorf("tc: unexpected inner filter %s", formatTCHandle(c.HandleRaw))
			}
			slot := st.target
			if !htbTermsMatch(slot.class, c) || slot.leafHandle != spec.leafHandle || !(slot.all || slot.ipv4 && slot.ipv6) {
				return side, fmt.Errorf("tc: incomplete signature on %s", formatTCHandle(c.HandleRaw))
			}
			continue
		}
		mid, ok := midFromHTBClassMinor(minor)
		if !ok {
			return side, fmt.Errorf("tc: invalid HNC class 1:%x", minor)
		}
		mark, mask := readDeviceMarkSpec(dir, mid)
		proof, e := inspectDeviceAtRoot(owner, idx, dir, minor, mark, mask, qs, snapshot, filters)
		if e != nil {
			return side, e
		}
		if !proof.exists {
			return side, fmt.Errorf("tc: missing parent 1:%x", minor)
		}
	}
	sort.Slice(side.changes, func(i, j int) bool { return side.changes[i].before.HandleRaw < side.changes[j].before.HandleRaw })
	return side, nil
}

func (s htbBudgetSide) current(dir string) bool {
	iface, err := nlOwnedIfaceName(s.idx)
	if err != nil || iface != s.iface {
		return false
	}
	generation, err := expressGeneration(dir, iface)
	return err == nil && s.generation.same(generation)
}

func writeHTBBudgetClass(fd, idx int, c HTBClassStat, tick float64) error {
	seq := rtnlNextSeq()
	return nlBatchSendAckFn(fd, htbBudgetMessage(seq, c, idx, tick), seq)
}

// 子类与两个根共用同一轮补偿。即使上行 ACK 丢失也按现场值判断，已恢复的
// 无需再写，其他写者接手的接口或类不覆盖。
func (s htbBudgetSide) rollback(profile globalShaperProfile, fd int, tick float64, rootsAttempted bool) error {
	if len(s.attempted) == 0 && !rootsAttempted {
		return nil
	}
	if !s.current(profile.dir) {
		return errors.New("tc: 补偿期间根队列已改变")
	}
	cs, err := nlBatchDumpClassesFn(fd, s.idx)
	if err != nil {
		return err
	}
	qs, err := nlBatchDumpQdiscsFn(fd, s.idx)
	if err != nil {
		return err
	}
	root, err := inspectOwnedHTBRoot(profile.dir, s.idx, rtnlDefMinor, qs, cs)
	if err != nil {
		return err
	}
	if !root.haveRoot || !root.haveDef {
		return errors.New("tc: 补偿时根类缺失")
	}
	var result error
	restore := func(old HTBClassStat, ours bool) {
		got := cs[formatTCHandle(old.HandleRaw)]
		if htbTermsMatch(got, old) {
			return
		}
		if !ours {
			result = errors.Join(result, fmt.Errorf("tc: %s 已改变，不覆盖", formatTCHandle(old.HandleRaw)))
			return
		}
		if e := writeHTBBudgetClass(fd, s.idx, old, tick); e != nil {
			result = errors.Join(result, e)
		}
	}
	// 逆序恢复。先撤回增加的保底，复原根，最后把先前压低的保底还给各类。
	restoreChildren := func(lower bool) {
		for i := len(s.attempted) - 1; i >= 0; i-- {
			item := s.attempted[i]
			if (item.before.RateBps < item.after.RateBps) != lower {
				continue
			}
			restore(item.before, htbTermsMatch(cs[formatTCHandle(item.before.HandleRaw)], item.after))
		}
	}
	restoreChildren(true)
	if rootsAttempted {
		restore(s.before, s.rootMatches(profile, root.root))
	}
	restoreChildren(false)
	cs, err = nlBatchDumpClassesFn(fd, s.idx)
	if err != nil {
		return errors.Join(result, err)
	}
	if !s.current(profile.dir) || !htbTermsMatch(cs["1:1"], s.before) {
		result = errors.Join(result, errors.New("tc: 原根类未恢复"))
	}
	for _, item := range s.changes {
		if !htbTermsMatch(cs[formatTCHandle(item.before.HandleRaw)], item.before) {
			result = errors.Join(result, fmt.Errorf("tc: %s 未恢复", formatTCHandle(item.before.HandleRaw)))
		}
	}
	return result
}

func (s htbBudgetSide) verify(profile globalShaperProfile, fd int) error {
	cs, err := nlBatchDumpClassesFn(fd, s.idx)
	if err != nil {
		return err
	}
	qs, err := nlBatchDumpQdiscsFn(fd, s.idx)
	if err != nil {
		return err
	}
	owner, err := inspectOwnedHTBRoot(profile.dir, s.idx, rtnlDefMinor, qs, cs)
	if err != nil {
		return err
	}
	if !s.current(profile.dir) || !owner.haveRoot || !owner.haveDef || !s.rootMatches(profile, owner.root) {
		return fmt.Errorf("tc: %s 根队列或档位读回不一致", s.iface)
	}
	for _, item := range s.changes {
		key := formatTCHandle(item.after.HandleRaw)
		if !htbTermsMatch(cs[key], item.after) {
			return fmt.Errorf("tc: %s %s 子类调整未通过读回", s.iface, key)
		}
	}
	return verifyHTBTree(profile.dir, fd, s.idx, cs, s.target)
}

func verifyHTBReset(cs map[string]HTBClassStat) error {
	for _, c := range cs {
		if c.ParentRaw == rtnlHtbRootCls && c.RateBps == htbSharedRate && c.CeilBps > htbSharedRate {
			minor := uint16(c.HandleRaw)
			_, device := midFromHTBClassMinor(minor)
			if device || minor == rtnlDefMinor || minor == v6ExpressClassMinor || minor == v6LeashClassMinor {
				return fmt.Errorf("tc: %s 仍残留共享保底", formatTCHandle(c.HandleRaw))
			}
		}
	}
	return nil
}

// 在 TC 锁内预检两侧及全部子类。先下调过高保底，再换根，最后恢复新增配额。
// 受限设备如果连快照都无法获取，直接转完整 Shell 流程，不能先写半棵树。
func reconcileHTBBudget(r htbShaperRequest, fd int, writeRoots func(current bool) error) (err error) {
	if fd < 0 {
		fd, err = openRTNetlinkSocket()
		if err != nil {
			return err
		}
		defer nlCloseSocket(fd)
	}
	tick := readPschedTickInUsec()
	current := true
	var sides []htbBudgetSide
	for _, target := range []struct {
		idx, kbps int
		iface     string
	}{{r.downIdx, r.downKbps, r.iface}, {r.ifbIdx, r.upKbps, "ifb0"}} {
		if target.idx <= 0 {
			continue
		}
		side, e := planHTBBudget(r.profile.dir, fd, target.idx, kbpsToBytesPerSec(target.kbps), tick)
		if e != nil {
			return e
		}
		if side.iface != target.iface {
			return errors.New("tc: 预检期间接口已改变")
		}
		current = current && len(side.changes) == 0 && side.rootMatches(r.profile, side.before)
		sides = append(sides, side)
	}
	if len(sides) == 0 {
		return errors.New("tc: 没有可调整的根类")
	}
	for _, s := range sides {
		if !s.current(r.profile.dir) {
			return errors.New("tc: 提交前根队列已改变")
		}
	}
	// 无需写入时，上面的现场快照已核对两侧完整预算，避免紧接着再次遍历全树。
	if current && r.cached {
		return writeRoots(true)
	}
	rootsAttempted := false
	defer func() {
		if err == nil {
			return
		}
		for i := len(sides) - 1; i >= 0; i-- {
			if rollbackErr := sides[i].rollback(r.profile, fd, tick, rootsAttempted); rollbackErr != nil {
				err = errors.Join(err, errHTBIncompleteRollback, rollbackErr)
			}
		}
	}()
	adjust := func(lower bool) error {
		for i := range sides {
			s := &sides[i]
			if !s.current(r.profile.dir) {
				return errors.New("tc: 写入时根队列已改变")
			}
			for _, item := range s.changes {
				if (item.after.RateBps < item.before.RateBps) != lower {
					continue
				}
				s.attempted = append(s.attempted, item)
				if e := writeHTBBudgetClass(fd, s.idx, item.after, tick); e != nil {
					return e
				}
			}
		}
		return nil
	}
	if err = adjust(true); err != nil {
		return err
	}
	rootsAttempted = true
	if err = writeRoots(current); err != nil {
		return err
	}
	if err = adjust(false); err != nil {
		return err
	}
	for _, s := range sides {
		if err = s.verify(r.profile, fd); err != nil {
			return err
		}
	}
	return nil
}
