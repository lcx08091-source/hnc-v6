//go:build linux || android

package main

import (
	"errors"
	"fmt"
)

// 只有已确认空槽，或者类、根 fw 和所挂队列相互一致，才允许往下执行。
// 不能因为类号或 handle 等于旧版本的预设值就把 OEM 对象当成 HNC 可撤销的资源。
func inspectV6SpecialTree(dir, iface string, idx int, spec v6SpecialClassSpec, qs []rtnlQdiscBrief, cs map[string]HTBClassStat, fs []tcIngressFilter) (v6SpecialState, error) {
	var st v6SpecialState
	root, err := inspectHTBRootForIface(dir, iface, idx, rtnlDefMinor, qs, cs)
	if err != nil {
		return st, err
	}
	if !root.haveRoot || !root.haveDef {
		return st, fmt.Errorf("tc: %s missing 1:1 or 1:9999", iface)
	}
	st.root, st.def = root.root, root.def
	if spec.classID>>16 != 1 || spec.leafHandle == 0 || spec.mark == 0 || spec.mark&^spec.mask != 0 || spec.mask&0xffff != 0 || spec.prio4 == 0 || spec.prio6 == 0 {
		return st, errors.New("tc: invalid special class spec")
	}
	express := spec.classID == rtnlHtbRootMaj|uint32(v6ExpressClassMinor)
	if spec.legacyClassID != 0 {
		if !express || spec.legacyClassID != rtnlHtbRootMaj|uint32(v6ExpressLegacyClassMinor) || spec.legacyLeaf == 0 {
			return st, errors.New("tc: invalid legacy class spec")
		}
	}
	for _, f := range fs {
		if f.hash {
			continue
		}
		legacy := express && ((f.priority == v6ExpressLegacyPrioV4 && (f.protocol == rtnlEthPAll || f.protocol == rtnlEthPIP)) || (f.priority == v6ExpressLegacyPrioV6 && f.protocol == rtnlEthPIPv6))
		inTarget := f.priority == spec.prio4 || f.priority == spec.prio6 || f.classID == spec.classID
		inLegacy := spec.legacyClassID != 0 && f.classID == spec.legacyClassID
		legacyFW := legacy && f.kind == "fw" && (f.handle == spec.mark || f.handle == v6ExpressDefaultMark)
		if !inTarget && !inLegacy && !legacyFW {
			continue
		}
		slot, id, p4, p6 := &st.target, spec.classID, spec.prio4, spec.prio6
		if inLegacy || legacyFW {
			slot, id, p4, p6 = &st.legacy, spec.legacyClassID, v6ExpressLegacyPrioV4, v6ExpressLegacyPrioV6
		}
		old := spec.mask == v6SpecialFilterMask && f.markMask == DefaultAppQoSMarkMask
		if id == 0 || f.classID != id || f.kind != "fw" || f.hasActions || f.handle != spec.mark || (!old && f.markMask != spec.mask) {
			return st, fmt.Errorf("tc: %s foreign root filter at pref %d", iface, f.priority)
		}
		var matched *bool
		switch {
		case f.priority == p4 && f.protocol == rtnlEthPAll:
			matched = &slot.all
			slot.oldAll = old
		case f.priority == p4 && f.protocol == rtnlEthPIP:
			matched = &slot.ipv4
			slot.oldIPv4 = old
		case f.priority == p6 && f.protocol == rtnlEthPIPv6:
			matched = &slot.ipv6
			slot.oldIPv6 = old
		}
		if matched == nil || *matched {
			return st, fmt.Errorf("tc: %s unexpected or duplicate classifier for %s", iface, formatTCHandle(id))
		}
		*matched = true
	}
	check := func(slot *v6SpecialSlot, id, handle uint32) error {
		if id == 0 {
			return nil
		}
		name := formatTCHandle(id)
		q, err := managedLeaf(qs, id, handle, handle)
		if err != nil {
			return err
		}
		slot.leafHandle, slot.leafKind = q.handle, q.kind
		if q.handle != 0 && q.kind != "fq_codel" && q.kind != "fq" && q.kind != "sfq" && q.kind != "pfifo" {
			return fmt.Errorf("tc: %s foreign queue %s on %s", iface, q.kind, name)
		}
		for _, c := range cs {
			if c.ParentRaw == id {
				return fmt.Errorf("tc: %s children on %s", iface, name)
			}
		}
		c, ok := cs[name]
		if !ok && slot.absent() && q.kind == "" {
			return nil
		}
		if !ok || c.HandleRaw != id || c.ParentRaw != rtnlHtbRootCls || c.RateBps == 0 || c.CeilBps < c.RateBps {
			return fmt.Errorf("tc: %s unsigned or incomplete %s", iface, name)
		}
		recoverable := !slot.hasFW() && spec.unfinishedClass.matchesUnfinished(c, q.handle, q.kind)
		if !recoverable && !slot.hasFW() {
			return fmt.Errorf("tc: %s missing filter signature on %s", iface, name)
		}
		slot.class = c
		if !recoverable && slot == &st.legacy && (q.handle != handle || !slot.all && !(slot.ipv4 && slot.ipv6)) && !spec.unfinishedClass.matchesInterruptedLegacy(*slot) {
			return fmt.Errorf("tc: %s legacy signature incomplete on %s", iface, name)
		}
		return nil
	}
	if err := check(&st.target, spec.classID, spec.leafHandle); err != nil {
		return st, err
	}
	if err := check(&st.legacy, spec.legacyClassID, spec.legacyLeaf); err != nil {
		return st, err
	}
	return st, nil
}

func readV6SpecialClass(dir, iface string, idx, fd int, spec v6SpecialClassSpec) (v6SpecialState, error) {
	var st v6SpecialState
	if idx <= 0 || dir == "" || !isValidHotspotIfaceName(iface) {
		return st, errors.New("tc: invalid special class interface")
	}
	if fd < 0 {
		return readV6SpecialText(dir, iface, idx, spec)
	}
	qs, err := nlBatchDumpQdiscsFn(fd, idx)
	if err != nil {
		return st, err
	}
	cs, err := nlBatchDumpClassesFn(fd, idx)
	if err != nil {
		return st, err
	}
	fs, err := nlBatchDumpFiltersFn(fd, idx, rtnlHtbRootMaj)
	if err != nil {
		return st, err
	}
	name, err := nlOwnedIfaceName(idx)
	if err != nil || name != iface {
		return st, fmt.Errorf("tc: interface changed for %s", iface)
	}
	st, err = inspectV6SpecialTree(dir, iface, idx, spec, qs, cs, fs)
	if err != nil {
		return st, err
	}
	for _, slot := range []v6SpecialSlot{st.target, st.legacy} {
		if slot.class.HandleRaw == 0 {
			continue
		}
		inner, err := nlBatchDumpFiltersFn(fd, idx, slot.class.HandleRaw)
		if err != nil {
			return st, err
		}
		if len(inner) != 0 {
			return st, fmt.Errorf("tc: %s unexpected inner filters on %s", iface, slot.class.ClassID)
		}
	}
	return st, nil
}
