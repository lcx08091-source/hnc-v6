//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"maps"
	"slices"
)

var nlBatchDumpFiltersFn = nlReadTCFilters

// 每个接口/挂点只 dump 一次。读不到任一快照时整批失败，绝不将缺失证据解释为空树。
type tcBatchView struct {
	classes map[tcBatchKey]HTBClassStat
	leaves  map[tcBatchKey]rtnlQdiscBrief
	filters map[tcBatchKey][]tcIngressFilter
}

func readTCBatchView(fd int, ops []tcBatchOp) (*tcBatchView, error) {
	v := &tcBatchView{map[tcBatchKey]HTBClassStat{}, map[tcBatchKey]rtnlQdiscBrief{}, map[tcBatchKey][]tcIngressFilter{}}
	seen := map[int]bool{}
	for _, op := range ops {
		idx := op.idx
		if !seen[idx] {
			qs, err := nlBatchDumpQdiscsFn(fd, idx)
			if err != nil {
				return nil, err
			}
			cs, err := nlBatchDumpClassesFn(fd, idx)
			if err != nil {
				return nil, err
			}
			hasRoot := false
			for _, q := range qs {
				if q.ifIndex != idx {
					return nil, errors.New("tc: wrong qdisc interface")
				}
				if q.handle == rtnlHtbRootMaj && q.kind == "htb" && q.defaultMinor == rtnlDefMinor {
					hasRoot = true
				}
				if q.parent>>16 == 1 && q.parent != rtnlHtbRootMaj {
					key := tcBatchKey{idx, q.parent}
					if _, dup := v.leaves[key]; dup {
						return nil, fmt.Errorf("tc: duplicate leaf on %s", formatTCHandle(q.parent))
					}
					v.leaves[key] = q
				}
			}
			if !hasRoot || cs["1:1"].HandleRaw != rtnlHtbRootCls || cs["1:9999"].ParentRaw != rtnlHtbRootCls {
				return nil, fmt.Errorf("tc: HTB root missing on ifindex %d", idx)
			}
			for _, c := range cs {
				v.classes[tcBatchKey{idx, c.HandleRaw}] = c
			}
			seen[idx] = true
		}
		if op.kind != rtnlNewTFilter && op.kind != rtnlDelTFilter {
			continue
		}
		key := tcBatchKey{idx, op.parent}
		if _, ok := v.filters[key]; ok {
			continue
		}
		if _, ok := v.classes[key]; !ok && op.parent != rtnlHtbRootMaj {
			// 新设备的子树尚未建立，或整个父类已确认消失。
			continue
		}
		f, err := nlBatchDumpFiltersFn(fd, idx, op.parent)
		if err != nil {
			return nil, err
		}
		v.filters[key] = slices.Clone(f)
	}
	return v, nil
}

func sameTCSlot(got, want tcIngressFilter) bool {
	if got.priority != want.priority || got.protocol != want.protocol || got.kind != want.kind || got.hash {
		return false
	}
	if want.handle != 0 {
		return got.handle == want.handle
	}
	// u32 新增时 handle=0，由内核分配。相同 pref 下每对 LAN 子网都需要独立核验。
	return want.kind == "u32" && want.selector != "" && got.selector == want.selector
}

func sameTCFilter(got, want tcIngressFilter) bool {
	return sameTCSlot(got, want) && !got.hasActions && got.classID == want.classID &&
		got.markMask == want.markMask && got.selector == want.selector
}

// 对根过滤器禁止按 pref 整段删除。既有相同签名不重装，尤其避免 u32 自动分配新句柄导致累积。
// 归属冲突与“本来不存在”分开处理。上层负责检查所属功能、接口代次及其允许的句柄范围。
func (v *tcBatchView) check(op tcBatchOp) (bool, error) {
	slot := tcBatchKey{op.idx, op.parent}
	switch op.kind {
	case rtnlNewTFilter, rtnlDelTFilter:
		matches := 0
		for _, f := range v.filters[slot] {
			if !sameTCSlot(f, op.filter) {
				continue
			}
			matches++
			if matches > 1 || f.hasActions || f.classID == 0 || (op.kind == rtnlNewTFilter && !sameTCFilter(f, op.filter)) {
				return false, fmt.Errorf("tc: conflicting %s filter at pref %d on %s", f.kind, f.priority, formatTCHandle(op.parent))
			}
		}
		if op.kind == rtnlDelTFilter {
			return matches == 0, nil
		}
		return matches == 1, nil
	case rtnlNewTClass, rtnlDelTClass:
		key := tcBatchKey{op.idx, op.handle}
		current, ok := v.classes[key]
		if ok && current.ParentRaw != op.parent {
			return false, fmt.Errorf("tc: class %s has a different parent", formatTCHandle(op.handle))
		}
		if op.kind == rtnlDelTClass {
			if !ok {
				return true, nil
			}
			if v.leaves[key].handle != 0 {
				return false, fmt.Errorf("tc: class %s still has a leaf", current.ClassID)
			}
			for k, c := range v.classes {
				if k.idx == op.idx && c.ParentRaw == op.handle {
					return false, fmt.Errorf("tc: class %s has children", current.ClassID)
				}
			}
		}
	case rtnlNewQdisc, rtnlDelQdisc:
		if op.kind == rtnlDelQdisc {
			return v.leaves[slot].handle != op.handle, nil
		}
		for k, q := range v.leaves {
			if k.idx == op.idx && k.id != op.parent && q.handle == op.handle {
				return false, fmt.Errorf("tc: queue %x: already attached elsewhere", op.handle>>16)
			}
		}
	}
	return false, nil
}

func (v *tcBatchView) update(op tcBatchOp) {
	k := tcBatchKey{op.idx, op.parent}
	switch op.kind {
	case rtnlNewTClass:
		v.classes[tcBatchKey{op.idx, op.handle}] = op.class
	case rtnlDelTClass:
		delete(v.classes, tcBatchKey{op.idx, op.handle})
	case rtnlNewQdisc:
		v.leaves[k] = rtnlQdiscBrief{ifIndex: op.idx, handle: op.handle, parent: op.parent, kind: op.leaf}
	case rtnlDelQdisc:
		if v.leaves[k].handle == op.handle {
			delete(v.leaves, k)
		}
	case rtnlNewTFilter, rtnlDelTFilter:
		for i, f := range v.filters[k] {
			if sameTCSlot(f, op.filter) {
				if op.kind == rtnlDelTFilter {
					v.filters[k] = slices.Delete(v.filters[k], i, i+1)
				}
				return
			}
		}
		if op.kind == rtnlNewTFilter {
			v.filters[k] = append(v.filters[k], op.filter)
		}
	}
}

func (v *tcBatchView) verify(got *tcBatchView, ops []tcBatchOp) error {
	// 使用折叠后的最终状态，允许同一类连续调速、删除再创建，以及同样的过滤器重复下发。
	var failures []error
	for _, op := range ops {
		k := tcBatchKey{op.idx, op.parent}
		ok := true
		switch op.kind {
		case rtnlNewTClass, rtnlDelTClass:
			k.id = op.handle
			w, want := v.classes[k]
			c, have := got.classes[k]
			ok = want == have && (!want || w.ParentRaw == c.ParentRaw && limitRateMatch(c.RateBps, w.RateBps) && limitRateMatch(c.CeilBps, w.CeilBps))
		case rtnlNewQdisc, rtnlDelQdisc:
			q, w := got.leaves[k], v.leaves[k]
			ok = q.handle == w.handle && (w.handle == 0 || q.kind == w.kind)
		case rtnlNewTFilter, rtnlDelTFilter:
			found := 0
			for _, f := range got.filters[k] {
				if !sameTCSlot(f, op.filter) {
					continue
				}
				// 删除后重新安装同一个 u32 时内核可以复用旧 handle，须核验新的完整签名。
				if !slices.ContainsFunc(v.filters[k], func(w tcIngressFilter) bool { return sameTCFilter(f, w) }) {
					ok = false
					break
				}
				found++
			}
			if !ok {
				break
			}
			want := slices.ContainsFunc(v.filters[k], func(f tcIngressFilter) bool { return sameTCSlot(f, op.filter) })
			ok = found <= 1 && (!want || found == 1)
		}
		if !ok {
			failures = append(failures, fmt.Errorf("tc: readback mismatch ifindex=%d parent=%s handle=%s type=%d pref=%d protocol=%04x", op.idx, formatTCHandle(op.parent), formatTCHandle(op.handle), op.kind, op.filter.priority, op.filter.protocol))
		}
	}
	return errors.Join(failures...)
}

func verifiedBatchOps(msgs [][]byte) ([]tcBatchOp, error) {
	ops, err := decodeTCBatch(msgs)
	if err != nil {
		return nil, err
	}
	for _, op := range ops {
		if op.kind == rtnlDelTFilter && (op.handle == 0 || op.filter.kind != "fw" && op.filter.kind != "u32") {
			return nil, errors.New("tc: refusing unscoped filter deletion")
		}
		if op.kind == rtnlDelTClass && op.handle == rtnlHtbRootMaj|rtnlDefMinor {
			return nil, errors.New("tc: refusing default class removal")
		}
	}
	return ops, nil
}

// 按计划顺序模拟删除与重建，再发送第一条写命令。这样末尾过滤器归属冲突不会留下半棵子树。
func (v *tcBatchView) preflight(ops []tcBatchOp) error {
	work := tcBatchView{maps.Clone(v.classes), maps.Clone(v.leaves), make(map[tcBatchKey][]tcIngressFilter, len(v.filters))}
	for key, rows := range v.filters {
		work.filters[key] = slices.Clone(rows)
	}
	for i, op := range ops {
		if _, err := work.check(op); err != nil {
			return fmt.Errorf("tc preflight[%d]: %w", i, err)
		}
		if op.kind == rtnlNewTFilter && op.filter.protocol == rtnlEthPAll {
			// 旧内核可能只接受分协议。降级槽位也必须提前排除冲突。
			for _, p := range []uint16{rtnlEthPIP, rtnlEthPIPv6} {
				split := op
				split.filter.protocol = p
				if p == rtnlEthPIPv6 {
					split.filter.priority = fallbackIPv6FilterPrio(op.parent, op.filter.priority)
				}
				if _, err := work.check(split); err != nil {
					return fmt.Errorf("tc split preflight[%d]: %w", i, err)
				}
			}
		}
		work.update(op)
	}
	return nil
}

func sendVerifiedTCOps(fd int, ops []tcBatchOp, bestEffort bool) (int, error) {
	v, err := readTCBatchView(fd, ops)
	if err != nil {
		return 0, fmt.Errorf("tc preflight: %w", err)
	}
	if err = v.preflight(ops); err != nil {
		return 0, err
	}
	var applied []tcBatchOp
	tr := tcBatchTransport{fd: fd, before: v.check, after: func(op tcBatchOp) {
		v.update(op)
		applied = append(applied, op)
	}}
	n, sendErr := tr.send(ops, bestEffort)
	if len(applied) == 0 {
		return n, sendErr
	}
	got, err := readTCBatchView(fd, applied)
	if err != nil {
		return n, errors.Join(sendErr, fmt.Errorf("tc readback failed: %w", err))
	}
	return n, errors.Join(sendErr, v.verify(got, applied))
}

// 上层已确认根树和功能归属的场景。不会补根、批量删除同优先级的第三方过滤器或猜测降级结果。
func nlSendVerifiedBatch(fd int, msgs [][]byte, bestEffort bool) (int, error) {
	ops, err := verifiedBatchOps(msgs)
	if err != nil {
		return 0, err
	}
	return sendVerifiedTCOps(fd, ops, bestEffort)
}
