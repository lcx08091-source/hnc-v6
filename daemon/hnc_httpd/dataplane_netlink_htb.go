//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
)

// 低层入口只补齐已经持有的根树。新建根或迁移 mq 挂点由 tc_manager 持锁、登记代次。
type ownedHTBState struct {
	iface             string
	root, def         HTBClassStat
	haveRoot, haveDef bool
	leaf              rtnlQdiscBrief
}

var nlOwnedIfaceName = func(idx int) (string, error) {
	link, err := net.InterfaceByIndex(idx)
	if err != nil {
		return "", err
	}
	return link.Name, nil
}

func inspectOwnedHTBRoot(dir string, idx int, minor uint16, qs []rtnlQdiscBrief, cs map[string]HTBClassStat) (ownedHTBState, error) {
	var state ownedHTBState
	if idx <= 0 || dir == "" || minor != rtnlDefMinor {
		return state, errors.New("tc: invalid HTB root request")
	}
	iface, err := nlOwnedIfaceName(idx)
	if err != nil {
		return state, fmt.Errorf("tc: interface %d unavailable: %w", idx, err)
	}
	return inspectHTBRootForIface(dir, iface, idx, minor, qs, cs)
}

// 原生路径反查网卡名，受限路径在 tc 读取前后分别验证 ifindex。两者共用同一套根归属约束。
func inspectHTBRootForIface(dir, iface string, idx int, minor uint16, qs []rtnlQdiscBrief, cs map[string]HTBClassStat) (ownedHTBState, error) {
	var state ownedHTBState
	var err error
	state.iface = iface
	have := false
	for _, q := range qs {
		if q.ifIndex != idx {
			return state, fmt.Errorf("tc: qdisc dump for another interface %d", q.ifIndex)
		}
		if q.handle != rtnlHtbRootMaj {
			continue
		}
		if have || q.kind != "htb" || q.defaultMinor != uint32(minor) || !matchesHTBMarker(dir, iface, idx, q.parent) {
			return state, fmt.Errorf("tc: unowned HTB root on %s", iface)
		}
		have = true
	}
	if !have {
		return state, fmt.Errorf("tc: HTB root 1: missing on %s", iface)
	}
	state.root, state.haveRoot = cs["1:1"]
	def := rtnlHtbRootMaj | uint32(minor)
	state.def, state.haveDef = cs[formatTCHandle(def)]
	if state.haveRoot && (state.root.HandleRaw != rtnlHtbRootCls ||
		(state.root.ParentRaw != rtnlHtbRootMaj && state.root.ParentRaw != rtnlTcHRoot) ||
		state.root.RateBps == 0 || state.root.CeilBps == 0) {
		return state, fmt.Errorf("tc: invalid 1:1 on %s", iface)
	}
	if state.haveDef && (!state.haveRoot || state.def.HandleRaw != def || state.def.ParentRaw != rtnlHtbRootCls || state.def.RateBps == 0 || state.def.CeilBps == 0) {
		return state, fmt.Errorf("tc: invalid default class on %s", iface)
	}
	for _, c := range cs {
		if c.ParentRaw == def {
			return state, fmt.Errorf("tc: default class on %s has external children", iface)
		}
	}
	for _, q := range qs {
		if q.parent == rtnlHtbRootCls && q.handle != 0 {
			return state, fmt.Errorf("tc: unexpected leaf on %s 1:1", iface)
		}
	}
	state.leaf, err = managedLeaf(qs, def, uint32(minor)<<16, 0x79990000)
	if err == nil && state.leaf.kind != "" && !state.haveDef {
		err = errors.New("tc: leaf without default class")
	}
	return state, err
}

func readOwnedHTBRoot(dir string, fd, idx int, minor uint16) (ownedHTBState, error) {
	qs, err := nlBatchDumpQdiscsFn(fd, idx)
	if err != nil {
		return ownedHTBState{}, fmt.Errorf("tc: qdisc snapshot: %w", err)
	}
	cs, err := nlBatchDumpClassesFn(fd, idx)
	if err != nil {
		return ownedHTBState{}, fmt.Errorf("tc: class snapshot: %w", err)
	}
	return inspectOwnedHTBRoot(dir, idx, minor, qs, cs)
}

func nlVerifyOwnedHTBRootOnSocket(dir string, fd, idx int) error {
	s, err := readOwnedHTBRoot(dir, fd, idx, rtnlDefMinor)
	if err != nil {
		return err
	}
	if !s.haveRoot || !s.haveDef {
		return fmt.Errorf("tc: required classes missing on ifindex %d", idx)
	}
	return nil
}

// tune 为 false 时只补缺失的类。不可把局域网加速等功能触发的补挂变成重置全局限速。
func reconcileOwnedHTBRoot(dir string, fd, idx int, minor uint16, rate uint64, tune bool) error {
	if minor == 0 {
		minor = rtnlDefMinor
	}
	before, err := readOwnedHTBRoot(dir, fd, idx, minor)
	if err != nil {
		return err
	}
	if !tune && before.haveRoot {
		rate = before.root.RateBps
	}
	if rate == 0 {
		rate = DefaultHTBRootRateBps
	}
	def := rtnlHtbRootMaj | uint32(minor)
	// 根和默认类分别恢复。根有上限时，默认类也从该根借用，
	// 避免新建默认类固定在较低的旧总速率。
	defaultRate, defaultBurst := htbChildTerms(rate, DefaultHTBRootRateBps, DefaultHTBRootRateBps, DefaultHTBRootBurstB)
	set := func(parent, h uint32, guarantee, ceil uint64, burst, cburst, quantum, prio uint32) error {
		seq := rtnlNextSeq()
		msg := buildHTBClassUpsertMsg(seq, idx, parent, h, guarantee, ceil, burst, cburst, quantum, prio, readPschedTickInUsec())
		if err := nlBatchSendAckFn(fd, msg, seq); err != nil {
			return fmt.Errorf("tc: update %s: %w", formatTCHandle(h), err)
		}
		return nil
	}
	updateRoot := !before.haveRoot || tune && (before.root.RateBps != rate || before.root.CeilBps != rate)
	updateDef := !before.haveDef || tune && (before.def.RateBps != defaultRate || before.def.CeilBps != DefaultHTBRootRateBps)
	if updateRoot {
		burst := hncBurstBytesForRate(rate, false)
		if err := set(rtnlHtbRootMaj, rtnlHtbRootCls, rate, rate, burst, burst, hncQuantumForRate(rate), 0); err != nil {
			return err
		}
	}
	if updateDef {
		prio, quantum := uint32(0), uint32(200000)
		if defaultRate == htbSharedRate {
			prio, quantum = 3, hncQuantumForRate(DefaultHTBRootRateBps)
		}
		if err := set(rtnlHtbRootCls, def, defaultRate, DefaultHTBRootRateBps, defaultBurst, DefaultHTBRootBurstB, quantum, prio); err != nil {
			return err
		}
	}
	attached := false
	if before.leaf.kind == "" {
		kind := nlAttachAdaptiveLeafQdiscWithMode(fd, idx, def, uint32(minor)<<16, rate, readTCLeafAQMMode(dir))
		attached = kind != "kernel_default"
	}
	after, err := readOwnedHTBRoot(dir, fd, idx, minor)
	if err != nil {
		return err
	}
	if !after.haveRoot || !after.haveDef {
		return errors.New("tc: root or default class differs after update")
	}
	for _, pair := range []struct {
		prior, current HTBClassStat
		changed        bool
	}{
		{before.root, after.root, updateRoot}, {before.def, after.def, updateDef},
	} {
		wantRate, wantCeil := pair.prior.RateBps, pair.prior.CeilBps
		if pair.changed {
			wantRate, wantCeil = rate, rate
			if pair.current.HandleRaw == def {
				wantRate, wantCeil = defaultRate, DefaultHTBRootRateBps
			}
		}
		if pair.current.RateBps != wantRate || pair.current.CeilBps != wantCeil {
			return fmt.Errorf("tc: unexpected rate after updating %s", pair.current.ClassID)
		}
	}
	if attached && after.leaf.handle != uint32(minor)<<16 ||
		before.leaf.kind != "" && (before.leaf.handle != after.leaf.handle || before.leaf.kind != after.leaf.kind) {
		return errors.New("tc: default leaf changed unexpectedly")
	}
	return nil
}

func ensureMissingHTBClasses(dir string, fd, idx int, minor uint16, rate uint64) error {
	return reconcileOwnedHTBRoot(dir, fd, idx, minor, rate, false)
}

// 所有涉及的接口通过只读检查后才补挂。一个接口缺少归属不能使另一个先执行部分批次。
func ensureBatchHTBRoots(dir string, fd int, msgs [][]byte) error {
	var indices []int
	creating := map[int]bool{}
	for _, m := range msgs {
		if len(m) < rtnlMsgHdrLen+rtnlTcMsgLen || int(binary.LittleEndian.Uint32(m)) != len(m) {
			return errors.New("tc: malformed batch")
		}
		idx := int(int32(binary.LittleEndian.Uint32(m[20:])))
		if idx <= 0 {
			return errors.New("tc: invalid batch interface")
		}
		if _, seen := creating[idx]; !seen {
			indices = append(indices, idx)
			creating[idx] = false
		}
		if binary.LittleEndian.Uint16(m[4:]) == rtnlNewTClass {
			creating[idx] = true
		}
	}
	var repair []int
	for _, idx := range indices {
		s, err := readOwnedHTBRoot(dir, fd, idx, rtnlDefMinor)
		if err != nil {
			return err
		}
		if !s.haveRoot || !s.haveDef {
			if !creating[idx] {
				return fmt.Errorf("tc: required classes missing on ifindex %d", idx)
			}
			repair = append(repair, idx)
		}
	}
	for _, idx := range repair {
		if err := nlBatchEnsureHTBRootFn(dir, fd, idx, rtnlDefMinor, DefaultHTBRootRateBps); err != nil {
			return err
		}
		if err := nlVerifyOwnedHTBRootOnSocket(dir, fd, idx); err != nil {
			return err
		}
	}
	return nil
}
