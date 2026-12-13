package main

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// 读回器已经核实根归属。本路径从不经批处理补根或猜测已有类的来源。
var sendLeashNativeBatch = func(fd int, msgs [][]byte) (int, error) { return nlSendVerifiedBatch(fd, msgs, false) }

type leashSide struct {
	dev       string
	idx, kbps int
	spec      v6SpecialClassSpec
	prior     v6SpecialSlot
}

func newLeashSide(dev string, idx, kbps int) leashSide {
	leaf := v6LeashLeafDown
	if dev == "ifb0" {
		leaf = v6LeashLeafUp
	}
	return leashSide{dev: dev, idx: idx, kbps: kbps, spec: v6SpecialClassSpec{classID: rtnlHtbRootMaj | uint32(v6LeashClassMinor), leafHandle: leaf, mark: v6LeashDefaultMark, mask: v6SpecialFilterMask, prio4: v6LeashFilterPrioV4, prio6: v6LeashFilterPrioV6}}
}

func (t leashSide) matches(s v6SpecialSlot, mode string) bool {
	if t.kbps < 0 {
		return s.absent()
	}
	rate := kbpsToBytesPerSec(t.kbps)
	if s.oldMask() || s.class.HandleRaw != t.spec.classID || s.class.ParentRaw != rtnlHtbRootCls || s.class.Prio != 7 || !limitRateMatch(s.class.RateBps, rate) || !limitRateMatch(s.class.CeilBps, rate) ||
		s.leafHandle != t.spec.leafHandle || (!s.all && !s.ipv4) || !s.ipv6 {
		return false
	}
	if mode == "off" {
		return s.leafKind == "pfifo"
	}
	return s.leafKind == "fq_codel" || s.leafKind == "fq" || s.leafKind == "sfq" || s.leafKind == "pfifo"
}

// 任一方向的签名冲突都必须在首条写入之前发现。被重建的同名、同编号接口也需要重新读树。
// 脚本只在写入前缺乏可用原生通道时启用，不能用第二轮未核验的命令掩盖部分提交。
func (a *DataplaneActor) reconcileLeash(h dpTierHooks, dir string, kbps int) (result error) {
	iface := readHotspotIfaceName(dir)
	last := a.leashSpec
	if iface == "" && kbps < 0 && last.dir == dir {
		iface = last.iface
	}
	key := "leash:" + dir + ":" + iface
	defer func() {
		if result != nil {
			delete(a.reconcileMap, key)
			a.leashSpec.active = false
			a.leashSpec.rateKbps = 0
		}
		a.publishSnapshotLocked()
	}()
	if !isValidHotspotIfaceName(iface) || iface == "ifb0" {
		return errors.New("UpdateLeash: hotspot interface inactive")
	}
	unlock, err := h.acquireLock(dir, "update_leash")
	if err != nil {
		return err
	}
	defer unlock()
	sig, active := tierSignature(h, dir, iface)
	idx := sig.index
	if !active {
		if kbps >= 0 || last.dir != dir || last.iface != iface || readHotspotIfaceName(dir) != "" {
			return errors.New("UpdateLeash: hotspot generation changed")
		}
		idx, err = h.ifaceIndex(iface)
		if err != nil || idx <= 0 || idx != last.ifindex {
			return errors.New("UpdateLeash: cannot verify previous hotspot")
		}
	}
	a.trackIfindexLocked(dir, iface, idx)
	ifb, ifbErr := h.ifaceIndex("ifb0")
	if ifbErr != nil || ifb <= 0 || ifb == idx {
		ifb = 0
	}
	a.trackIfindexLocked(dir, "ifb0", ifb)
	fd := -1
	if a.nativeProbeAllowsRTNL(iface, idx) {
		if socket, e := a.ensureSocket(h); e == nil {
			fd = socket
		} else {
			a.nlFallbacks.Add(1)
		}
	}
	sides := []leashSide{newLeashSide(iface, idx, kbps)}
	if ifb > 0 && (h.ownedRoot(dir, "ifb0", ifb) || fd < 0 && matchesHTBMarker(dir, "ifb0", ifb, rtnlTcHRoot)) {
		up := -1
		if kbps > 0 && systemSupportsIFB(dir) && h.ifbPathReady(idx, ifb) {
			up = kbps
		}
		sides = append(sides, newLeashSide("ifb0", ifb, up))
	}
	aqm := readTCLeafAQMMode(dir)
	digest := fmt.Sprintf("%d:%d:%d:%d:%s", idx, ifb, kbps, sides[len(sides)-1].kbps, aqm)
	same := func() bool {
		if active {
			now, ok := tierSignature(h, dir, iface)
			if !ok || !sig.same(now) {
				return false
			}
		} else if readHotspotIfaceName(dir) != "" {
			return false
		}
		for _, s := range sides {
			if i, e := h.ifaceIndex(s.dev); e != nil || i != s.idx {
				return false
			}
		}
		return true
	}
	var write leashChange
	for i := range sides {
		s := &sides[i]
		state, e := inspectV6SpecialClass(dir, s.dev, s.idx, fd, s.spec)
		if e != nil {
			if fd >= 0 {
				a.resetSocket(h)
			}
			return fmt.Errorf("UpdateLeash: inspect %s: %w", s.dev, e)
		}
		s.prior = state.target
		if s.matches(s.prior, aqm) && (kbps < 0 || aqm == "off" || s.prior.leafKind == "fq_codel" || a.reconcileMap[key] == digest) {
			continue
		}
		s.plan(dir, aqm, fd < 0, &write)
	}
	if !same() {
		return errors.New("UpdateLeash: interface changed during preflight")
	}
	if len(write.msgs) == 0 && len(write.lines) == 0 {
		a.dedupHits.Add(1)
		a.savedForks.Add(1)
	} else {
		start := time.Now()
		if fd >= 0 {
			_, err = sendLeashNativeBatch(fd, write.msgs)
			a.nlOpsTotal.Add(1)
			a.savedForks.Add(1)
		} else {
			err = write.tc(h)
			a.tier3Batches.Add(1)
		}
		a.lastApplyUsec.Store(max(1, time.Since(start).Microseconds()))
		for _, s := range sides {
			state, e := inspectV6SpecialClass(dir, s.dev, s.idx, fd, s.spec)
			if e != nil {
				err = errors.Join(err, fmt.Errorf("UpdateLeash: verify %s: %w", s.dev, e))
				continue
			}
			if !s.matches(state.target, aqm) {
				err = errors.Join(err, fmt.Errorf("UpdateLeash: %s readback mismatch", s.dev))
			}
		}
		if err != nil {
			if fd >= 0 {
				a.resetSocket(h)
			}
			return err
		}
		if !same() {
			return errors.New("UpdateLeash: interface changed during apply")
		}
	}
	if a.reconcileMap == nil {
		a.reconcileMap = make(map[string]string)
	}
	a.reconcileMap[key] = digest
	a.leashSpec = v6LeashDesiredState{}
	if kbps > 0 {
		a.leashSpec = v6LeashDesiredState{dir: dir, iface: iface, ifindex: idx, active: true, leashMark: v6LeashDefaultMark, rateKbps: kbps}
	}
	return nil
}

type leashChange struct {
	msgs  [][]byte
	lines []string
}

func (c *leashChange) tc(h dpTierHooks) error {
	bin := h.resolveBin("tc")
	if bin == "" {
		return errors.New("UpdateLeash: tc missing")
	}
	if err := h.runTier3Cmd(bin, []string{"-batch", "-"}, []byte(strings.Join(c.lines, "\n")+"\n")); err != nil {
		return fmt.Errorf("UpdateLeash: tc apply: %w", err)
	}
	return nil
}

func (t leashSide) plan(dir, mode string, script bool, c *leashChange) {
	spec, p := t.spec, t.prior
	add := func(msg []byte, line string) {
		if script {
			c.lines = append(c.lines, line)
		} else {
			c.msgs = append(c.msgs, msg)
		}
	}
	removeLeaf := func() {
		add(buildDelQdiscMsg(rtnlNextSeq(), t.idx, spec.classID, spec.leafHandle), fmt.Sprintf("qdisc del dev %s parent 1:9990 handle %x:", t.dev, spec.leafHandle>>16))
	}
	if t.kbps < 0 || p.oldMask() {
		if p.absent() {
			return
		}
		removing := t.kbps < 0
		for _, f := range []struct {
			present     bool
			proto, prio uint16
			name        string
		}{
			{removing && p.all || p.oldAll, rtnlEthPAll, spec.prio4, "all"}, {removing && p.ipv4 || p.oldIPv4, rtnlEthPIP, spec.prio4, "ip"}, {removing && p.ipv6 || p.oldIPv6, rtnlEthPIPv6, spec.prio6, "ipv6"},
		} {
			if f.present {
				add(buildDelFilterMsg(rtnlNextSeq(), t.idx, rtnlHtbRootMaj, spec.mark, f.prio, f.proto, "fw"),
					fmt.Sprintf("filter del dev %s parent 1: protocol %s prio %d handle 0x%x fw", t.dev, f.name, f.prio, spec.mark))
			}
		}
		if removing {
			if p.leafHandle != 0 {
				removeLeaf()
			}
			add(buildDelClassMsg(rtnlNextSeq(), t.idx, rtnlHtbRootCls, spec.classID), "class del dev "+t.dev+" parent 1:1 classid 1:9990")
			return
		}
		p.all, p.ipv4, p.ipv6 = p.all && !p.oldAll, p.ipv4 && !p.oldIPv4, p.ipv6 && !p.oldIPv6
	}
	rate := kbpsToBytesPerSec(t.kbps)
	b := buildUpdateLeashUpsertBatch(t.idx, t.dev == "ifb0", rate, spec.mark, spec.mask, readPschedTickInUsec())
	b = swapBatchLeafToScaledPfifoIfOff(b, t.idx, spec.classID, spec.leafHandle, rate, mode)
	lines := buildTier3UpdateLeashBatchLines(t.dev, false, true, spec.mark, spec.mask, t.kbps, dir)
	if t.dev == "ifb0" {
		lines[1] = strings.Replace(lines[1], "handle 9990:", "handle 9991:", 1)
	}
	add(b[0], lines[0])
	if !p.all && !p.ipv4 {
		add(b[2], lines[2])
	}
	if !p.ipv6 {
		add(b[3], lines[3])
	}
	kind := "fq_codel"
	if mode == "off" {
		kind = "pfifo"
	}
	if script {
		kind = strings.Fields(resolveTier3LeafQdiscSpec(dir, false, t.kbps))[0]
	}
	// tc 同句柄不能跨种类 replace；先精确撤销刚核验的叶子。
	if p.leafHandle != 0 && p.leafKind != kind {
		removeLeaf()
	}
	add(b[1], lines[1])
}
