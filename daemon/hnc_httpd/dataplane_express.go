package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 当前内核已验证下行。部分设备只能在 FORWARD 打标，包进入 IFB 时还没有
// 实时业务标志，不能仅凭存在 ifb0 声称上行也生效。
var errExpressDownOnly = errors.New("护航只核实了下行，未确认上行提前打标和 IFB 重定向")

var expressEarlyMarkReady = func(h dpTierHooks, dir, iface string, idx, ifb int) bool {
	if ifb <= 0 || !h.clsactPinnedReady(dir, iface) {
		return false
	}
	need6, _ := fwV6Needed(dir)
	return limitIFBReady(idx, ifb, need6) == nil
}

type expressSide struct {
	iface      string
	idx        int
	up, enable bool
	root, bg   uint64
	spec       v6SpecialClassSpec
	before     v6SpecialState
}

func expressSlotCanMigrate(dir, iface string, idx int) bool {
	// 旧类 1:10 与设备编号重叠。配置或标识不可读时绝不执行旧类删除。
	if _, e := os.Lstat(filepath.Join(dir, "run", fmt.Sprintf("tc_class_owned_%s.%d.10", iface, idx))); !os.IsNotExist(e) {
		return false
	}
	raw, _, e := readBackupRegular(rulesFilePath(dir), controlRulesMaxBytes)
	if e != nil {
		return false
	}
	root, e := decodeControlRules(raw)
	if e != nil || validateRestoreSlots(root) != nil {
		return false
	}
	devs, _ := root["devices"].(map[string]any)
	for _, v := range devs {
		d, _ := v.(map[string]any)
		if anyToRuleInt(d["mark_id"]) == 10 {
			return false
		}
	}
	return true
}

func newExpressSide(dir, iface string, idx, fd int, up, enable bool, mark, mask uint32, bgKbps int) (expressSide, error) {
	spec := v6SpecialClassSpec{classID: rtnlHtbRootMaj | uint32(v6ExpressClassMinor), leafHandle: v6ExpressLeafDown,
		mark: mark & mask, mask: mask, prio4: v6ExpressFilterPrioV4, prio6: v6ExpressFilterPrioV6}
	if up {
		spec.leafHandle = v6ExpressLeafUp
	}
	if expressSlotCanMigrate(dir, iface, idx) {
		spec.legacyClassID = rtnlHtbRootMaj | uint32(v6ExpressLegacyClassMinor)
		spec.legacyLeaf = v6ExpressLegacyLeafDown
		if up {
			spec.legacyLeaf = v6ExpressLegacyLeafUp
		}
	}
	st, err := inspectV6SpecialClass(dir, iface, idx, fd, spec)
	if err != nil {
		return expressSide{}, err
	}
	root := st.root.CeilBps
	if root < 125 || root/125 > 1<<31-1 {
		return expressSide{}, fmt.Errorf("护航根速率不可用: %s", iface)
	}
	bg := root
	if enable && bgKbps > 0 && kbpsToBytesPerSec(bgKbps) < root {
		bg = kbpsToBytesPerSec(bgKbps)
	}
	return expressSide{iface, idx, up, enable, root, bg, spec, st}, nil
}

func (side expressSide) satisfied(st v6SpecialState) bool {
	if !st.legacy.absent() || !limitRateMatch(st.root.CeilBps, side.root) {
		return false
	}
	if !side.enable && side.before.target.absent() && side.before.legacy.absent() {
		return st.target.absent() && st.def.CeilBps == side.before.def.CeilBps
	}
	if !limitRateMatch(st.def.CeilBps, side.bg) || !limitRateMatch(st.def.RateBps, side.bg) {
		return false
	}
	if !side.enable {
		return st.target.absent()
	}
	s := st.target
	rate := min(side.root, max(side.root/4, uint64(2500000)))
	return !s.oldMask() && s.class.HandleRaw == side.spec.classID && s.class.Prio == 0 && limitRateMatch(s.class.RateBps, rate) &&
		limitRateMatch(s.class.CeilBps, side.root) && s.leafHandle == side.spec.leafHandle && s.leafKind != "" &&
		(s.all || s.ipv4 && s.ipv6)
}

// 只生成实际出现、归属已核实的分类器删除。两个后端使用同一组选择器。
func (side expressSide) teardown(legacy, oldOnly bool) (msgs [][]byte, lines []string) {
	s, id, p4, p6 := side.before.target, side.spec.classID, side.spec.prio4, side.spec.prio6
	if legacy {
		s, id, p4, p6 = side.before.legacy, side.spec.legacyClassID, v6ExpressLegacyPrioV4, v6ExpressLegacyPrioV6
	}
	if s.absent() {
		return
	}
	for _, f := range []struct {
		found, old  bool
		prio, proto uint16
		name        string
	}{
		{s.all, s.oldAll, p4, rtnlEthPAll, "all"}, {s.ipv4, s.oldIPv4, p4, rtnlEthPIP, "ip"}, {s.ipv6, s.oldIPv6, p6, rtnlEthPIPv6, "ipv6"},
	} {
		if !f.found || oldOnly && !f.old {
			continue
		}
		msgs = append(msgs, buildDelFilterMsg(rtnlNextSeq(), side.idx, rtnlHtbRootMaj, side.spec.mark, f.prio, f.proto, "fw"))
		// 删除 fw 时内核按已验证的协议、优先级和句柄查询，旧 tc 不接受带掩码的删除语法。
		lines = append(lines, fmt.Sprintf("filter del dev %s parent 1: protocol %s prio %d handle 0x%x fw", side.iface, f.name, f.prio, side.spec.mark))
	}
	if oldOnly {
		return
	}
	if s.leafHandle != 0 {
		msgs = append(msgs, buildDelQdiscMsg(rtnlNextSeq(), side.idx, id, s.leafHandle))
		lines = append(lines, fmt.Sprintf("qdisc del dev %s parent 1:%x handle %x:", side.iface, id&0xffff, s.leafHandle>>16))
	}
	msgs = append(msgs, buildDelClassMsg(rtnlNextSeq(), side.idx, rtnlHtbRootCls, id))
	lines = append(lines, fmt.Sprintf("class del dev %s parent 1:1 classid 1:%x", side.iface, id&0xffff))
	return
}

func (side expressSide) plan(dir string, fd int, tick float64) ([][]byte, []string) {
	if side.satisfied(side.before) {
		return nil, nil
	}
	msgs, lines := side.teardown(true, false)
	if !side.enable {
		m, l := side.teardown(false, false)
		msgs = append(msgs, m...)
		lines = append(lines, l...)
		// 仅复用默认类复位消息，禁止对未观察到的 pref 作推测删除。
		reset := buildVectorExpressRemoveBatch(side.idx, side.up, side.root, side.spec.mark, side.spec.mask, tick)
		msgs = append(msgs, reset[len(reset)-1])
		lines = append(lines, fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9999 htb rate %dkbit ceil %dkbit prio 7", side.iface, side.bg/125, side.bg/125))
		return msgs, lines
	}
	p := side.before.target
	if p.oldMask() {
		m, l := side.teardown(false, true)
		msgs, lines = append(msgs, m...), append(lines, l...)
		p.all, p.ipv4, p.ipv6 = p.all && !p.oldAll, p.ipv4 && !p.oldIPv4, p.ipv6 && !p.oldIPv6
	}
	b := buildVectorExpressUpsertBatch(side.idx, side.up, side.root, side.bg, side.spec.mark, side.spec.mask, tick)
	rate, bg := int(side.root/125), int(side.bg/125)
	next := buildTier3VectorExpressBatchLinesWithCaps(dir, side.iface, false, true, false, false, side.spec.mark, side.spec.mask, bg, rate, 0)
	if side.up {
		next[1] = strings.Replace(next[1], "handle 8010:", "handle 8110:", 1)
	}
	add := func(i int) {
		if fd >= 0 {
			msgs = append(msgs, b[i])
		} else {
			lines = append(lines, next[i])
		}
	}
	add(0)
	// 保留匹配的协议，避免在同一 pref 强行将 IPv4 改为 all。仅换掉旧掩码。
	if !p.all && !p.ipv4 {
		add(2)
	}
	if !p.ipv6 {
		add(3)
	}
	want := "fq_codel"
	if fd < 0 {
		want = strings.Fields(resolveTier3LeafQdiscSpec(dir, true, rate))[0]
	}
	if p.leafHandle != 0 && p.leafKind != want {
		msgs = append(msgs, buildDelQdiscMsg(rtnlNextSeq(), side.idx, side.spec.classID, side.spec.leafHandle))
		lines = append(lines, fmt.Sprintf("qdisc del dev %s parent 1:8010 handle %x:", side.iface, side.spec.leafHandle>>16))
	}
	add(1)
	add(4)
	return msgs, lines
}

func liveExpressTargets(dir, primary string) ([]V6ManagedDownstream, error) {
	inputs := CollectLiveIfaceProbeInputs(dir)
	if inputs == nil {
		return nil, errors.New("下游接口枚举失败")
	}
	return analyzeMultiInputs(0, inputs, primary, nil, false, "").ManagedDownstreams, nil
}

func expressDownstreams(h dpTierHooks, dir, primary string, idx int) ([]V6ManagedDownstream, error) {
	targets := []V6ManagedDownstream{{Name: primary, Ifindex: idx, ShapeEnabled: true}}
	if h.expressTargets == nil {
		return targets, nil
	}
	ifaces, err := h.expressTargets(dir, primary)
	if err != nil {
		return nil, err
	}
	for _, d := range ifaces {
		if d.Name == primary {
			if !d.ShapeEnabled || d.Ifindex != idx {
				return nil, errors.New("主热点已改变或变成桥接口成员")
			}
			continue
		}
		if !d.ShapeEnabled {
			continue
		}
		if !isValidHotspotIfaceName(d.Name) || d.Name == "ifb0" || d.Ifindex <= 0 {
			return nil, errors.New("下游接口标识无效")
		}
		for _, old := range targets {
			if d.Name == old.Name || d.Ifindex == old.Ifindex {
				return nil, errors.New("下游接口重复")
			}
		}
		// 仅处理实际有 HNC 根的附加下游；未托管的 USB 网络不能被自动接管。
		if h.ownedRoot(dir, d.Name, d.Ifindex) {
			targets = append(targets, d)
		}
	}
	return targets, nil
}

func verifyExpressGeneration(h dpTierHooks, dir string, sides []expressSide, sig dpTierSignature) error {
	if cur, ok := tierSignature(h, dir, sig.iface); !ok || !sig.same(cur) {
		return errors.New("护航期间热点代次改变")
	}
	if len(sides) == 0 || readHotspotIfaceName(dir) != sides[0].iface {
		return errors.New("热点接口已切换")
	}
	for _, side := range sides {
		if idx, e := h.ifaceIndex(side.iface); e != nil || idx != side.idx {
			return fmt.Errorf("护航接口已重建: %s", side.iface)
		}
		if !side.before.legacy.absent() && !expressSlotCanMigrate(dir, side.iface, side.idx) {
			return errors.New("旧护航编号已有设备在用")
		}
	}
	return nil
}

// 失败发生在写入之后时，不跨驱动重放或假定操作已回滚。下一轮必须重新
// 从这组接口的实际根、类、双栈分类器和叶子队列开始规划。
func runExpressChecked(a *DataplaneActor, h dpTierHooks, dir, iface string, downIdx, ifbIdx int, enable bool, mark, mask uint32, downBG, upBG int) (bool, error) {
	sig, valid := tierSignature(h, dir, iface)
	if !valid || sig.index != downIdx {
		return false, errors.New("热点代次或接口已改变")
	}
	targets, err := expressDownstreams(h, dir, iface, downIdx)
	if err != nil {
		return false, err
	}
	fd := -1
	if a.nativeProbeAllowsRTNL(iface, downIdx) {
		if socket, e := a.ensureSocket(h); e == nil {
			fd = socket
		} else {
			a.nlFallbacks.Add(1)
		}
	}
	start := time.Now()
	// ifb0 可以由其他模块占用。未托管时不对其改写，也不计为已核实上行。
	if ifbIdx > 0 && !h.ownedRoot(dir, "ifb0", ifbIdx) {
		ifbIdx = 0
	}
	allEarly := func() bool {
		if ifbIdx <= 0 {
			return false
		}
		for _, t := range targets {
			if !expressEarlyMarkReady(h, dir, t.Name, t.Ifindex, ifbIdx) {
				return false
			}
		}
		return true
	}
	upReady := enable && allEarly()
	read := func() ([]expressSide, error) {
		sides := make([]expressSide, 0, len(targets)+1)
		for _, target := range targets {
			if target.Ifindex == ifbIdx {
				return nil, errors.New("下游入口与 IFB 重合")
			}
			d, e := newExpressSide(dir, target.Name, target.Ifindex, fd, false, enable, mark, mask, downBG)
			if e != nil {
				return nil, e
			}
			sides = append(sides, d)
		}
		if ifbIdx > 0 {
			u, e := newExpressSide(dir, "ifb0", ifbIdx, fd, true, upReady, mark, mask, upBG)
			if e != nil {
				return nil, e
			}
			sides = append(sides, u)
		}
		return sides, nil
	}
	sides, err := read()
	if err != nil && fd >= 0 {
		// 只有未变更时可尝试完整的文本读回。另一路仍要自行核实所有权。
		a.resetSocket(h)
		a.nlFallbacks.Add(1)
		fd = -1
		sides, err = read()
	}
	if err != nil {
		return false, err
	}
	var batch [][]byte
	var lines []string
	tick := readPschedTickInUsec()
	for _, s := range sides {
		ms, ls := s.plan(dir, fd, tick)
		batch = append(batch, ms...)
		lines = append(lines, ls...)
	}
	if err := verifyExpressGeneration(h, dir, sides, sig); err != nil {
		return false, err
	}
	wrote := false
	switch {
	case fd >= 0 && len(batch) > 0:
		wrote = true
		_, err = h.applyBatchOnSock(fd, batch)
		a.nlOpsTotal.Add(1)
		a.lastApplyUsec.Store(max(int64(1), time.Since(start).Microseconds()))
	case fd < 0 && len(lines) > 0:
		wrote = true
		err = execTier3AtomicBatch(h, lines, nil, nil)
		a.tier3Batches.Add(1)
	default:
		a.dedupHits.Add(1)
	}
	if err != nil {
		return wrote, err
	}
	if wrote {
		for _, s := range sides {
			st, e := inspectV6SpecialClass(dir, s.iface, s.idx, fd, s.spec)
			if e != nil {
				return wrote, e
			}
			if !s.satisfied(st) {
				return wrote, fmt.Errorf("护航队列、分类器或速率未确认: %s", s.iface)
			}
		}
		if err := verifyExpressGeneration(h, dir, sides, sig); err != nil {
			return wrote, err
		}
	}
	if enable && (!upReady || !allEarly()) {
		return wrote, errExpressDownOnly
	}
	return wrote, nil
}
