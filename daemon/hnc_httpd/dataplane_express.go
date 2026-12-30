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
	generation dpTierSignature
}

// 默认类只有等额和 512 bit/s 共享保底两种约定，其他拆分可能属于外部策略。
func (s v6SpecialState) unknownDefaultSplit() bool {
	return s.def.RateBps != s.def.CeilBps && (s.def.RateBps != htbSharedRate || s.def.CeilBps <= htbSharedRate)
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
	generation, err := expressGeneration(dir, iface)
	if err != nil {
		return expressSide{}, err
	}
	st, err := inspectV6SpecialClass(dir, iface, idx, fd, spec)
	if err != nil {
		return expressSide{}, err
	}
	root := st.root.CeilBps
	if root < 125 || root/125 > 1<<31-1 || st.root.RateBps == 0 || st.root.RateBps > root || st.def.RateBps == 0 || st.def.RateBps > st.def.CeilBps {
		return expressSide{}, fmt.Errorf("护航根速率不可用: %s", iface)
	}
	if st.unknownDefaultSplit() && (enable || !st.target.absent() || !st.legacy.absent()) {
		return expressSide{}, fmt.Errorf("护航无法核实默认类保底: %s", iface)
	}
	bg := root
	if enable && bgKbps > 0 && kbpsToBytesPerSec(bgKbps) < root {
		bg = kbpsToBytesPerSec(bgKbps)
	} else if !enable && htbSharedDefault(st.def) {
		// 撤护航并不撤总控。把背景上限归还给默认类，后续调高或撤销
		// 总控时不会留下旧根的 1M/10M 上限。
		bg = DefaultHTBRootRateBps
	}
	return expressSide{iface, idx, up, enable, root, bg, spec, st, generation}, nil
}

func (side expressSide) satisfied(st v6SpecialState) bool {
	if !st.legacy.absent() || st.root.CeilBps != side.root || st.root.RateBps != side.before.root.RateBps {
		return false
	}
	if !side.enable && side.before.target.absent() && side.before.legacy.absent() {
		return st.target.absent() && st.def.CeilBps == side.before.def.CeilBps && st.def.RateBps == side.before.def.RateBps
	}
	if !limitRateMatch(st.def.CeilBps, side.bg) {
		return false
	}
	shared := htbSharedDefault(side.before.def)
	if shared {
		prio := uint32(3)
		if side.enable {
			prio = 7
		}
		if st.def.RateBps != htbSharedRate || st.def.Prio != prio {
			return false
		}
	} else if !limitRateMatch(st.def.RateBps, side.bg) {
		return false
	}
	if !side.enable {
		return st.target.absent()
	}
	s := st.target
	rateOK := s.class.RateBps == htbSharedRate
	if !shared {
		rateOK = limitRateMatch(s.class.RateBps, htbExpressGuarantee(side.root))
	}
	return !s.oldMask() && s.class.HandleRaw == side.spec.classID && s.class.Prio == 0 && rateOK &&
		limitRateMatch(s.class.CeilBps, side.root) && s.leafHandle == side.spec.leafHandle && s.leafKind != "" &&
		(s.all || s.ipv4 && s.ipv6)
}

// 只生成实际出现、归属已核实的分类器删除。两个后端使用同一组选择器。
type expressChange struct {
	msgs  [][]byte
	lines []string
}

func (c *expressChange) add(m []byte, line string) {
	c.msgs = append(c.msgs, m)
	c.lines = append(c.lines, line)
}

func (c *expressChange) removeFW(side expressSide, found bool, prio, proto uint16, name string) {
	if !found {
		return
	}
	// 删除 fw 时内核按已验证的协议、优先级和句柄查询，旧 tc 不接受带掩码的删除语法。
	c.add(buildDelFilterMsg(rtnlNextSeq(), side.idx, rtnlHtbRootMaj, side.spec.mark, prio, proto, "fw"),
		fmt.Sprintf("filter del dev %s parent 1: protocol %s prio %d handle 0x%x fw", side.iface, name, prio, side.spec.mark))
}

func (c *expressChange) removeSlotFW(side expressSide, s v6SpecialSlot, legacy bool) {
	p4, p6 := side.spec.prio4, side.spec.prio6
	if legacy {
		p4, p6 = v6ExpressLegacyPrioV4, v6ExpressLegacyPrioV6
	}
	c.removeFW(side, s.ipv6, p6, rtnlEthPIPv6, "ipv6")
	c.removeFW(side, s.ipv4, p4, rtnlEthPIP, "ip")
	c.removeFW(side, s.all, p4, rtnlEthPAll, "all")
}

func (c *expressChange) teardown(side expressSide, legacy bool) {
	s, id := side.before.target, side.spec.classID
	if legacy {
		s, id = side.before.legacy, side.spec.legacyClassID
	}
	if s.absent() {
		return
	}
	c.removeSlotFW(side, s, legacy)
	if s.leafHandle != 0 {
		c.add(buildDelQdiscMsg(rtnlNextSeq(), side.idx, id, s.leafHandle),
			fmt.Sprintf("qdisc del dev %s parent 1:%x handle %x:", side.iface, id&0xffff, s.leafHandle>>16))
	}
	c.add(buildDelClassMsg(rtnlNextSeq(), side.idx, rtnlHtbRootCls, id),
		fmt.Sprintf("class del dev %s parent 1:1 classid 1:%x", side.iface, id&0xffff))
}

func (side expressSide) plan(dir string, fd int, tick float64) ([][]byte, []string) {
	if side.satisfied(side.before) {
		return nil, nil
	}
	var c expressChange
	shared := htbSharedDefault(side.before.def)
	if !side.enable {
		// 若先拆完签名，最后一步复位失败后下一轮就无从判断背景限速属于谁。
		// 共享模式保留低保底和普通设备优先级。失败立即停止，保留可供重试的归属。
		reset := buildVectorExpressRemoveBatch(side.idx, side.up, side.root, side.spec.mark, side.spec.mask, tick, shared)
		prio := 0
		if shared {
			prio = 3
		}
		line := fmt.Sprintf("class replace dev %s parent 1:1 classid 1:9999 htb rate %dkbit ceil %dkbit prio %d", side.iface, side.bg/125, side.bg/125, prio)
		if shared {
			line = sharedSpecialClassLine(line)
		}
		c.add(reset[len(reset)-1], line)
		c.teardown(side, true)
		c.teardown(side, false)
		return c.msgs, c.lines
	}
	p := side.before.target
	b := buildVectorExpressUpsertBatch(side.idx, side.up, side.root, side.bg, side.spec.mark, side.spec.mask, tick, shared)
	rate, bg := int(side.root/125), int(side.bg/125)
	next := buildTier3VectorExpressBatchLinesWithCaps(dir, side.iface, false, true, false, false, side.spec.mark, side.spec.mask, bg, rate, 0)
	if shared {
		next[0] = sharedSpecialClassLine(next[0])
		next[4] = sharedSpecialClassLine(next[4])
	}
	if side.up {
		next[1] = strings.Replace(next[1], "handle 8010:", "handle 8110:", 1)
	}
	if p.absent() {
		b[0] = exclusiveSpecialAdd(b[0])
		next[0] = strings.Replace(next[0], "class replace ", "class add ", 1)
	}
	c.add(b[0], next[0])
	// 两族分步迁移。保留一份有效签名直到另一族安装成功，失败时仍能重新核验。
	update4 := func() {
		c.removeFW(side, p.oldAll, side.spec.prio4, rtnlEthPAll, "all")
		c.removeFW(side, p.oldIPv4, side.spec.prio4, rtnlEthPIP, "ip")
		if p.all && !p.oldAll || p.ipv4 && !p.oldIPv4 {
			return
		}
		if p.ipv4 || p.oldIPv6 && !p.all {
			b[2] = buildFwFilterMsg(rtnlNextSeq(), side.idx, rtnlHtbRootMaj, side.spec.prio4, rtnlEthPIP, side.spec.mark, side.spec.mask, side.spec.classID)
		}
		c.add(b[2], next[2])
	}
	update6 := func() {
		c.removeFW(side, p.oldIPv6, side.spec.prio6, rtnlEthPIPv6, "ipv6")
		if !p.ipv6 || p.oldIPv6 {
			c.add(b[3], next[3])
		}
	}
	if p.oldAll || p.oldIPv4 || p.absent() && !side.before.legacy.absent() {
		// 新旧类共用 pref 4。先用不冲突的 pref 5 证明 1:8010 归属，再动旧 1:10。
		update6()
		c.teardown(side, true)
		update4()
	} else {
		c.teardown(side, true)
		update4()
		update6()
	}
	want := "fq_codel"
	if fd < 0 {
		want = strings.Fields(resolveTier3LeafQdiscSpec(dir, true, rate))[0]
	}
	if p.leafHandle != 0 && p.leafKind != want {
		c.add(buildDelQdiscMsg(rtnlNextSeq(), side.idx, side.spec.classID, side.spec.leafHandle),
			fmt.Sprintf("qdisc del dev %s parent 1:8010 handle %x:", side.iface, side.spec.leafHandle>>16))
	}
	c.add(b[1], next[1])
	c.add(b[4], next[4])
	return c.msgs, c.lines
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
		gen, e := expressGeneration(dir, side.iface)
		if e != nil || !side.generation.same(gen) {
			return fmt.Errorf("护航根或持锁代次已改变: %s", side.iface)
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
	wrote, err := executeExpress(a, h, dir, fd, sides, sig)
	if wrote {
		a.lastApplyUsec.Store(max(int64(1), time.Since(start).Microseconds()))
	}
	if err != nil {
		return wrote, err
	}
	if enable && (!upReady || !allEarly()) {
		return wrote, errExpressDownOnly
	}
	return wrote, nil
}
