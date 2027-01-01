//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

type policeSlot struct {
	priority uint16
	protocol uint16
	kind     string
}

func (s policeSlot) proto() string {
	if s.protocol == rtnlEthPIPv6 {
		return "ipv6"
	}
	return "ip"
}

func (s policeSlot) line() string {
	return fmt.Sprintf("%d %s %s", s.priority, s.proto(), s.kind)
}

type policeScope struct {
	iface, marker string
	idx           int
	mark, mask    uint32
	slots         []policeSlot
}

func devicePoliceScope(dir, iface string, mid int, mark, mask uint32) (policeScope, error) {
	var s policeScope
	cid, err := strconv.Atoi(classIDStringForMid(mid))
	if err != nil || !isValidHotspotIfaceName(iface) || dir == "" {
		return s, errors.New("invalid police target")
	}
	idx, err := nlResolveIfaceIndexFn(iface)
	if err != nil || idx <= 0 {
		return s, errors.New("police interface missing")
	}
	if mask == 0 {
		mask = DefaultDevMarkMask
	}
	if mask&0xffff != 0 || mark&mask == 0 {
		return s, errors.New("invalid police mark")
	}
	s = policeScope{iface: iface, idx: idx, mark: mark & mask, mask: mask,
		marker: filepath.Join(dir, "run", fmt.Sprintf("tc_police_%s.%d.%d", iface, idx, cid))}
	for _, base := range []uint16{nativeIngressPolicePrioBase, legacyNativeIngressPolicePrioBase} {
		p := base + uint16(cid)
		s.slots = append(s.slots, policeSlot{p, rtnlEthPIP, "u32"}, policeSlot{p + 5000, rtnlEthPIPv6, "u32"},
			policeSlot{p + 6000, rtnlEthPIP, "fw"}, policeSlot{p + 7000, rtnlEthPIPv6, "fw"})
	}
	return s, nil
}

func (s policeScope) sameLink() bool {
	idx, err := nlResolveIfaceIndexFn(s.iface)
	return err == nil && idx == s.idx
}

func (s policeScope) filters() ([]tcIngressFilter, error) {
	if !s.sameLink() {
		return nil, errors.New("police interface changed")
	}
	filters, err := nlReadIngressFiltersFn(s.idx)
	if err == nil && !s.sameLink() {
		return nil, errors.New("police interface changed during readback")
	}
	return filters, err
}

// HNC 的 police 只丢弃超速包，不导流或指定目标类。只看同一优先级、
// 源地址或 fw 标记会把已换主的分类器也一并移除。
func devicePoliceAction(f tcIngressFilter) bool {
	return f.police && !f.conditional && f.drop && f.rate != 0 && f.redirect == 0 && f.classID == 0
}

func policeRedirected(filters []tcIngressFilter) bool {
	return slices.ContainsFunc(filters, func(f tcIngressFilter) bool { return f.redirect > 0 })
}

// 标记决定可删除哪些入口过滤器。文件缺失可以走旧版 fw 配套核验，
// 非普通文件、换代或混入其他设备记录必须中止，不能按缺失处理。
func (s policeScope) markerRows() (map[policeSlot]bool, uint32, error) {
	parent := filepath.Dir(s.marker)
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() {
		return nil, 0, errors.New("invalid police state directory")
	}
	st, err := os.Lstat(s.marker)
	if os.IsNotExist(err) {
		return nil, 0, nil
	}
	if err != nil {
		return nil, 0, err
	}
	b, _, err := readRegularSnapshot(s.marker, st, 4096)
	if err != nil {
		return nil, 0, err
	}
	current, e := os.Lstat(s.marker)
	after, dirErr := os.Lstat(parent)
	if e != nil || dirErr != nil || !os.SameFile(dir, after) || !sameStatusFile(st, current) {
		return nil, 0, errors.New("police marker changed")
	}
	if len(b) == 0 {
		return nil, 0, nil
	}
	allowed := make(map[string]policeSlot, len(s.slots))
	for _, slot := range s.slots {
		allowed[slot.line()] = slot
	}
	recorded := make(map[policeSlot]bool)
	var index uint32
	for row := range strings.SplitSeq(strings.TrimSuffix(string(b), "\n"), "\n") {
		if value, ok := strings.CutPrefix(row, "index "); ok && index == 0 {
			n, e := strconv.ParseUint(value, 10, 32)
			if e != nil || n == 0 || strconv.FormatUint(n, 10) != value {
				return nil, 0, errors.New("invalid police action index")
			}
			index = uint32(n)
			continue
		}
		slot, ok := allowed[row]
		if !ok {
			return nil, 0, errors.New("invalid police marker entry")
		}
		recorded[slot] = true
	}
	return recorded, index, nil
}

// 与 tc_manager.sh 共用标记。只认当前网卡代次与设备的精确三元组。
// 旧版无标记时，仅匹配相同优先级基数下经 HNC 高位掩码确认的 fw 及配套 u32。
// 按优先级删除会一并删除其中的其它规则，发现冲突就停止。
func (s policeScope) owned(filters []tcIngressFilter) (map[policeSlot]bool, error) {
	lines, index, err := s.markerRows()
	if err != nil {
		return nil, err
	}
	validFW := func(f tcIngressFilter) bool {
		return f.kind == "fw" && devicePoliceAction(f) && f.handle == s.mark && f.markMask == s.mask
	}
	var companion [2]bool
	for _, f := range filters {
		if validFW(f) {
			for i, slot := range s.slots {
				if slot.priority == f.priority && slot.protocol == f.protocol && slot.kind == "fw" {
					companion[i/4] = true
				}
			}
		}
	}
	owned := make(map[policeSlot]bool)
	for _, f := range filters {
		for i, slot := range s.slots {
			if slot.priority != f.priority {
				continue
			}
			if f.protocol == slot.protocol && slot.kind == f.kind {
				if f.hash {
					continue
				}
				// 同一设备可以有多个 IPv6 来源，但它们必须共用本次动作。
				// 旧凭据没有动作编号，IPv4 也只会创建一个选择器。
				if (index != 0 && f.policeIndex != index) || (owned[slot] && slot.protocol == rtnlEthPIP && slot.kind == "u32") {
					return nil, fmt.Errorf("police priority %d: owner conflict", slot.priority)
				}
				recorded := lines[slot]
				if validFW(f) || (f.kind == "u32" && devicePoliceAction(f) && f.source != "" && (recorded || companion[i/4])) {
					owned[slot] = true
					continue
				}
			}
			return nil, fmt.Errorf("police priority %d: owner conflict", slot.priority)
		}
	}
	return owned, nil
}

func (s policeScope) save(owned map[policeSlot]bool, index uint32) error {
	if _, _, err := s.markerRows(); err != nil {
		return err
	}
	if !s.sameLink() {
		return errors.New("police interface changed")
	}
	var text strings.Builder
	for _, slot := range s.slots {
		if owned[slot] {
			text.WriteString(slot.line() + "\n")
		}
	}
	if text.Len() == 0 {
		if err := os.Remove(s.marker); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	fmt.Fprintf(&text, "index %d\n", index)
	return writeFileAtomicWithPerm(s.marker, []byte(text.String()), 0600)
}

type policeWriter struct {
	policeScope
	tc       string
	hook     []string
	guard    func() error
	previous []tcIngressFilter
}

func (p *policeWriter) current() error {
	if p.guard != nil {
		if err := p.guard(); err != nil {
			return err
		}
	}
	if !p.sameLink() {
		return errors.New("police interface changed")
	}
	return nil
}

// tc 的 prio 删除覆盖该优先级下的全部规则。即使发生变化的同优先级
// 规则也是 u32 police，先前的标记也没有授权删除后来加入的来源。
func (p *policeWriter) unchanged(filters []tcIngressFilter, priority uint16) bool {
	i := 0
	for _, f := range filters {
		if f.priority != priority {
			continue
		}
		for i < len(p.previous) && p.previous[i].priority != priority {
			i++
		}
		if i == len(p.previous) || p.previous[i] != f {
			return false
		}
		i++
	}
	return !slices.ContainsFunc(p.previous[i:], func(f tcIngressFilter) bool { return f.priority == priority })
}

func (p *policeWriter) change(op string, slot policeSlot, tail ...string) error {
	var attempted bool
	run := func(hook []string) error {
		if op == "del" {
			filters, err := p.filters()
			if err != nil {
				return err
			}
			owned, err := p.owned(filters)
			if err != nil {
				return err
			}
			if !owned[slot] || !p.unchanged(filters, slot.priority) {
				return errors.New("police slot changed before removal")
			}
		}
		if err := p.current(); err != nil {
			return err
		}
		args := append([]string{"filter", op, "dev", p.iface}, hook...)
		args = append(args, "protocol", slot.proto(), "prio", strconv.Itoa(int(slot.priority)))
		attempted = true
		return runNativeTC(p.tc, append(args, tail...)...)
	}
	err := run(p.hook)
	if !attempted {
		return err
	}
	if err == nil || (op == "del" && nativeTCAbsentErr(err)) {
		return nil
	}
	// ColorOS 的部分 tc 不识别 ingress，仅允许改写为同一个 clsact 入口。
	if len(p.hook) == 1 && p.hook[0] == "ingress" {
		alt := []string{"parent", "ffff:fff2"}
		if e := run(alt); e == nil || (op == "del" && nativeTCAbsentErr(e)) {
			p.hook = alt
			return nil
		} else {
			err = errors.Join(err, e)
		}
	}
	return fmt.Errorf("tc %s %s: %w", op, slot.line(), err)
}

func (p *policeWriter) clear(owned map[policeSlot]bool) error {
	if len(owned) > 0 {
		for _, slot := range p.slots {
			if owned[slot] {
				if err := p.change("del", slot); err != nil {
					return err
				}
			}
		}
		filters, err := p.filters()
		if err != nil {
			return err
		}
		for _, f := range filters {
			for slot := range owned {
				if f.priority == slot.priority && !f.hash {
					return fmt.Errorf("police readback: priority %d remains", slot.priority)
				}
			}
		}
	}
	if err := p.current(); err != nil {
		return err
	}
	return p.save(nil, 0)
}

func clearNativeIngressPolice(dir, iface string, mid int) error {
	mark, mask := readDeviceMarkSpec(dir, mid)
	scope, err := devicePoliceScope(dir, iface, mid, mark, mask)
	if err != nil {
		return err
	}
	filters, err := scope.filters()
	if err != nil {
		return err
	}
	owned, err := scope.owned(filters)
	if err != nil {
		return err
	}
	if len(owned) == 0 {
		return scope.save(nil, 0)
	}
	tc := nativeResolveSystemBinFn("tc")
	if tc == "" {
		return errors.New("police cleanup: tc missing")
	}
	hook, found, _ := nativeIngressFilterHookState(tc, iface)
	if !found {
		return errors.New("police cleanup: ingress hook unreadable")
	}
	writer := policeWriter{policeScope: scope, tc: tc, hook: hook, previous: filters}
	return writer.clear(owned)
}

type policePlan struct {
	policeWriter
	ownedSlots  map[policeSlot]bool
	sources     []string
	readSources func() ([]string, error)
}

func policeSources(dir, iface, mac, ip string) ([]string, error) {
	var src []string
	if validStrictIPv4(ip) {
		src = append(src, ip)
	}
	mac = canonMAC(mac)
	if mac == "" {
		return nil, errors.New("invalid police device")
	}
	// 诊断用的地址列表在查询失败时返回空切片。限速替换不能因此撤掉
	// 原 IPv6 规则。只有已确认关闭 IPv6 时可以忽略查询失败。
	live, err := liveDeviceIPv6(dir, []string{iface}, []fwDevSnapshot{{mac: mac}}, nil)
	if err != nil && ipv6StackStateFn() != fwStackDisabled {
		return nil, err
	}
	// liveDeviceIPv6 已按规范化地址去重、排他并排除了非单播来源。
	slices.Sort(live[mac])
	src = append(src, live[mac]...)
	if len(src) == 0 {
		return nil, errors.New("no device address")
	}
	return src, nil
}

func planNativePolice(dir, iface string, mid int, mac, ip string, mark, mask uint32) (*policePlan, error) {
	scope, err := devicePoliceScope(dir, iface, mid, mark, mask)
	if err != nil {
		return nil, err
	}
	tc := nativeResolveSystemBinFn("tc")
	if tc == "" {
		return nil, errors.New("tc missing")
	}
	hook, found, clsact := nativeIngressFilterHookState(tc, iface)
	if !found {
		return nil, errors.New("ingress hook needs initialization")
	}
	filters, err := scope.filters()
	if err != nil {
		return nil, err
	}
	if policeRedirected(filters) {
		return nil, errors.New("ingress redirected before police")
	}
	owned, err := scope.owned(filters)
	if err != nil {
		return nil, err
	}
	readSources := func() ([]string, error) { return policeSources(dir, iface, mac, ip) }
	sources, err := readSources()
	if err != nil {
		return nil, err
	}
	if strings.Contains(sources[len(sources)-1], ":") {
		bpf := false
		for _, f := range filters {
			if f.hncBPF && f.priority == 1 && f.protocol == rtnlEthPAll {
				bpf = true
			}
		}
		if !clsact || !bpf || !defaultCheckClsactPinnedReady(dir, iface) {
			return nil, errors.New("IPv6 u32 requires tc_manager.sh without active HNC clsact")
		}
	}
	return &policePlan{
		policeWriter: policeWriter{policeScope: scope, tc: tc, hook: hook, previous: filters},
		ownedSlots:   owned, sources: sources, readSources: readSources,
	}, nil
}

// IPv6 与旧规则的预检可能早于防火墙和下行写入。删除前再次核实，
// 不能沿用取锁时的旧计划对已换主的优先级执行整组删除。
func (p *policePlan) validate() error {
	sources, err := p.readSources()
	if err != nil {
		return err
	}
	if !slices.Equal(sources, p.sources) {
		return errors.New("police sources changed")
	}
	filters, err := p.filters()
	if err != nil {
		return err
	}
	owned, err := p.owned(filters)
	if err != nil {
		return err
	}
	if policeRedirected(filters) {
		return errors.New("police ingress changed")
	}
	for _, slot := range p.slots {
		if owned[slot] != p.ownedSlots[slot] || !p.unchanged(filters, slot.priority) {
			return fmt.Errorf("police priority %d changed", slot.priority)
		}
	}
	return p.current()
}

// tc 使用整 kbit/s，一个单位恰好是 125 B/s。按最近单位舍入并以
// 内核的整数 B/s 精确核对，不能套用 HTB 换算的相对误差。
func policeRateBytes(rate uint64) uint64 {
	return (rate + 62) / 125 * 125
}

// 逐地址验证。fw 的存在并不能证明该客户端在进入过滤器前已被正确打标。
// 仅另一协议成功、空读回、错误速率和非 drop 动作都不能算生效。
func (s policeScope) verify(filters []tcIngressFilter, sources []string, rate uint64) (uint32, error) {
	if policeRedirected(filters) {
		return 0, errors.New("police readback: ingress redirected")
	}
	rate = policeRateBytes(rate)
	var index uint32
	want := make(map[string]bool)
	for _, ip := range sources {
		want[ip] = true
	}
	for _, f := range filters {
		if f.hash {
			continue
		}
		for i, slot := range s.slots {
			if f.priority != slot.priority {
				continue
			}
			if i >= 4 || f.protocol != slot.protocol || f.kind != slot.kind || !devicePoliceAction(f) || f.rate != rate {
				return 0, fmt.Errorf("police readback: unexpected priority %d, rate %d", f.priority, f.rate)
			}
			if f.policeIndex == 0 || (index != 0 && index != f.policeIndex) {
				return 0, errors.New("police readback: missing or separate device budgets")
			}
			index = f.policeIndex
			if f.kind == "fw" {
				if f.handle != s.mark || f.markMask != s.mask {
					return 0, fmt.Errorf("police readback: unexpected fw mark at %d", f.priority)
				}
				continue
			}
			if !want[f.source] || (strings.Contains(f.source, ":") != (f.protocol == rtnlEthPIPv6)) {
				return 0, fmt.Errorf("police readback: unexpected device selector at %d", f.priority)
			}
			delete(want, f.source)
		}
	}
	if len(want) != 0 {
		return 0, fmt.Errorf("police readback: %d device addresses uncovered", len(want))
	}
	return index, nil
}

func (p *policePlan) apply(upBps uint64) error {
	if upBps < 125*minRateKbit || upBps > 125*maxRateKbit {
		return fmt.Errorf("%w: invalid rate", errLimitPolicePreflight)
	}
	if err := p.validate(); err != nil {
		return fmt.Errorf("%w: %v", errLimitPolicePreflight, err)
	}
	if err := p.clear(p.ownedSlots); err != nil {
		return err
	}
	upBps = policeRateBytes(upBps)
	rate := strconv.FormatUint(upBps/125, 10) + "kbit"
	burst := strconv.FormatUint(max(upBps/8, 65536), 10) + "b"
	var index uint32
	added := make(map[policeSlot]bool)
	add := func(slot policeSlot, selector ...string) error {
		// 由内核分配首个动作，其他地址和 fw 只绑定这个令牌桶。
		args := append(selector, "police")
		if index == 0 {
			args = append(args, "rate", rate, "burst", burst, "mtu", "65535", "drop")
		} else {
			args = append(args, "index", strconv.FormatUint(uint64(index), 10))
		}
		if err := p.change("add", slot, args...); err != nil {
			return err
		}
		added[slot] = true
		return nil
	}
	// 命令成功与实际新增分开判断。即使下一条失败，也为已核实的部分保留清理依据。
	finish := func(sources []string) error {
		filters, err := p.filters()
		if err != nil {
			return err
		}
		id, err := p.verify(filters, sources, upBps)
		if err != nil {
			return err
		}
		if index != 0 && index != id {
			return errors.New("police action changed during install")
		}
		index = id
		recorded := make(map[policeSlot]bool)
		for _, f := range filters {
			slot := policeSlot{f.priority, f.protocol, f.kind}
			if !f.hash && added[slot] {
				recorded[slot] = true
			}
		}
		// 无 fw 时，双栈计划先装唯一的 IPv4，再用同一已核实的动作绑定 IPv6。
		// 提前保存这对优先级，第二族写入后即使进程中断也能按动作安全回收。
		if recorded[p.slots[0]] && len(p.sources) > 1 {
			recorded[p.slots[1]] = true
		}
		if err := p.current(); err != nil {
			return err
		}
		return p.save(recorded, index)
	}
	// 先用能按设备高位标记核实归属的 fw 建桶，首个 u32 落地后即使
	// 调用方中断也能按动作编号回收。不支持 fw 时仍用源地址建桶。
	var auxiliary error
	for _, slot := range p.slots[2:4] {
		if err := add(slot, "handle", fmt.Sprintf("0x%x/0x%x", p.mark, p.mask), "fw"); err != nil {
			auxiliary = errors.Join(auxiliary, err)
		} else if index == 0 {
			if err := finish(nil); err != nil {
				return err
			}
		}
	}
	for i, ip := range p.sources {
		v, proto, suffix := 0, "ip", "/32"
		if strings.Contains(ip, ":") {
			v, proto, suffix = 1, "ip6", "/128"
		}
		if err := add(p.slots[v], "u32", "match", proto, "src", ip+suffix); err != nil {
			return errors.Join(err, finish(p.sources[:i]))
		}
		if i == 0 && index == 0 {
			if err := finish(p.sources[:1]); err != nil {
				return err
			}
		}
	}
	if err := finish(p.sources); err != nil {
		return errors.Join(err, auxiliary)
	}
	return nil
}

func applyNativeIngressPolice(dir, iface string, mid int, mac, ip string, upBps uint64, mark, mask uint32) error {
	if upBps < 125*minRateKbit || upBps > 125*maxRateKbit {
		return fmt.Errorf("%w: invalid rate", errLimitPolicePreflight)
	}
	plan, err := planNativePolice(dir, iface, mid, mac, ip, mark, mask)
	if err != nil {
		return fmt.Errorf("%w: %v", errLimitPolicePreflight, err)
	}
	return plan.apply(upBps)
}
