//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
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
	return nlReadIngressFiltersFn(s.idx)
}

// 标记决定可删除哪些入口过滤器。文件缺失可以走旧版 fw 配套核验，
// 非普通文件、换代或混入其他设备记录必须中止，不能按缺失处理。
func (s policeScope) markerRows() (map[policeSlot]bool, error) {
	parent := filepath.Dir(s.marker)
	dir, err := os.Lstat(parent)
	if err != nil || !dir.IsDir() {
		return nil, errors.New("invalid police state directory")
	}
	st, err := os.Lstat(s.marker)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, _, err := readRegularSnapshot(s.marker, st, 4096)
	if err != nil {
		return nil, err
	}
	current, e := os.Lstat(s.marker)
	after, dirErr := os.Lstat(parent)
	if e != nil || dirErr != nil || !os.SameFile(dir, after) || !sameStatusFile(st, current) {
		return nil, errors.New("police marker changed")
	}
	if len(b) == 0 {
		return nil, nil
	}
	allowed := make(map[string]policeSlot, len(s.slots))
	for _, slot := range s.slots {
		allowed[slot.line()] = slot
	}
	recorded := make(map[policeSlot]bool)
	for row := range strings.SplitSeq(strings.TrimSuffix(string(b), "\n"), "\n") {
		slot, ok := allowed[row]
		if !ok {
			return nil, errors.New("invalid police marker entry")
		}
		recorded[slot] = true
	}
	return recorded, nil
}

// 与 tc_manager.sh 共用标记。只认当前网卡代次与设备的精确三元组。
// 旧版无标记时，仅匹配相同优先级基数下经 HNC 高位掩码确认的 fw 及配套 u32。
// 按优先级删除会一并删除其中的其它规则，发现冲突就停止。
func (s policeScope) owned(filters []tcIngressFilter) (map[policeSlot]bool, error) {
	lines, err := s.markerRows()
	if err != nil {
		return nil, err
	}
	validFW := func(f tcIngressFilter) bool {
		return f.kind == "fw" && f.police && f.handle == s.mark && f.markMask == s.mask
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
				recorded := lines[slot]
				if validFW(f) || (f.kind == "u32" && f.police && f.source != "" && (recorded || companion[i/4])) {
					owned[slot] = true
					continue
				}
			}
			return nil, fmt.Errorf("police priority %d: owner conflict", slot.priority)
		}
	}
	return owned, nil
}

func (s policeScope) save(owned map[policeSlot]bool) error {
	if _, err := s.markerRows(); err != nil {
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
	return writeFileAtomicWithPerm(s.marker, []byte(text.String()), 0600)
}

type policeWriter struct {
	policeScope
	tc   string
	hook []string
}

func (p *policeWriter) change(op string, slot policeSlot, tail ...string) error {
	run := func(hook []string) error {
		if !p.sameLink() {
			return errors.New("police interface changed")
		}
		args := append([]string{"filter", op, "dev", p.iface}, hook...)
		args = append(args, "protocol", slot.proto(), "prio", strconv.Itoa(int(slot.priority)))
		return runNativeTC(p.tc, append(args, tail...)...)
	}
	err := run(p.hook)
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
	return p.save(nil)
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
		return scope.save(nil)
	}
	tc := nativeResolveSystemBinFn("tc")
	if tc == "" {
		return errors.New("police cleanup: tc missing")
	}
	hook, found, _ := nativeIngressFilterHookState(tc, iface)
	if !found {
		return errors.New("police cleanup: ingress hook unreadable")
	}
	writer := policeWriter{scope, tc, hook}
	return writer.clear(owned)
}

type policePlan struct {
	policeWriter
	ownedSlots map[policeSlot]bool
	sources    []string
}

func policeSources(dir, iface, mac, ip string) ([]string, error) {
	var src []string
	if validStrictIPv4(ip) {
		src = append(src, ip)
	}
	seen := make(map[string]bool)
	for _, v6 := range collectDeviceIPv6Addrs(dir, iface, mac) {
		addr := net.ParseIP(v6)
		if addr == nil || addr.To4() != nil || !addr.IsGlobalUnicast() {
			return nil, errors.New("invalid IPv6 source")
		}
		if !seen[addr.String()] {
			src = append(src, addr.String())
			seen[addr.String()] = true
		}
	}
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
	owned, err := scope.owned(filters)
	if err != nil {
		return nil, err
	}
	sources, err := policeSources(dir, iface, mac, ip)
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
	return &policePlan{policeWriter{scope, tc, hook}, owned, sources}, nil
}

// 逐地址验证。fw 的存在并不能证明该客户端在进入过滤器前已被正确打标。
// 仅另一协议成功、空读回、错误速率和非 drop 动作都不能算生效。
func (s policeScope) verify(filters []tcIngressFilter, sources []string, rate uint64) error {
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
			if i >= 4 || f.protocol != slot.protocol || f.kind != slot.kind || !f.police || !f.drop || !limitRateMatch(f.rate, rate) {
				return fmt.Errorf("police readback: unexpected priority %d, rate %d", f.priority, f.rate)
			}
			if f.kind == "fw" {
				if f.handle != s.mark || f.markMask != s.mask {
					return fmt.Errorf("police readback: unexpected fw mark at %d", f.priority)
				}
				continue
			}
			if !want[f.source] || (strings.Contains(f.source, ":") != (f.protocol == rtnlEthPIPv6)) {
				return fmt.Errorf("police readback: unexpected device selector at %d", f.priority)
			}
			delete(want, f.source)
		}
	}
	if len(want) != 0 {
		return fmt.Errorf("police readback: %d device addresses uncovered", len(want))
	}
	return nil
}

func (p *policePlan) apply(upBps uint64) error {
	if err := p.clear(p.ownedSlots); err != nil {
		return err
	}
	rate := strconv.FormatUint(upBps/125, 10) + "kbit"
	burst := strconv.FormatUint(max(upBps/8, 65536), 10) + "b"
	added := make(map[policeSlot]bool)
	add := func(slot policeSlot, selector ...string) error {
		args := append(selector, "police", "rate", rate, "burst", burst, "mtu", "65535", "drop")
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
		if err := p.verify(filters, sources, upBps); err != nil {
			return err
		}
		recorded := make(map[policeSlot]bool)
		for _, f := range filters {
			slot := policeSlot{f.priority, f.protocol, f.kind}
			if !f.hash && added[slot] {
				recorded[slot] = true
			}
		}
		return p.save(recorded)
	}
	for i, ip := range p.sources {
		v, proto, suffix := 0, "ip", "/32"
		if strings.Contains(ip, ":") {
			v, proto, suffix = 1, "ip6", "/128"
		}
		if err := add(p.slots[v], "u32", "match", proto, "src", ip+suffix); err != nil {
			return errors.Join(err, finish(p.sources[:i]))
		}
	}
	// 辅助 fw 规则用于地址轮换。旧内核可能不支持 fw，仍必须核实每个地址均有主规则。
	var auxiliary error
	for _, slot := range p.slots[2:4] {
		if err := add(slot, "handle", fmt.Sprintf("0x%x/0x%x", p.mark, p.mask), "fw"); err != nil {
			auxiliary = errors.Join(auxiliary, err)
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
