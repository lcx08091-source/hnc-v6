//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"syscall"
)

// 只读快照包含 parent 1: 默认链中所有分类器，不能把未知条目视为可覆盖的空位。
// 只有设备专用优先级、句柄、类型、掩码、目标类和方向都匹配才可作为证据。
type deviceRootFilter struct {
	Priority, Protocol        uint16
	Handle, Mask, ClassID     uint32
	Kind, Source, Destination string
	Hash, HasActions          bool
}

func readDeviceRootFilters(ifindex int) ([]deviceRootFilter, error) {
	if ifindex <= 0 {
		return nil, errors.New("tc filter: invalid ifindex")
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	return deviceRootFiltersOnSocket(fd, ifindex)
}

func deviceRootFiltersOnSocket(fd, ifindex int) ([]deviceRootFilter, error) {
	raw, err := nlBatchDumpFiltersFn(fd, ifindex, rtnlHtbRootMaj)
	if err != nil {
		return nil, err
	}
	return deviceRootFilters(raw), nil
}

func deviceRootFilters(raw []tcIngressFilter) []deviceRootFilter {
	ret := make([]deviceRootFilter, 0, len(raw))
	for _, f := range raw {
		ret = append(ret, deviceRootFilter{
			Priority: f.priority, Protocol: f.protocol, Handle: f.handle, Mask: f.markMask, ClassID: f.classID,
			Kind: f.kind, Source: f.source, Destination: f.destination, Hash: f.hash, HasActions: f.hasActions,
		})
	}
	return ret
}

// 属于 HNC 的结构签名允许 DHCP 换址时替换同一设备的旧地址；实时命中证据另须核对新地址。
func (f deviceRootFilter) deviceSignature(mid int, mark, mask uint32, uplink bool) bool {
	minor, err := htbClassMinorForMid(mid)
	if err != nil || f.Hash || f.HasActions || f.ClassID != rtnlHtbRootMaj|uint32(minor) {
		return false
	}
	switch f.Kind {
	case "fw":
		if mask == 0 || mask&0xffff != 0 || f.Mask != mask || f.Handle != mark&mask || f.Handle == 0 {
			return false
		}
		for _, pair := range deviceFWDeleteSpecs() {
			if f.Priority == pair[0] && f.Protocol == pair[1] {
				return true
			}
		}
	case "u32":
		if (uplink && (f.Source == "" || f.Destination != "")) || (!uplink && (f.Destination == "" || f.Source != "")) {
			return false
		}
		return (f.Priority == uint16(100+mid) && f.Protocol == rtnlEthPIP) ||
			(f.Priority == uint16(200+mid) && f.Protocol == rtnlEthPIPv6)
	}
	return false
}

func (f deviceRootFilter) MatchesDevice(mid int, ipv4 string, ipv6 []string, uplink bool) bool {
	mark, mask := readDeviceMarkSpec("", mid)
	if !f.deviceSignature(mid, mark, mask, uplink) {
		return false
	}
	if f.Kind == "fw" {
		return true
	}
	addr := f.Destination
	if uplink {
		addr = f.Source
	}
	if f.Protocol == rtnlEthPIP {
		return addr == ipv4
	}
	for _, v6 := range ipv6 {
		if ip := net.ParseIP(v6); ip != nil && ip.To4() == nil && ip.String() == addr {
			return true
		}
	}
	return false
}

// classID 不能独自证明归属。先核实接口代次、已登记的根、父 class 与分类器，
// 存量类还要有创建凭据或完整 fw 签名。任一冲突均在首次写入之前返回。
type rootDeviceTarget struct {
	mid                 int
	classID, mark, mask uint32
	uplink              bool
	marker              string
	current             []deviceRootFilter
	exists              bool
	fw4                 uint16 // pref 1 的实际协议，all 或 ip。
	fw6                 bool   // pref 3 的 ipv6。
}

func deviceClassMarker(dir, iface string, idx int, minor uint16) string {
	return filepath.Join(dir, "run", fmt.Sprintf("tc_class_owned_%s.%d.%x", iface, idx, minor))
}

func hasDeviceClassMarker(path string, minor uint16) bool {
	b, _, err := readBackupRegular(path, 128)
	return err == nil && strings.TrimSpace(string(b)) == fmt.Sprintf("%x", minor)
}

func inspectRootDevice(fd, idx int, dir string, minor uint16, mark, mask uint32, qdiscs []rtnlQdiscBrief, classes map[string]HTBClassStat) (rootDeviceTarget, error) {
	var res rootDeviceTarget
	root, err := inspectOwnedHTBRoot(dir, idx, rtnlDefMinor, qdiscs, classes)
	if err != nil {
		return res, err
	}
	dump, err := deviceRootFiltersOnSocket(fd, idx)
	if err != nil {
		return res, err
	}
	return inspectDeviceAtRoot(root, idx, dir, minor, mark, mask, qdiscs, classes, dump)
}

// 同一批子类共用一次根、过滤器和叶队列读回，逐类验证归属。
func inspectDeviceAtRoot(root ownedHTBState, idx int, dir string, minor uint16, mark, mask uint32, qdiscs []rtnlQdiscBrief, classes map[string]HTBClassStat, dump []deviceRootFilter) (rootDeviceTarget, error) {
	var res rootDeviceTarget
	mid, ok := midFromHTBClassMinor(minor)
	if !ok || mask == 0 || mask&0xffff != 0 {
		return res, errors.New("tc: invalid device mark")
	}
	if !root.haveRoot || !root.haveDef {
		return res, errors.New("tc: missing HNC parent or default class")
	}
	res = rootDeviceTarget{
		mid: mid, classID: rtnlHtbRootMaj | uint32(minor), mark: mark, mask: mask, uplink: root.iface == "ifb0",
		marker: deviceClassMarker(dir, root.iface, idx, minor),
	}
	main, alt := deviceLeafHandles(res.classID, res.uplink)
	if _, err := managedLeaf(qdiscs, res.classID, main, alt); err != nil {
		return res, err
	}
	if err := res.inspectFilters(dump); err != nil {
		return res, err
	}
	if prior, found := classes[formatTCHandle(res.classID)]; found {
		res.exists = true
		if prior.HandleRaw != res.classID || prior.ParentRaw != rtnlHtbRootCls {
			return res, fmt.Errorf("tc: unexpected parent for 1:%x", minor)
		}
		for _, f := range res.current {
			if f.Kind == "fw" {
				return res, nil
			}
		}
		if !hasDeviceClassMarker(res.marker, minor) {
			return res, fmt.Errorf("tc: no ownership proof for 1:%x", minor)
		}
	}
	return res, nil
}

func (t *rootDeviceTarget) inspectFilters(filters []deviceRootFilter) error {
	t.current = nil
	t.fw4, t.fw6 = 0, false
	for _, f := range filters {
		if f.Hash {
			continue
		}
		if f.deviceSignature(t.mid, t.mark, t.mask, t.uplink) {
			if f.Handle == 0 {
				return fmt.Errorf("tc: missing filter handle at pref %d", f.Priority)
			}
			// 旧应用分流的 pref 50/51 可证明归属，不能代替设备的 pref 1/3。
			if f.Kind == "fw" {
				switch f.Priority {
				case rtnlFilterPrioFW:
					if t.fw4 != 0 {
						return errors.New("tc: duplicate device fw filter at pref 1")
					}
					t.fw4 = f.Protocol
				case 3:
					if t.fw6 {
						return errors.New("tc: duplicate device fw filter at pref 3")
					}
					t.fw6 = true
				}
			}
			t.current = append(t.current, f)
			continue
		}
		if f.Priority == uint16(100+t.mid) || f.Priority == uint16(200+t.mid) || f.ClassID == t.classID ||
			(f.Kind == "fw" && f.Handle == t.mark&t.mask && (f.Priority == 1 || f.Priority == 3 || f.Priority == 50 || f.Priority == 51)) {
			return fmt.Errorf("tc: occupied filter pref %d for device %d", f.Priority, t.mid)
		}
	}
	return nil
}

// 只接受以太网、零额外开销和零最小包长。内核可清零旧速率表的
// cell_log 和 cell_align，也可保留原生编码（MTU 1600 对应 3 和 -1）。
func deviceRateSpecMatches(spec []byte) bool {
	align := binary.LittleEndian.Uint16(spec[4:])
	return spec[1] == rtnlLinkLayerEth && binary.LittleEndian.Uint16(spec[2:]) == 0 &&
		binary.LittleEndian.Uint16(spec[6:]) == 0 &&
		(spec[0] == 0 && align == 0 || spec[0] == 3 && align == 0xffff)
}

func (t rootDeviceTarget) matchesClass(st HTBClassStat, rate, ceil uint64, burst, cburst, quantum uint32, tick float64) bool {
	if !t.exists || !st.deviceRateSpec || st.HandleRaw != t.classID || st.ParentRaw != rtnlHtbRootCls ||
		st.Level != 0 || st.Prio != 3 || st.RateBps != rate || st.CeilBps != ceil {
		return false
	}
	b, cb, q := htbClassTiming(rate, ceil, burst, cburst, quantum, tick)
	return b != 0 && cb != 0 && st.Buffer == b && st.CBuffer == cb && st.Quantum == q
}

// inspectFilters 已核对挂点、类号、句柄、掩码和动作。旧内核拆分双协议时
// 仅补缺失的一侧。没有签名时仍先试 all，失败后走原来的分协议和 u32 回退。
func (t *rootDeviceTarget) ensureFW(fd, idx int) bool {
	if t.mark&t.mask == 0 {
		return false
	}
	if !t.exists {
		t.fw4, t.fw6 = 0, false
	}
	put := func(pref, proto uint16) bool {
		seq := rtnlNextSeq()
		msg := buildFwFilterMsg(seq, idx, rtnlHtbRootMaj, pref, proto, t.mark, t.mask, t.classID)
		return nlSendSingleRtnlAckFn(fd, msg, seq) == nil
	}
	if t.fw4 == 0 {
		first, fallback := uint16(rtnlEthPAll), uint16(rtnlEthPIP)
		if t.fw6 {
			// 只剩 pref 3 时先补 ip。若同一接口其它设备已在 pref 1 使用 all，仍能回退。
			first, fallback = fallback, first
		}
		if put(rtnlFilterPrioFW, first) {
			t.fw4 = first
		} else if put(rtnlFilterPrioFW, fallback) {
			t.fw4 = fallback
		}
	}
	if t.fw4 != rtnlEthPAll && !t.fw6 {
		t.fw6 = put(3, rtnlEthPIPv6)
	}
	return t.fw4 != 0
}

func deleteRootFilter(fd, idx int, f deviceRootFilter) error {
	if f.Handle == 0 || f.Hash {
		return errors.New("tc: refusing wildcard filter delete")
	}
	seq := rtnlNextSeq()
	msg := buildDelFilterMsg(seq, idx, rtnlHtbRootMaj, f.Handle, f.Priority, f.Protocol, f.Kind)
	if err := nlSendSingleRtnlAckFn(fd, msg, seq); !limitDelAbsent(err) {
		return fmt.Errorf("tc: delete %s pref %d: %w", f.Kind, f.Priority, err)
	}
	return nil
}

func (t *rootDeviceTarget) readBack(fd, idx int, ipv4 string, present bool) error {
	dump, err := deviceRootFiltersOnSocket(fd, idx)
	if err != nil {
		return err
	}
	want4, want6 := t.fw4, t.fw6
	if err := t.inspectFilters(dump); err != nil {
		return err
	}
	if !present {
		if len(t.current) > 0 {
			return fmt.Errorf("tc: device %d filters remain", t.mid)
		}
		return nil
	}
	// u32 仍在不能证明刚才复用或写入的 fw 仍在，尤其要检查拆分的 IPv6 一侧。
	if want4 != 0 && t.fw4 != want4 || want6 && !t.fw6 {
		return fmt.Errorf("tc: device %d fw filter changed during update", t.mid)
	}
	fw, ip := false, false
	for _, f := range t.current {
		if f.Kind == "fw" && (f.Protocol == rtnlEthPAll || f.Protocol == rtnlEthPIP) {
			fw = true
		}
		if f.Kind == "u32" && f.Protocol == rtnlEthPIP {
			if ipv4 == "" || !(f.Source == ipv4 || f.Destination == ipv4) || ip {
				return fmt.Errorf("tc: duplicate or stale IPv4 filter at pref %d", f.Priority)
			}
			ip = true
		}
	}
	// IFB 重定向早于防火墙打标，单独的 fw 不能保证 IPv4 上传命中。
	if t.uplink && ipv4 != "" && !ip {
		return fmt.Errorf("tc: no IPv4 source filter for uplink %d", t.mid)
	}
	if !fw && !ip {
		return fmt.Errorf("tc: no active device filter for %d", t.mid)
	}
	return nil
}

func deviceLeafHandles(parent uint32, uplink bool) (uint32, uint32) {
	base := uint32(0x1000)
	if uplink {
		base = 0x2000
	}
	main := (base + (parent & 0xfff)) << 16
	return main, main + 0x20000000
}

// 同类队列不等于 HNC 叶。只接受本方向的主/备句柄或内核自动生成的 0: 默认叶。
// replace 一个被其他 class 使用的句柄可能迁移那个 class 的队列。
func managedLeaf(qdiscs []rtnlQdiscBrief, parent, main, alt uint32) (rtnlQdiscBrief, error) {
	var leaf rtnlQdiscBrief
	for _, q := range qdiscs {
		if q.parent != parent {
			if q.handle == main || q.handle == alt {
				return leaf, fmt.Errorf("tc: leaf %x: occupied by %s", q.handle>>16, formatTCHandle(q.parent))
			}
			continue
		}
		if leaf.kind != "" || q.handle != 0 && q.handle != main && q.handle != alt {
			return leaf, fmt.Errorf("tc: ambiguous or foreign leaf %x: on %s", q.handle>>16, formatTCHandle(parent))
		}
		switch q.kind {
		case "pfifo", "pfifo_fast", "bfifo", "fq", "fq_codel", "sfq":
		case "netem", "cake":
			if q.handle == 0 {
				return leaf, fmt.Errorf("tc: cannot prove ownership of %s 0:", q.kind)
			}
		default:
			return leaf, fmt.Errorf("tc: foreign leaf %q", q.kind)
		}
		leaf = q
	}
	return leaf, nil
}

// tc 不允许不同的 qdisc kind 重用同一 handle。与 tc_manager 使用相同的主、备号段。
func deviceLeafTarget(qdiscs []rtnlQdiscBrief, parent uint32, uplink bool, aqm string) (uint32, error) {
	main, alt := deviceLeafHandles(parent, uplink)
	leaf, err := managedLeaf(qdiscs, parent, main, alt)
	if err != nil {
		return 0, err
	}
	if leaf.kind == "netem" || leaf.kind == "cake" {
		return 0, nil
	}
	if aqm == "off" && leaf.kind == "pfifo" || aqm != "off" && (leaf.kind == "fq" || leaf.kind == "fq_codel" || leaf.kind == "sfq") {
		return 0, nil
	}
	if leaf.handle == main {
		return alt, nil
	}
	return main, nil
}
