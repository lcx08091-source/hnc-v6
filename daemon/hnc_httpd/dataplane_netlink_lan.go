//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"syscall"
)

// 旧版本只检查网关所在私网，可能把包含公网的上级网段当成 LAN。
// 仅在清理已有的 HNC 直通类时识别这种旧选择器，新建时禁止扩大范围。
func lanPairSelector(f tcIngressFilter, legacy bool) bool {
	if f.kind != "u32" || f.priority != v6LANFastlaneFilterPri || f.protocol != rtnlEthPIP ||
		f.classID != v6LANFastlaneHandle || f.hasActions || len(f.selector) != 2*rtnlU32KeySize {
		return false
	}
	for i, offset := range []uint32{rtnlIPv4SrcOff, rtnlIPv4DstOff} {
		k := []byte(f.selector[i*rtnlU32KeySize:])
		if binary.LittleEndian.Uint32(k[8:]) != offset || binary.LittleEndian.Uint32(k[12:]) != 0 {
			return false
		}
		network := net.IPNet{Mask: net.IPMask(k[:4]), IP: net.IP(k[4:8])}
		ones, bits := network.Mask.Size()
		if bits != 32 || ones < 8 || ones > 30 || !network.IP.Equal(network.IP.Mask(network.Mask)) {
			return false
		}
		if _, _, _, ok := v6NormalizeSubnetV4(network.String()); ok {
			continue
		}
		if !legacy || !(network.Contains(net.IPv4(172, 16, 0, 0)) || network.Contains(net.IPv4(192, 168, 0, 0)) || network.Contains(net.IPv4(100, 64, 0, 0))) {
			return false
		}
	}
	return true
}

func lanFWSignature(f tcIngressFilter) bool {
	return f.classID == v6LANFastlaneHandle && f.kind == "fw" && !f.hasActions &&
		f.handle == v6LANFastlaneMarkVal && f.markMask == DefaultDevMarkMask &&
		(f.priority == rtnlFilterPrioFW && (f.protocol == rtnlEthPAll || f.protocol == rtnlEthPIP) ||
			f.priority == fallbackIPv6FilterPrio(rtnlHtbRootMaj, rtnlFilterPrioFW) && f.protocol == rtnlEthPIPv6)
}

var errLANMissingRootClass = errors.New("LAN fastlane: incomplete root")

type lanFastlaneSnapshot struct {
	class   HTBClassStat
	leaf    rtnlQdiscBrief
	filters []tcIngressFilter
}

func readLANFastlane(dir string, fd, idx int) (lanFastlaneSnapshot, error) {
	var s lanFastlaneSnapshot
	qs, err := nlBatchDumpQdiscsFn(fd, idx)
	if err != nil {
		return s, err
	}
	cs, err := nlBatchDumpClassesFn(fd, idx)
	if err != nil {
		return s, err
	}
	h, err := inspectOwnedHTBRoot(dir, idx, rtnlDefMinor, qs, cs)
	if err != nil {
		return s, err
	}
	if h.iface == "ifb0" {
		return s, errors.New("LAN fastlane: upload shaping cannot bypass the root budget")
	}
	if !h.haveRoot || !h.haveDef {
		return s, errLANMissingRootClass
	}
	s.class = cs["1:fffe"]
	if s.class.HandleRaw != 0 && (s.class.HandleRaw != v6LANFastlaneHandle || s.class.ParentRaw != rtnlHtbRootCls) {
		return s, errors.New("LAN fastlane: conflicting class")
	}
	for _, c := range cs {
		if c.ParentRaw == v6LANFastlaneHandle {
			return s, errors.New("LAN fastlane: foreign child class")
		}
	}
	s.leaf, err = managedLeaf(qs, v6LANFastlaneHandle, v6LANFastlaneLeafMaj, v6LANFastlaneLeafMaj)
	if err != nil {
		return s, err
	}
	if s.leaf.kind == "netem" || s.leaf.kind == "cake" || s.leaf.handle != 0 && s.class.HandleRaw == 0 {
		return s, errors.New("LAN fastlane: unexpected existing queue")
	}
	s.filters, err = nlBatchDumpFiltersFn(fd, idx, rtnlHtbRootMaj)
	return s, err
}

func (s lanFastlaneSnapshot) matchesClass() bool {
	return s.class.HandleRaw == v6LANFastlaneHandle && s.class.Prio == 0 &&
		limitRateMatch(s.class.RateBps, v6LANFastlaneRateBps) && limitRateMatch(s.class.CeilBps, v6LANFastlaneRateBps)
}

// 仅签名相符的 1:fffe 及其双键 LAN 过滤器归 HNC 所有。相同 pref 下其他用户的
// u32 过滤器、hash 表头或其他类别均不参与清理。已有降级方案继续使用，避免每轮抖动。
func (s lanFastlaneSnapshot) plan(idx int, ops []tcBatchOp) ([][]byte, error) {
	if len(ops) < 3 || ops[0].kind != rtnlNewTClass || ops[0].handle != v6LANFastlaneHandle || ops[0].parent != rtnlHtbRootCls ||
		ops[0].class.RateBps != v6LANFastlaneRateBps || ops[0].class.CeilBps != v6LANFastlaneRateBps ||
		ops[1].kind != rtnlNewQdisc || ops[1].parent != v6LANFastlaneHandle || ops[1].handle != v6LANFastlaneLeafMaj ||
		ops[2].kind != rtnlNewTFilter || ops[2].parent != rtnlHtbRootMaj || ops[2].filter.protocol != rtnlEthPAll || !lanFWSignature(ops[2].filter) {
		return nil, errors.New("LAN fastlane: invalid batch")
	}
	want := map[string]bool{}
	for i, op := range ops {
		if op.idx != idx {
			return nil, errors.New("LAN fastlane: mixed interfaces")
		}
		if i < 3 {
			continue
		}
		if op.kind != rtnlNewTFilter || op.parent != rtnlHtbRootMaj || !lanPairSelector(op.filter, false) || op.handle != 0 {
			return nil, errors.New("LAN fastlane: invalid selector")
		}
		want[op.filter.selector] = true
	}
	var have4, have6 uint16
	havePair := false
	var stale [][]byte
	for _, f := range s.filters {
		if f.hash {
			continue
		}
		if f.classID != v6LANFastlaneHandle {
			if f.kind == "u32" && f.priority == v6LANFastlaneFilterPri && f.protocol == rtnlEthPIP {
				if _, exists := want[f.selector]; exists {
					return nil, errors.New("LAN fastlane: selector assigned to another class")
				}
			}
			continue
		}
		switch {
		case lanFWSignature(f):
			dst := &have4
			if f.protocol == rtnlEthPIPv6 {
				dst = &have6
			}
			if *dst != 0 {
				return nil, errors.New("LAN fastlane: duplicate fw signature")
			}
			*dst = f.protocol
		case lanPairSelector(f, true) && f.handle != 0:
			havePair = true
			if want[f.selector] {
				want[f.selector] = false
				continue
			}
			stale = append(stale, buildDelFilterMsg(rtnlNextSeq(), idx, rtnlHtbRootMaj, f.handle, f.priority, f.protocol, "u32"))
		default:
			return nil, errors.New("LAN fastlane: foreign filter at 1:fffe")
		}
	}
	if (s.class.HandleRaw != 0 || havePair) && have4 == 0 && have6 == 0 {
		return nil, errors.New("LAN fastlane: 1:fffe has no HNC fw signature")
	}
	var plan [][]byte
	if !s.matchesClass() {
		m := ops[0].msg
		if s.class.HandleRaw == 0 {
			// 首次安装只允许创建，主动拒绝预检后其他模块刚刚占用的类。
			m = append([]byte(nil), m...)
			binary.LittleEndian.PutUint16(m[6:], binary.LittleEndian.Uint16(m[6:])&^rtnlFReplace|syscall.NLM_F_EXCL)
		}
		plan = append(plan, m)
	}
	switch {
	case have4 == 0 && have6 == 0:
		plan = append(plan, ops[2].msg)
	case have4 == 0:
		plan = append(plan, ops[2].withProto(rtnlEthPIP, rtnlFilterPrioFW).msg)
	case have4 == rtnlEthPIP && have6 == 0:
		plan = append(plan, ops[2].withProto(rtnlEthPIPv6, fallbackIPv6FilterPrio(rtnlHtbRootMaj, rtnlFilterPrioFW)).msg)
	}
	if s.leaf.handle == 0 {
		plan = append(plan, ops[1].msg)
	}
	plan = append(plan, stale...)
	for _, op := range ops[3:] {
		if want[op.filter.selector] {
			plan = append(plan, op.msg)
		}
	}
	return plan, nil
}

func applyOwnedLANFastlaneOnSocket(dir string, fd, idx int, msgs [][]byte) error {
	ops, err := decodeTCBatch(msgs)
	if err != nil {
		return err
	}
	before, err := readLANFastlane(dir, fd, idx)
	// 正常巡检仅做一次根树和子类快照。缺类且根归属已确认时才补挂并重新核验。
	if errors.Is(err, errLANMissingRootClass) {
		if e := ensureMissingHTBClasses(dir, fd, idx, rtnlDefMinor, DefaultHTBRootRateBps); e != nil {
			return e
		}
		before, err = readLANFastlane(dir, fd, idx)
	}
	if err != nil {
		return err
	}
	plan, err := before.plan(idx, ops)
	if err != nil || len(plan) == 0 {
		return err
	}
	n, err := nlSendVerifiedBatch(fd, plan, false)
	if err != nil {
		// 仅第一条独占创建的类已确认成功，第二条 fw 未获确认。若现场无新叶或
		// 过滤器引用，可撤销这个空类。若部分签名已经存在，留待下次按签名补齐。
		if before.class.HandleRaw == 0 && n == 1 {
			got, readErr := readLANFastlane(dir, fd, idx)
			if readErr != nil {
				return errors.Join(err, readErr)
			}
			unused := got.matchesClass() && got.leaf.handle == 0
			for _, f := range got.filters {
				if f.classID == v6LANFastlaneHandle {
					unused = false
				}
			}
			if unused {
				_, e := nlSendVerifiedBatch(fd, [][]byte{buildDelClassMsg(rtnlNextSeq(), idx, rtnlHtbRootCls, v6LANFastlaneHandle)}, false)
				return errors.Join(err, e)
			}
		}
		return err
	}
	after, err := readLANFastlane(dir, fd, idx)
	if err != nil {
		return err
	}
	remaining, err := after.plan(idx, ops)
	if err != nil {
		return err
	}
	if len(remaining) != 0 {
		return fmt.Errorf("LAN fastlane: incomplete readback (%d changes pending)", len(remaining))
	}
	if n > 0 {
		globalV6MultiIface.fastlaneInstalls.Add(1)
	}
	return nil
}
