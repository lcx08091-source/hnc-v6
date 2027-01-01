//go:build linux || android

package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"syscall"
)

// 只有现场快照证明归属时才回收。缺失清单、接口重建与空 dump 均不构成删除依据。
// 不按整个 pref 删除，也不猜测旧编号与新编号之间的映射。
type staleHTBEvidence struct {
	filters map[uint32][]tcIngressFilter
	marker  map[uint16]bool
	leaves  map[uint32]rtnlQdiscBrief
}

func classProofPath(dir, iface string, idx int, minor uint16) string {
	return filepath.Join(dir, "run", fmt.Sprintf("tc_class_owned_%s.%d.%x", iface, idx, minor))
}

func readStaleHTBEvidence(dir, iface string, fd, idx int, existing map[string]HTBClassStat) (staleHTBEvidence, error) {
	ev := staleHTBEvidence{filters: make(map[uint32][]tcIngressFilter), marker: make(map[uint16]bool), leaves: make(map[uint32]rtnlQdiscBrief)}
	if _, ok := existing["1:1"]; !ok || !limitRootLive(dir, iface, idx) {
		return ev, fmt.Errorf("找不到 %s 上的 HNC 根队列或父类", iface)
	}
	qdiscs, err := rtnlDumpQdiscsOnSocket(fd, idx)
	if err != nil {
		return ev, err
	}
	for _, q := range qdiscs {
		if q.parent&0xffff0000 == rtnlHtbRootMaj {
			if _, duplicate := ev.leaves[q.parent]; duplicate {
				return ev, fmt.Errorf("同一父类 %s 出现多个叶子", formatTCHandle(q.parent))
			}
			ev.leaves[q.parent] = q
		}
	}
	ev.filters[rtnlHtbRootMaj], err = nlReadTCFilters(fd, idx, rtnlHtbRootMaj)
	if err != nil {
		return ev, err
	}
	for _, st := range existing {
		if st.HandleRaw&0xffff0000 != rtnlHtbRootMaj {
			continue
		}
		minor := uint16(st.HandleRaw)
		if st.ParentRaw == rtnlHtbRootCls && !isReservedRootHTBMinor(minor) {
			b, _, e := readBackupRegular(classProofPath(dir, iface, idx, minor), 128)
			ev.marker[minor] = e == nil && strings.TrimSpace(string(b)) == fmt.Sprintf("%x", minor)
			ev.filters[st.HandleRaw], err = nlReadTCFilters(fd, idx, st.HandleRaw)
			if err != nil {
				return ev, err
			}
		}
	}
	return ev, nil
}

func verifiedDeviceMID(dir string, minor uint16, up bool, ev staleHTBEvidence) (int, error) {
	id := rtnlHtbRootMaj | uint32(minor)
	var candidates []int
	if m, ok := midFromHTBClassMinor(minor); ok {
		candidates = append(candidates, m)
	}
	for _, m := range []int{int(minor) - 10, int(minor) - 16} {
		if m >= 1 && m <= 99 {
			candidates = append(candidates, m)
		}
	}
	all := deviceRootFilters(ev.filters[rtnlHtbRootMaj])
	for _, m := range candidates {
		real, _ := htbClassMinorForMid(m)
		mark, mask := readDeviceMarkSpec(dir, m)
		signed := real == minor && ev.marker[minor]
		valid := true
		for _, f := range all {
			if f.ClassID != id {
				continue
			}
			// 旧版 class 号只有 fw 标记仍与实际设备吻合时才可回收。
			f.ClassID = rtnlHtbRootMaj | uint32(real)
			if f.Handle == 0 || !f.deviceSignature(m, mark, mask, up) {
				valid = false
				break
			}
			signed = signed || f.Kind == "fw"
		}
		if valid && signed {
			return m, nil
		}
	}
	return 0, fmt.Errorf("设备类 1:%x 缺少创建记录或有效分类器签名", minor)
}

func appDefaultMinor(mid int, minor uint16) bool {
	return minor == v6AppLimitDefBase+uint16(mid) || minor == v6AppQoSMinorBase+uint16(4*mid+2)
}

func matchesAppChild(mid int, minor uint16, f tcIngressFilter) bool {
	if f.handle == 0 || f.hash || f.hasActions || f.classID != rtnlHtbRootMaj|uint32(minor) {
		return false
	}
	family := func(pref uint16) bool {
		return f.priority == pref && (f.protocol == rtnlEthPAll || f.protocol == rtnlEthPIP) ||
			f.protocol == rtnlEthPIPv6 && f.priority == fallbackIPv6FilterPrio(0, pref)
	}
	if slot := int(minor) - int(v6AppLimitMinorStart) + 1; slot >= 1 && slot <= v6AppLimitMaxSlots {
		return f.kind == "fw" && family(v6InnerPrioAppLim) && f.markMask == DefaultAppLimitMarkMask && f.handle == uint32(slot)<<26
	}
	tier := int(minor) - int(v6AppQoSMinorBase) - mid*4
	if minor == v6AppLimitDefBase+uint16(mid) || tier == 2 {
		return (f.kind == "u32" || f.kind == "matchall") && (family(v6InnerPrioDefAll) || family(appDefaultFilterPriority(mid, tier == 2))) && f.matchAny
	}
	if tier != 1 && tier != 3 {
		return false
	}
	desired := v6AppQoSTier1Mark
	if tier == 3 {
		desired = v6AppQoSTier3Mark
	}
	return f.kind == "fw" && (family(v6InnerPrioAppQoS) || family(2)) && f.markMask == DefaultAppQoSMarkMask && f.handle == desired
}

func legacyAppQoSFilter(f tcIngressFilter) bool {
	return f.kind == "fw" && (f.priority == 2 || f.priority == 4)
}

// 旧优先级只用于确认归属，不能据此认定新优先级已经生效。
func appChildProtocols(mid int, id uint32, filters []tcIngressFilter) (v4, v6 bool) {
	for _, f := range filters {
		if !legacyAppQoSFilter(f) && matchesAppChild(mid, uint16(id), f) {
			v4 = v4 || f.protocol == rtnlEthPIP || f.protocol == rtnlEthPAll
			v6 = v6 || f.protocol == rtnlEthPIPv6 || f.protocol == rtnlEthPAll
		}
	}
	return v4, v6
}

func staleLeafOwned(ev staleHTBEvidence, parent uint32, mid int, device, up bool) bool {
	q, ok := ev.leaves[parent]
	if !ok {
		return true
	}
	if device {
		main, alt := deviceLeafHandles(parent, up)
		q.parent = parent
		_, err := managedLeaf([]rtnlQdiscBrief{q}, parent, main, alt)
		return err == nil
	}
	switch q.kind {
	case "fq_codel", "fq", "sfq", "pfifo", "pfifo_fast", "bfifo":
	default:
		return false
	}
	if q.handle == 0 {
		return true
	}
	minor := uint16(parent)
	if q.handle == uint32(minor)<<16 || q.handle == (uint32(minor)<<16)+0x30000000 {
		return true
	}
	tier := int(minor) - int(v6AppQoSMinorBase) - mid*4
	return tier >= 1 && tier <= 3 && (q.handle == appQoSLeafMajor(mid, tier) || q.handle == appQoSLeafMajor(mid, tier)+0x30000000)
}

// 先拆掉指向确切子类的句柄，再删除子类、父类。删除 class 会同时释放其自有叶子。
// 未识别的子类或挂载会阻止删除其父类；无权通过遗漏的 dump 推断任何待删除项。
func buildStaleHTBTeardownBatch(dir string, idx int, up bool, existing map[string]HTBClassStat, active map[uint16]bool, wantChild map[uint16]uint16, ev staleHTBEvidence) ([][]byte, error) {
	if len(existing) == 0 || ev.filters == nil {
		return nil, errors.New("缺少 HTB 清理快照")
	}
	var parents []uint32
	children := make(map[uint32][]uint32)
	for _, st := range existing {
		if st.HandleRaw&0xffff0000 != rtnlHtbRootMaj {
			continue
		}
		if st.ParentRaw == rtnlHtbRootCls {
			if !isReservedRootHTBMinor(uint16(st.HandleRaw)) {
				parents = append(parents, st.HandleRaw)
			}
		} else {
			children[st.ParentRaw] = append(children[st.ParentRaw], st.HandleRaw)
		}
	}
	sort.Slice(parents, func(i, j int) bool { return parents[i] < parents[j] })
	var batch [][]byte
	dropFilter := func(parent uint32, f tcIngressFilter) {
		batch = append(batch, buildDelFilterMsg(rtnlNextSeq(), idx, parent, f.handle, f.priority, f.protocol, f.kind))
	}
	for _, parent := range parents {
		pm := uint16(parent)
		mid, err := verifiedDeviceMID(dir, pm, up, ev)
		if err != nil {
			return nil, err
		}
		var known = make(map[uint32]bool)
		for _, c := range children[parent] {
			known[c] = true
		}
		for _, f := range ev.filters[parent] {
			if f.hash {
				continue
			}
			if !known[f.classID] || !matchesAppChild(mid, uint16(f.classID), f) {
				return nil, fmt.Errorf("1:%x 有非 HNC 子过滤器", pm)
			}
		}
		// 优先回收限速槽及非默认档。最后一路未分类流量始终有原默认类可选。
		sort.Slice(children[parent], func(i, j int) bool {
			a, b := children[parent][i], children[parent][j]
			if appDefaultMinor(mid, uint16(a)) != appDefaultMinor(mid, uint16(b)) {
				return appDefaultMinor(mid, uint16(b))
			}
			return a < b
		})
		for _, c := range children[parent] {
			hasFilter := false
			keep := active[pm] && wantChild[uint16(c)] == pm
			for _, f := range ev.filters[parent] {
				if f.classID == c && !f.hash {
					hasFilter = true
					if !keep {
						dropFilter(parent, f)
					}
				}
			}
			if up || !hasFilter || len(children[c]) > 0 || !staleLeafOwned(ev, c, mid, false, up) {
				return nil, fmt.Errorf("无法确认子树 %s 的归属", formatTCHandle(c))
			}
			if !keep {
				batch = append(batch, buildDelClassMsg(rtnlNextSeq(), idx, parent, c))
			}
		}
		if !active[pm] {
			if !staleLeafOwned(ev, parent, mid, true, up) {
				return nil, fmt.Errorf("设备类 1:%x 上有外部叶子", pm)
			}
			for _, f := range ev.filters[rtnlHtbRootMaj] {
				if f.classID == parent {
					dropFilter(rtnlHtbRootMaj, f)
				}
			}
			batch = append(batch, buildDelClassMsg(rtnlNextSeq(), idx, rtnlHtbRootCls, parent))
		}
	}
	return batch, nil
}

func cleanupOwnedHTB(dir, iface string, fd, idx int, up bool, active map[uint16]bool, wantChild map[uint16]uint16) (int, error) {
	existing, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return 0, err
	}
	ev, err := readStaleHTBEvidence(dir, iface, fd, idx, existing)
	if err != nil {
		return 0, err
	}
	batch, err := buildStaleHTBTeardownBatch(dir, idx, up, existing, active, wantChild, ev)
	if err != nil || len(batch) == 0 {
		return 0, err
	}
	if !limitRootLive(dir, iface, idx) {
		return 0, errors.New("HTB 根队列已改变")
	}
	sent := 0
	for _, msg := range batch {
		seq := binary.LittleEndian.Uint32(msg[8:])
		if err := nlBatchSendAckFn(fd, msg, seq); !limitDelAbsent(err) {
			parent := binary.LittleEndian.Uint32(msg[28:])
			if parent != rtnlHtbRootMaj && parent != rtnlHtbRootCls {
				err = errors.Join(err, restoreRemovedAppFilters(dir, iface, fd, idx, msg, existing, ev))
			}
			return sent, err
		}
		sent++
	}
	actual, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return sent, err
	}
	if _, ok := actual["1:1"]; !ok || !limitRootLive(dir, iface, idx) {
		return sent, errors.New("清理后 HTB 根队列已改变")
	}
	readback := make(map[uint32][]tcIngressFilter)
	for _, msg := range batch {
		handle, parent := binary.LittleEndian.Uint32(msg[24:]), binary.LittleEndian.Uint32(msg[28:])
		if binary.LittleEndian.Uint16(msg[4:]) == rtnlDelTClass {
			if _, ok := actual[formatTCHandle(handle)]; ok {
				return sent, fmt.Errorf("清理后 %s 仍存在", formatTCHandle(handle))
			}
			if parent == rtnlHtbRootCls {
				if err := os.Remove(classProofPath(dir, iface, idx, uint16(handle))); err != nil && !os.IsNotExist(err) {
					return sent, err
				}
			}
			continue
		}
		if _, ok := actual[formatTCHandle(parent)]; !ok && parent != rtnlHtbRootMaj {
			continue
		}
		if _, ok := readback[parent]; !ok {
			readback[parent], err = nlReadTCFilters(fd, idx, parent)
			if err != nil {
				return sent, err
			}
		}
		info := binary.LittleEndian.Uint32(msg[32:])
		for _, f := range readback[parent] {
			if f.handle == handle && f.priority == uint16(info>>16) && f.protocol == rtnlHtons(uint16(info)) {
				return sent, fmt.Errorf("清理后过滤器 %x/%d 仍存在", handle, f.priority)
			}
		}
	}
	return sent, nil
}

// 删类前已按句柄解绑。若删类失败，或解绑回执丢失，下一轮仍需要原分类器证明归属。
func restoreRemovedAppFilters(dir, iface string, fd, idx int, msg []byte, before map[string]HTBClassStat, prev staleHTBEvidence) error {
	id, parent := binary.LittleEndian.Uint32(msg[24:]), binary.LittleEndian.Uint32(msg[28:])
	if binary.LittleEndian.Uint16(msg[4:]) == rtnlDelTFilter {
		info := binary.LittleEndian.Uint32(msg[32:])
		for _, f := range prev.filters[parent] {
			if f.handle == id && f.priority == uint16(info>>16) && f.protocol == rtnlHtons(uint16(info)) {
				id = f.classID
				break
			}
		}
	}
	classes, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return err
	}
	class, ok := classes[formatTCHandle(id)]
	if !ok {
		return nil
	}
	now, err := readStaleHTBEvidence(dir, iface, fd, idx, classes)
	if err != nil {
		return err
	}
	owner, err := verifiedDeviceMID(dir, uint16(parent), false, prev)
	if err != nil {
		return err
	}
	mid, err := verifiedDeviceMID(dir, uint16(parent), false, now)
	if err != nil || owner != mid || !htbTermsMatch(class, before[class.ClassID]) || !staleLeafOwned(now, id, mid, false, false) {
		return fmt.Errorf("清理中的应用类 %s 已改变", class.ClassID)
	}
restore:
	for _, f := range prev.filters[parent] {
		if !matchesAppChild(mid, uint16(id), f) {
			continue
		}
		for _, live := range now.filters[parent] {
			if live.classID == id && live.protocol == f.protocol {
				if !matchesAppChild(mid, uint16(id), live) {
					return fmt.Errorf("应用类 %s 出现其他分类器", class.ClassID)
				}
				continue restore
			}
		}
		if !limitRootLive(dir, iface, idx) {
			return errors.New("应用类所在接口已改变")
		}
		seq := rtnlNextSeq()
		flags := uint16(rtnlFRequest | rtnlFAck | rtnlFCreate | syscall.NLM_F_EXCL)
		var add []byte
		switch f.kind {
		case "fw":
			add = buildFwFilterMsg(seq, idx, parent, f.priority, f.protocol, f.handle, f.markMask, id)
		case "u32":
			add = buildU32CatchAllFilterMsg(seq, idx, parent, f.priority, f.protocol, id)
		case "matchall":
			attrs := rtnlPutAttrString(nil, rtnlTcaKind, "matchall")
			attrs = rtnlPutAttr(attrs, rtnlTcaOptions, rtnlPutAttrU32(nil, 1, id))
			info := uint32(f.priority)<<16 | uint32(rtnlHtons(f.protocol))
			add = rtnlBuildTCMsg(rtnlNewTFilter, flags, seq, idx, f.handle, parent, info, attrs)
		default:
			return fmt.Errorf("无法恢复 %s 分类器", f.kind)
		}
		binary.LittleEndian.PutUint16(add[6:], flags)
		if err := nlBatchSendAckFn(fd, add, seq); err != nil {
			return err
		}
	}
	return nil
}

// IPv6 邻居变化时只按精确句柄撤掉本设备已失效的 /128，保留无需改动的条目。
// 不签发仅由下发成功推测出来的地址快照。
func syncOwnedDeviceV6(dir string, fd, idx, mid int, ips []net.IP, up bool) (int, error) {
	return syncOwnedDeviceV6Guarded(dir, fd, idx, mid, ips, up, nil)
}

func syncOwnedDeviceV6Guarded(dir string, fd, idx, mid int, ips []net.IP, up bool, guard func() error) (int, error) {
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		return 0, err
	}
	mark, mask := readDeviceMarkSpec(dir, mid)
	qdiscs, err := rtnlDumpQdiscsOnSocket(fd, idx)
	if err != nil {
		return 0, err
	}
	classes, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return 0, err
	}
	target, err := inspectRootDevice(fd, idx, dir, minor, mark, mask, qdiscs, classes)
	if err != nil {
		return 0, err
	}
	if !target.exists || target.uplink != up {
		return 0, errors.New("IPv6 设备类不存在或方向错误")
	}
	want := make(map[string]net.IP, len(ips))
	for _, ip := range ips {
		if ip == nil || ip.To4() != nil || !ip.IsGlobalUnicast() {
			return 0, fmt.Errorf("无效 IPv6 邻居 %s", ip)
		}
		want[ip.String()] = ip
	}
	seen := make(map[string]bool)
	address := func(f deviceRootFilter) string {
		if up {
			return f.Source
		}
		return f.Destination
	}
	for _, f := range target.current {
		if f.Kind != "u32" || f.Protocol != rtnlEthPIPv6 {
			continue
		}
		key := address(f)
		if _, ok := want[key]; ok && !seen[key] {
			seen[key] = true
			continue
		}
		if guard != nil {
			if err := guard(); err != nil {
				return 0, err
			}
		}
		if err := deleteRootFilter(fd, idx, f); err != nil {
			return 0, err
		}
	}
	for _, ip := range ips {
		key := ip.String()
		if seen[key] {
			continue
		}
		seq := rtnlNextSeq()
		msg, err := BuildU32IPv6FilterMsg(seq, idx, rtnlHtbRootMaj, uint16(200+mid), ip, up, target.classID)
		if err != nil {
			return 0, err
		}
		if guard != nil {
			if err := guard(); err != nil {
				return 0, err
			}
		}
		if err := nlBatchSendAckFn(fd, msg, seq); err != nil {
			return 0, err
		}
		seen[key] = true
	}
	filters, err := deviceRootFiltersOnSocket(fd, idx)
	if err != nil {
		return 0, err
	}
	if err := target.inspectFilters(filters); err != nil {
		return 0, err
	}
	n := len(want)
	for _, f := range target.current {
		if f.Kind != "u32" || f.Protocol != rtnlEthPIPv6 {
			continue
		}
		key := address(f)
		if _, ok := want[key]; !ok {
			return 0, fmt.Errorf("IPv6 过滤器 %s 重复或过期", key)
		}
		delete(want, key)
	}
	if len(want) > 0 {
		return 0, errors.New("IPv6 过滤器缺失")
	}
	return n, nil
}

// 子树构造器也服务于旧调用方，会生成对整个 pref 的删除及根设备类创建。
// 全量恢复已完成精确清理、父设备分类和速率核验，此处只允许本设备下的新建/更新。
func restoreOwnedSubtree(dir, iface string, fd, idx, mid int, needV6 bool, batch [][]byte, ratios ...QoSDynamicRatios) (sent int, err error) {
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		return 0, err
	}
	parent := rtnlHtbRootMaj | uint32(minor)
	if !limitRootLive(dir, iface, idx) {
		return 0, errors.New("应用子树的根队列已改变")
	}
	classes, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return 0, err
	}
	before, err := nlReadTCFilters(fd, idx, parent)
	if err != nil {
		return 0, err
	}
	leaves, err := rtnlDumpQdiscsOnSocket(fd, idx)
	if err != nil {
		return 0, err
	}
	mark, mask := readDeviceMarkSpec(dir, mid)
	current, err := inspectRootDevice(fd, idx, dir, minor, mark, mask, leaves, classes)
	if err != nil {
		return 0, err
	}
	if !current.exists || current.uplink {
		return 0, errors.New("应用子树缺少已核验的下行设备父类")
	}
	want, err := appRestoreBudget(idx, mid, parent, classes, batch, ratios...)
	if err != nil {
		return 0, err
	}
	if len(want) == 0 {
		return 0, errors.New("应用子树计划没有有效子类")
	}
	for _, f := range before {
		if !f.hash && !matchesAppChild(mid, uint16(f.classID), f) {
			return 0, fmt.Errorf("设备 1:%x 存在非 HNC 过滤器", minor)
		}
	}
	for _, cl := range classes {
		if cl.ParentRaw != parent {
			continue
		}
		signed := false
		for _, f := range before {
			if f.classID == cl.HandleRaw && matchesAppChild(mid, uint16(cl.HandleRaw), f) {
				signed = true
				break
			}
		}
		if !signed {
			return 0, fmt.Errorf("设备子类 %s 缺少 HNC 过滤器", cl.ClassID)
		}
	}
	tick := readPschedTickInUsec()
	wantLeaf := make(map[uint32]uint32)
	var filtered [][]byte
	var defaultClass, defaultFilter []byte
	for _, msg := range batch {
		if len(msg) < 36 || int(binary.LittleEndian.Uint32(msg[20:])) != idx {
			return 0, errors.New("异常的应用子树计划")
		}
		h, p := binary.LittleEndian.Uint32(msg[24:]), binary.LittleEndian.Uint32(msg[28:])
		switch binary.LittleEndian.Uint16(msg[4:]) {
		case rtnlDelTFilter, rtnlDelTClass, rtnlDelQdisc:
			continue
		case rtnlNewTClass:
			if h == parent {
				continue
			}
			if p != parent || want[h].CeilBps == 0 {
				return 0, fmt.Errorf("异常的应用子类 %x", h)
			}
			// 复用原位调整的编码，但恢复必须保留原消息的创建标志。
			seq, flags := binary.LittleEndian.Uint32(msg[8:]), binary.LittleEndian.Uint16(msg[6:])
			msg = htbBudgetMessage(seq, want[h], idx, tick)
			binary.LittleEndian.PutUint16(msg[6:], flags)
			if prev, ok := classes[formatTCHandle(h)]; ok && prev.ParentRaw != p {
				return 0, fmt.Errorf("应用子类 %x 仍属于其他设备", h)
			}
			if appDefaultMinor(mid, uint16(h)) {
				defaultClass = msg
				continue
			}
		case rtnlNewTFilter:
			if p == rtnlHtbRootMaj {
				continue
			}
			var f []tcIngressFilter
			if _, err := parseTCFilterChunk(msg, 0, idx, parent, &f); err != nil || len(f) != 1 || want[f[0].classID].CeilBps == 0 {
				return 0, fmt.Errorf("应用分类器指向其他设备")
			}
			if f[0].kind == "u32" {
				// u32 自动分配句柄。兼容脚本可能只装了一个地址族，只补缺少的那一路。
				id, pref := f[0].classID, f[0].priority
				v4, v6 := appChildProtocols(mid, id, before)
				switch {
				case v4 && (!needV6 || v6):
					continue
				case v4:
					msg = buildU32CatchAllFilterMsg(rtnlNextSeq(), idx, parent, fallbackIPv6FilterPrio(parent, pref), rtnlEthPIPv6, id)
				case v6:
					msg = buildU32CatchAllFilterMsg(rtnlNextSeq(), idx, parent, pref, rtnlEthPIP, id)
				}
				if appDefaultMinor(mid, uint16(f[0].classID)) {
					defaultFilter = msg
					continue
				}
			}
		case rtnlNewQdisc:
			if want[p].CeilBps == 0 {
				return 0, errors.New("应用叶子指向其他设备")
			}
			attrs, ok := readTCFilterAttrs(msg[36:])
			if !ok {
				return 0, errors.New("应用叶子配置损坏")
			}
			kind := rtnlCString(attrs[rtnlTcaKind])
			alt := h + 0x30000000
			cur, e := managedLeaf(leaves, p, h, alt)
			if e != nil {
				return 0, e
			}
			if cur.kind == "netem" || cur.kind == "cake" {
				return 0, fmt.Errorf("应用子类 %s 有外部叶子", formatTCHandle(p))
			}
			if (cur.handle == h && kind != cur.kind) || (cur.handle == alt && kind == cur.kind) {
				h = alt
				msg = append([]byte(nil), msg...)
				binary.LittleEndian.PutUint32(msg[24:], h)
			}
			wantLeaf[p] = h
		default:
			return 0, errors.New("拒绝非应用子树消息")
		}
		filtered = append(filtered, msg)
	}
	// 在首个子类把父叶转成内节点之前先装默认选择器。父类还是叶子时
	// 不执行这个选择器，内核挂上第一个默认子类后立即可用。
	if defaultClass != nil {
		filtered = append([][]byte{defaultClass}, filtered...)
	}
	if defaultFilter != nil {
		filtered = append([][]byte{defaultFilter}, filtered...)
	}
	ops, err := decodeTCBatch(filtered)
	if err != nil {
		return 0, err
	}
	// 分类器的成功回执不能代替读回。发包或核对失败时只检查本轮确实新建的普通子类。
	created := make(map[uint32]HTBClassStat)
	tr := tcBatchTransport{fd: fd, after: func(op tcBatchOp) {
		if op.kind == rtnlNewTClass && !appDefaultMinor(mid, uint16(op.handle)) {
			if _, existed := classes[formatTCHandle(op.handle)]; !existed {
				created[op.handle] = op.class
			}
		}
	}}
	sent, err = tr.send(ops, false)
	if len(created) > 0 {
		defer func() {
			if err != nil {
				err = errors.Join(err, rollbackUnboundAppClasses(dir, iface, fd, idx, mid, parent, created))
			}
		}()
	}
	if err != nil {
		if defaultFilter != nil && defaultClass != nil && sent > 0 {
			id := binary.LittleEndian.Uint32(defaultClass[24:])
			if _, existed := classes[formatTCHandle(id)]; !existed {
				err = errors.Join(err, rollbackAppDefaultFilter(dir, iface, fd, idx, mid, parent, id, sent))
			}
		}
		return sent, err
	}
	after, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return sent, err
	}
	attached, err := nlReadTCFilters(fd, idx, parent)
	if err != nil {
		return sent, err
	}
	installed, err := rtnlDumpQdiscsOnSocket(fd, idx)
	if err != nil {
		return sent, err
	}
	for p, h := range wantLeaf {
		verified := false
		for _, q := range installed {
			if q.parent != p || q.handle != h {
				continue
			}
			switch q.kind {
			case "fq_codel", "fq", "sfq", "pfifo":
				verified = true
			}
		}
		if !verified {
			return sent, fmt.Errorf("应用子类 %s 的叶子未挂载", formatTCHandle(p))
		}
	}
	for class, rate := range want {
		stat, ok := after[formatTCHandle(class)]
		if !ok || !htbTermsMatch(stat, rate) {
			return sent, fmt.Errorf("应用子类 %s 的父级、速率、令牌桶或调度参数不一致", formatTCHandle(class))
		}
		v4, v6 := appChildProtocols(mid, class, attached)
		if !v4 || (needV6 && !v6) {
			return sent, fmt.Errorf("应用子类 %s 分类器缺失", formatTCHandle(class))
		}
	}
	// 旧 all/2 会排在 IPv6 限速 3 之前。新档已逐个读回后，才能按旧句柄退役。
	migrated := false
	for _, f := range attached {
		if !legacyAppQoSFilter(f) {
			continue
		}
		if want[f.classID].CeilBps == 0 || !slices.Contains(before, f) || !limitRootLive(dir, iface, idx) {
			return sent, errors.New("旧应用分流分类器已改变")
		}
		seq := rtnlNextSeq()
		msg := buildDelFilterMsg(seq, idx, parent, f.handle, f.priority, f.protocol, f.kind)
		if err := nlBatchSendAckFn(fd, msg, seq); !limitDelAbsent(err) {
			return sent, err
		}
		sent++
		migrated = true
	}
	if migrated {
		current, err := nlReadTCFilters(fd, idx, parent)
		if err != nil {
			return sent, err
		}
		for _, f := range current {
			if legacyAppQoSFilter(f) {
				return sent, errors.New("旧应用分流分类器未撤销")
			}
		}
		for id := range want {
			v4, v6 := appChildProtocols(mid, id, current)
			if !v4 || (needV6 && !v6) {
				return sent, fmt.Errorf("迁移后应用子类 %s 分类器缺失", formatTCHandle(id))
			}
		}
	}
	return sent, nil
}

func rollbackUnboundAppClasses(dir, iface string, fd, idx, mid int, parent uint32, unbound map[uint32]HTBClassStat) error {
	classes, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return err
	}
	ev, err := readStaleHTBEvidence(dir, iface, fd, idx, classes)
	if err != nil {
		return err
	}
	if owner, err := verifiedDeviceMID(dir, uint16(parent), false, ev); err != nil || owner != mid {
		return errors.New("未绑定应用子类的父类已改变")
	}
	// 分类器可能已写入但回执丢失，不得拆掉已有引用的类。
	for _, f := range ev.filters[parent] {
		delete(unbound, f.classID)
	}
	for id, want := range unbound {
		got, ok := classes[formatTCHandle(id)]
		if !ok {
			continue
		}
		if !htbTermsMatch(got, want) || !staleLeafOwned(ev, id, mid, false, false) || !limitRootLive(dir, iface, idx) {
			return fmt.Errorf("未绑定应用子类 %s 已改变", formatTCHandle(id))
		}
		seq := rtnlNextSeq()
		if err := nlBatchSendAckFn(fd, buildDelClassMsg(seq, idx, parent, id), seq); !limitDelAbsent(err) {
			return err
		}
	}
	return nil
}

// 仅当默认类确实未建立，才按本批成功写入的数量、协议签名和现场句柄
// 收回预装项。若后续应用槽或叶子失败则保留已可用的默认路径。
func rollbackAppDefaultFilter(dir, iface string, fd, idx, mid int, parent, id uint32, sent int) error {
	classes, err := v6DumpHTBClassStatsOnSockFn(fd, idx)
	if err != nil {
		return err
	}
	if _, ok := classes[formatTCHandle(id)]; ok {
		return nil
	}
	filters, err := nlReadTCFilters(fd, idx, parent)
	if err != nil {
		return err
	}
	var created []tcIngressFilter
	for _, f := range filters {
		if f.kind == "u32" && f.priority != v6InnerPrioDefAll && f.priority != v6InnerPrioDefAll+1 && matchesAppChild(mid, uint16(id), f) {
			created = append(created, f)
		}
	}
	if len(created) != sent {
		return errors.New("无法核对预装的应用默认分类器")
	}
	for _, f := range created {
		if !limitRootLive(dir, iface, idx) {
			return errors.New("预装应用分类器所在接口已改变")
		}
		seq := rtnlNextSeq()
		msg := buildDelFilterMsg(seq, idx, parent, f.handle, f.priority, f.protocol, f.kind)
		if err := nlBatchSendAckFn(fd, msg, seq); !limitDelAbsent(err) {
			return err
		}
	}
	return nil
}
