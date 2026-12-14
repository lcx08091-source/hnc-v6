//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"net"
	"slices"
	"syscall"
)

// IFB 入口先于防火墙打标。设备类、fw 和 IPv4 分类器都存在，也不能证明
// IPv6 上传会进入该类。双向限速同时核实 AP 的目的地址，不改周期同步快照。
var (
	limitRootFiltersFn = readDeviceRootFilters
	limitSyncV6Fn      = syncLimitDeviceV6
)

// 先从完整邻居清单确定唯一归属和占用，再合入可验证的短期宽限地址。
// 只有真实在线地址才能支持纯 IPv6 设备的首次挂载。
var limitV6CandidatesFn = dumpIPv6Candidates

func limitLiveV6(dir, iface, mac string, idx, ifb, mid int) ([]string, bool, error) {
	if idx <= 0 || ifb <= 0 || !isValidHotspotIfaceName(iface) || !macRE.MatchString(mac) {
		return nil, false, errors.New("未确认 IPv6 接口或设备")
	}
	if current, err := nlResolveIfaceIndexFn(iface); err != nil || current != idx {
		return nil, false, errors.New("IPv6 热点接口已变化")
	}
	all, err := limitV6CandidatesFn(map[int]bool{idx: true})
	if err != nil {
		if ipv6StackStateFn() == fwStackDisabled {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("读取 IPv6 邻居失败: %w", err)
	}
	if current, err := nlResolveIfaceIndexFn(iface); err != nil || current != idx {
		return nil, false, errors.New("IPv6 热点接口已变化")
	}
	live := make([]string, 0, len(all[mac]))
	occupied := make(map[string]bool)
	for owner, entries := range all {
		if owner == mac {
			continue
		}
		for ip := range entries {
			occupied[ip] = true
		}
	}
	for ip := range all[mac] {
		if !occupied[ip] {
			live = append(live, ip)
		}
		occupied[ip] = true
	}
	slices.Sort(live)
	merged, err := limitV6Grace(dir, iface, mac, idx, ifb, mid, live, occupied)
	return merged, len(live) > 0, err
}

// 同地址落到其他类时，不能凭一个同名条目确认命中，也不允许跨设备删除。
func deviceV6Snapshot(filters []deviceRootFilter, mid int, want []string, up bool) ([]string, error) {
	var current []string
	for _, f := range filters {
		if f.Hash || f.Kind != "u32" || f.Protocol != rtnlEthPIPv6 {
			continue
		}
		key := f.Destination
		if up {
			key = f.Source
		}
		if !f.deviceSignature(mid, 0, 0, up) || f.Handle == 0 {
			if slices.Contains(want, key) {
				return nil, fmt.Errorf("IPv6 地址 %s 分类归属冲突", key)
			}
			continue
		}
		ip := net.ParseIP(key)
		if !isSubtreeGlobalOrULAIPv6(ip) {
			return nil, errors.New("IPv6 设备分类地址无效")
		}
		current = append(current, ip.String())
	}
	slices.Sort(current)
	return current, nil
}

func readLimitDeviceV6(idx, mid int, want []string, up bool) ([]string, error) {
	dump, err := limitRootFiltersFn(idx)
	if err != nil {
		return nil, err
	}
	return deviceV6Snapshot(dump, mid, want, up)
}

func syncLimitDeviceV6(dir string, idx, mid int, want []string, up bool, guard func() error) error {
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	ips := make([]net.IP, 0, len(want))
	for _, addr := range want {
		ips = append(ips, net.ParseIP(addr))
	}
	_, err = syncOwnedDeviceV6Guarded(dir, fd, idx, mid, ips, up, guard)
	return err
}

type limitIFBV6Plan struct {
	dir, iface, mac                    string
	idx, ifb, mid                      int
	before, want                       []string
	needed, restore                    bool
	down, previousDown, hasDownFilters bool
}

func (p *limitIFBV6Plan) prepare(ip string, needed, existed bool) error {
	if p.ifb <= 0 || (!needed && !existed) {
		return nil
	}
	p.needed, p.restore = needed, existed
	if needed {
		var err error
		var active bool
		p.want, active, err = limitLiveV6(p.dir, p.iface, p.mac, p.idx, p.ifb, p.mid)
		if err != nil {
			return err
		}
		if ip == "" && !active {
			return errors.New("未确认设备上行源地址")
		}
		if err := limitIFBReady(p.idx, p.ifb, len(p.want) > 0); err != nil {
			return err
		}
	}
	if existed || len(p.want) > 0 {
		before, err := readLimitDeviceV6(p.ifb, p.mid, p.want, true)
		if err != nil {
			return err
		}
		if !existed && len(before) > 0 {
			return errors.New("未确认旧 IPv6 分类器的设备类")
		}
		p.before = before
	}
	if (needed && p.down) || (existed && p.previousDown) {
		dn, err := readLimitDeviceV6(p.idx, p.mid, p.want, false)
		if err != nil {
			return err
		}
		if !p.previousDown && len(dn) > 0 {
			return errors.New("未确认旧 IPv6 下行分类器的设备类")
		}
		p.hasDownFilters = len(dn) > 0
	}
	return nil
}

func (p limitIFBV6Plan) apply(undo bool, guard func() error) error {
	target, down := p.want, p.down
	if undo {
		if !p.restore {
			return nil
		}
		target, down = p.before, p.previousDown
	} else if !p.needed {
		return nil
	}
	if len(p.before) == 0 && len(p.want) == 0 && !p.hasDownFilters {
		return nil
	}

	unlock, err := acquireV6SyncLock(p.dir)
	if err != nil {
		return err
	}
	defer unlock()
	check := func() error {
		if err := guard(); err != nil {
			return err
		}
		if !limitRootLive(p.dir, "ifb0", p.ifb) || !limitRootLive(p.dir, p.iface, p.idx) {
			return errors.New("IPv6 设备类所属接口已变化")
		}
		return nil
	}
	if err := check(); err != nil {
		return err
	}
	live, _, err := limitLiveV6(p.dir, p.iface, p.mac, p.idx, p.ifb, p.mid)
	if err != nil {
		return err
	}
	// 旧地址已经换主时不能重装。保留恢复记录交由完整对账处理。
	if !slices.Equal(live, target) {
		return errors.New("设备 IPv6 地址与待确认分类不一致")
	}
	if err := limitIFBReady(p.idx, p.ifb, len(target) > 0); err != nil {
		return err
	}
	// 同一把锁内完成两个方向，不能让更新一个方向的回执早于另一个方向。
	// 仅有上行类时无需假造下行类。
	sync := func(idx int, up bool) error {
		if err := check(); err != nil {
			return err
		}
		if err := limitSyncV6Fn(p.dir, idx, p.mid, target, up, check); err != nil {
			return err
		}
		if err := check(); err != nil {
			return err
		}
		got, err := readLimitDeviceV6(idx, p.mid, target, up)
		if err != nil {
			return err
		}
		if !slices.Equal(got, target) {
			return fmt.Errorf("ifindex=%d 的 IPv6 分类读回不一致", idx)
		}
		return nil
	}
	if err := sync(p.ifb, true); err != nil {
		return err
	}
	if down {
		return sync(p.idx, false)
	}
	return nil
}

// 兼容脚本和原生路径均以同一份读回为准。写入和读回之间切换了地址、
// 或系统只保留了防火墙标记时，都不能对用户显示“已验证”。
func verifyLimitIFBSources(dir, iface, mac, ipv4 string, idx, ifb, mid int) error {
	if err := limitAddressCurrent(dir, iface, mac, ipv4); err != nil {
		return err
	}
	ips, active, err := limitLiveV6(dir, iface, mac, idx, ifb, mid)
	if err != nil {
		return err
	}
	if ipv4 == "" && !active {
		return errors.New("未确认设备上行源地址")
	}
	if err := limitIFBReady(idx, ifb, len(ips) > 0); err != nil {
		return err
	}
	dump, err := limitRootFiltersFn(ifb)
	if err != nil {
		return err
	}
	got, err := deviceV6Snapshot(dump, mid, ips, true)
	if err != nil {
		return err
	}
	if !slices.Equal(got, ips) {
		return errors.New("设备 IPv6 上行分类读回不一致")
	}
	found := false
	for _, f := range dump {
		if f.Hash || f.Kind != "u32" || f.Protocol != rtnlEthPIP {
			continue
		}
		if !f.deviceSignature(mid, 0, 0, true) || f.Handle == 0 {
			if ipv4 != "" && f.Source == ipv4 {
				return fmt.Errorf("IFB IPv4 源地址 %s 分类归属冲突", ipv4)
			}
			continue
		}
		if found || f.Source != ipv4 {
			return errors.New("IFB IPv4 分类重复或地址已过期")
		}
		found = true
	}
	if !found && ipv4 != "" {
		return errIFBMissingV4
	}
	return nil
}

var errIFBMissingV4 = errors.New("设备 IPv4 上行分类缺失")

func limitAddressCurrent(dir, iface, mac, ipv4 string) error {
	if ipv4 == "" {
		return nil
	}
	ip, online, err := currentLimitClient(dir, iface, mac)
	if err != nil || !online || ip != ipv4 {
		return errors.New("设备 IPv4 地址归属已改变或无法读取")
	}
	return nil
}

// 删除可能在移除分类器后遇到仍被占用的类。此时类速率未变也必须核验匹配规则。
// 只补回缺失且仍属于目标设备的源地址，遇到冲突、换代或证据缺失则保留恢复记录。
func (p limitIFBV6Plan) verifyRollback(prev limitPrevKernel, guard func() error) error {
	if prev.UpMode != limitUpModeIFB {
		return nil
	}
	want, rate := limitRestoreTarget(prev.UpExisted, prev.UpBps, prev.SharedUp)
	if !want {
		return nil
	}
	if err := p.apply(p.restore, guard); err != nil {
		return err
	}
	verify := func() error { return verifyLimitIFBSources(p.dir, p.iface, p.mac, prev.IP, p.idx, p.ifb, p.mid) }
	err := verify()
	if !errors.Is(err, errIFBMissingV4) {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	if err := limitAddressCurrent(p.dir, p.iface, p.mac, prev.IP); err != nil {
		return err
	}
	if err := applyLimitClass(p.dir, "ifb0", p.ifb, prev.Minor, prev.MarkVal, prev.MarkMask, prev.IP, rate, prev.SharedUp, true, prev.QoS); err != nil {
		return err
	}
	if err := guard(); err != nil {
		return err
	}
	return verify()
}
