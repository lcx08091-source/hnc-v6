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
	errLimitV6BindingConflict = errors.New("设备 IPv6 归属跨口冲突，请待设备列表刷新后重试")
	limitRootFiltersFn        = readDeviceRootFilters
	limitSyncV6Fn             = syncLimitDeviceV6
)

// 先从完整邻居清单确定唯一归属和占用，再合入可验证的短期宽限地址。
// 只有真实在线地址才能支持纯 IPv6 设备的首次挂载。
var limitV6CandidatesFn = dumpIPv6Candidates

func limitLiveV6(dir, iface, mac string, idx, ifb, mid int) ([]string, bool, error) {
	if idx <= 0 || ifb < 0 || !isValidHotspotIfaceName(iface) || !macRE.MatchString(mac) {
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
	// 上传共用 IFB，另一口持有的地址也不能作为本设备的实时或宽限分类。
	ports := activeLimitPorts(dir, readHotspotIfaceName(dir))
	if len(ports.names) > 1 {
		if ports.index[iface] != idx {
			return nil, false, errors.New("IPv6 热点接口已变化")
		}
		others := make(map[int]bool)
		for _, other := range ports.index {
			if other != idx {
				others[other] = true
			}
		}
		remote, err := limitV6CandidatesFn(others)
		if err != nil {
			return nil, false, fmt.Errorf("核对其它热点 IPv6 归属失败: %w", err)
		}
		for name, expected := range ports.index {
			if current, e := nlResolveIfaceIndexFn(name); e != nil || current != expected {
				return nil, false, errors.New("IPv6 热点接口已变化")
			}
		}
		if len(remote[mac]) > 0 {
			return nil, false, errLimitV6BindingConflict
		}
		for _, entries := range remote {
			for ip := range entries {
				if _, claimed := all[mac][ip]; claimed {
					return nil, false, errLimitV6BindingConflict
				}
				occupied[ip] = true
			}
		}
	}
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

type limitV6Plan struct {
	dir, iface, mac            string
	idx, ifb, mid              int
	beforeUp, beforeDown, want []string
	up, previousUp             bool
	down, previousDown         bool
}

// 下行依赖热点口，只有 IFB 上行依赖入口重定向。即使上行关闭、
// 降级或由 police 处理，下行仍须独立核验当前地址与撤销前的基线。
func (p *limitV6Plan) prepare(ip string) error {
	if p.up || p.down {
		var err error
		var active bool
		p.want, active, err = limitLiveV6(p.dir, p.iface, p.mac, p.idx, p.ifb, p.mid)
		if err != nil {
			return err
		}
		if ip == "" && !active {
			return errors.New("未确认设备地址")
		}
	}
	if p.up {
		if err := limitIFBReady(p.idx, p.ifb, len(p.want) > 0); err != nil {
			return err
		}
	}
	if p.previousUp || p.up && len(p.want) > 0 {
		before, err := readLimitDeviceV6(p.ifb, p.mid, p.want, true)
		if err != nil {
			return err
		}
		if !p.previousUp && len(before) > 0 {
			return errors.New("未确认旧 IPv6 分类器的设备类")
		}
		p.beforeUp = before
	}
	if p.previousDown || p.down && len(p.want) > 0 {
		dn, err := readLimitDeviceV6(p.idx, p.mid, p.want, false)
		if err != nil {
			return err
		}
		if !p.previousDown && len(dn) > 0 {
			return errors.New("未确认旧 IPv6 下行分类器的设备类")
		}
		p.beforeDown = dn
	}
	return nil
}

func (p limitV6Plan) apply(undo bool, guard func() error) error {
	target, up, down := p.want, p.up, p.down
	if undo {
		target, up, down = p.beforeUp, p.previousUp, p.previousDown
		if !up {
			target = p.beforeDown
		}
	}
	if (!up && !down) || (len(p.beforeUp) == 0 && len(p.want) == 0 && len(p.beforeDown) == 0) {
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
		if !limitRootLive(p.dir, p.iface, p.idx) || up && !limitRootLive(p.dir, "ifb0", p.ifb) {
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
	if up {
		if err := limitIFBReady(p.idx, p.ifb, len(target) > 0); err != nil {
			return err
		}
		if err := sync(p.ifb, true); err != nil {
			return err
		}
	}
	if down {
		if err := sync(p.idx, false); err != nil {
			return fmt.Errorf("%w: %w", errLimitDownReadback, err)
		}
	}
	return nil
}

// 没有 IFB 上行类时也要在写后重新核对当前地址。初次采样时
// 只有 IPv4 的设备可能刚刚取得 IPv6，纯 IPv6 设备则不能只剩宽限记录。
func verifyLimitDownV6(dir, iface, mac, ipv4 string, idx, ifb, mid int) error {
	if err := limitAddressCurrent(dir, iface, mac, ipv4); err != nil {
		return err
	}
	ips, active, err := limitLiveV6(dir, iface, mac, idx, ifb, mid)
	if err != nil {
		return err
	}
	if ipv4 == "" && !active {
		return errors.New("未确认设备下行目的地址")
	}
	got, err := readLimitDeviceV6(idx, mid, ips, false)
	if err != nil {
		return err
	}
	if !slices.Equal(got, ips) {
		return errors.New("设备 IPv6 下行分类读回不一致")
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
	ports := activeLimitPorts(dir, readHotspotIfaceName(dir))
	client, err := ports.client(dir, mac)
	if err != nil || !client.Online || client.IP != ipv4 || ports.devicePort(client) != iface {
		return errors.New("设备 IPv4 地址归属已改变或无法读取")
	}
	return nil
}

// 删除可能在移除分类器后遇到仍被占用的类。此时类速率未变也必须核验匹配规则。
// 只补回缺失且仍属于目标设备的源地址，遇到冲突、换代或证据缺失则保留恢复记录。
func (p limitV6Plan) verifyRollback(prev limitPrevKernel, guard func() error) error {
	want, rate := limitRestoreTarget(prev.UpExisted, prev.UpBps, prev.SharedUp)
	if prev.UpMode != limitUpModeIFB || !want {
		if err := p.apply(true, guard); err != nil {
			return err
		}
		if len(p.beforeDown) > 0 {
			return verifyLimitDownV6(p.dir, p.iface, p.mac, prev.IP, p.idx, p.ifb, p.mid)
		}
		return nil
	}
	if err := p.apply(p.previousUp, guard); err != nil {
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
