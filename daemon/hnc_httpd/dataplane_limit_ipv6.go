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
// IPv6 上传会进入该类。只处理本设备的上行 /128，不改双向周期同步快照。
var (
	limitIFBFiltersFn = readDeviceRootFilters
	limitSyncIFBV6Fn  = syncLimitIFBV6
)

func limitLiveV6(dir, iface, mac string) ([]string, error) {
	byMAC, err := liveDeviceIPv6(dir, iface, []fwDevSnapshot{{mac: mac}}, nil)
	if err != nil {
		if ipv6StackStateFn() == fwStackDisabled {
			return nil, nil
		}
		return nil, err
	}
	ips := byMAC[mac]
	slices.Sort(ips)
	return ips, nil
}

// 同源地址落到其他类时，不能凭一个同名条目确认命中，也不允许跨设备删除。
func ifbV6Snapshot(filters []deviceRootFilter, mid int, want []string) ([]string, error) {
	var current []string
	for _, f := range filters {
		if f.Hash || f.Kind != "u32" || f.Protocol != rtnlEthPIPv6 {
			continue
		}
		if !f.deviceSignature(mid, 0, 0, true) || f.Handle == 0 {
			if slices.Contains(want, f.Source) {
				return nil, fmt.Errorf("IFB IPv6 源地址 %s 分类归属冲突", f.Source)
			}
			continue
		}
		ip := net.ParseIP(f.Source)
		if !isSubtreeGlobalOrULAIPv6(ip) {
			return nil, errors.New("IFB 设备分类地址无效")
		}
		current = append(current, ip.String())
	}
	slices.Sort(current)
	return current, nil
}

func readLimitIFBV6(ifb, mid int, want []string) ([]string, error) {
	dump, err := limitIFBFiltersFn(ifb)
	if err != nil {
		return nil, err
	}
	return ifbV6Snapshot(dump, mid, want)
}

func syncLimitIFBV6(dir string, ifb, mid int, want []string, guard func() error) error {
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	ips := make([]net.IP, 0, len(want))
	for _, addr := range want {
		ips = append(ips, net.ParseIP(addr))
	}
	_, err = syncOwnedDeviceV6Guarded(dir, fd, ifb, mid, ips, true, guard)
	return err
}

type limitIFBV6Plan struct {
	dir, iface, mac string
	idx, ifb, mid   int
	before, want    []string
	needed, restore bool
}

func (p *limitIFBV6Plan) prepare(ip string, needed, existed bool) error {
	if p.ifb <= 0 || (!needed && !existed) {
		return nil
	}
	p.needed, p.restore = needed, existed
	if needed {
		var err error
		p.want, err = limitLiveV6(p.dir, p.iface, p.mac)
		if err != nil {
			return err
		}
		if ip == "" && len(p.want) == 0 {
			return errors.New("未确认设备上行源地址")
		}
		if err := limitIFBReady(p.idx, p.ifb, len(p.want) > 0); err != nil {
			return err
		}
	}
	if existed || len(p.want) > 0 {
		before, err := readLimitIFBV6(p.ifb, p.mid, p.want)
		if err != nil {
			return err
		}
		if !existed && len(before) > 0 {
			return errors.New("未确认旧 IPv6 分类器的设备类")
		}
		p.before = before
	}
	return nil
}

func (p limitIFBV6Plan) apply(undo bool, guard func() error) error {
	target := p.want
	if undo {
		if !p.restore {
			return nil
		}
		target = p.before
	} else if !p.needed {
		return nil
	}
	if len(p.before) == 0 && len(p.want) == 0 {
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
	live, err := limitLiveV6(p.dir, p.iface, p.mac)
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
	if err := limitSyncIFBV6Fn(p.dir, p.ifb, p.mid, target, check); err != nil {
		return err
	}
	if err := check(); err != nil {
		return err
	}
	got, err := readLimitIFBV6(p.ifb, p.mid, target)
	if err != nil {
		return err
	}
	if !slices.Equal(got, target) {
		return errors.New("设备 IPv6 上行分类读回不一致")
	}
	return nil
}

// 兼容脚本和原生路径均以同一份读回为准。写入和读回之间切换了地址、
// 或系统只保留了防火墙标记时，都不能对用户显示“已验证”。
func verifyLimitIFBSources(dir, iface, mac, ipv4 string, idx, ifb, mid int) error {
	ips, err := limitLiveV6(dir, iface, mac)
	if err != nil {
		return err
	}
	if ipv4 == "" && len(ips) == 0 {
		return errors.New("未确认设备上行源地址")
	}
	if err := limitIFBReady(idx, ifb, len(ips) > 0); err != nil {
		return err
	}
	dump, err := limitIFBFiltersFn(ifb)
	if err != nil {
		return err
	}
	got, err := ifbV6Snapshot(dump, mid, ips)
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
		return errors.New("设备 IPv4 上行分类缺失")
	}
	return nil
}
