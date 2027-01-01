//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"hnc.io/dpid/tcpath"
)

// 写操作仅允许在经身份及拓扑核实的 HNC 根树进行。没有所有权的共享根交给
// tc_manager 按子类标记处理，原生路径不能自动创根或修改共享根的 1:1。
var (
	nlLimitRootOwnedFn = ownedHTBRoot
	nlLimitLinkUpFn    = func(index int) bool {
		iface, err := net.InterfaceByIndex(index)
		return err == nil && iface.Name == "ifb0" && iface.Flags&net.FlagUp != 0
	}
)

func limitRootLive(dir, iface string, idx int) bool {
	now, err := nlResolveIfaceIndexFn(iface)
	return err == nil && idx > 0 && now == idx && nlLimitRootOwnedFn(dir, iface, idx)
}

func limitPortCurrent(dir, iface string, idx int) bool {
	primary := readHotspotIfaceName(dir)
	return primary == iface || idx > 0 && activeLimitPorts(dir, primary).index[iface] == idx
}

func (ports limitDevicePorts) client(dir, mac string) (limitLiveDevice, error) {
	if len(ports.names) == 1 {
		ip, online, err := currentLimitClient(dir, ports.names[0], mac)
		return limitLiveDevice{IP: ip, Online: online}, err
	}
	devices, err := readLimitLiveDevicesForPorts(dir, ports.names, time.Now())
	if err != nil && !os.IsNotExist(err) {
		return limitLiveDevice{}, err
	}
	d, found := devices[mac]
	if !ports.needsIPv6(d, found) {
		return d, nil
	}
	n := ports.neighbors()[mac]
	if n.iface == "" || d.Iface != "" && n.iface != d.Iface {
		return limitLiveDevice{}, nil
	}
	return limitLiveDevice{Iface: n.iface, Online: true}, nil
}

func limitIFBRedirect(filters []tcIngressFilter, idx int, needV6 bool) bool {
	var coverage tcpath.Coverage
	for _, f := range filters {
		if idx <= 0 || f.redirect <= 0 {
			continue
		}
		onTarget := f.redirect == idx
		if !onTarget || !f.police && !f.conditional && f.classID == 0 &&
			(f.kind == "matchall" || f.kind == "u32" && f.matchAny) {
			coverage.Add(f.priority, f.protocol, onTarget)
		}
	}
	return coverage.Complete(needV6)
}

func nativeIFBPathReady(downIdx, ifbIdx int) bool {
	return downIdx > 0 && ifbIdx > 0 && limitIFBReady(downIdx, ifbIdx, ipv6StackStateFn() != fwStackDisabled && tcpath.IPv6Required(downIdx)) == nil
}

func limitIFBReady(idx, ifb int, needV6 bool) error {
	if !nlLimitLinkUpFn(ifb) {
		return errors.New("ifb0 未运行")
	}
	filters, err := nlReadIngressFiltersFn(idx)
	if err != nil {
		return fmt.Errorf("无法核验 ifb0 重定向: %w", err)
	}
	if !limitIFBRedirect(filters, ifb, needV6) {
		return errors.New("未检测到所需协议到 ifb0 的重定向")
	}
	return nil
}

func checkDevicePolice(dir, iface, mac, ip string, mid int, rate uint64) error {
	mark, mask := readDeviceMarkSpec(dir, mid)
	s, err := devicePoliceScope(dir, iface, mid, mark, mask)
	if err != nil {
		return err
	}
	filters, err := s.filters()
	if err != nil {
		return err
	}
	if rate > 0 {
		src, err := policeSources(dir, iface, mac, ip)
		if err != nil {
			return err
		}
		_, err = s.verify(filters, src, rate)
		return err
	}
	for _, f := range filters {
		if !f.police {
			continue
		}
		for _, slot := range s.slots {
			if f.priority == slot.priority {
				return fmt.Errorf("设备入口 police 残留在 %d", f.priority)
			}
		}
	}
	return nil
}

func limitClassReadback(idx int, minor uint16, want uint64, shared bool) error {
	if want > 0 {
		return nlVerifyDeviceClass(idx, minor, true, want)
	}
	if shared {
		return nlVerifyDeviceClass(idx, minor, true, DefaultHTBRootRateBps)
	}
	rate, present, err := nlReadDeviceClassTerms(idx, minor, false, true)
	if err != nil {
		return err
	}
	if present && !limitRateMatch(rate, DefaultHTBRootRateBps) {
		return fmt.Errorf("class 1:%x 仍残留设备限速 %d B/s", minor, rate)
	}
	return nil
}

var errLimitDownReadback = errors.New("下行读回不一致")

// 下行和上行共用同一份判定。目标为零也需要读回，确认旧限速已消失。
// IFB 与 police 不得同时约束一个设备，包括从 police 升级回 IFB 的情况。
func checkLimitQueues(dir, iface, mac, ip string, mid, idx, ifb int, dn, up uint64, sharedDn, sharedUp, police bool) error {
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		return err
	}
	if current, e := nlResolveIfaceIndexFn(iface); e != nil || current != idx || idx <= 0 || !limitPortCurrent(dir, iface, idx) {
		return errors.New("热点接口已变化")
	}
	if err := limitClassReadback(idx, minor, dn, sharedDn); err != nil {
		return fmt.Errorf("%w: %w", errLimitDownReadback, err)
	}
	if dn > 0 {
		if err := verifyLimitDownV6(dir, iface, mac, ip, idx, ifb, mid); err != nil {
			return fmt.Errorf("%w: %w", errLimitDownReadback, err)
		}
	}
	if current, _ := nlResolveIfaceIndexFn("ifb0"); current != ifb {
		return errors.New("上行接口已变化")
	}
	policeRate := up
	if ifb > 0 {
		if police {
			if up == 0 || sharedUp {
				return errors.New("入口 police 限速与共享上传队列冲突")
			}
			// 兼容脚本会撤销旧的 IFB 设备上限，保留未参与本次限速的 IFB。
			up = 0
		} else {
			policeRate = 0
		}
		if up > 0 || sharedUp {
			if err := verifyLimitIFBSources(dir, iface, mac, ip, idx, ifb, mid); err != nil {
				return fmt.Errorf("上行分类读回不一致: %w", err)
			}
		}
		if err := limitClassReadback(ifb, minor, up, sharedUp); err != nil {
			return fmt.Errorf("上行读回不一致: %w", err)
		}
	}
	if err := checkDevicePolice(dir, iface, mac, ip, mid, policeRate); err != nil {
		return fmt.Errorf("入口过滤器读回不一致: %w", err)
	}
	return nil
}

func checkLimitConfig(dm map[string]any, down, up string, enabled bool) bool {
	if anyToRuleBool(dm["limit_enabled"]) != enabled || anyToRuleBool(dm["limit_pending_sync"]) {
		return false
	}
	for field, want := range map[string]string{"down_mbps": down, "up_mbps": up} {
		got, err := mbpsStrToBytesPerSec(strings.TrimSpace(anyToRuleString(dm[field])))
		expected, e := mbpsStrToBytesPerSec(want)
		if err != nil || e != nil || got != expected {
			return false
		}
	}
	return true
}
