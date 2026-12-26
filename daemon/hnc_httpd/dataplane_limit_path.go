//go:build linux || android

package main

import (
	"errors"
	"fmt"
	"net"
	"strings"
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

func limitIFBRedirect(filters []tcIngressFilter, idx int, needV6 bool) bool {
	v4, v6 := false, false
	for _, f := range filters {
		if idx <= 0 || f.redirect != idx || (f.kind != "matchall" && !(f.kind == "u32" && f.matchAny)) {
			continue
		}
		switch f.protocol {
		case rtnlEthPAll:
			if f.priority == 2 {
				return true
			}
		case rtnlEthPIP:
			if f.priority == 2 {
				v4 = true
			}
		case rtnlEthPIPv6:
			if f.priority == 3 {
				v6 = true
			}
		}
	}
	return v4 && (!needV6 || v6)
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
	rate, present, err := nlReadDeviceClassRate(idx, minor)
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
func checkLimitQueues(dir, iface, mac, ip string, mid, idx, ifb int, dn, up uint64, sharedDn, sharedUp bool) error {
	minor, err := htbClassMinorForMid(mid)
	if err != nil {
		return err
	}
	if current, e := nlResolveIfaceIndexFn(iface); e != nil || current != idx || idx <= 0 || readHotspotIfaceName(dir) != iface {
		return errors.New("热点接口已变化")
	}
	if err := limitClassReadback(idx, minor, dn, sharedDn); err != nil {
		return fmt.Errorf("%w: %w", errLimitDownReadback, err)
	}
	if dn > 0 && (ifb <= 0 || up == 0 && !sharedUp) {
		if err := verifyLimitDownV6(dir, iface, mac, ip, idx, ifb, mid); err != nil {
			return fmt.Errorf("%w: %w", errLimitDownReadback, err)
		}
	}
	if current, _ := nlResolveIfaceIndexFn("ifb0"); current != ifb {
		return errors.New("上行接口已变化")
	}
	policeRate := up
	if ifb > 0 {
		if up > 0 || sharedUp {
			if err := verifyLimitIFBSources(dir, iface, mac, ip, idx, ifb, mid); err != nil {
				return fmt.Errorf("上行分类读回不一致: %w", err)
			}
		}
		if err := limitClassReadback(ifb, minor, up, sharedUp); err != nil {
			return fmt.Errorf("上行读回不一致: %w", err)
		}
		policeRate = 0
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
