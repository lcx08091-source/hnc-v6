//go:build linux || android

package main

import "strings"

// 同一次诊断对每个接口只读一次 filter dump。Android 缺少 tc 文本查询时仍可用。
// 仅有一个通用 "police" 文本片段不能证明任何设备的上行被限制。
func dpNativeFilters(dir, iface string, h *dpReadHealth) (string, bool) {
	down, downErr := readDeviceRootFilters(h.downIndex)
	up, upErr := readDeviceRootFilters(h.upIndex)
	addresses := map[string][]string{}
	ipv6 := func(sp dpControlledSpec) []string {
		if cached, ok := addresses[sp.mac]; ok {
			return cached
		}
		ips := collectDeviceIPv6Addrs(dir, iface, sp.mac)
		addresses[sp.mac] = ips
		return ips
	}
	h.rootMatches = func(sp dpControlledSpec, uplink bool) (bool, bool) {
		filters, e := down, downErr
		if uplink {
			filters, e = up, upErr
		}
		if e != nil {
			return false, false
		}
		for _, f := range filters {
			var v6 []string
			if f.Protocol == rtnlEthPIPv6 && f.Kind == "u32" {
				v6 = ipv6(sp)
			}
			if f.MatchesDevice(sp.markID, sp.ip, v6, uplink) {
				return true, true
			}
		}
		return false, true
	}
	ingress, e := nlReadIngressFilters(h.downIndex)
	if e != nil {
		return "", false
	}
	ifbUp := h.upIndex > 0 && nlLimitLinkUpFn(h.upIndex)
	h.redirectMatches = func(sp dpControlledSpec) bool {
		return ifbUp && limitIFBRedirect(ingress, h.upIndex, len(ipv6(sp)) != 0)
	}
	h.policeMatches = func(sp dpControlledSpec) bool {
		if sp.upMbps <= 0 {
			return false
		}
		mark, mask := readDeviceMarkSpec(dir, sp.markID)
		scope, e := devicePoliceScope(dir, iface, sp.markID, mark, mask)
		if e != nil || scope.idx != h.downIndex {
			return false
		}
		sources, e := policeSources(dir, iface, sp.mac, sp.ip)
		if e != nil || len(sources) == 0 {
			return false
		}
		_, e = scope.verify(ingress, sources, uint64(sp.upMbps*125000+0.5))
		return e == nil
	}
	var lines []string
	summarizeIngressFilters(ingress, &lines)
	return strings.Join(lines, "\n"), true
}
