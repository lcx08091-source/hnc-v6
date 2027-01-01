//go:build linux || android

package main

import (
	"net"
	"sort"
	"strconv"
	"strings"
)

// 每口只查一次邻居，合并后排除跨口同址。一个设备出现在多口时，不用 NDP 猜入口。
func (ports limitDevicePorts) neighbors() map[string]pendingLimitNeighbor {
	if nativeDumpIPv6NeighFn == nil || v6ResolveIfaceIndexFn == nil {
		return nil
	}
	all := make(map[string][]net.IP)
	names := make(map[string]string)
	indexes := make(map[string]int)
	for _, iface := range ports.names {
		if !isValidHotspotIfaceName(iface) {
			return nil
		}
		idx, err := v6ResolveIfaceIndexFn(iface)
		if err != nil || idx <= 0 || ports.index != nil && ports.index[iface] != idx {
			return nil
		}
		rows, err := nativeDumpIPv6NeighFn(map[int]bool{idx: true})
		if err != nil {
			return nil
		}
		indexes[iface] = idx
		for mac, ips := range rows {
			if len(ips) == 0 {
				continue
			}
			if _, seen := names[mac]; seen {
				names[mac] = ""
			} else {
				names[mac] = iface
			}
			all[mac] = append(all[mac], ips...)
		}
	}
	// 设备表尚未发布时，NDP 可以证明纯 IPv6 设备在线。已有 ARP 说明
	// 上行还需要 IPv4 源地址，先等设备表确认，不能据邻居直接安装分类器。
	if len(ports.names) > 1 && len(all) != 0 {
		for _, idx := range indexes {
			v4, err := neighDumpIfFn(idx)
			if err != nil {
				return nil
			}
			for _, e := range v4 {
				if e.IfIndex == idx && e.Usable() && validLimitDeviceIPv4(e.IP.String()) {
					delete(names, e.MAC)
				}
			}
		}
	}
	for iface, idx := range indexes {
		if current, e := v6ResolveIfaceIndexFn(iface); e != nil || current != idx {
			return nil
		}
	}
	out := make(map[string]pendingLimitNeighbor)
	for mac, ips := range firewallIPv6FromNeighbors(all) {
		iface := names[mac]
		if iface == "" || len(ips) == 0 {
			continue
		}
		sort.Strings(ips)
		out[mac] = pendingLimitNeighbor{iface, strconv.Itoa(indexes[iface]) + ":" + strings.Join(ips, ",")}
	}
	return out
}
