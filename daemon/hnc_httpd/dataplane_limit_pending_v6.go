//go:build linux || android

package main

import (
	"sort"
	"strconv"
	"strings"
)

// 一次有界、按活跃接口限制的邻居表查询，先对所有在线设备排除地址冲突，再为
// 缺失 IPv4 记录的候选生成稳定标识。历史 run/v6 文件只能用于诊断。
func pendingLimitIPv6(iface string) map[string]string {
	if nativeDumpIPv6NeighFn == nil || !isValidHotspotIfaceName(iface) {
		return nil
	}
	idx, err := v6ResolveIfaceIndexFn(iface)
	if err != nil || idx <= 0 {
		return nil
	}
	rows, err := nativeDumpIPv6NeighFn(map[int]bool{idx: true})
	if err != nil {
		return nil
	}
	out := make(map[string]string)
	for mac, ips := range firewallIPv6FromNeighbors(rows) {
		if len(ips) == 0 {
			continue
		}
		sort.Strings(ips)
		out[mac] = strconv.Itoa(idx) + ":" + strings.Join(ips, ",")
	}
	return out
}
