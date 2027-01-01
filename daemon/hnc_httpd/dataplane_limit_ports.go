package main

import "path/filepath"

// 主口表示热点会话，设备可以在另一棵受管的 Wi-Fi 树上。
// 单口保留旧清单协议。只在另有建树记录时探测附加口，禁止按设备上报的名字直接写入。
type limitDevicePorts struct {
	names []string
	index map[string]int
}

func activeLimitPorts(dir, primary string) limitDevicePorts {
	ports := limitDevicePorts{names: []string{primary}}
	if primary == "" {
		return ports
	}
	markers, _ := filepath.Glob(filepath.Join(dir, "run", "tc_ifindex_*"))
	if len(markers) == 0 || len(markers) == 1 && filepath.Base(markers[0]) == "tc_ifindex_"+primary {
		return ports
	}
	targets := v6WiFiTargets(dir, primary)
	if len(targets) < 2 || targets[0].Name != primary {
		return ports
	}
	for _, target := range targets[1:] {
		name, idx := target.Name, target.Ifindex
		if !limitRootLive(dir, name, idx) {
			continue
		}
		if ports.index == nil {
			ports.index = map[string]int{primary: targets[0].Ifindex}
		}
		ports.names = append(ports.names, name)
		ports.index[name] = idx
	}
	return ports
}

func (ports limitDevicePorts) devicePort(d limitLiveDevice) string {
	if d.Iface != "" {
		return d.Iface
	}
	return ports.names[0]
}

func (ports limitDevicePorts) needsIPv6(d limitLiveDevice, present bool) bool {
	return !present || d.CheckIPv6 || len(ports.names) > 1 && d.Online && d.IP == ""
}

// 邻居只作为缺行或无地址记录的补充。多口回报同一设备时不猜测实际入口。
type pendingLimitNeighbor struct{ iface, key string }
