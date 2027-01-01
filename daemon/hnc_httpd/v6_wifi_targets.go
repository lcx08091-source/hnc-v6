package main

import (
	"slices"
	"strings"
	"time"
)

// 与 ./bin/hnc_iface.sh 的分类一致。特殊命名只有在当前服务确认后才能参与整形。
func isPossibleWiFiHotspotIface(name string) bool {
	return isValidHotspotIfaceName(name) && !isCellIface(name) && !isVPNIface(name) &&
		!hncUSBTetherRE.MatchString(name) && !hncBTTetherRE.MatchString(name) &&
		!liveEthernetRE.MatchString(name) && !hncP2PIfaceRE.MatchString(name) && !hncIgnoreIfaceRE.MatchString(name)
}

// 旧版探测器没有编号，此时必须由本次建树记录补足。网络层的当前路由始终优先。
func (d liveRouteHints) confirmsAP(dir string, in V6IfaceProbeInput) bool {
	if d.Ts <= 0 || d.Ts > time.Now().Unix() || in.Ifindex <= 0 || !in.OperUp || in.IsDefaultWAN ||
		!isPossibleWiFiHotspotIface(in.Name) || in.Name != d.Iface || !d.Authoritative || in.Name == "wlan0" && !d.Wlan0AP {
		return false
	}
	switch d.Method {
	case "tethering", "wifi_softap", "override":
	default:
		return false
	}
	if d.Ifindex != in.Ifindex && (d.Ifindex != 0 || (!matchesHTBMarker(dir, in.Name, in.Ifindex, 0xffffffff) && !matchesHTBMarker(dir, in.Name, in.Ifindex, 1))) {
		return false
	}
	for _, cidr := range in.IPv4CIDRs {
		if _, host, _, ok := v6NormalizeSubnetV4(cidr); ok && host == d.IPv4 {
			return true
		}
	}
	return false
}

// 内核和共享服务各自都可以否决 AP。当前路由与旧提示冲突时禁止旧提示翻转结果。
func CollectLiveIfaceProbeInputs(hncDir string) []V6IfaceProbeInput {
	inputs := v6CollectProbeInputsFn(hncDir)
	if inputs == nil || strings.TrimSpace(hncDir) == "" {
		return inputs
	}
	hints, ok := readRouteHints(hncDir, time.Now(), 5*time.Minute)
	if !ok {
		return inputs
	}
	wans, ap := hints.roles(hncDir)
	inputs = slices.Clone(inputs)
	for i := range inputs {
		in := &inputs[i]
		in.IsDefaultWAN = in.IsDefaultWAN || wans[in.Name]
		in.APInactive = slices.Contains(hints.InactiveIfaces, in.Name)
		in.ConfirmedAP = in.Name == ap && !in.APInactive && hints.confirmsAP(hncDir, *in)
	}
	return inputs
}

// 返回去除桥成员后的三层 Wi-Fi 目标。nil 是探测失败，空切片表示没有热点。
// 这是拓扑快照，写入前还要核对具体接口的 HNC 归属。
func v6WiFiTargets(hncDir, preferred string) []V6ManagedDownstream {
	inputs := CollectLiveIfaceProbeInputs(hncDir)
	if inputs == nil {
		return nil
	}
	snap := analyzeMultiInputs(0, inputs, preferred, nil, false, "")
	out := make([]V6ManagedDownstream, 0, len(snap.ShapeTargets))
	seen := make(map[int]bool)
	for _, d := range snap.ManagedDownstreams {
		if !d.ShapeEnabled || d.Ifindex <= 0 || seen[d.Ifindex] {
			continue
		}
		seen[d.Ifindex] = true
		out = append(out, d)
	}
	return out
}

// 只在写入路径缩小目标集合。其他网络仍可展示，局域网直通也继续识别其子网。
func (snap *V6MultiIfaceSnapshot) selectOwnedWiFi(dir, preferred string) {
	snap.ShapeTargets = snap.ShapeTargets[:0]
	snap.PrimaryDownstream = ""
	for i := range snap.ManagedDownstreams {
		d := &snap.ManagedDownstreams[i]
		if d.Role == DownstreamRoleUSBTether || d.Role == DownstreamRoleBTTether {
			snap.Warnings = append(snap.Warnings, d.Name+" 仅显示共享状态，不参与 Wi-Fi 整形")
		}
		if !d.ShapeEnabled {
			continue
		}
		if d.Name != preferred && !limitRootLive(dir, d.Name, d.Ifindex) {
			d.ShapeEnabled = false
			snap.Warnings = append(snap.Warnings, d.Name+" 未核实 HNC 队列归属，跳过该附加口")
			continue
		}
		if snap.PrimaryDownstream == "" {
			snap.PrimaryDownstream = d.Name
		}
		snap.ShapeTargets = append(snap.ShapeTargets, d.Name)
	}
}
