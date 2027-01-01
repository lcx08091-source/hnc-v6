package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"sort"
	"strings"
	"time"
)

// 规则中的 ip 只是历史记录。首次建表前的显式目标可以来自已确认的调用者；
// 一旦有实时清单，连目标设备也必须按本次在线归属重查。
func currentFirewallAddresses(dir, iface, target, explicit string) (map[string]string, error) {
	return firewallAddressesForPorts(dir, []string{iface}, iface, target, explicit)
}

func firewallAddressesForPorts(dir string, ports []string, iface, target, explicit string) (map[string]string, error) {
	live, err := readLimitLiveDevicesForPorts(dir, ports, time.Now())
	out := make(map[string]string, len(live))
	if os.IsNotExist(err) {
		if target != "" && validLimitDeviceIPv4(explicit) {
			out[target] = explicit
		}
		return out, nil
	}
	if err != nil {
		return nil, fmt.Errorf("设备清单不可用: %w", err)
	}
	for mac, d := range live {
		if d.Online && d.IP != "" {
			out[mac] = d.IP
		}
	}
	if explicit != "" && (out[target] != explicit || live[target].Iface != "" && live[target].Iface != iface) {
		return nil, fmt.Errorf("设备 %s 的地址归属已改变", target)
	}
	return out, nil
}

// 同一地址有多个候选时舍弃所有地址选择器。保留按 MAC 的独立策略。
func exclusiveFirewallIPv4(live map[string]string) map[string]string {
	owner := make(map[string]string, len(live))
	out := make(map[string]string, len(live))
	for raw, ip := range live {
		mac := strings.ToLower(strings.TrimSpace(raw))
		if !macRE.MatchString(mac) || !validLimitDeviceIPv4(ip) {
			continue
		}
		if prev, ok := owner[ip]; ok && prev != mac {
			owner[ip] = ""
		} else {
			owner[ip] = mac
		}
	}
	for ip, mac := range owner {
		if mac == "" {
			continue
		}
		if other, ok := out[mac]; ok && other != ip {
			out[mac] = ""
		} else {
			out[mac] = ip
		}
	}
	return out
}

func isSubtreeGlobalOrULAIPv6(ip net.IP) bool {
	return ip.To4() == nil && ip.IsGlobalUnicast()
}

func firewallIPv6FromNeighbors(neigh map[string][]net.IP) map[string][]string {
	out := make(map[string][]string, len(neigh))
	for mac, ips := range neigh {
		for _, ip := range ips {
			if isSubtreeGlobalOrULAIPv6(ip) {
				out[mac] = append(out[mac], ip.String())
			}
		}
	}
	return exclusiveFirewallIPv6(out)
}

func exclusiveFirewallIPv6(live map[string][]string) map[string][]string {
	candidates, owners := make(map[string][]string, len(live)), make(map[string]string)
	for raw, ips := range live {
		mac := strings.ToLower(strings.TrimSpace(raw))
		if !macRE.MatchString(mac) {
			continue
		}
		for _, s := range ips {
			addr := net.ParseIP(strings.TrimSpace(s))
			if !isSubtreeGlobalOrULAIPv6(addr) {
				continue
			}
			key := addr.String()
			if first, ok := owners[key]; ok {
				if first != mac {
					owners[key] = ""
				}
				continue
			}
			owners[key] = mac
			candidates[mac] = append(candidates[mac], key)
		}
	}
	out := make(map[string][]string, len(live))
	for mac, ips := range candidates {
		for _, ip := range ips {
			if owners[ip] == mac {
				out[mac] = append(out[mac], ip)
				if len(out[mac]) >= v6IPv6MaxAddrs {
					break
				}
			}
		}
	}
	return out
}

type fwDevSnapshot struct {
	mac  string
	ipv4 string
	mid  int
}

func subtreeDeviceNeedsMark(dir, mac string, mid int, dm map[string]any) bool {
	a, err := readAppOwners(dir)
	// 无法核对应用持有者时不主动释放有效的已有编号。
	if err != nil {
		return mid >= 1 && mid <= 99
	}
	return a.needsMark(mac, mid, dm)
}

func (a appOwners) needsMark(mac string, mid int, dm map[string]any) bool {
	if mid < 1 || mid > 99 {
		return false
	}
	if !anyToRuleBool(dm["limit_pending_sync"]) && (anyToRuleBool(dm["limit_enabled"]) || legacyDeviceLimit(dm)) &&
		(numFieldGT0(dm["down_mbps"]) || numFieldGT0(dm["up_mbps"])) {
		return true
	}
	return deviceHasUplinkQdiscOwner(dm) || a.holds("", mac, mid, dm)
}

// 全量恢复和单设备写入必须使用同一套归属和启用语义。
// 单设备请求仅覆盖目标设备的策略，不改变其已核实的地址。
func desiredFirewallDevices(dir string, root map[string]any, addresses map[string]string, target string, mid int, mark, block bool) ([]fwDevSnapshot, []fwDevSnapshot, error) {
	a, err := readAppOwners(dir)
	if err != nil {
		return nil, nil, err
	}
	live := exclusiveFirewallIPv4(addresses)
	marks := make(map[string]int)
	denied := make(map[string]bool)
	devs, _ := root["devices"].(map[string]any)
	for raw, v := range devs {
		mac := strings.ToLower(strings.TrimSpace(raw))
		d, ok := v.(map[string]any)
		if !ok || !macRE.MatchString(mac) {
			continue
		}
		id := anyToRuleInt(d["mark_id"])
		if a.needsMark(mac, id, d) {
			marks[mac] = id
		}
	}
	add := func(raw string) {
		mac := strings.ToLower(strings.TrimSpace(raw))
		if macRE.MatchString(mac) {
			denied[mac] = true
		}
	}
	switch entries := root["blacklist"].(type) {
	case []any:
		for _, v := range entries {
			add(anyToRuleString(v))
		}
	case []string:
		for _, v := range entries {
			add(v)
		}
	}
	if target != "" {
		if mark {
			marks[target] = mid
		} else {
			delete(marks, target)
		}
		if block {
			denied[target] = true
		} else {
			delete(denied, target)
		}
	}
	marked := make([]fwDevSnapshot, 0, len(marks))
	blocked := make([]fwDevSnapshot, 0, len(denied))
	for mac, id := range marks {
		marked = append(marked, fwDevSnapshot{mac, live[mac], id})
	}
	for mac := range denied {
		blocked = append(blocked, fwDevSnapshot{mac, live[mac], 0})
	}
	sort.Slice(marked, func(i, j int) bool { return marked[i].mac < marked[j].mac })
	sort.Slice(blocked, func(i, j int) bool { return blocked[i].mac < blocked[j].mac })
	return marked, blocked, nil
}

func renderDeviceFirewall(hncDir string, markedList, blockedList []fwDevSnapshot, liveIPv6 map[string][]string, rejectDropFallback bool) ([]byte, []byte) {
	var v4, v6 bytes.Buffer
	v4.WriteString("*mangle\n:HNC_MARK - [0:0]\n")
	v6.WriteString("*mangle\n:HNC_MARK - [0:0]\n")
	for _, d := range markedList {
		markVal, markMask := readDeviceMarkSpec(hncDir, d.mid)
		xmark := fmt.Sprintf("0x%08x/0x%08x", markVal, markMask)
		zeroMatch := fmt.Sprintf("0x0/0x%08x", markMask)
		if d.ipv4 != "" {
			fmt.Fprintf(&v4, "-A HNC_MARK -s %s/32 -m mac --mac-source %s -j MARK --set-xmark %s\n", d.ipv4, d.mac, xmark)
		}
		fmt.Fprintf(&v4, "-A HNC_MARK -m mac --mac-source %s -m mark --mark %s -j MARK --set-xmark %s\n", d.mac, zeroMatch, xmark)
		if d.ipv4 != "" {
			fmt.Fprintf(&v4, "-A HNC_MARK -d %s/32 -j MARK --set-xmark %s\n", d.ipv4, xmark)
		}
		fmt.Fprintf(&v6, "-A HNC_MARK -m mac --mac-source %s -m mark --mark %s -j MARK --set-xmark %s\n", d.mac, zeroMatch, xmark)
		for _, ip6 := range liveIPv6[d.mac] {
			fmt.Fprintf(&v6, "-A HNC_MARK -d %s/128 -j MARK --set-xmark %s\n", ip6, xmark)
		}
	}
	v4.WriteString("COMMIT\n")
	v6.WriteString("COMMIT\n")

	v4.WriteString("*filter\n:HNC_CTRL - [0:0]\n")
	v6.WriteString("*filter\n:HNC_CTRL - [0:0]\n")
	for _, b := range blockedList {
		if rejectDropFallback {
			fmt.Fprintf(&v4, "-A HNC_CTRL -m mac --mac-source %s -p tcp -j DROP\n", b.mac)
			fmt.Fprintf(&v6, "-A HNC_CTRL -m mac --mac-source %s -p tcp -j DROP\n", b.mac)
		} else {
			fmt.Fprintf(&v4, "-A HNC_CTRL -m mac --mac-source %s -p tcp -j REJECT --reject-with tcp-reset\n", b.mac)
			fmt.Fprintf(&v6, "-A HNC_CTRL -m mac --mac-source %s -p tcp -j REJECT --reject-with tcp-reset\n", b.mac)
		}
		fmt.Fprintf(&v4, "-A HNC_CTRL -m mac --mac-source %s -p udp --dport 443 -j DROP\n", b.mac)
		fmt.Fprintf(&v4, "-A HNC_CTRL -m mac --mac-source %s -j DROP\n", b.mac)
		if b.ipv4 != "" {
			fmt.Fprintf(&v4, "-A HNC_CTRL -s %s/32 -m mac --mac-source %s -j DROP\n", b.ipv4, b.mac)
			fmt.Fprintf(&v4, "-A HNC_CTRL -d %s/32 -j DROP\n", b.ipv4)
		}
		fmt.Fprintf(&v6, "-A HNC_CTRL -m mac --mac-source %s -p udp --dport 443 -j DROP\n", b.mac)
		fmt.Fprintf(&v6, "-A HNC_CTRL -m mac --mac-source %s -j DROP\n", b.mac)
		for _, ip6 := range liveIPv6[b.mac] {
			fmt.Fprintf(&v6, "-A HNC_CTRL -d %s/128 -j DROP\n", ip6)
		}
	}
	v4.WriteString("COMMIT\n")
	v6.WriteString("COMMIT\n")

	return v4.Bytes(), v6.Bytes()
}
