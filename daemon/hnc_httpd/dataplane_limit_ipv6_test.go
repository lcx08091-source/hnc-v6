//go:build linux || android

package main

import (
	"errors"
	"net"
	"slices"
	"testing"
)

// 假内核将 ACK 和真实读回分开，删除设备类时同时移除其所有地址。
func (k *hnc08Kernel) installUplinkFilters(t *testing.T) {
	t.Helper()
	orig := limitV6CandidatesFn
	t.Cleanup(func() { limitV6CandidatesFn = orig })
	limitV6CandidatesFn = func(allowed map[int]bool) (map[string]map[string]ipv6NeighCandidate, error) {
		devices := map[string][]net.IP{}
		if nativeCollectDevIPv6Fn != nil {
			for _, s := range nativeCollectDevIPv6Fn("", hnc08Iface, hnc08MAC) {
				devices[hnc08MAC] = append(devices[hnc08MAC], net.ParseIP(s))
			}
		} else {
			var err error
			devices, err = nativeDumpIPv6NeighFn(allowed)
			if err != nil {
				return nil, err
			}
		}
		all := make(map[string]map[string]ipv6NeighCandidate)
		for owner, ips := range devices {
			all[owner] = make(map[string]ipv6NeighCandidate)
			for _, ip := range ips {
				if isSubtreeGlobalOrULAIPv6(ip) {
					all[owner][ip.String()] = ipv6NeighCandidate{ip: ip}
				}
			}
		}
		return all, nil
	}
	read, sync := limitRootFiltersFn, limitSyncV6Fn
	t.Cleanup(func() { limitRootFiltersFn, limitSyncV6Fn = read, sync })
	limitRootFiltersFn = func(idx int) ([]deviceRootFilter, error) {
		k.mu.Lock()
		defer k.mu.Unlock()
		var out []deviceRootFilter
		if idx == k.idx[hnc08Iface] {
			for minor, ips := range k.downlinkV6 {
				mid, ok := midFromHTBClassMinor(minor)
				if !ok {
					continue
				}
				for _, ip := range ips {
					out = append(out, deviceRootFilter{ClassID: rtnlHtbRootMaj | uint32(minor), Kind: "u32", Handle: uint32(len(out) + 1), Protocol: rtnlEthPIPv6, Priority: uint16(200 + mid), Destination: ip})
				}
			}
			return out, nil
		}
		if idx != k.idx["ifb0"] {
			return nil, errors.New("wrong IFB")
		}
		push := func(minor uint16, ip string, proto, prio uint16) {
			out = append(out, deviceRootFilter{ClassID: rtnlHtbRootMaj | uint32(minor), Kind: "u32", Handle: uint32(len(out) + 1), Protocol: proto, Priority: prio, Source: ip})
		}
		for minor, ip := range k.uplinkV4 {
			if mid, ok := midFromHTBClassMinor(minor); ok && ip != "" {
				push(minor, ip, rtnlEthPIP, uint16(100+mid))
			}
		}
		for minor, ips := range k.uplinkV6 {
			if mid, ok := midFromHTBClassMinor(minor); ok {
				for _, ip := range ips {
					push(minor, ip, rtnlEthPIPv6, uint16(200+mid))
				}
			}
		}
		return out, nil
	}
	limitSyncV6Fn = func(_ string, idx, mid int, ips []string, up bool, guard func() error) error {
		if err := guard(); err != nil {
			return err
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		minor := hnc08Minor(t, mid)
		if !up && idx == k.idx[hnc08Iface] && k.rates[idx][minor] > 0 {
			k.downlinkV6[minor] = slices.Clone(ips)
			return nil
		}
		if !up || idx != k.idx["ifb0"] || k.rates[idx][minor] == 0 {
			return errors.New("device class not found")
		}
		k.uplinkV6[minor] = slices.Clone(ips)
		return nil
	}
}
