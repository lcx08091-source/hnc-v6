//go:build linux || android

package main

import (
	"errors"
	"slices"
	"testing"
)

// 假内核将 ACK 和真实读回分开，删除设备类时同时移除其所有地址。
func (k *hnc08Kernel) installUplinkFilters(t *testing.T) {
	t.Helper()
	read, sync := limitIFBFiltersFn, limitSyncIFBV6Fn
	t.Cleanup(func() { limitIFBFiltersFn, limitSyncIFBV6Fn = read, sync })
	limitIFBFiltersFn = func(idx int) ([]deviceRootFilter, error) {
		k.mu.Lock()
		defer k.mu.Unlock()
		if idx != k.idx["ifb0"] {
			return nil, errors.New("wrong IFB")
		}
		var out []deviceRootFilter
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
	limitSyncIFBV6Fn = func(_ string, idx, mid int, ips []string, guard func() error) error {
		if err := guard(); err != nil {
			return err
		}
		k.mu.Lock()
		defer k.mu.Unlock()
		minor := hnc08Minor(t, mid)
		if idx != k.idx["ifb0"] || k.rates[idx][minor] == 0 {
			return errors.New("device class not found")
		}
		k.uplinkV6[minor] = slices.Clone(ips)
		return nil
	}
}
