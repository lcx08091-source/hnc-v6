//go:build linux || android

package main

import (
	"errors"
	"net"
	"syscall"
)

// 只读快照包含 parent 1: 默认链中所有分类器，不能把未知条目视为可覆盖的空位。
// 只有设备专用优先级、句柄、类型、掩码、目标类和方向都匹配才可作为证据。
type deviceRootFilter struct {
	Priority, Protocol        uint16
	Handle, Mask, ClassID     uint32
	Kind, Source, Destination string
	Hash, HasActions          bool
}

func readDeviceRootFilters(ifindex int) ([]deviceRootFilter, error) {
	if ifindex <= 0 {
		return nil, errors.New("tc filter: invalid ifindex")
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return nil, err
	}
	defer syscall.Close(fd)
	return deviceRootFiltersOnSocket(fd, ifindex)
}

func deviceRootFiltersOnSocket(fd, ifindex int) ([]deviceRootFilter, error) {
	raw, err := nlReadTCFilters(fd, ifindex, rtnlHtbRootMaj)
	if err != nil {
		return nil, err
	}
	return deviceRootFilters(raw), nil
}

func deviceRootFilters(raw []tcIngressFilter) []deviceRootFilter {
	ret := make([]deviceRootFilter, 0, len(raw))
	for _, f := range raw {
		ret = append(ret, deviceRootFilter{
			Priority: f.priority, Protocol: f.protocol, Handle: f.handle, Mask: f.markMask, ClassID: f.classID,
			Kind: f.kind, Source: f.source, Destination: f.destination, Hash: f.hash, HasActions: f.hasActions,
		})
	}
	return ret
}

// 属于 HNC 的结构签名允许 DHCP 换址时替换同一设备的旧地址；实时命中证据另须核对新地址。
func (f deviceRootFilter) deviceSignature(mid int, mark, mask uint32, uplink bool) bool {
	minor, err := htbClassMinorForMid(mid)
	if err != nil || f.Hash || f.HasActions || f.ClassID != rtnlHtbRootMaj|uint32(minor) {
		return false
	}
	switch f.Kind {
	case "fw":
		if mask == 0 || mask&0xffff != 0 || f.Mask != mask || f.Handle != mark&mask || f.Handle == 0 {
			return false
		}
		for _, pair := range deviceFWDeleteSpecs() {
			if f.Priority == pair[0] && f.Protocol == pair[1] {
				return true
			}
		}
	case "u32":
		if (uplink && (f.Source == "" || f.Destination != "")) || (!uplink && (f.Destination == "" || f.Source != "")) {
			return false
		}
		return (f.Priority == uint16(100+mid) && f.Protocol == rtnlEthPIP) ||
			(f.Priority == uint16(200+mid) && f.Protocol == rtnlEthPIPv6)
	}
	return false
}

func (f deviceRootFilter) MatchesDevice(mid int, ipv4 string, ipv6 []string, uplink bool) bool {
	mark, mask := readDeviceMarkSpec("", mid)
	if !f.deviceSignature(mid, mark, mask, uplink) {
		return false
	}
	if f.Kind == "fw" {
		return true
	}
	addr := f.Destination
	if uplink {
		addr = f.Source
	}
	if f.Protocol == rtnlEthPIP {
		return addr == ipv4
	}
	for _, v6 := range ipv6 {
		if ip := net.ParseIP(v6); ip != nil && ip.To4() == nil && ip.String() == addr {
			return true
		}
	}
	return false
}
