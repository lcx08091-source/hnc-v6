package main

import (
	"path/filepath"
	"strconv"
	"strings"
)

// 根整形会影响该接口的全部设备。必须同时满足同一次建树的标记、网卡编号和内核队列形态。
// 共享 HTB 的设备子类归属不能用于证明 1:1 归 HNC 管理。
func ownedHTBRoot(hncDir, iface string, ifindex int) bool {
	if !isValidHotspotIfaceName(iface) || ifindex <= 0 || hncDir == "" {
		return false
	}
	parent, ok := currentHTBParent(iface, ifindex)
	return ok && matchesHTBMarker(hncDir, iface, ifindex, parent)
}

func matchesHTBMarker(hncDir, iface string, ifindex int, parent uint32) bool {
	if !isValidHotspotIfaceName(iface) || ifindex <= 0 || hncDir == "" {
		return false
	}
	marker := func(prefix string) string {
		b, _, err := readBackupRegular(filepath.Join(hncDir, "run", prefix+iface), 128)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	if iface == "ifb0" {
		return parent == 0xffffffff && marker("tc_ifb_root_") == strconv.Itoa(ifindex)
	}
	if marker("tc_ifindex_") != strconv.Itoa(ifindex) {
		return false
	}
	switch parent {
	case 0xffffffff:
		return marker("tc_root_owned_") == iface
	case 1:
		m := marker("tc_mq_child_")
		return m == iface+" parent=:1" || m == iface+" parent=0:1"
	}
	return false
}
