//go:build linux || android

package main

// 按编号确认名称没有在切换热点时被复用。只读内核，不调用外部 tc。
func currentHTBParent(iface string, ifindex int) (uint32, bool) {
	idx, err := nlIfaceIndexByName(iface)
	if err != nil || idx != ifindex {
		return 0, false
	}
	fd, err := openRTNetlinkSocket()
	if err != nil {
		return 0, false
	}
	defer nlCloseSocket(fd)
	qs, err := rtnlDumpQdiscsOnSocket(fd, ifindex)
	if err != nil {
		return 0, false
	}
	for _, q := range qs {
		if q.ifIndex == ifindex && q.handle == rtnlHtbRootMaj && q.kind == "htb" && q.defaultMinor == rtnlDefMinor {
			return q.parent, true
		}
	}
	return 0, false
}
