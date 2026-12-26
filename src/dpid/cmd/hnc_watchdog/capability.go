package main

import (
	"path/filepath"
	"syscall"
	"time"

	"hnc.io/dpid/dataplan"
)

// 成功结果的 6 小时有效期从探测该代接口时算起，
// 看门狗重启不续期。开机时长包括挂起时间。
var capUptime = func() int64 {
	var info syscall.Sysinfo_t
	if syscall.Sysinfo(&info) != nil {
		return -1
	}
	return int64(info.Uptime)
}

type capSnapshot struct {
	when        time.Time
	htb, uplink bool
	noConnmark  bool
}

// ./bin/capability_probe.sh 的 schema 2 使用单层对象。拒绝截断内容、
// 重复键和嵌套的同名字段，实测布尔值也不能用 null 代替。
func activeCapabilities(run, iface string, idx int, now time.Time) (capSnapshot, bool) {
	var empty capSnapshot
	if idx <= 0 || !validWDInterface(iface) {
		return empty, false
	}
	b, err := readWDFile(filepath.Join(run, "capabilities.json"), 256<<10)
	if err != nil {
		return empty, false
	}
	fields := dataplan.ParseCapabilities(b)
	generated := dataplan.CapabilityTime(fields, iface, idx, now, capUptime())
	if generated == 0 {
		return empty, false
	}
	return capSnapshot{
		when: time.Unix(generated, 0),
		htb:  fields["tc_htb"] == true, uplink: fields["uplink_supported"] == true,
		noConnmark: fields["ipt_connmark"] == false || fields["xt_connmark"] == false,
	}, true
}

func currentCapabilities(iface string) (capSnapshot, bool) {
	return activeCapabilities(natRunDir, iface, readPositiveIfIndex(iface), nowFn())
}
