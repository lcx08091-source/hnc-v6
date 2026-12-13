package main

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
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
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return empty, false
	}
	fields := make(map[string]any)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || name == "" {
			return empty, false
		}
		if _, dup := fields[name]; dup {
			return empty, false
		}
		value, err := d.Token()
		if _, nested := value.(json.Delim); err != nil || nested {
			return empty, false
		}
		fields[name] = value
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return empty, false
	}
	if _, err := d.Token(); err != io.EOF {
		return empty, false
	}
	if fields["qdisc_probe"] == "pending" || fields["qdisc_probe"] == "failed" ||
		fields["schema"] != json.Number("2") || fields["probe_complete"] != true ||
		fields["probe_iface"] != iface || fields["probe_ifindex"] != json.Number(strconv.Itoa(idx)) {
		return empty, false
	}
	ts, _ := fields["generated_at"].(json.Number)
	generated, err := ts.Int64()
	htb, hOK := fields["tc_htb"].(bool)
	uplink, uOK := fields["uplink_supported"].(bool)
	if err != nil || generated <= 0 || generated > now.Unix() || !hOK || !uOK {
		return empty, false
	}
	age := now.Unix() - generated
	if age >= int64(capProbeEvery/time.Second) || age > capUptime() {
		return empty, false
	}
	return capSnapshot{
		when: time.Unix(generated, 0),
		htb:  htb, uplink: uplink,
		noConnmark: fields["ipt_connmark"] == false || fields["xt_connmark"] == false,
	}, true
}

func currentCapabilities(iface string) (capSnapshot, bool) {
	return activeCapabilities(natRunDir, iface, readPositiveIfIndex(iface), nowFn())
}
