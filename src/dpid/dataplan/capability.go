package dataplan

import (
	"bytes"
	"encoding/json"
	"io"
	"strconv"
	"time"
)

// CapabilityLifetime 与 bin/hnc_capability_read.sh 的实测能力窗口一致。
const CapabilityLifetime = 6 * time.Hour

// ParseCapabilities 只接受探针生成的单层对象。截断内容、重复键或嵌套的
// 同名字段不能阻断新请求，也不能让看门狗跳过本来需要的检查。
func ParseCapabilities(b []byte) map[string]any {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if tok, err := d.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	fields := make(map[string]any)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok || name == "" {
			return nil
		}
		if _, dup := fields[name]; dup {
			return nil
		}
		value, err := d.Token()
		if _, nested := value.(json.Delim); err != nil || nested {
			return nil
		}
		fields[name] = value
	}
	if tok, err := d.Token(); err != nil || tok != json.Delim('}') {
		return nil
	}
	if _, err := d.Token(); err != io.EOF {
		return nil
	}
	return fields
}

// CapabilityTime 返回当前端口本次开机的探测时间。0 表示未知。
func CapabilityTime(fields map[string]any, iface string, idx int, now time.Time, uptime int64) int64 {
	if idx <= 0 || iface == "" {
		return 0
	}
	if fields["qdisc_probe"] == "pending" || fields["qdisc_probe"] == "failed" ||
		fields["schema"] != json.Number("2") || fields["probe_complete"] != true ||
		fields["probe_iface"] != iface || fields["probe_ifindex"] != json.Number(strconv.Itoa(idx)) {
		return 0
	}
	ts, _ := fields["generated_at"].(json.Number)
	generated, err := ts.Int64()
	_, hOK := fields["tc_htb"].(bool)
	_, uOK := fields["uplink_supported"].(bool)
	if err != nil || generated <= 0 || generated > now.Unix() || !hOK || !uOK {
		return 0
	}
	age := now.Unix() - generated
	if age >= int64(CapabilityLifetime/time.Second) || age > uptime {
		return 0
	}
	return generated
}
