// Package ifacehint —— 热点网卡名的唯一权威出口(v5.26 T5)。
//
// bin/hnc_iface.sh 自 v5.20 起是唯一权威探测器, 结果原子写
// run/iface_detect.json({"schema":1,"ts":..,"iface":"wlan2"|"",..})。
// dpid 侧此前有三份各自判断(capture.readHNCHint 只读 hotspot_iface、
// dpid_supervisor.getIface 照抄 guard.sh 的写死候选表、guard.sh 的
// get_iface; 后两者 v5.33 已随 shell guard / Go supervisor 删除), 升级 ROM
// 后各自猜出不同网卡名。本包统一: 优先
// iface_detect.json(10 分钟内新鲜), 回退 hotspot_iface(格式校验同
// readHNCHint), 都没有 ok=false —— 调用方各自保留自己的扫描兜底。
package ifacehint

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"hnc.io/dpid/runfs"
)

// FreshWindow iface_detect.json 的可信窗口: hnc_iface.sh 由
// iface 事件与看门狗驱动, 正常情况下分钟级刷新; 超过 10 分钟视为
// 陈旧(服务挂了/探测失败), 不再盲信, 交给调用方扫描兜底。
const FreshWindow = 10 * time.Minute

type detectJSON struct {
	Schema        int    `json:"schema"`
	Ts            int64  `json:"ts"`
	Iface         string `json:"iface"`
	Ifindex       int    `json:"ifindex"`
	Authoritative bool   `json:"authoritative"`
	Wlan0AP       bool   `json:"wlan0_ap"`
	IPv4          string `json:"ipv4"`
}

// Read 返回当前权威热点网卡名。
//   - iface_detect.json 存在且 iface 非空、ts 距 now 在 10 分钟内 → 用它
//   - 否则回退 runDir/hotspot_iface(单行, 字符白名单 [-._a-zA-Z0-9], 长度 1..32)
//   - 都没有 → ("", false)
func Read(runDir string, now time.Time) (string, bool) {
	if iface, ok := ReadDetect(runDir, now, FreshWindow); ok {
		return iface, true
	}
	return ReadLegacy(runDir)
}

// ReadLegacy 仅返回旧的单行提示。本函数不代表探测器健康。
func ReadLegacy(runDir string) (string, bool) {
	if b, readable := readHint(filepath.Join(runDir, "hotspot_iface"), 128); readable {
		s := strings.TrimSpace(strings.SplitN(string(b), "\n", 2)[0])
		if validIface(s) {
			return s, true
		}
	}
	return "", false
}

// ReadAuthoritative 只读 iface_detect.json(不回退 hotspot_iface), 要求 ts 在
// 本次开机且不晚于 now 的 window 内，iface 非空; authoritative 表示 json 明确含
// "authoritative":true 或 "wlan0_ap":true。
func ReadAuthoritative(runDir string, now time.Time, window time.Duration) (string, bool, bool) {
	d, ok := readCurrentDetect(runDir, now, window)
	if !ok || d.Iface == "" {
		return "", false, false
	}
	return d.Iface, d.Authoritative || d.Wlan0AP, ok
}

// ReadAPBinding 兼容只需要热点名称和地址的调用方。
func ReadAPBinding(runDir string, now time.Time, window time.Duration) (string, string, bool) {
	name, addr, _, ok := ReadAPIdentity(runDir, now, window)
	return name, addr, ok
}

// ReadAPIdentity 返回同一次探测的热点接口、地址和编号。旧提示没有编号时返回 0。
// 单网卡机型会把 wlan0 切回 STA，此时不能仅凭接口存在或任意私网地址认定仍是热点。
func ReadAPIdentity(runDir string, now time.Time, window time.Duration) (string, string, int, bool) {
	d, ok := readCurrentDetect(runDir, now, window)
	if !ok || d.Iface == "" || (d.Iface == "wlan0" && !d.Authoritative && !d.Wlan0AP) {
		return "", "", 0, false
	}
	return d.Iface, d.IPv4, d.Ifindex, true
}

// ReadDetect 只读 iface_detect.json(不回退 hotspot_iface), 且要求 ts 在
// 本次开机且不晚于 now 的 window 内，iface 非空。v5.29 看门狗原生 probe 用: 回退的
// hotspot_iface 没有时间戳, 拿它当结论会让「探测器很久没跑」无从察觉。
func ReadDetect(runDir string, now time.Time, window time.Duration) (string, bool) {
	iface, _, ok := ReadAuthoritative(runDir, now, window)
	return iface, ok
}

// 与控制面一致，允许 ap0.7 这样的接口名，点号只能出现在两个有效字符之间。
func validIface(s string) bool {
	if len(s) == 0 || len(s) > 32 || s[0] == '-' || s[0] == '.' || s[len(s)-1] == '.' || strings.Contains(s, "..") {
		return false
	}
	for _, r := range s {
		if !(r == '-' || r == '_' || r == '.' || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9')) {
			return false
		}
	}
	return true
}

// readHint 打开前拒绝特殊文件，打开后再次核验描述符。
// 即使写入方替换了路径，采集或健康检查循环也不能被阻塞。
func readHint(path string, limit int64) ([]byte, bool) {
	b, err := runfs.ReadRegular(path, limit)
	return b, err == nil
}

// ReadDetectState 仅在最新报告明确表示热点关闭时返回 ("", true)。
// 缺少 iface 字段时不能据此清理原热点。
// 这个状态接口不回退到旧版单行接口提示文件。
func ReadDetectState(runDir string, now time.Time, window time.Duration) (string, bool) {
	d, ok := readCurrentDetect(runDir, now, window)
	if !ok {
		return "", false
	}
	return d.Iface, true
}

// 报告的墙钟与本次开机秒必须配套。分离系统调用以便在刚开机的机器上固定这对读数。
var detectSysinfo = syscall.Sysinfo

func readCurrentDetect(runDir string, now time.Time, window time.Duration) (detectJSON, bool) {
	var d, empty detectJSON
	b, ok := readHint(filepath.Join(runDir, "iface_detect.json"), 64<<10)
	if !ok {
		return empty, false
	}
	// 按确切字段名解析，拒绝显式 null 和重复字段，
	// 避免 encoding/json 悄悄采用最后一次出现的值。
	decoder := json.NewDecoder(bytes.NewReader(b))
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('{') {
		return empty, false
	}
	var method string
	fields := map[string]any{
		"schema": &d.Schema, "ts": &d.Ts, "iface": &d.Iface, "method": &method,
		"ifindex": &d.Ifindex, "ipv4": &d.IPv4, "authoritative": &d.Authoritative, "wlan0_ap": &d.Wlan0AP,
	}
	for decoder.More() {
		token, err := decoder.Token()
		key, keyOK := token.(string)
		if err != nil || !keyOK {
			return empty, false
		}
		var raw json.RawMessage
		if decoder.Decode(&raw) != nil {
			return empty, false
		}
		if dst, known := fields[key]; known {
			if dst == nil || bytes.Equal(raw, []byte("null")) || json.Unmarshal(raw, dst) != nil {
				return empty, false
			}
			fields[key] = nil
		}
	}
	if tok, err := decoder.Token(); err != nil || tok != json.Delim('}') {
		return empty, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return empty, false
	}
	if d.Schema != 1 || d.Ts <= 0 || fields["iface"] != nil || d.Ts > now.Unix() || now.Sub(time.Unix(d.Ts, 0)) > window {
		return empty, false
	}
	var info syscall.Sysinfo_t
	if detectSysinfo(&info) != nil || now.Unix()-d.Ts > int64(info.Uptime) {
		return empty, false
	}
	if d.Iface == "" {
		if d.Ifindex != 0 || d.IPv4 != "" || d.Authoritative || d.Wlan0AP || fields["method"] == nil && method != "none" {
			return empty, false
		}
	} else if !validIface(d.Iface) || method == "none" || fields["ifindex"] == nil && d.Ifindex <= 0 {
		return empty, false
	}
	return d, true
}
