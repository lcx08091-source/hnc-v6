package activity

import (
	"encoding/json"
	"strconv"
	"strings"
)

const ClientWindowSeconds = 90

// ClientPresence 读取设备表的在线证据。带明确离线标志、畸形或过期的
// 记录不能靠残留 IP 恢复在线。仅旧文件完全没有这两个字段时返回 known=false。
// 调用方自行处理实时共享内存、受限设备或仿真状态。
func ClientPresence(row map[string]any, now, window int64) (online, known bool) {
	if row == nil || now <= 0 || window < 0 {
		return false, true
	}
	onlineRaw, explicit := row["online"]
	if explicit && !onlineFlag(onlineRaw) {
		return false, true
	}
	stamp, stamped := row["last_seen"]
	if !stamped {
		return explicit, explicit
	}
	var seen int64
	switch x := stamp.(type) {
	case float64:
		seen = int64(x)
		if float64(seen) != x {
			return false, true
		}
	case int64:
		seen = x
	case int:
		seen = int64(x)
	case string:
		seen, _ = strconv.ParseInt(x, 10, 64)
	case json.Number:
		seen, _ = x.Int64()
	}
	return seen > 0 && seen >= now-window && seen <= now+5, true
}

func onlineFlag(raw any) bool {
	switch v := raw.(type) {
	case bool:
		return v
	case float64:
		return v == 1
	case int:
		return v == 1
	case int64:
		return v == 1
	case json.Number:
		return v == "1"
	case string:
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}
