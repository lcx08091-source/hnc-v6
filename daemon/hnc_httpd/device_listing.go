package main

import (
	"maps"
	"strings"

	"hnc.io/dpid/activity"
)

func simulatedListingRow(mac string, row map[string]any) bool {
	return row["sim"] == true || strings.HasPrefix(strings.ToLower(strings.TrimSpace(mac)), simMACPrefix)
}

// readDeviceListing 只校正没有逐条时间的旧版在线证据。内容和文件时间必须
// 属于同一快照。名单过期时仍返回历史行，但不能据此确认离线、执行清理。
// 空表、明确离线和自带时间的行保留原有语义。
func (c *jsonFileCache) readDeviceListing(path string, nowUnix int64) (map[string]any, bool, error) {
	raw, st, err := c.readSnapshot(path, false)
	if err != nil {
		return nil, false, err
	}
	rows, _ := raw.(map[string]any)
	available := deviceSnapshotAvailable(rows)
	if freshDeviceListing(st, nowUnix) {
		return rows, available, nil
	}
	var filtered map[string]any
	for mac, raw := range rows {
		d, _ := raw.(map[string]any)
		if _, stamped := d["last_seen"]; stamped || simulatedListingRow(mac, d) {
			continue
		}
		online, known := activity.ClientPresence(d, nowUnix, activityOnlineWindow)
		if !known {
			ip := strings.TrimSpace(asString(d["ip"]))
			online = ip != "" && ip != "-"
		}
		if !online {
			continue
		}
		// 缓存跨请求共享。仅复制受影响的行，保留名称、计数和持久规则。
		if filtered == nil {
			filtered = maps.Clone(rows)
		}
		row := maps.Clone(d)
		// 清掉旧地址以免覆盖独立实时来源。用无效时间阻止仅有地址的
		// 非活跃 SHM 槽位恢复在线，允许新观测填入真实时间和地址。
		delete(row, "online")
		row["ip"] = ""
		row["last_seen"] = float64(0)
		filtered[mac] = row
	}
	if filtered != nil {
		return filtered, false, nil
	}
	return rows, available, nil
}
