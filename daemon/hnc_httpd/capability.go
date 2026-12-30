package main

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"strconv"
	"time"

	"hnc.io/dpid/dataplan"
)

var (
	errCapInactive    = errors.New("热点尚未开启或接口未就绪")
	errCapPending     = errors.New("正在探测设备能力")
	errCapStale       = errors.New("探测结果已过期或热点接口已变化")
	errCapUnconfirmed = errors.New("尚无完整的设备能力探测结果")
)

func capabilityUnavailableReason(err error) string {
	switch err {
	case errCapInactive:
		return "not_active"
	case errCapPending:
		return "pending"
	case errCapStale:
		return "stale"
	default:
		return "unconfirmed"
	}
}

func capabilityTarget(dir string) (string, int) {
	iface, active := readActiveHotspotIfaceFromState(dir)
	if !active {
		return "", 0
	}
	return iface, queueIfaceIndex(iface)
}

// 有效性仍以看门狗共用的 CapabilityTime 为准，失败原因仅用于区分等待、换口和重测。
func checkCapabilitySnapshot(fields map[string]any, iface string, idx int, now time.Time) error {
	if iface == "" || idx <= 0 {
		return errCapInactive
	}
	uptime := int64(bootUptime() / time.Second)
	if dataplan.CapabilityTime(fields, iface, idx, now, uptime) != 0 {
		return nil
	}
	if fields["schema"] != json.Number("2") {
		return errCapUnconfirmed
	}
	ts, _ := fields["generated_at"].(json.Number)
	generated, err := ts.Int64()
	age := now.Unix() - generated
	if fields["probe_iface"] != iface || fields["probe_ifindex"] != json.Number(strconv.Itoa(idx)) ||
		err != nil || generated <= 0 || age < 0 || age >= int64(dataplan.CapabilityLifetime/time.Second) || age > uptime {
		return errCapStale
	}
	if fields["qdisc_probe"] == "pending" {
		return errCapPending
	}
	return errCapUnconfirmed
}

// 两个结果文件分别原子发布，读取时仍可能跨过另一次探测。
func matchesProbeQueue(caps map[string]any, queue any) bool {
	q, _ := queue.(map[string]any)
	id, queueID := asString(caps["probe_id"]), asString(q["probe_id"])
	if id != queueID {
		return false
	}
	if id == "" {
		// 仅两端均无编号时兼容旧版。旧能力记录不能认领新一轮的队列。
		return (caps["probe_id"] == nil || caps["probe_id"] == "") &&
			(q["probe_id"] == nil || q["probe_id"] == "")
	}
	chosen, ok := q["chosen"].(string)
	return ok && caps["qdisc_lowlat_chosen"] == chosen
}

// 只有同代、未过期的明确否定才能拦截请求。能力未知仍交给实际命令和
// 内核读回处理。保留老版本没有 schema 的平面布尔表。
func readRuntimeCapabilities(hncDir string) (map[string]any, error) {
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "capabilities.json"), 1<<20)
	if err != nil {
		return nil, errCapUnconfirmed
	}
	fields := dataplan.ParseCapabilities(b)
	if fields == nil {
		return nil, errCapUnconfirmed
	}
	if _, versioned := fields["schema"]; versioned {
		iface, idx := capabilityTarget(hncDir)
		if err := checkCapabilitySnapshot(fields, iface, idx, time.Now()); err != nil {
			return nil, err
		}
	}
	return fields, nil
}

func readCapabilityBool(hncDir, key string) (bool, bool) {
	m, err := readRuntimeCapabilities(hncDir)
	if err != nil {
		return true, false
	}
	if v, ok := m[key].(bool); ok {
		return v, true
	}
	return true, false
}

func tcHTBSupported(hncDir string) (bool, bool) {
	return readCapabilityBool(hncDir, "tc_htb")
}

func tcNetemSupported(hncDir string) (bool, bool) {
	return readCapabilityBool(hncDir, "tc_netem")
}
