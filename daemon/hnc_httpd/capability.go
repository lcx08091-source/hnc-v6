package main

import (
	"errors"
	"path/filepath"
	"time"

	"hnc.io/dpid/dataplan"
)

// 只有同代、未过期的明确否定才能拦截请求。能力未知仍交给实际命令和
// 内核读回处理。保留老版本没有 schema 的平面布尔表。
func readRuntimeCapabilities(hncDir string) (map[string]any, error) {
	b, _, err := readBackupRegular(filepath.Join(hncDir, "run", "capabilities.json"), 1<<20)
	if err != nil {
		return nil, err
	}
	fields := dataplan.ParseCapabilities(b)
	if fields == nil {
		return nil, errors.New("invalid capability snapshot")
	}
	if _, versioned := fields["schema"]; versioned {
		iface, active := readActiveHotspotIfaceFromState(hncDir)
		if !active || dataplan.CapabilityTime(fields, iface, queueIfaceIndex(iface), time.Now(), int64(bootUptime()/time.Second)) == 0 {
			return nil, errors.New("能力探测未完成、已过期或热点接口已变化")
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
