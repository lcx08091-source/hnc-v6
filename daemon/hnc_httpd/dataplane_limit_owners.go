package main

import (
	"path/filepath"
	"strings"

	"hnc.io/dpid/dataplan"
)

// 与规则生成器共用活动判定，关闭或参数全零时不占用叶子。
func deviceHasDelayOwner(dm map[string]interface{}) bool {
	return dataplan.DelayActive(dm)
}

// 清限速时保护其它仍然存在的叶子与应用子树，包括尚未写回设备配置的运行时状态。
func deviceHasSecondaryQdiscOwner(hncDir, iface, mac string, mid int, dm map[string]interface{}) bool {
	if deviceHasDelayOwner(dm) || anyToRuleBool(dm["sqm_enabled"]) || anyToRuleBool(dm["app_qos"]) {
		return true
	}
	if strings.TrimSpace(hncDir) == "" {
		return false
	}
	if deviceHasAppLimitsForMAC(hncDir, iface, mac, mid) {
		return true
	}
	cid := classIDStringForMid(mid)
	return cid != "" && stateFileHasDevClass(filepath.Join(hncDir, "run", "app_qos.state"), iface, cid)
}
