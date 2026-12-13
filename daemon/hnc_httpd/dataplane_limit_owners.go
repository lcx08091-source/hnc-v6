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

// 上行只有弱网和设备低延迟会复用 IFB 上的同号设备类。
// 应用分流和单应用限速仅拥有下行子树，不因此保留上行设备类。
func deviceHasUplinkQdiscOwner(dm map[string]any) bool {
	return deviceHasDelayOwner(dm) || anyToRuleBool(dm["sqm_enabled"])
}

// 清限速时保护其它仍然存在的叶子与应用子树，包括尚未写回设备配置的运行时状态。
func deviceHasSecondaryQdiscOwner(hncDir, iface, mac string, mid int, dm map[string]interface{}) bool {
	return deviceHasUplinkQdiscOwner(dm) || deviceHasApplicationOwner(hncDir, iface, mac, mid, dm)
}

func deviceHasApplicationOwner(hncDir, iface, mac string, mid int, dm map[string]any) bool {
	if anyToRuleBool(dm["app_qos"]) {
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

// tc_leaf_aqm=off 只关闭默认叶子。调速时不能把用户明确选用的
// fq_codel、fq 或 sfq 换成 pfifo。仅在默认关闭时需要额外核对持有者。
func deviceLeafAQMMode(dir string, mid int) (string, error) {
	mode := readTCLeafAQMMode(dir)
	if mode != "off" || dir == "" || mid < 1 || mid > 99 {
		return mode, nil
	}
	root, err := readControlRules(dir, nil)
	if err != nil {
		return "", err
	}
	devices, _ := root["devices"].(map[string]any)
	for mac, raw := range devices {
		dm, _ := raw.(map[string]any)
		if anyToRuleInt(dm["mark_id"]) != mid {
			continue
		}
		owner, _, err := inspectDeviceSlots(root, mac)
		if err != nil {
			return "", err
		}
		if anyToRuleBool(owner["sqm_enabled"]) {
			return "on", nil
		}
		break
	}
	return mode, nil
}
