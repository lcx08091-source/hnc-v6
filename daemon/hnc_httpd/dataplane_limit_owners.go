package main

import (
	"path/filepath"
	"strings"
)

// 已保存关闭时，保留在输入框中的上次延迟/抖动/丢包参数不代表仍占用队列。
// 仅旧版没有显式开关的规则才从数值推断。
func deviceHasDelayOwner(dm map[string]interface{}) bool {
	if enabled, present := dm["delay_enabled"]; present {
		return anyToRuleBool(enabled)
	}
	for _, f := range []string{"delay_ms", "jitter_ms", "loss_pct"} {
		if numFieldGT0(dm[f]) {
			return true
		}
	}
	return false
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
