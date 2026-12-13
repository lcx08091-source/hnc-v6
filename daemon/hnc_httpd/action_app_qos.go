// action_app_qos.go — v5.30 T4: 设备「按应用分优先级」开关(应用感知 QoS 初版)。
//
//	app_qos_set  mac=<MAC> enabled=true|false
//
// 持久化到 rules.json 的 devices[mac].app_qos(缺省 = 关)。真正下发由 Go 看门狗
// 每 30 秒(本动作写 run/app_limit.dirty 后 3 秒内)生成 run/app_qos.plan、调
// bin/apply_app_qos.sh: 该设备的下行 class 下挂实时 / 交互 / 后台 3 个子 class
// (rate 50/35/15, ceil 不变, 设备总限速不变)。
//
// 与「延迟模拟」互斥: 两者都要占用设备的下行叶子队列, 开着延迟时拒绝开启
// (tc_manager.sh 对应用 QoS 管着的 class 也会跳过 netem, 双保险)。
package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// deviceDelayOn rules.json 里该设备是否开着延迟 / 抖动 / 丢包。
func deviceDelayOn(hncDir, mac string) bool {
	dm, _, err := rulesStore.GetDeviceMap(hncDir, mac)
	return err == nil && deviceHasDelayOwner(dm)
}

// 关闭操作必须能解除旧冲突。仅在新建应用子树前检查实际持有者。
func appSubtreeGuard(dm map[string]any) actionResp {
	if anyToRuleBool(dm["sqm_enabled"]) {
		return actionResp{Error: "conflict", Detail: "该设备已单独开启 SQM。请先关闭设备 SQM，再启用应用限速或应用优先级。"}
	}
	if deviceHasDelayOwner(dm) {
		return appLimitDelayConflict()
	}
	return actionResp{OK: true}
}

var appQoSFirewallFn = applyDeviceFirewallAtomic

func appQoSQueued(dir, detail string) actionResp {
	r := actionResp{OK: true, Status: actionStatusPendingSync, Detail: detail}.withStep("config", actionStepApplied)
	if err := writeFileAtomicWithPerm(filepath.Join(dir, "run", "app_limit.dirty"), nil, 0600); err != nil {
		r.OK, r.Error, r.Detail, r.Status = false, "watchdog notify failed", "已保存配置，未能通知看门狗："+err.Error(), actionStatusPartial
		return r.withStep("watchdog", actionStepFailed)
	}
	return r.withStep("watchdog", actionStepPending)
}

func rollbackAppQoS(dir, mac string, mid int, prior map[string]any) error {
	return rulesStore.Mutate(dir, func(root map[string]any) error {
		current, ok := getOrEnsureDeviceEntryLocked(root, mac, false)
		if !ok || anyToRuleInt(current["mark_id"]) != mid || !anyToRuleBool(current["app_qos"]) {
			return errors.New("应用优先级已被并发修改")
		}
		if original, found := prior["app_qos"]; found {
			current["app_qos"] = original
		} else {
			delete(current, "app_qos")
		}
		if anyToRuleInt(prior["mark_id"]) == 0 && !deviceNeedsMarkRule(current) {
			delete(current, "mark_id")
		}
		return nil
	})
}

// deviceAppQosOn rules.json 里该设备是否开着 app_qos。
func deviceAppQosOn(hncDir, mac string) bool {
	b, err := os.ReadFile(filepath.Join(hncDir, "data", "rules.json"))
	if err != nil {
		return false
	}
	var r struct {
		Devices map[string]map[string]interface{} `json:"devices"`
	}
	if json.Unmarshal(b, &r) != nil {
		return false
	}
	for k, d := range r.Devices {
		if strings.EqualFold(k, mac) {
			switch v := d["app_qos"].(type) {
			case bool:
				return v
			case string:
				return strings.EqualFold(strings.TrimSpace(v), "true")
			}
		}
	}
	return false
}

func numFieldGT0(v interface{}) bool {
	switch x := v.(type) {
	case float64:
		return x > 0
	case int:
		return x > 0
	case int64:
		return x > 0
	case json.Number:
		f, err := x.Float64()
		return err == nil && f > 0
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return err == nil && f > 0
	}
	return false
}

func actionAppQosSet(hncDir string, p map[string]string) actionResp {
	mac := strings.ToLower(strings.TrimSpace(p["mac"]))
	if !macRE.MatchString(mac) {
		return actionResp{OK: false, Error: "bad params", Detail: "invalid mac"}
	}
	enabled, ok := parseEnabledParam(p)
	if !ok {
		return actionResp{OK: false, Error: "bad params", Detail: "enabled must be true/false"}
	}
	var prior map[string]any
	if enabled {
		if supported, known := tcHTBSupported(hncDir); known && !supported {
			return actionResp{OK: false, Error: "unsupported", Detail: "tc_htb=false; 按应用分优先级需要 HTB 子类"}
		}
		var readErr error
		prior, _, readErr = rulesStore.GetDeviceMap(hncDir, mac)
		if readErr != nil {
			return actionResp{Error: "rules.json read failed", Detail: readErr.Error()}
		}
		if r := appSubtreeGuard(prior); !r.OK {
			return r
		}
	}
	val := strconv.FormatBool(enabled)
	if useNativeDataplane(hncDir) {
		mid, err := rulesStore.SetDeviceAppQoS(hncDir, mac, enabled)
		if err != nil {
			return actionResp{OK: false, Error: "rules.json write failed", Detail: err.Error()}
		}
		if enabled && mid >= 1 && mid <= 99 {
			ip := lookupCurrentDeviceIP(hncDir, mac)
			if err := appQoSFirewallFn(hncDir, readHotspotIfaceName(hncDir), mac, ip, mid, true, rulesStore.IsBlacklisted(hncDir, mac)); err != nil {
				res := actionResp{Error: "mid assign failed", Status: actionStatusFailed, Detail: err.Error()}.withStep("firewall", actionStepFailed)
				if rollbackErr := rollbackAppQoS(hncDir, mac, mid, prior); rollbackErr != nil {
					res = res.withStep("config", actionStepUnknown)
					res.Detail += "，配置恢复失败：" + rollbackErr.Error()
				} else {
					res = res.withStep("config", actionStepCompensated)
				}
				if repairErr := markLimitRepair(hncDir); repairErr != nil {
					res.Detail += "，无法登记防火墙恢复：" + repairErr.Error()
				}
				return res
			}
		}
		return appQoSQueued(hncDir, "app_qos="+val+" mac="+mac)
	}
	if enabled {
		// 设备 class 挂在 mark_id 上; 没有就分配(只分配 mid + iptables mark, 不碰限速)
		rcM, outM := runBin(hncDir, "json_set.sh", "device_get", mac, "mark_id")
		mid := strings.TrimSpace(outM)
		if rcM != 0 || mid == "" || mid == "0" {
			rc0, out0 := runBin(hncDir, "apply_device_rule.sh", "alloc_mid", mac)
			if rc0 != 0 {
				return actionResp{OK: false, Error: "mid assign failed", Detail: strings.TrimSpace(out0)}
			}
			if mid = strings.TrimSpace(out0); !intRE.MatchString(mid) {
				return actionResp{OK: false, Error: "mid assign failed", Detail: "alloc_mid returned non-integer mid: " + mid}
			}
		}
	}
	if rc, out := runBin(hncDir, "json_set.sh", "device", mac, "app_qos", val); rc != 0 {
		return actionResp{OK: false, Error: "rules.json write failed", Detail: strings.TrimSpace(out)}
	}
	// 看门狗 appLimitApplyLoop 见到这个标记 3 秒内重新生成计划并下发
	return appQoSQueued(hncDir, "app_qos="+val+" mac="+mac)
}
