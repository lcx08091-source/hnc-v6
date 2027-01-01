package main

import (
	"errors"
	"os"
	"strings"
)

// action_hotspot_iface_set.go — 热点网卡手动指定与自动探测偏好写入

// 旧偏好继续保留供用户核对。只采用针对同一个偏好的近期探测结论。
func hotspotPreferenceInvalid(dir, iface string) bool {
	if iface == "" || iface == "auto" {
		return false
	}
	if !isPossibleWiFiHotspotIface(iface) || len(iface) > 15 {
		return true
	}
	d := readIfaceDetect(dir)
	return d.fresh() && d.Override == iface && d.OverrideState == "invalid"
}

// actionHotspotIfaceSet writes the preferred hotspot interface to rules.json.
// iface="" or "auto" means automatic detection.
func actionHotspotIfaceSet(hncDir string, p map[string]string) actionResp {
	if _, provided := p["iface"]; !provided {
		return actionResp{Error: "bad params", Detail: "missing iface"}
	}
	iface := strings.TrimSpace(p["iface"])
	if iface == "auto" {
		iface = ""
	}

	if iface != "" {
		if !isPossibleWiFiHotspotIface(iface) {
			return actionResp{Error: "bad params", Detail: "只能选择 Wi-Fi 热点接口，不能使用 USB、蓝牙、以太网或上游接口"}
		}
		for _, in := range CollectLiveIfaceProbeInputs(hncDir) {
			if in.Name == iface && (in.IsDefaultWAN || in.APInactive || in.MasterBridge != "") {
				return actionResp{Error: "bad params", Detail: "该接口是上游、桥成员或已停止的热点"}
			}
		}
		if len(iface) > 15 {
			return actionResp{OK: false, Error: "bad params", Detail: "iface too long"}
		}
		if strings.HasPrefix(iface, "-") || strings.HasPrefix(iface, ".") || strings.Contains(iface, "..") {
			return actionResp{OK: false, Error: "bad params", Detail: "invalid iface name"}
		}
		for _, c := range iface {
			if !((c >= 'a' && c <= 'z') ||
				(c >= 'A' && c <= 'Z') ||
				(c >= '0' && c <= '9') ||
				c == '_' || c == '-' || c == '.') {
				return actionResp{OK: false, Error: "bad params", Detail: "invalid iface name"}
			}
		}
	}

	return saveHotspotFields(hncDir, map[string]any{"hotspot_iface": iface})
}

// 热点配置按整组持久化，不随内核整形能力切换到逐键脚本。
// 仅写入请求携带的键，其他并发修改由 rulesStore 的同一把跨进程锁保护。
func saveHotspotFields(dir string, fields map[string]any) actionResp {
	return saveHotspotFieldsChecked(dir, fields, nil)
}

// 如需判断定时设置是否改变，必须在同一笔事务里读取旧值。
func saveHotspotFieldsChecked(dir string, fields map[string]any, before func(map[string]any)) actionResp {
	if len(fields) == 0 {
		return actionResp{Error: "bad params", Detail: "未提供热点设置"}
	}
	if _, err := readControlRules(dir, nil); err != nil && !os.IsNotExist(err) {
		return actionResp{Error: "hotspot config unavailable", Detail: "热点配置不可读，请检查配置后重试"}
	}
	err := rulesStore.Mutate(dir, func(root map[string]any) error {
		if before != nil {
			before(root)
		}
		for key, value := range fields {
			root[key] = value
		}
		return nil
	})
	// rename 已成功时必须绕过缓存再读一次，分别报告当前可见性和断电持久性。
	syncFailed := errors.Is(err, errRulesDirSync)
	if err != nil && !syncFailed {
		return actionResp{Error: "hotspot config write failed", Detail: "热点配置未写入", Status: actionStatusFailed}.
			withStep("config", actionStepFailed).withStep("durability", actionStepSkipped)
	}
	result := actionResp{OK: true, Status: "saved", Detail: "热点配置已保存"}.
		withStep("config", actionStepVerified).withStep("durability", actionStepVerified)
	if syncFailed {
		result.OK, result.Status, result.Error = false, actionStatusPartial, "hotspot config sync failed"
		result.Detail = "热点配置已替换且读回一致，目录同步失败，持久化未确认"
		result.Steps["durability"] = actionStepUnknown
	}
	current, err := readControlRules(dir, nil)
	for key, value := range fields {
		if err != nil || current[key] != value {
			result.OK, result.Status, result.Error = false, actionStatusPartial, "hotspot config unverified"
			result.Detail = "热点配置已替换，读回未确认，请刷新后核对"
			if syncFailed {
				result.Detail = "热点配置已替换，读回和持久化未确认，请刷新后核对"
			}
			result.Steps["config"] = actionStepUnknown
			break
		}
	}
	return result
}
