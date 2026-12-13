package main

import (
	"os"
	"strings"
)

// action_hotspot_iface_set.go — 热点网卡手动指定与自动探测偏好写入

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

// 定时设置和接口偏好都只需持久化配置，不随内核整形能力切换到逐键脚本。
// 仅写入请求携带的键，其他并发修改由 rulesStore 的同一把跨进程锁保护。
func saveHotspotFields(dir string, fields map[string]any) actionResp {
	if len(fields) == 0 {
		return actionResp{Error: "bad params", Detail: "未提供热点设置"}
	}
	if _, err := readControlRules(dir, nil); err != nil && !os.IsNotExist(err) {
		return actionResp{Error: "hotspot config unavailable", Detail: "热点配置不可读，请检查配置后重试"}
	}
	err := rulesStore.Mutate(dir, func(root map[string]any) error {
		for key, value := range fields {
			root[key] = value
		}
		return nil
	})
	if err != nil {
		return actionResp{Error: "hotspot config write failed", Detail: "热点配置写入失败", Status: actionStatusFailed}.withStep("config", actionStepFailed)
	}
	current, err := readControlRules(dir, nil)
	for key, value := range fields {
		if err != nil || current[key] != value {
			return actionResp{
				Error: "hotspot config unverified", Detail: "配置已提交，读回未确认，请刷新后核对",
				Status: actionStatusPartial,
			}.withStep("config", actionStepUnknown)
		}
	}
	return actionResp{OK: true, Status: "saved", Detail: "热点配置已保存"}.withStep("config", actionStepVerified)
}
