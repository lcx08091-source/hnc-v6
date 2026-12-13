package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"hnc.io/dpid/rebind"
)

func actionDPIRebind620(hncDir string, p map[string]string) actionResp {
	return requestDPIRebind620(hncDir, p["iface"], rebind.Runtime{RunDir: filepath.Join(hncDir, "run")})
}

func requestDPIRebind620(dir, iface string, rt rebind.Runtime) actionResp {
	if iface == "" {
		iface = "auto"
	}
	if !rebind.ValidTarget(iface) {
		return actionResp{Status: actionStatusFailed, Error: "bad params", Detail: "热点接口名称无效，请检查名称及长度。"}
	}
	id := rebind.NewID()
	if id == "" {
		return actionResp{Status: actionStatusFailed, Error: "dpi rebind failed", Detail: "无法生成重绑请求标识。"}
	}
	// 旧版脚本在改配置或进程前会拒绝新参数。命令返回 0 仍须核验本次回执。
	started := time.Now()
	rc, out := runBin(dir, "dpi_rebind.sh", "--request-id", id, iface)
	var config, target, result string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if val, ok := strings.CutPrefix(line, "DPI_CONFIG="); ok {
			if config != "" {
				result = "ambiguous_response"
				break
			}
			config, target, _ = strings.Cut(val, " target=")
		}
		if val, ok := strings.CutPrefix(line, "DPI_REBIND="); ok {
			if result != "" {
				result = "ambiguous_response"
				break
			}
			result = val
		}
	}
	configStep := actionStepSkipped
	if config == "saved" {
		configStep = actionStepFailed
	}
	if config != "" {
		raw, _, err := readBackupRegular(filepath.Join(dir, "etc", "dpi_config.json"), 1<<20)
		var cfg struct {
			Iface    string
			Disabled bool `json:"disable_capture"`
		}
		if !rebind.ValidTarget(target) || iface != "auto" && iface != target ||
			config != "saved" && config != "kept" || config == "kept" && target != "auto" {
			result = "ambiguous_response"
		} else if err != nil && !(os.IsNotExist(err) && config == "kept") ||
			err == nil && (json.Unmarshal(raw, &cfg) != nil || strings.TrimSpace(string(raw)) == "null") ||
			config == "saved" && cfg.Iface != target {
			result = "config_verify_failed"
		} else {
			if config == "saved" {
				configStep = actionStepVerified
			}
			if cfg.Disabled && result == rebind.Bound {
				result = "config_changed"
			}
		}
	}
	if result == rebind.Bound {
		if rc != 0 || config == "" {
			result = "unverified_response"
		} else {
			receipt := rt.Verify(id, target, started)
			if receipt.Result == rebind.Bound {
				detail := fmt.Sprintf("已核验 DPI 绑定到 %s（ifindex %d）。流量可见性请以新采样为准。", receipt.Iface, receipt.IfIndex)
				return actionResp{OK: true, Status: actionStatusVerified, Detail: detail,
					Steps: map[string]string{"config": configStep, "binding": actionStepVerified}}
			}
			result = receipt.Result
		}
	}
	status, binding := actionStatusFailed, actionStepFailed
	if configStep == actionStepVerified {
		status = actionStatusPartial
	}
	detail := "未收到本次 DPI 重绑的有效回执，请刷新状态或重启 HNC。"
	switch result {
	case rebind.Idle, rebind.Disabled, rebind.Waiting:
		status, binding = actionStatusPendingSync, actionStepPending
		detail = map[string]string{
			rebind.Idle:     "热点未开启，等待热点恢复后再核验。",
			rebind.Disabled: "DPI 采集已禁用。启用采集后请重新核验。",
			rebind.Waiting:  "采集器尚未就绪，等待现有监护器恢复后再核验。",
		}[result]
	case rebind.Unsupported:
		if status != actionStatusPartial {
			status = actionStatusUnsupported
		}
		binding = actionStepUnsupported
		detail = "当前采集器不支持进程内重绑，请更新模块并重启 HNC。"
	case rebind.Busy:
		detail = "已有 DPI 重绑任务，请稍后再试。"
	case rebind.Unavailable, "client_unavailable", "unverified_process", "permission_denied", "invalid_choice", "daemon_changed", "stale_session":
		detail = "无法确认正在运行的采集器，请检查模块和服务状态并重启 HNC。"
	case rebind.WrongIface, "link_down":
		detail = "热点接口或 ifindex 与目标不符，请检查热点后重试。"
	case "expired_response":
		detail = "重绑回执时间超出本次请求范围，请核对系统时间后重试。"
	case "unverified_response":
		detail = "重绑回执缺失、内容冲突或与本次请求不匹配，请刷新状态后重试。"
	case rebind.Timeout:
		detail = "DPI 重绑回执超时，请刷新状态后重试。"
	case "open_failed":
		detail = "新采集句柄打开失败，请检查接口、内核支持和权限。"
	case "state_failed", "unverified_state":
		detail = "无法核实最新 DPI 状态，请检查运行目录空间和权限。"
	case "config_read_failed", "config_write_failed", "config_verify_failed", "invalid_config", "config_changed", "invalid_path", "invalid_iface":
		if configStep != actionStepVerified {
			configStep = actionStepFailed
		}
		detail = "无法确认 DPI 配置，请检查接口、配置格式和目录权限。"
	}
	if configStep == actionStepVerified {
		detail = "接口偏好已保存。" + detail
	}
	return actionResp{Error: "dpi rebind failed", Detail: detail, Status: status,
		Steps: map[string]string{"config": configStep, "binding": binding}}
}
